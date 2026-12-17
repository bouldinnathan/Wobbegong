//! Feature-only synthetic view ownership projection; never secure IPC.

use super::{
    ActiveAttachment, BTreeMap, ErrorCode, HostError, HostErrorCode, MAX_FRAME_BYTES, MAX_INTEGER,
    Operation, ResponseError, RoomHandle, SelectedAccess, StdioHost, StrictValue,
    core_invariant_error, exact_keys, protocol_violation, serialize_error, serialize_success, take,
};
use wobbegong_client_core_api::response_lifetime::{
    MAX_PENDING_REQUEST_VIEWS_V1, RequestViewErrorV1, RequestViewLeaseV1, RequestViewOwnerV1,
};
use wobbegong_client_core_api::{
    CLIENT_CORE_API_VERSION, MAX_DIAGNOSTICS_EXPORT_BYTES, MAX_REQUESTS_PER_SESSION,
};

const DIAGNOSTIC_HEADER: [&str; 9] = [
    "wobbegong-client-core-api-diagnostics-v1",
    "api=1.0",
    "fixture=synthetic-linux-boundary",
    "network=absent",
    "stable_projection=false",
    "platform_support=false",
    "crypto_economic_moratorium=active",
    "workload_safety_moratorium=active",
    "scope=authorized-profile",
];
const DIAGNOSTIC_COUNTS: [&str; 5] = [
    "active_profiles=",
    "active_sessions=",
    "pending_actions=",
    "pending_requests=",
    "terminal_requests=",
];

fn validate_diagnostics(bytes: &[u8]) -> Result<&str, HostError> {
    if bytes.len() > MAX_DIAGNOSTICS_EXPORT_BYTES || !bytes.is_ascii() || !bytes.ends_with(b"\n") {
        return Err(core_invariant_error());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| core_invariant_error())?;
    let mut lines = text.split_terminator('\n');
    for expected in DIAGNOSTIC_HEADER {
        if lines.next() != Some(expected) {
            return Err(core_invariant_error());
        }
    }
    let mut counts = [0_usize; 5];
    for (prefix, count) in DIAGNOSTIC_COUNTS.into_iter().zip(&mut counts) {
        let value = lines
            .next()
            .and_then(|line| line.strip_prefix(prefix))
            .ok_or_else(core_invariant_error)?;
        if value.is_empty()
            || !value.bytes().all(|byte| byte.is_ascii_digit())
            || (value.len() > 1 && value.starts_with('0'))
        {
            return Err(core_invariant_error());
        }
        *count = value.parse().map_err(|_| core_invariant_error())?;
        if *count > MAX_REQUESTS_PER_SESSION {
            return Err(core_invariant_error());
        }
    }
    if lines.next().is_some()
        || counts[..3] != [1, 1, 0]
        || counts[3] + counts[4] > MAX_REQUESTS_PER_SESSION
    {
        return Err(core_invariant_error());
    }
    Ok(text)
}

#[derive(Clone, Copy)]
pub(super) enum ViewOperation {
    Capture,
    Consume(u64),
    Release(u64),
    Invalidate,
    ExportDiagnostics,
}

struct Captured {
    lease: RequestViewLeaseV1,
    active: ActiveAttachment,
    room: RoomHandle,
}

pub(super) struct ResponseViews {
    owner: Option<RequestViewOwnerV1>,
    pending: BTreeMap<u64, Captured>,
    generation: u64,
    closed: bool,
}

impl ResponseViews {
    pub(super) fn new() -> Self {
        Self {
            owner: None,
            pending: BTreeMap::new(),
            generation: 1,
            closed: false,
        }
    }

    pub(super) const fn is_closed(&self) -> bool {
        self.closed
    }

    pub(super) fn invalidate(&mut self) -> Result<(), HostError> {
        self.pending.clear();
        if let Some(owner) = &mut self.owner {
            owner.invalidate().map_err(|_| core_invariant_error())?;
        }
        self.generation = self
            .generation
            .checked_add(1)
            .filter(|g| *g <= MAX_INTEGER)
            .ok_or_else(core_invariant_error)?;
        Ok(())
    }

    fn close(&mut self) {
        self.closed = true;
        self.pending.clear();
        if let Some(owner) = &mut self.owner {
            owner.close();
        }
    }
}

pub(super) fn invalidates(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::UnlockProfile
            | Operation::LockProfile
            | Operation::SelectRoom(_)
            | Operation::StartAttachment { .. }
            | Operation::AdvanceAttachment
            | Operation::CancelAttachment
            | Operation::RetryAttachment
            | Operation::ResponseView(ViewOperation::Invalidate)
    )
}

pub(super) fn is_view_operation(operation: &str) -> bool {
    matches!(
        operation,
        "capture_attachment_view"
            | "consume_attachment_view"
            | "release_attachment_view"
            | "invalidate_views"
            | "export_diagnostics"
    )
}

pub(super) fn parse(
    operation: &str,
    mut arguments: BTreeMap<String, StrictValue>,
) -> Result<ViewOperation, HostError> {
    match operation {
        "export_diagnostics" => {
            exact_keys(&arguments, &[])?;
            Ok(ViewOperation::ExportDiagnostics)
        }
        "capture_attachment_view" => {
            exact_keys(&arguments, &[])?;
            Ok(ViewOperation::Capture)
        }
        "invalidate_views" => {
            exact_keys(&arguments, &[])?;
            Ok(ViewOperation::Invalidate)
        }
        "consume_attachment_view" | "release_attachment_view" => {
            exact_keys(&arguments, &["view_id"])?;
            let id = take(&mut arguments, "view_id")?.into_integer()?;
            if id == 0 || id > MAX_INTEGER {
                return Err(protocol_violation());
            }
            Ok(if operation == "consume_attachment_view" {
                ViewOperation::Consume(id)
            } else {
                ViewOperation::Release(id)
            })
        }
        _ => Err(protocol_violation()),
    }
}

impl StdioHost {
    pub(super) fn finish_v4_response(
        &mut self,
        response: Result<Vec<u8>, HostError>,
    ) -> Result<Vec<u8>, HostError> {
        let response = response.and_then(|bytes| {
            // Only our own bounded generated response is parsed here. Requests
            // still pass the strict duplicate/shape/depth parser before dispatch.
            let mut value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(|_| core_invariant_error())?;
            value
                .as_object_mut()
                .ok_or_else(core_invariant_error)?
                .insert("view_generation".into(), self.responses.generation.into());
            let bytes = serde_json::to_vec(&value).map_err(|_| core_invariant_error())?;
            if bytes.len() > MAX_FRAME_BYTES {
                return Err(HostError::new(HostErrorCode::OutputLimitExceeded));
            }
            Ok(bytes)
        });
        if response.is_err() {
            self.responses.close();
        }
        response
    }

    pub(super) fn response_view(
        &mut self,
        request_id: u64,
        operation: ViewOperation,
    ) -> Result<Vec<u8>, HostError> {
        match operation {
            ViewOperation::ExportDiagnostics => self.export_diagnostics(request_id),
            ViewOperation::Capture => self.capture_view(request_id),
            ViewOperation::Consume(view_id) => self.consume_view(request_id, view_id),
            ViewOperation::Release(view_id) => {
                let Some(captured) = self.responses.pending.remove(&view_id) else {
                    return self.view_error(request_id, "StaleView");
                };
                let owner = self
                    .responses
                    .owner
                    .as_mut()
                    .ok_or_else(core_invariant_error)?;
                match owner.release(captured.lease) {
                    Ok(()) => serialize_success(
                        self.protocol,
                        request_id,
                        serde_json::json!({"released": true}),
                    ),
                    Err(error) => self.view_refusal(request_id, error),
                }
            }
            ViewOperation::Invalidate => serialize_success(
                self.protocol,
                request_id,
                serde_json::json!({"invalidated": true}),
            ),
        }
    }

    fn export_diagnostics(&self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(session) = self.session else {
            return self.view_error(request_id, "ProfileLocked");
        };
        let export = match self
            .core
            .export_diagnostics(session, MAX_DIAGNOSTICS_EXPORT_BYTES)
        {
            Ok(value) => value,
            Err(error) if error.code() == ErrorCode::ProfileLocked => {
                return self.view_error(request_id, "ProfileLocked");
            }
            Err(_) => return Err(core_invariant_error()),
        };
        if export.format_version() != CLIENT_CORE_API_VERSION {
            return Err(core_invariant_error());
        }
        // Do not forward a future/unexpected core diagnostic field as raw text.
        // Only this closed synthetic profile's exact schema crosses the pipe.
        let text = validate_diagnostics(export.as_bytes())?;
        serialize_success(
            self.protocol,
            request_id,
            serde_json::json!({
                "diagnostics": {"format_version": {"major": 1, "minor": 0}, "text": text}
            }),
        )
    }

    fn view_error(&self, request_id: u64, code: &'static str) -> Result<Vec<u8>, HostError> {
        serialize_error(self.protocol, request_id, ResponseError::plain(code))
    }

    fn view_refusal(
        &self,
        request_id: u64,
        error: RequestViewErrorV1,
    ) -> Result<Vec<u8>, HostError> {
        let code = match error {
            RequestViewErrorV1::Capacity => "ViewCapacityExceeded",
            RequestViewErrorV1::Expired => "ViewExpired",
            RequestViewErrorV1::StaleLease
            | RequestViewErrorV1::StateChanged
            | RequestViewErrorV1::Closed => "StaleView",
            RequestViewErrorV1::Core(error) if error.code() == ErrorCode::ProfileLocked => {
                "ProfileLocked"
            }
            RequestViewErrorV1::Core(error)
                if matches!(
                    error.code(),
                    ErrorCode::InvalidHandle
                        | ErrorCode::StaleHandle
                        | ErrorCode::ReauthorizationRequired
                ) =>
            {
                "StaleView"
            }
            _ => return Err(core_invariant_error()),
        };
        self.view_error(request_id, code)
    }

    fn capture_view(&mut self, request_id: u64) -> Result<Vec<u8>, HostError> {
        let (session, selected) = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, selected) => (session, selected),
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let Some(active) = self.active_attachment else {
            return self.view_error(request_id, "AttachmentRequestRequired");
        };
        if self.responses.pending.len() >= MAX_PENDING_REQUEST_VIEWS_V1 {
            return self.view_error(request_id, "ViewCapacityExceeded");
        }
        if self.responses.owner.is_none() {
            self.responses.owner = Some(
                self.core
                    .request_view_owner_v1(session)
                    .map_err(|_| core_invariant_error())?,
            );
        }
        let owner = self
            .responses
            .owner
            .as_mut()
            .ok_or_else(core_invariant_error)?;
        let lease = match owner.capture(&self.core, active.request, request_id) {
            Ok(lease) => lease,
            Err(error) => return self.view_refusal(request_id, error),
        };
        // Request envelope IDs are strictly increasing. This reference is only
        // meaningful on this connection, never a serialized core handle/token.
        if self
            .responses
            .pending
            .insert(
                request_id,
                Captured {
                    lease,
                    active,
                    room: selected.handle,
                },
            )
            .is_some()
        {
            return Err(core_invariant_error());
        }
        serialize_success(
            self.protocol,
            request_id,
            serde_json::json!({"view": {"view_id": request_id}}),
        )
    }

    fn consume_view(&mut self, request_id: u64, view_id: u64) -> Result<Vec<u8>, HostError> {
        let Some(captured) = self.responses.pending.remove(&view_id) else {
            return self.view_error(request_id, "StaleView");
        };
        let owner = self
            .responses
            .owner
            .as_mut()
            .ok_or_else(core_invariant_error)?;
        let snapshot = match owner.consume(&self.core, captured.lease, request_id) {
            Ok(snapshot) => snapshot,
            Err(error) => return self.view_refusal(request_id, error),
        };
        let (session, selected) = match self.selected_access(request_id)? {
            SelectedAccess::Ready(session, selected) => (session, selected),
            SelectedAccess::Modeled(response) => return Ok(response),
        };
        let active = self.active_attachment.ok_or_else(core_invariant_error)?;
        if active.request != captured.active.request
            || active.kind != captured.active.kind
            || selected.handle != captured.room
            || snapshot.id != captured.active.request
        {
            return Err(core_invariant_error());
        }
        // No mutation/await occurs between core recheck and this fixed projection.
        self.serialize_active_attachment(request_id, session, captured.active)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn diagnostics_admits_only_the_exact_bounded_core_schema() {
        let mut host = StdioHost::new_v4().unwrap();
        for (id, operation) in [
            (1, "create_profile"),
            (2, "approve_second_device"),
            (3, "unlock_profile"),
        ] {
            assert_eq!(call(&mut host, id, operation, json!({}))["ok"], true);
        }
        let export = host
            .core
            .export_diagnostics(host.session.unwrap(), MAX_DIAGNOSTICS_EXPORT_BYTES)
            .unwrap();
        let text = std::str::from_utf8(export.as_bytes()).unwrap();
        assert_eq!(validate_diagnostics(export.as_bytes()).unwrap(), text);
        for prefix in DIAGNOSTIC_HEADER {
            assert!(
                validate_diagnostics(
                    text.replacen(prefix, "unexpected-private-data", 1)
                        .as_bytes()
                )
                .is_err()
            );
        }
        for count in [
            "",
            "00",
            "+1",
            "-1",
            "1.0",
            "true",
            "65",
            "999999999999999999999999999999999",
        ] {
            assert!(
                validate_diagnostics(
                    text.replace("pending_requests=0", &format!("pending_requests={count}"))
                        .as_bytes()
                )
                .is_err()
            );
        }
        for changed in [
            text.replace("active_profiles=1", "active_profiles=2"),
            text.replace("active_sessions=1", "active_sessions=2"),
            text.replace("pending_actions=0", "pending_actions=1"),
            text.replace("pending_requests=0", "pending_requests=64")
                .replace("terminal_requests=0", "terminal_requests=1"),
            text.replace('\n', "\r\n"),
            format!("{text}\n"),
            format!("{text}private=canary\n"),
            text.trim_end().to_owned(),
            format!("{text}\u{80}\n"),
            "x".repeat(MAX_DIAGNOSTICS_EXPORT_BYTES + 1),
        ] {
            assert!(validate_diagnostics(changed.as_bytes()).is_err());
        }
        let boundary = text.replace("pending_requests=0", "pending_requests=64");
        assert!(validate_diagnostics(boundary.as_bytes()).is_ok());
    }

    // Owned JSON arguments keep fixed synthetic request fixtures concise.
    #[allow(clippy::needless_pass_by_value)]
    fn request(id: u64, operation: &str, arguments: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"arguments":arguments,"operation":operation,
            "protocol":crate::PROTOCOL_V4_ID,"request_id":id,"version":{"major":4,"minor":0}}))
        .unwrap()
    }

    fn call(host: &mut StdioHost, id: u64, operation: &str, arguments: Value) -> Value {
        serde_json::from_slice(
            &host
                .handle_payload(&request(id, operation, arguments))
                .unwrap(),
        )
        .unwrap()
    }

    fn captured_host() -> StdioHost {
        let mut host = StdioHost::new_v4().unwrap();
        for (id, operation) in [
            (1, "create_profile"),
            (2, "approve_second_device"),
            (3, "unlock_profile"),
        ] {
            assert_eq!(call(&mut host, id, operation, json!({}))["ok"], true);
        }
        call(
            &mut host,
            4,
            "select_room",
            json!({"room":"synthetic-general"}),
        );
        call(
            &mut host,
            5,
            "start_attachment",
            json!({"attachment":"synthetic-image-metadata","completion":"succeed"}),
        );
        assert_eq!(
            call(&mut host, 6, "capture_attachment_view", json!({}))["result"],
            json!({"view":{"view_id":6}})
        );
        host
    }

    #[test]
    fn generation_exhaustion_discards_views_and_poisoned_host_cannot_resume() {
        let mut host = captured_host();
        host.responses.generation = MAX_INTEGER;
        assert!(
            host.handle_payload(&request(7, "invalidate_views", json!({})))
                .is_err()
        );
        assert!(host.responses.closed);
        assert!(host.responses.pending.is_empty());
        assert!(
            host.handle_payload(&request(8, "consume_attachment_view", json!({"view_id":6})))
                .is_err()
        );
        assert_eq!(host.responses.generation, MAX_INTEGER);
    }

    #[test]
    fn final_envelope_id_does_not_wrap_and_subsequent_input_closes_owner() {
        let mut host = captured_host();
        host.next_request_id = Some(MAX_INTEGER);
        assert_eq!(
            call(&mut host, MAX_INTEGER, "get_status", json!({}))["request_id"],
            MAX_INTEGER
        );
        assert!(host.next_request_id.is_none());
        assert!(
            host.handle_payload(&request(1, "get_status", json!({})))
                .is_err()
        );
        assert!(host.responses.closed);
        assert!(host.responses.pending.is_empty());
    }

    #[test]
    fn altered_active_workflow_cannot_project_another_request_after_core_acceptance() {
        let mut host = captured_host();
        host.active_attachment.as_mut().unwrap().kind =
            super::super::SyntheticAttachmentKind::DocumentMetadata;
        let error = host
            .handle_payload(&request(7, "consume_attachment_view", json!({"view_id":6})))
            .unwrap_err();
        assert_eq!(error.code(), HostErrorCode::CoreInvariantViolation);
        assert!(host.responses.closed);
        assert!(host.responses.pending.is_empty());
    }

    #[test]
    fn core_progress_recheck_rejects_change_even_without_a_bridge_invalidation() {
        let mut host = captured_host();
        let session = host.session.unwrap();
        let active = host.active_attachment.unwrap();
        host.core
            .advance_request(session, active.request, 7)
            .unwrap();
        assert_eq!(
            call(
                &mut host,
                7,
                "consume_attachment_view",
                json!({"view_id":6})
            )["error"],
            json!({"code":"StaleView"})
        );
        assert!(host.responses.pending.is_empty());
        let captured = call(&mut host, 8, "capture_attachment_view", json!({}));
        assert_eq!(captured["ok"], true);
        assert_eq!(
            call(
                &mut host,
                9,
                "consume_attachment_view",
                json!({"view_id":8})
            )["result"]["attachment"]["state"]["progress_basis_points"],
            2_500
        );
    }

    #[test]
    fn core_lock_recheck_denies_content_without_native_subscription_wiring() {
        let mut host = captured_host();
        host.core.lock_profile(host.profile.unwrap()).unwrap();
        let denied = call(
            &mut host,
            7,
            "consume_attachment_view",
            json!({"view_id":6}),
        );
        assert_eq!(denied["error"], json!({"code":"ProfileLocked"}));
        assert!(denied.get("result").is_none());
        assert!(host.responses.pending.is_empty());
    }

    #[test]
    fn malformed_input_clears_tables_and_cannot_be_ignored_by_direct_callers() {
        let mut host = captured_host();
        assert!(
            host.handle_payload(b"{\"request_id\":7,\"request_id\":7}")
                .is_err()
        );
        assert!(host.responses.closed);
        assert!(host.responses.pending.is_empty());
        assert!(
            host.handle_payload(&request(7, "get_status", json!({})))
                .is_err()
        );
    }
}
