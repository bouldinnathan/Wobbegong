//! Fixed-depth borrowed parser and two-pass caller-buffer encoder.

use crate::command::{
    COMMAND_DOMAIN_V1, COMMAND_VERSION_V1, CommandDecodeLimitsV1, CommandKindV1 as Kind,
    CommandWireErrorCodeV1 as Code, CommandWireErrorV1 as Error, ContactInvitationDirectionV1,
    MAX_ACTION_BYTES_V1, MAX_COMMAND_BYTES_V1, MAX_CONTACT_INVITATION_FILE_BYTES_V1,
    MAX_DRAFT_BYTES_V1, MAX_HISTORY_CHUNK_BYTES_V1, MAX_HISTORY_IMPORT_BYTES_V1,
    MAX_INVITE_BYTES_V1, MAX_QUERY_BYTES_V1, MAX_RECOVERY_OFFER_BYTES_V1,
    MAX_RECOVERY_REFERENCES_V1, RecoveryReferencesV1, ReferenceKindV1 as RefKind,
    UntrustedCommandV1 as Command, UntrustedReferenceV1 as Reference,
    UntrustedRequestV1 as Request,
};

type Result<T> = core::result::Result<T, Error>;

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(count)
            .ok_or_else(|| Error::new(Code::MalformedEncoding))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| Error::new(Code::MalformedEncoding))?;
        self.position = end;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::new(Code::MalformedEncoding))
    }

    fn head(&mut self, major: u8) -> Result<u64> {
        let first = self.array::<1>()?[0];
        if first >> 5 != major {
            return Err(Error::new(Code::MalformedEncoding));
        }
        let (value, minimum) = match first & 0x1f {
            small @ 0..=23 => return Ok(u64::from(small)),
            24 => (u64::from(self.array::<1>()?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(*self.array()?)), 256),
            26 => (u64::from(u32::from_be_bytes(*self.array()?)), 65_536),
            27 => (u64::from_be_bytes(*self.array()?), 4_294_967_296),
            _ => return Err(Error::new(Code::NonCanonicalEncoding)),
        };
        if value < minimum {
            return Err(Error::new(Code::NonCanonicalEncoding));
        }
        Ok(value)
    }

    fn key(&mut self, key: u64) -> Result<()> {
        if self.head(0)? != key {
            return Err(Error::new(Code::MalformedEncoding));
        }
        Ok(())
    }

    fn fixed<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        if self.head(2)? != N as u64 {
            return Err(Error::new(Code::InvalidField));
        }
        self.array()
    }

    fn bounded(&mut self, major: u8, maximum: usize) -> Result<&'a [u8]> {
        let count = self.head(major)?;
        if count == 0 || count > maximum as u64 {
            return Err(Error::new(Code::InvalidField));
        }
        self.take(usize::try_from(count).map_err(|_| Error::new(Code::InvalidField))?)
    }

    fn text(&mut self, maximum: usize) -> Result<&'a str> {
        core::str::from_utf8(self.bounded(3, maximum)?).map_err(|_| Error::new(Code::InvalidField))
    }

    fn reference(&mut self, key: u64, expected: RefKind) -> Result<Reference<'a>> {
        self.key(key)?;
        self.reference_value(expected)
    }

    fn reference_value(&mut self, expected: RefKind) -> Result<Reference<'a>> {
        let raw = self.fixed::<17>()?;
        let kind = RefKind::try_from(u64::from(raw[0]))?;
        if kind != expected {
            return Err(Error::new(Code::WrongReferenceKind));
        }
        Reference::new(
            kind,
            raw[1..]
                .try_into()
                .map_err(|_| Error::new(Code::InvalidField))?,
        )
    }

    fn count(&mut self, key: u64, maximum: u64) -> Result<u8> {
        self.key(key)?;
        let value = self.head(0)?;
        if !(1..=maximum).contains(&value) {
            return Err(Error::new(Code::InvalidField));
        }
        u8::try_from(value).map_err(|_| Error::new(Code::InvalidField))
    }
}

fn entries(actual: u64, expected: u64) -> Result<()> {
    if actual != expected {
        return Err(Error::new(Code::MalformedEncoding));
    }
    Ok(())
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the exact finite command grammar together for review."
)]
fn decode_arguments<'a>(
    reader: &mut Reader<'a>,
    kind: Kind,
    text_limit: usize,
) -> Result<Command<'a>> {
    let size = reader.head(5)?;
    let value = match kind {
        Kind::ListProfiles
        | Kind::CreateIdentity
        | Kind::ResumeInitialization
        | Kind::Unlock
        | Kind::Lock
        | Kind::ObserveLifecycle
        | Kind::ExportDiagnostics => {
            entries(size, 0)?;
            match kind {
                Kind::ListProfiles => Command::ListProfiles,
                Kind::CreateIdentity => Command::CreateIdentity,
                Kind::ResumeInitialization => Command::ResumeInitialization,
                Kind::Unlock => Command::Unlock,
                Kind::Lock => Command::Lock,
                Kind::ObserveLifecycle => Command::ObserveLifecycle,
                Kind::ExportDiagnostics => Command::ExportDiagnostics,
                _ => return Err(Error::new(Code::UnknownCommand)),
            }
        }
        Kind::Detach if size == 0 => Command::Detach,
        Kind::Detach => {
            entries(size, 1)?;
            reader.key(0)?;
            if reader.head(0)? != 1 {
                return Err(Error::new(Code::InvalidField));
            }
            Command::DetachForRecovery
        }
        Kind::IssueContactInvitation => {
            entries(size, 1)?;
            reader.key(0)?;
            let direction = match reader.head(0)? {
                1 => ContactInvitationDirectionV1::Offer,
                2 => ContactInvitationDirectionV1::Response,
                _ => return Err(Error::new(Code::InvalidField)),
            };
            Command::IssueContactInvitation { direction }
        }
        Kind::ReadContactInvitation => {
            entries(size, 2)?;
            let invitation = reader.reference(0, RefKind::ContactInvitation)?;
            reader.key(1)?;
            let offset = reader.head(0)?;
            if offset > MAX_CONTACT_INVITATION_FILE_BYTES_V1 as u64 {
                return Err(Error::new(Code::InvalidField));
            }
            let offset = u32::try_from(offset).map_err(|_| Error::new(Code::InvalidField))?;
            Command::ReadContactInvitation { invitation, offset }
        }
        Kind::ReleaseContactInvitation => {
            entries(size, 1)?;
            Command::ReleaseContactInvitation {
                invitation: reader.reference(0, RefKind::ContactInvitation)?,
            }
        }
        Kind::SelectProfile => {
            entries(size, 1)?;
            Command::SelectProfile {
                profile: reader.reference(0, RefKind::Profile)?,
            }
        }
        Kind::VerifyContact => {
            entries(size, 2)?;
            reader.key(0)?;
            Command::VerifyContact {
                invite: reader.bounded(2, MAX_INVITE_BYTES_V1)?,
                history: reader.reference(1, RefKind::HistoryCandidate)?,
            }
        }
        Kind::RegisterRecoveryCandidate => {
            entries(size, 1)?;
            reader.key(0)?;
            Command::RegisterRecoveryCandidate {
                offer: reader.bounded(2, MAX_RECOVERY_OFFER_BYTES_V1)?,
            }
        }
        Kind::ConfirmContact
        | Kind::ConfirmRecovery
        | Kind::RevokeDevice
        | Kind::DeleteOwned
        | Kind::AbandonContactOperation => {
            entries(size, 1)?;
            let intent = reader.reference(0, RefKind::Intent)?;
            match kind {
                Kind::ConfirmContact => Command::ConfirmContact { intent },
                Kind::ConfirmRecovery => Command::ConfirmRecovery { intent },
                Kind::RevokeDevice => Command::RevokeDevice { intent },
                Kind::DeleteOwned => Command::DeleteOwned { intent },
                Kind::AbandonContactOperation => Command::AbandonContactOperation { intent },
                _ => return Err(Error::new(Code::UnknownCommand)),
            }
        }
        Kind::SelectConversation => {
            entries(size, 1)?;
            Command::SelectConversation {
                contact: reader.reference(0, RefKind::Contact)?,
            }
        }
        Kind::ReadPage => {
            if !matches!(size, 2 | 3) {
                return Err(Error::new(Code::MalformedEncoding));
            }
            let conversation = reader.reference(0, RefKind::Conversation)?;
            let count = reader.count(1, 64)?;
            let cursor = if size == 3 {
                Some(reader.reference(2, RefKind::Cursor)?)
            } else {
                None
            };
            Command::ReadPage {
                conversation,
                count,
                cursor,
            }
        }
        Kind::Search => {
            if !matches!(size, 3 | 4) {
                return Err(Error::new(Code::MalformedEncoding));
            }
            let conversation = reader.reference(0, RefKind::Conversation)?;
            reader.key(1)?;
            let query = reader.text(MAX_QUERY_BYTES_V1)?;
            let count = reader.count(2, 64)?;
            let cursor = if size == 4 {
                Some(reader.reference(3, RefKind::Cursor)?)
            } else {
                None
            };
            Command::Search {
                conversation,
                query,
                count,
                cursor,
            }
        }
        Kind::PrepareDraft => {
            entries(size, 2)?;
            let conversation = reader.reference(0, RefKind::Conversation)?;
            reader.key(1)?;
            Command::PrepareDraft {
                conversation,
                body: reader.text(text_limit)?,
            }
        }
        Kind::SendDm => {
            entries(size, 1)?;
            Command::SendDm {
                draft: reader.reference(0, RefKind::Draft)?,
            }
        }
        Kind::ObserveDelivery | Kind::Retry => {
            entries(size, 1)?;
            let operation = reader.reference(0, RefKind::Operation)?;
            if kind == Kind::ObserveDelivery {
                Command::ObserveDelivery { operation }
            } else {
                Command::Retry { operation }
            }
        }
        Kind::CancelPending => {
            entries(size, 1)?;
            Command::CancelPending {
                request: reader.reference(0, RefKind::Request)?,
            }
        }
        Kind::PrepareRecovery => {
            entries(size, 3)?;
            let candidate = reader.reference(0, RefKind::RecoveryCandidate)?;
            reader.key(1)?;
            let count = reader.head(4)?;
            if count == 0 || count > MAX_RECOVERY_REFERENCES_V1 as u64 {
                return Err(Error::new(Code::InvalidField));
            }
            let count = usize::try_from(count).map_err(|_| Error::new(Code::InvalidField))?;
            let bytes = reader.take(
                count
                    .checked_mul(18)
                    .ok_or_else(|| Error::new(Code::InvalidField))?,
            )?;
            let conversations = RecoveryReferencesV1::from_encoded(bytes)?;
            let range = reader.reference(2, RefKind::Range)?;
            Command::PrepareRecovery {
                candidate,
                conversations,
                range,
            }
        }
        Kind::ListContactOperations => {
            if size > 1 {
                return Err(Error::new(Code::MalformedEncoding));
            }
            Command::ListContactOperations {
                cursor: if size == 1 {
                    Some(reader.reference(0, RefKind::Cursor)?)
                } else {
                    None
                },
            }
        }
        Kind::PrepareContactAbandonment => {
            entries(size, 1)?;
            Command::PrepareContactAbandonment {
                operation: reader.reference(0, RefKind::ContactOperation)?,
            }
        }
        Kind::PrepareRevocation => {
            entries(size, 1)?;
            Command::PrepareRevocation {
                device: reader.reference(0, RefKind::Device)?,
            }
        }
        Kind::PrepareDeletion => {
            entries(size, 1)?;
            Command::PrepareDeletion {
                event: reader.reference(0, RefKind::OwnedEvent)?,
            }
        }
        Kind::OpenExternalAction => {
            entries(size, 1)?;
            reader.key(0)?;
            Command::OpenExternalAction {
                candidate: reader.text(MAX_ACTION_BYTES_V1)?,
            }
        }
        Kind::ListConversations => {
            if !matches!(size, 1 | 2) {
                return Err(Error::new(Code::MalformedEncoding));
            }
            let count = reader.count(0, 32)?;
            let cursor = if size == 2 {
                Some(reader.reference(1, RefKind::Cursor)?)
            } else {
                None
            };
            Command::ListConversations { count, cursor }
        }
        Kind::BeginHistoryImport => {
            entries(size, 1)?;
            reader.key(0)?;
            let total = reader.head(0)?;
            if !(1..=MAX_HISTORY_IMPORT_BYTES_V1 as u64).contains(&total) {
                return Err(Error::new(Code::InvalidField));
            }
            Command::BeginHistoryImport {
                total_bytes: u32::try_from(total).map_err(|_| Error::new(Code::InvalidField))?,
            }
        }
        Kind::AppendHistoryImport => {
            entries(size, 3)?;
            let candidate = reader.reference(0, RefKind::HistoryCandidate)?;
            reader.key(1)?;
            let offset =
                u32::try_from(reader.head(0)?).map_err(|_| Error::new(Code::InvalidField))?;
            reader.key(2)?;
            let bytes = reader.bounded(2, MAX_HISTORY_CHUNK_BYTES_V1)?;
            Command::AppendHistoryImport {
                candidate,
                offset,
                bytes,
            }
        }
        Kind::FinishHistoryImport => {
            entries(size, 1)?;
            Command::FinishHistoryImport {
                candidate: reader.reference(0, RefKind::HistoryCandidate)?,
            }
        }
    };
    Ok(value)
}

/// Strictly decodes one bounded canonical command without allocation.
///
/// Returned values still require peer, owner, lifetime and operation admission.
/// No embedded invite authentication, sequencing or authority check occurs.
///
/// # Errors
/// Rejects oversized, malformed, noncanonical, unknown-domain/version/command,
/// wrongly typed, out-of-bounds, zero-reference or trailing input.
pub fn decode_canonical_command_v1(
    bytes: &[u8],
    limits: CommandDecodeLimitsV1,
) -> Result<Request<'_>> {
    if bytes.len() > limits.record_bytes {
        return Err(Error::new(Code::RecordLimit));
    }
    let mut reader = Reader { bytes, position: 0 };
    entries(reader.head(5)?, 6)?;
    reader.key(0)?;
    if reader.head(2)? != COMMAND_DOMAIN_V1.len() as u64
        || reader.take(COMMAND_DOMAIN_V1.len())? != COMMAND_DOMAIN_V1
    {
        return Err(Error::new(Code::UnsupportedDomain));
    }
    reader.key(1)?;
    if reader.head(0)? != COMMAND_VERSION_V1 {
        return Err(Error::new(Code::UnsupportedVersion));
    }
    reader.key(2)?;
    let attachment = reader.fixed::<16>()?;
    reader.key(3)?;
    let request_id = reader.head(0)?;
    reader.key(4)?;
    let kind = Kind::try_from(reader.head(0)?)?;
    reader.key(5)?;
    let command = decode_arguments(&mut reader, kind, limits.text_bytes)?;
    if reader.position != bytes.len() {
        return Err(Error::new(Code::TrailingBytes));
    }
    Request::new(attachment, request_id, command)
}

struct Sink<'a> {
    output: Option<&'a mut [u8]>,
    position: usize,
}

impl Sink<'_> {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        let end = self
            .position
            .checked_add(bytes.len())
            .ok_or_else(|| Error::new(Code::RecordLimit))?;
        if end > MAX_COMMAND_BYTES_V1 {
            return Err(Error::new(Code::RecordLimit));
        }
        if let Some(output) = &mut self.output {
            output
                .get_mut(self.position..end)
                .ok_or_else(|| Error::new(Code::BufferTooSmall))?
                .copy_from_slice(bytes);
        }
        self.position = end;
        Ok(())
    }

    fn head(&mut self, major: u8, value: u64) -> Result<()> {
        let bytes = value.to_be_bytes();
        let (additional, payload) = match value {
            0..=23 => return self.write(&[(major << 5) | bytes[7]]),
            24..=255 => (24, &bytes[7..]),
            256..=65_535 => (25, &bytes[6..]),
            65_536..=4_294_967_295 => (26, &bytes[4..]),
            _ => (27, &bytes[..]),
        };
        self.write(&[(major << 5) | additional])?;
        self.write(payload)
    }

    fn reference_value(&mut self, value: &Reference<'_>) -> Result<()> {
        self.head(2, 17)?;
        self.write(&[value.kind().number()])?;
        self.write(value.opaque())
    }

    fn reference(&mut self, key: u64, value: &Reference<'_>) -> Result<()> {
        self.head(0, key)?;
        self.reference_value(value)
    }

    fn data(&mut self, major: u8, value: &[u8]) -> Result<()> {
        self.head(major, value.len() as u64)?;
        self.write(value)
    }
}

fn encode_arguments(sink: &mut Sink<'_>, command: &Command<'_>) -> Result<()> {
    match command {
        Command::ListProfiles
        | Command::CreateIdentity
        | Command::ResumeInitialization
        | Command::Unlock
        | Command::Lock
        | Command::ObserveLifecycle
        | Command::Detach
        | Command::ExportDiagnostics => sink.head(5, 0),
        Command::DetachForRecovery => {
            sink.head(5, 1)?;
            sink.head(0, 0)?;
            sink.head(0, 1)
        }
        Command::IssueContactInvitation { direction } => {
            sink.head(5, 1)?;
            sink.head(0, 0)?;
            sink.head(0, *direction as u64)
        }
        Command::ReadContactInvitation { .. } | Command::ReleaseContactInvitation { .. } => {
            encode_contact_invitation_arguments(sink, command)
        }
        Command::SelectProfile { profile: value }
        | Command::ConfirmContact { intent: value }
        | Command::AbandonContactOperation { intent: value }
        | Command::PrepareContactAbandonment { operation: value }
        | Command::SelectConversation { contact: value }
        | Command::SendDm { draft: value }
        | Command::ObserveDelivery { operation: value }
        | Command::CancelPending { request: value }
        | Command::Retry { operation: value }
        | Command::ConfirmRecovery { intent: value }
        | Command::PrepareRevocation { device: value }
        | Command::RevokeDevice { intent: value }
        | Command::PrepareDeletion { event: value }
        | Command::DeleteOwned { intent: value }
        | Command::FinishHistoryImport { candidate: value } => {
            sink.head(5, 1)?;
            sink.reference(0, value)
        }
        Command::RegisterRecoveryCandidate { offer } => {
            encode_recovery_candidate_arguments(sink, offer)
        }
        Command::ListContactOperations { .. } | Command::VerifyContact { .. } => {
            encode_contact_arguments(sink, command)
        }
        Command::ReadPage { .. } | Command::Search { .. } => {
            encode_read_search_arguments(sink, command)
        }
        Command::PrepareDraft { conversation, body } => {
            sink.head(5, 2)?;
            sink.reference(0, conversation)?;
            sink.head(0, 1)?;
            sink.data(3, body.as_bytes())
        }
        Command::PrepareRecovery {
            candidate,
            conversations,
            range,
        } => {
            sink.head(5, 3)?;
            sink.reference(0, candidate)?;
            sink.head(0, 1)?;
            sink.head(4, conversations.len() as u64)?;
            for index in 0..conversations.len() {
                sink.reference_value(
                    &conversations
                        .get(index)
                        .ok_or_else(|| Error::new(Code::InvalidField))?,
                )?;
            }
            sink.reference(2, range)
        }
        Command::OpenExternalAction { candidate } => {
            sink.head(5, 1)?;
            sink.head(0, 0)?;
            sink.data(3, candidate.as_bytes())
        }
        Command::ListConversations { count, cursor } => {
            encode_catalogue_arguments(sink, *count, cursor.as_ref())
        }
        Command::BeginHistoryImport { .. } | Command::AppendHistoryImport { .. } => {
            encode_history_arguments(sink, command)
        }
    }
}

fn encode_recovery_candidate_arguments(sink: &mut Sink<'_>, offer: &[u8]) -> Result<()> {
    sink.head(5, 1)?;
    sink.head(0, 0)?;
    sink.data(2, offer)
}

fn encode_read_search_arguments(sink: &mut Sink<'_>, command: &Command<'_>) -> Result<()> {
    match command {
        Command::ReadPage {
            conversation,
            count,
            cursor,
        } => {
            sink.head(5, if cursor.is_some() { 3 } else { 2 })?;
            sink.reference(0, conversation)?;
            sink.head(0, 1)?;
            sink.head(0, u64::from(*count))?;
            if let Some(cursor) = cursor {
                sink.reference(2, cursor)?;
            }
            Ok(())
        }
        Command::Search {
            conversation,
            query,
            count,
            cursor,
        } => {
            sink.head(5, if cursor.is_some() { 4 } else { 3 })?;
            sink.reference(0, conversation)?;
            sink.head(0, 1)?;
            sink.data(3, query.as_bytes())?;
            sink.head(0, 2)?;
            sink.head(0, u64::from(*count))?;
            if let Some(cursor) = cursor {
                sink.reference(3, cursor)?;
            }
            Ok(())
        }
        _ => Err(Error::new(Code::InvalidField)),
    }
}

fn encode_contact_invitation_arguments(sink: &mut Sink<'_>, command: &Command<'_>) -> Result<()> {
    match command {
        Command::ReadContactInvitation { invitation, offset } => {
            sink.head(5, 2)?;
            sink.reference(0, invitation)?;
            sink.head(0, 1)?;
            sink.head(0, u64::from(*offset))
        }
        Command::ReleaseContactInvitation { invitation } => {
            sink.head(5, 1)?;
            sink.reference(0, invitation)
        }
        _ => Err(Error::new(Code::InvalidField)),
    }
}

fn encode_contact_arguments(sink: &mut Sink<'_>, command: &Command<'_>) -> Result<()> {
    match command {
        Command::ListContactOperations { cursor } => {
            sink.head(5, u64::from(cursor.is_some()))?;
            if let Some(cursor) = cursor {
                sink.reference(0, cursor)?;
            }
            Ok(())
        }
        Command::VerifyContact { invite, history } => {
            sink.head(5, 2)?;
            sink.head(0, 0)?;
            sink.data(2, invite)?;
            sink.reference(1, history)
        }
        _ => Err(Error::new(Code::InvalidField)),
    }
}

fn encode_catalogue_arguments(
    sink: &mut Sink<'_>,
    count: u8,
    cursor: Option<&Reference<'_>>,
) -> Result<()> {
    sink.head(5, if cursor.is_some() { 2 } else { 1 })?;
    sink.head(0, 0)?;
    sink.head(0, u64::from(count))?;
    if let Some(cursor) = cursor {
        sink.reference(1, cursor)?;
    }
    Ok(())
}

fn encode_history_arguments(sink: &mut Sink<'_>, command: &Command<'_>) -> Result<()> {
    match command {
        Command::BeginHistoryImport { total_bytes } => {
            sink.head(5, 1)?;
            sink.head(0, 0)?;
            sink.head(0, u64::from(*total_bytes))
        }
        Command::AppendHistoryImport {
            candidate,
            offset,
            bytes,
        } => {
            sink.head(5, 3)?;
            sink.reference(0, candidate)?;
            sink.head(0, 1)?;
            sink.head(0, u64::from(*offset))?;
            sink.head(0, 2)?;
            sink.data(2, bytes)
        }
        _ => Err(Error::new(Code::InvalidField)),
    }
}

fn encode(sink: &mut Sink<'_>, request: &Request<'_>) -> Result<()> {
    sink.head(5, 6)?;
    sink.head(0, 0)?;
    sink.data(2, COMMAND_DOMAIN_V1)?;
    sink.head(0, 1)?;
    sink.head(0, COMMAND_VERSION_V1)?;
    sink.head(0, 2)?;
    sink.data(2, request.attachment())?;
    sink.head(0, 3)?;
    sink.head(0, request.request_id())?;
    sink.head(0, 4)?;
    sink.head(0, u64::from(request.command().kind().number()))?;
    sink.head(0, 5)?;
    encode_arguments(sink, request.command())
}

/// Validates and counts the exact canonical encoding without allocating.
///
/// # Errors
/// Rejects any invalid field or hard record-size overflow.
pub fn encoded_command_len_v1(request: &Request<'_>) -> Result<usize> {
    request.command().validate(MAX_DRAFT_BYTES_V1)?;
    let mut sink = Sink {
        output: None,
        position: 0,
    };
    encode(&mut sink, request)?;
    Ok(sink.position)
}

/// Encodes into caller-owned storage, returning the exact used prefix length.
/// An insufficient output buffer is unchanged; no padding or heap copy is made.
/// The caller owns retention/clearing of any plaintext in the used buffer.
///
/// # Errors
/// Rejects invalid fields/record overflow before writing, or `BufferTooSmall`
/// before writing if the complete canonical command will not fit.
pub fn encode_command_into_v1(request: &Request<'_>, output: &mut [u8]) -> Result<usize> {
    let required = encoded_command_len_v1(request)?;
    if output.len() < required {
        return Err(Error::new(Code::BufferTooSmall));
    }
    let mut sink = Sink {
        output: Some(output),
        position: 0,
    };
    encode(&mut sink, request)?;
    Ok(sink.position)
}
