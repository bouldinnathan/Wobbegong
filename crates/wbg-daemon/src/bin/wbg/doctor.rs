//! Read-only local diagnostics. Only fixed findings can enter the report.
//! The underlying IPC responses contain private account and route information.

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;

use serde::Deserialize;
use serde_json::Value;
use wbg_daemon::{
    BUILD_SOURCE_COMMIT, BUILD_VERSION, DaemonConfig, LanReplyStatus, VaultStatus,
    read_daemon_ipc_file,
};

use super::send_ipc_to;

// Discovery is optional. Older routers may omit this observation entirely.
pub(super) fn nearby_reply_note(router: &Value) -> Option<&'static str> {
    Some(
        match LanReplyStatus::deserialize(router.get("lan_replies")?).ok()? {
            LanReplyStatus::Disabled => {
                "Nearby discovery replies are off. Clients can enter the router host and TCP port manually."
            }
            LanReplyStatus::Unsupported => {
                "Nearby discovery needs a specific private IPv4 address and a TCP port. Clients can enter the router address manually."
            }
            LanReplyStatus::Starting => "Nearby discovery is starting. Check again shortly.",
            LanReplyStatus::Listening => {
                "Nearby discovery is listening on UDP 19410. Reachability is unconfirmed. Try a search from another device on the same LAN."
            }
            LanReplyStatus::Draining => {
                "Nearby discovery replies are paused while this router drains."
            }
            LanReplyStatus::PortInUse => {
                "Nearby discovery is waiting. Local UDP 19410 is already in use. Retrying every 15 seconds. Clients can enter the router host and TCP port now."
            }
            LanReplyStatus::Unavailable => {
                "Nearby discovery is unavailable. Check local permissions for UDP 19410. Clients can enter the router host and TCP port manually."
            }
        },
    )
}

#[derive(Default)]
struct Report {
    lines: Vec<&'static str>,
    attention: bool,
    two_router_dm: bool,
}

impl Report {
    fn note(&mut self, text: &'static str) {
        self.lines.push(text);
    }

    fn check(&mut self, text: &'static str) {
        self.attention = true;
        self.lines.push(text);
    }

    fn print(self) -> ExitCode {
        println!("Wobbegong local check · no external probes");
        for line in self.lines {
            println!("- {line}");
        }
        if self.attention {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }

    fn runtime(&mut self, status: &Value) {
        self.note("Local process responded.");
        if let Some(version) = status["build_version"].as_str()
            && (version != BUILD_VERSION
                || BUILD_SOURCE_COMMIT
                    .zip(status["build_source_commit"].as_str())
                    .is_some_and(|(a, b)| a != b))
        {
            self.check("The running build differs from this CLI. Check the selected installation before restarting.");
        }
        if status["relay_connections"]["saved_pins_unavailable"] == true {
            self.check("Saved router approvals are unreadable. Check the saved configuration before reconnecting. Keep the original keys.");
        }
        if self.two_router_dm {
            return;
        }
        let storage = &status["media_storage"];
        if storage["configured_quota_unavailable"] == true
            || storage["configured_relay_copy_limit_unavailable"] == true
        {
            self.check("A saved storage setting is unreadable. Review the media limits.");
        }
        if storage["available_bytes"] == 0
            || storage["over_quota_bytes"].as_u64().is_some_and(|n| n > 0)
        {
            self.check("Media quota has no free space. Review local copies or raise the limit before saving more.");
        }
    }

    fn pairing(&mut self, status: &Value, service_vault: bool) {
        let (Some(pending), Some(paired), Some(live)) = (
            status["desktop_pending"].as_bool(),
            status["paired"].as_bool(),
            status["live"].as_bool(),
        ) else {
            return;
        };
        if live && !paired {
            return;
        }
        if pending {
            self.note(
                "Desktop pairing is waiting. Keep Wobbegong running and check the browser window.",
            );
        }
        if live {
            self.note("A paired browser has a live connection to this vault.");
        } else if paired {
            self.note("A browser is paired without a live connection. For updates, return to the paired tab and unlock the vault.");
        } else if !pending {
            self.note("No browser is paired. This is normal for command-line use.");
        }
        if pending || !live {
            self.note(if service_vault {
                "To pair manually, open the local address from 'wbg --service-vault ui url'. If asked for a code, run 'wbg --service-vault ui access-code' privately."
            } else {
                "To pair manually, open the local address from 'wbg ui url'. If asked for a code, run 'wbg ui access-code' privately. Keep any vault options before 'ui'."
            });
        }
    }

    fn routing(&mut self, status: &Value, network: &Value) {
        let diagnostics = &network["diagnostics"];
        if network["settings_unavailable"] == true {
            self.check("Saved network settings are unavailable. Review Mesh and routers.");
        } else if network["restart_required"] == true {
            self.note("Network settings changed. Restart when ready to apply them.");
        }
        if status["relay_addr"]
            .as_str()
            .is_some_and(|addr| !addr.is_empty())
        {
            self.note("A router is connected. This alone cannot confirm the route to a contact.");
        } else if status["peer_count"].as_u64().is_some_and(|n| n > 0) {
            self.note("Peers are available without a primary relay. Check Mesh if you need router delivery.");
        } else if network["active_mode"] == "offline" || status["offline_launch"] == true {
            self.note(
                "Automatic connections are off. Open Mesh and routers to choose a trusted relay.",
            );
        } else if status["peer_count"] == 0 {
            self.check("No peers are connected. Check the host, TCP port and approved fingerprint in Mesh.");
        }
        if network["single_relay"] == true {
            self.note("A second hop is unconfirmed. One local connection can work if your router can forward through another. See Network diagnostics.");
        }
        // Pending includes DMs already forwarded. Only the remainder is queued here.
        let (pending, awaiting) = match (
            diagnostics["pending_dms"].as_u64(),
            diagnostics["waiting_for_receipt"].as_u64(),
        ) {
            (Some(pending), Some(awaiting)) if pending >= awaiting => (pending, awaiting),
            _ => {
                self.note(
                    "Delivery status is unavailable. Open Pending messages on the sending device.",
                );
                return;
            }
        };
        if awaiting > 0 {
            self.note("Some DMs are waiting for a receipt. Ask whether the messages arrived before resending.");
        }
        if pending == awaiting {
            return;
        }
        self.note("Some DMs are queued locally. Open Pending messages on the sending device.");
        self.note("For two-router DMs, ask both operators to run 'wbg router doctor --dm'. Privately compare the upstream connection on one router with return forwarding approval on the other.");
        // A later attempt can supersede a hold or forwarding failure.
        let success = diagnostics["last_success_ms"].as_u64().unwrap_or(0);
        let failure = diagnostics["last_failure_ms"].as_u64().unwrap_or(0);
        if network["active_strict"] == true
            && diagnostics["last_shared_router_hold_ms"]
                .as_u64()
                .is_some_and(|t| t > success.max(failure))
        {
            self.check("Strict routing held a DM. You shared the recipient's router and had no other eligible router. For two-router privacy, connect to a different trusted router with permission to forward to theirs.");
        } else if failure > success {
            self.check(match diagnostics["last_failure"].as_str() {
                Some("approval_required") => "Forwarding needs approval. The router operators should verify the other router's fingerprint.",
                Some("update_local") => "The first router needs a compatible update. Ask its operator to check the running version.",
                Some("update_remote") => "The next router needs a compatible update. Ask its operator to check the running version.",
                Some("no_route") => "The last route was unavailable. Ask both operators to check the link between their routers.",
                Some("timeout") => "The forwarding check timed out. Check that the other router is running and reachable on its chosen TCP port.",
                _ => "The last forwarding check failed. Review Network diagnostics on the sending device.",
            });
        }
    }

    fn managed_router(&mut self, status: &Value) {
        let router = &status["router"];
        if !router.is_object() {
            self.check("This process is not running as a router. Check the selected directory and router service.");
            return;
        }
        match status["listen_addr"].as_str().and_then(|s| s.parse::<SocketAddr>().ok()) {
            Some(addr) if self.two_router_dm && addr.ip().is_loopback() => self.note("Only this computer can connect to this listener. This router can still open an outgoing connection."),
            Some(addr) if addr.ip().is_loopback() => self.check("Only this computer can connect. To serve other devices, configure the router to listen on this computer's LAN or VPN address."),
            Some(addr) if addr.ip().is_unspecified() => self.note("Listening on all interfaces for this address family. Share a reachable LAN or VPN address with trusted peers."),
            Some(_) => self.note("A listening address is configured. Check the chosen TCP port from a trusted LAN or VPN device."),
            None => self.check("Could not confirm the listening address. Check wbg router settings."),
        }
        if !self.two_router_dm
            && let Some(note) = nearby_reply_note(router)
        {
            self.note(note);
        }
        if self.two_router_dm {
            self.dm_activity(router);
        } else if router["draining"] == true {
            self.note(
                "The router is draining. Check wbg router settings before expecting new traffic.",
            );
        }
        if router["mailbox_directory_detached"] == true {
            self.check("Mailbox disk unavailable or changed. New queued mail is in memory only. Drain the router and let recipients reconnect before stopping. Restore the original mailbox disk before restarting.");
        }
        if !self.two_router_dm && router["mailbox_pending"].as_u64().unwrap_or(0) > 0 {
            self.note("The mailbox has pending items. A stored item does not confirm delivery.");
        }
        if router["mailbox_incomplete_queues_at_startup"]
            .as_u64()
            .is_some_and(|n| n > 0)
        {
            self.check("Mailbox recovery was incomplete at startup. The router cannot tell whether any messages were lost. Keep the original backup and ask senders to check Pending messages.");
        }
        if router["mailbox_evicted_since_start"].as_u64().unwrap_or(0) > 0 {
            self.check("Mailbox items were evicted since startup. Review mailbox load in wbg router links.");
        }
        if router["mailbox_expired_since_start"].as_u64().unwrap_or(0) > 0 {
            self.note(
                "Some mailbox items expired since startup. Check whether recipients can reconnect.",
            );
        }
        if self.two_router_dm {
            return;
        }
        if router["media_store_detached"] == true {
            self.check("Media disk unavailable or changed. Media storage is offline. Stop the router and restore the original directory and database before restarting.");
            return;
        }
        let media = &status["media_storage"];
        if media["relay_uploads_paused"] == true {
            self.note("New media uploads are paused. Review wbg router settings.");
        } else if media["relay_disk_space_unknown"] == true {
            self.check("Free disk space is unknown. Check the router filesystem before accepting new copies.");
        } else if media["relay_new_copy_limit_bytes"] == 0 {
            self.check("No room for new media copies. Check free disk space, active uploads and wbg router limits.");
        } else if media["relay_disk_space_limited"] == true {
            self.note("Free disk space limits new copies. Review wbg router limits.");
        } else if media["relay_new_copy_limit_bytes"].as_u64().is_some() {
            self.note("The router reports room for new media copies.");
        } else {
            self.note("Upload capacity is unavailable.");
        }
    }

    fn dm_activity(&mut self, router: &Value) {
        if router["draining"] == true {
            self.check("Draining blocks new forwarding and mailbox submissions. Existing mail can still be collected. Check the maintenance plan with the operator.");
        }
        match router["accepted_for_forwarding_since_start"].as_u64() {
            Some(0) => self.note("No new envelopes accepted for forwarding since startup. This can be normal after a restart. Check the sender's connection to their intended router."),
            Some(_) => self.note("This router has accepted encrypted traffic since startup. It could belong to any conversation or service."),
            None => self.note("Forwarding activity since startup is unavailable."),
        }
        match router["mailbox_pending"].as_u64() {
            Some(0) => self.note("No mail is waiting here now. An empty mailbox cannot confirm delivery."),
            Some(_) => self.note("Mail is waiting for collection. It may predate a restart or belong to another device. Ask the recipient to reconnect and unlock the app."),
            None => self.note("The current mailbox backlog is unknown."),
        }
    }

    fn router_health(&mut self, health: &Value) {
        const UNKNOWN: &str = "Router link status is incomplete. Check that the CLI and running router are up to date.";
        let (
            Some(upstream),
            Some(ready),
            Some(pending),
            Some(legacy),
            Some(excluded),
            Some(unreadable),
        ) = (
            health["upstream_state"].as_str(),
            health["incoming_ready"].as_u64(),
            health["incoming_needs_approval"].as_u64(),
            health["incoming_update_required"].as_u64(),
            health["incoming_excluded"].as_u64(),
            health["approval_state_unreadable"].as_bool(),
        )
        else {
            self.check(UNKNOWN);
            return;
        };
        match upstream {
            "standalone" => self.note("No upstream configured. This is normal for the first router."),
            "connected" => self.note("An upstream router tunnel is connected."),
            "awaiting_upstream" => self.check("The configured upstream is disconnected. Check its address, TCP port and approved fingerprint with the operator."),
            "policy_blocked" => self.check("Local mesh policy blocks the configured upstream. Check the intended router with the administrator."),
            "awaiting_directory" => self.check("Waiting for an upstream from the private router list. Check that the list is installed and its routers are available."),
            "directory_excluded" => self.check("Local rules exclude the listed upstreams. Ask the administrator to check the permitted routers."),
            "directory_self_only" => self.note("The private list offers only this router. Another listed router is needed for an upstream connection."),
            "directory_expired" => self.check("The private router list expired. Check the clock and request a current signed list."),
            "directory_invalid" => self.check("The private router list cannot be verified. Check the clock, file permissions and publisher key."),
            "directory_withdrawn" => self.note("The publisher withdrew the private router list. Ask the publisher before expecting a new upstream."),
            _ => self.check(UNKNOWN),
        }
        if unreadable {
            self.check("Cannot confirm incoming router approvals. Check the original approval file and permissions. If restored, compare the saved settings before restarting.");
        } else {
            if ready > 0 {
                self.note("An incoming router has local approval for return forwarding.");
            }
            if pending > 0 {
                self.note("An incoming router needs approval for return forwarding. If expected, run 'wbg router links' privately and compare its fingerprint with the operator over a separate trusted channel before approving.");
            }
        }
        if legacy > 0 {
            self.note("An incoming router needs an update for return forwarding. Ask its operator to update, restart and verify the upstream pin.");
        }
        if excluded > 0 {
            self.note("Local policy or the private list excludes an incoming router. Check with the administrator if this link is expected.");
        }
        if !self.two_router_dm {
            return;
        }
        if upstream == "connected" {
            self.note("Ask the upstream operator to run 'wbg router doctor --dm' and check for local approval of your incoming router. This outgoing tunnel alone cannot confirm the return path.");
        }
        if !unreadable && ready > 0 {
            self.note("Ask the other operator to check for a connected upstream. Local approval alone cannot identify which pair of routers the clients use.");
        } else if !unreadable
            && upstream == "standalone"
            && pending == 0
            && legacy == 0
            && excluded == 0
        {
            self.check("No router link is visible for a second hop. If both routers are standalone, check that the second names the first as its upstream. Connecting chat clients does not link their routers.");
        } else if !unreadable
            && matches!(
                upstream,
                "standalone" | "directory_self_only" | "directory_withdrawn"
            )
        {
            self.check("No connected upstream or locally approved incoming router was reported for a two-router DM. Leave unknown requests unapproved.");
        }
    }

    fn dm_next_steps(&mut self) {
        self.note("On the sender's device, open Pending messages or run 'wbg doctor'. If queued, check whether strict routing requires a different trusted router.");
        self.note("Waiting for a receipt? The recipient may be offline or the reply may be delayed. Ask whether the message arrived before sending it again.");
    }
}

fn local_status(dir: &Path) -> Option<(wbg_daemon::DaemonIpcFile, Value)> {
    let ipc = read_daemon_ipc_file(dir).ok()?;
    let (200, status) = send_ipc_to(&ipc, "GET", "/api/v1/status", None).ok()? else {
        return None;
    };
    status.is_object().then_some((ipc, status))
}

pub(super) fn router(dir: &Path, two_router_dm: bool) -> ExitCode {
    let mut report = Report {
        two_router_dm,
        ..Report::default()
    };
    if two_router_dm {
        report.note("Two-router DM check. Run on both routers and compare reports. No individual message can be traced here.");
    }
    if let Some((ipc, status)) = local_status(dir) {
        report.runtime(&status);
        report.managed_router(&status);
        if status["router"].is_object() {
            // The separate router-links endpoint actively checks return paths.
            // Doctor must use only the router's current local observations.
            match send_ipc_to(&ipc, "GET", "/api/v1/host/router-health", None) {
                Ok((200, health)) => report.router_health(&health),
                Ok((404, _)) if two_router_dm => report.check("Cannot check router links on this build. Update the running router for local return-path diagnostics."),
                Ok((404, _)) => report.note("This router build lacks local return-path diagnostics. Update the running router to include them."),
                _ => report.check("Could not read router link health. Check the running router service and try again."),
            }
            if two_router_dm {
                report.dm_next_steps();
            }
            report.note("This local check cannot confirm outside reachability, upstream permission to forward replies or DM delivery.");
        }
    } else {
        report.check("Could not reach the local router. Check the selected directory or run systemctl --user status wobbegong-router.service privately.");
    }
    report.print()
}

pub(super) fn client(config: &DaemonConfig, service_vault: bool) -> ExitCode {
    let mut report = Report::default();
    match config.vault_status() {
        VaultStatus::Found => report.note("Vault files are present."),
        VaultStatus::Missing => report.note("No vault files found. For an existing account, check wbg vault list privately before setup."),
        VaultStatus::Invalid => report.check("The vault looks incomplete or unreadable. Keep the files and check the original location and permissions."),
        VaultStatus::SelectionRequired => report.check("Multiple vaults found. Review wbg vault list privately and select the intended vault."),
        VaultStatus::RememberedUnavailable => report.check("The saved vault selection is unavailable. Reconnect its storage or review wbg vault list privately."),
    }
    if report.attention {
        return report.print();
    }
    let Some((ipc, status)) = local_status(&config.data_dir) else {
        report.check(if service_vault {
            "Could not reach the local service. Check systemctl --user status wobbegong-headless.service privately."
        } else {
            "Could not reach the local client. Check the selected vault and launch Wobbegong or check the headless service."
        });
        return report.print();
    };
    report.runtime(&status);
    if status["router"].is_object() {
        report.check("This process is a router. Use wbg router doctor or choose your chat vault.");
        return report.print();
    }
    if let Ok((200, pairing)) = send_ipc_to(&ipc, "GET", "/api/v1/ui/pairing-status", None) {
        report.pairing(&pairing, service_vault);
    }
    if status["unlocked"] == true {
        report.note("The vault is unlocked.");
        match send_ipc_to(&ipc, "GET", "/api/v1/network", None) {
            Ok((200, network)) if network.is_object() => report.routing(&status, &network),
            _ => report.check("Network status is unavailable. Check that the vault is still unlocked and reopen Mesh."),
        }
    } else if status["unlocked"] == false {
        report.note(
            "The vault is locked or needs setup. Open Wobbegong and unlock it to check delivery.",
        );
    } else {
        report.check("The client did not report its vault state. Check the running version.");
    }
    report.print()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nearby_replies_are_advisory_and_private() {
        let mut status = json!({"listen_addr": "192.0.2.33:21000", "router": {"name": "PRIVATE"}});
        assert!(nearby_reply_note(&status["router"]).is_none());
        for (state, hint) in [
            ("disabled", "off"),
            ("unsupported", "private IPv4"),
            ("starting", "starting"),
            ("listening", "Reachability is unconfirmed"),
            ("draining", "paused"),
            ("port_in_use", "already in use"),
            ("unavailable", "unavailable"),
        ] {
            status["router"]["lan_replies"] = json!(state);
            let mut report = Report::default();
            report.managed_router(&status);
            let note = nearby_reply_note(&status["router"]).unwrap();
            assert!(!report.attention && report.lines.contains(&note));
            assert!(
                note.contains(hint) && !note.contains("PRIVATE") && !note.contains("192.0.2.33")
            );
            if state == "port_in_use" {
                assert!(note.contains("UDP 19410") && note.contains("15 seconds"));
                assert!(note.contains("enter the router host and TCP port"));
            }
        }
        assert!(nearby_reply_note(&json!({"lan_replies": "PRIVATE"})).is_none());
    }

    #[test]
    fn two_router_dm_diagnostics_separate_approval_and_delivery_privately() {
        let mut status = json!({
            "listen_addr":"192.0.2.33:19410", "relay_addr":"PRIVATE", "peer_count":9,
            "router":{"name":"PRIVATE","accepted_for_forwarding_since_start":0,
                      "mailbox_pending":1, "lan_replies":"port_in_use"},
            "media_storage":{"available_bytes":0,"relay_uploads_paused":true}
        });
        let mut health = json!({
            "upstream_state":"standalone", "incoming_ready":0, "incoming_needs_approval":0,
            "incoming_update_required":0, "incoming_excluded":0, "approval_state_unreadable":false,
            "fingerprint":"PRIVATE", "path":"/PRIVATE", "message":"PRIVATE"
        });
        let diagnose = |status: &Value, health: &Value| {
            let mut report = Report {
                two_router_dm: true,
                ..Report::default()
            };
            report.runtime(status);
            report.managed_router(status);
            report.router_health(health);
            report.dm_next_steps();
            let text = report.lines.join("\n");
            for omitted in ["PRIVATE", "192.0.2.33", "media", "UDP"] {
                assert!(!text.contains(omitted));
            }
            (report.attention, text)
        };
        // Chat peers do not prove a router link. Old mail can survive a restart.
        let (attention, text) = diagnose(&status, &health);
        assert!(attention && text.contains("No router link") && text.contains("No new envelopes"));
        assert!(text.contains("waiting for collection") && text.contains("Waiting for a receipt"));
        health["incoming_needs_approval"] = json!(1);
        let (attention, text) = diagnose(&status, &health);
        assert!(
            attention
                && text.contains("separate trusted channel")
                && !text.contains("No router link")
        );
        health["incoming_ready"] = json!(1);
        assert!(!diagnose(&status, &health).0); // The unknown request may be unrelated.
        health["incoming_ready"] = json!(0);
        health["incoming_needs_approval"] = json!(0);
        health["upstream_state"] = json!("connected");
        status["router"]["accepted_for_forwarding_since_start"] = json!(87);
        status["router"]["mailbox_pending"] = json!(0);
        let (attention, text) = diagnose(&status, &health);
        assert!(!attention && text.contains("cannot confirm the return path"));
        assert!(text.contains("accepted encrypted traffic") && text.contains("empty mailbox"));
        assert!(!text.contains("87"));
        status["router"]["draining"] = json!(true);
        let (attention, text) = diagnose(&status, &health);
        assert!(attention && text.contains("Draining blocks"));
        health["upstream_state"] = json!("PRIVATE");
        health["approval_state_unreadable"] = json!(true);
        assert!(
            diagnose(&status, &health)
                .1
                .contains("Cannot confirm incoming")
        );
    }

    #[test]
    fn local_findings_omit_identifiers_and_resolved_failures() {
        let status = json!({
            "account":{"name":"PRIVATE"}, "relay_addr":"PRIVATE#PRIVATE",
            "listen_addr":"192.0.2.33:19410", "build_version":"PRIVATE",
            "router":{"name":"PRIVATE","mailbox_pending":1},
            "media_storage":{"relay_new_copy_limit_bytes":0}
        });
        let mut network = json!({"diagnostics":{
            "links":[{"address":"PRIVATE"}], "pending_dms":1, "waiting_for_receipt":1,
            "last_failure":"approval_required", "last_failure_ms":7, "last_success_ms":2
        }});
        let mut report = Report::default();
        report.runtime(&status);
        report.managed_router(&status);
        assert!(!report.lines.join("\n").contains("upstream router"));
        report.routing(&status, &network);
        let text = report.lines.join("\n");
        assert!(report.attention && text.contains("No room"));
        assert!(text.contains("waiting for a receipt") && text.contains("before resending"));
        assert!(!text.contains("queued locally") && !text.contains("needs approval"));
        assert!(!text.contains("PRIVATE") && !text.contains("192.0.2.33"));
        assert!(!text.contains("Mailbox recovery"));
        let mut restored = status.clone();
        restored["router"]["media_store_detached"] = json!(true);
        restored["router"]["mailbox_directory_detached"] = json!(true);
        restored["router"]["mailbox_incomplete_queues_at_startup"] = json!(1);
        restored["router"]["mailbox_pending"] = json!(0);
        restored["media_storage"]["relay_new_copy_limit_bytes"] = json!(1024);
        let mut incomplete = Report::default();
        incomplete.managed_router(&restored);
        let text = incomplete.lines.join("\n");
        assert!(incomplete.attention && text.contains("Mailbox recovery was incomplete"));
        assert!(text.contains("memory only") && text.contains("original mailbox disk"));
        assert!(text.contains("Media disk unavailable") && !text.contains("room for new"));
        assert!(!text.contains("PRIVATE") && !text.contains("192.0.2.33"));
        network["active_strict"] = json!(true);
        network["diagnostics"]["last_shared_router_hold_ms"] = json!(8);
        let findings = |network: &Value| {
            let mut report = Report::default();
            report.routing(&status, network);
            report.lines.join("\n")
        };
        let mut receipts_only = Report::default();
        receipts_only.routing(&status, &network);
        let text = receipts_only.lines.join("\n");
        assert!(!receipts_only.attention && !text.contains("Strict routing"));
        assert!(!text.contains("router doctor --dm"));
        network["diagnostics"]["pending_dms"] = json!(2);
        let text = findings(&network);
        assert!(text.contains("queued locally") && text.contains("waiting for a receipt"));
        assert!(text.contains("wbg router doctor --dm") && text.contains("both operators"));
        assert!(text.contains("different trusted router") && !text.contains("needs approval"));
        assert!(!text.contains("PRIVATE") && !text.contains("192.0.2.33"));
        network["active_strict"] = json!(false);
        assert!(!findings(&network).contains("Strict routing"));
        network["active_strict"] = json!(true);
        network["diagnostics"]["last_success_ms"] = json!(9);
        let mut recovered = Report::default();
        recovered.routing(&status, &network);
        assert!(!recovered.attention);
        network["diagnostics"]["last_success_ms"] = Value::Null;
        network["diagnostics"]["last_failure_ms"] = json!(10);
        let text = findings(&network);
        assert!(text.contains("needs approval") && !text.contains("Strict routing"));
        network["diagnostics"]["waiting_for_receipt"] = json!(0);
        let text = findings(&network);
        assert!(text.contains("queued locally") && !text.contains("waiting for a receipt"));
        network["diagnostics"]["waiting_for_receipt"] = Value::Null;
        let text = findings(&network);
        assert!(text.contains("status is unavailable") && !text.contains("needs approval"));

        let mut health = json!({
            "upstream_state": "standalone", "incoming_ready": 0,
            "incoming_needs_approval": 0, "incoming_update_required": 0,
            "incoming_excluded": 0, "approval_state_unreadable": false,
            "address": "PRIVATE", "fingerprint": "PRIVATE"
        });
        let mut first = Report::default();
        first.router_health(&health);
        assert!(!first.attention && first.lines.join("\n").contains("first router"));
        health["upstream_state"] = json!("awaiting_upstream");
        health["incoming_needs_approval"] = json!(1);
        let mut waiting = Report::default();
        waiting.router_health(&health);
        let text = waiting.lines.join("\n");
        assert!(
            waiting.attention && text.contains("disconnected") && text.contains("needs approval")
        );
        assert!(text.contains("separate trusted channel") && !text.contains("PRIVATE"));
        health["approval_state_unreadable"] = json!(true);
        health["upstream_state"] = json!("PRIVATE");
        let mut unreadable = Report::default();
        unreadable.router_health(&health);
        let text = unreadable.lines.join("\n");
        assert!(unreadable.attention && text.contains("Cannot confirm incoming router approvals"));
        assert!(!text.contains("needs approval") && !text.contains("PRIVATE"));

        let mut pairing = json!({
            "desktop_pending": true, "paired": true, "live": true,
            "url": "http://192.0.2.33/", "code": "PRIVATE", "session_id": "PRIVATE"
        });
        let mut desktop = Report::default();
        desktop.pairing(&pairing, false);
        let text = desktop.lines.join("\n");
        assert!(text.contains("pairing is waiting") && text.contains("has a live connection"));
        assert!(text.contains("wbg ui url") && text.contains("wbg ui access-code"));
        assert!(!desktop.attention && !text.contains("PRIVATE") && !text.contains("192.0.2.33"));

        pairing["desktop_pending"] = json!(false);
        let mut live = Report::default();
        live.pairing(&pairing, false);
        assert_eq!(
            live.lines,
            ["A paired browser has a live connection to this vault."]
        );
        pairing["live"] = json!(false);
        let mut service = Report::default();
        service.pairing(&pairing, true);
        let text = service.lines.join("\n");
        assert!(!service.attention && text.contains("paired without a live connection"));
        assert!(
            text.contains("wbg --service-vault ui url")
                && text.contains("wbg --service-vault ui access-code")
        );

        pairing["paired"] = json!(false);
        let mut cli = Report::default();
        cli.pairing(&pairing, false);
        assert!(!cli.attention && cli.lines[0].contains("No browser is paired"));
        let mut invalid = Report::default();
        invalid.pairing(&json!({}), false);
        pairing["live"] = json!("PRIVATE");
        invalid.pairing(&pairing, false);
        pairing["live"] = json!(true);
        invalid.pairing(&pairing, false);
        assert!(invalid.lines.is_empty() && !invalid.attention);
    }
}
