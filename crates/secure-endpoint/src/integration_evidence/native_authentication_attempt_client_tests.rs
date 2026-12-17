//! Actual production-shaped client against owned synthetic root service; no login.
#[cfg(all(
    feature = "native-linux-core-attempt-composition-tests",
    feature = "native-linux-authentication-host-tests",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
#[path = "native_abandonment_counter_tests.rs"]
mod abandonment_composition;
use super::super::tests::{Fixture, OwnedChild, deadline};
use super::*;
use crate::integration_evidence::{
    NativeAuthenticationAttemptClientV1, NativeAuthenticationAttemptServiceV1,
};
use rustix::{
    fd::AsFd,
    net::{SendAncillaryBuffer, SendAncillaryMessage},
    process::Uid,
};
use std::{
    fs::{self as stdfs, File, Permissions},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    time::Duration,
};
use std::{io::IoSlice, mem::MaybeUninit};
use std::{
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

const SCOPE: [u8; 32] = [0x7e; 32]; // Synthetic context, never a fixture permit.
const HELPER: &str = "integration_evidence::native_authentication_attempts::peer::encrypted::client_tests::helper_actual_client";

#[cfg(all(
    feature = "native-linux-core-attempt-composition-tests",
    feature = "native-linux-core-credential-composition-tests"
))]
mod credential_composition {
    use super::*;
    use std::io::{ErrorKind, Read};

    #[cfg(all(
        feature = "native-linux-authentication-host-tests",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    mod supervised_abandonment {
        include!("native_abandonment_supervised_counter_tests.rs");
    }

    const NATIVE: &str = "integration_evidence::first_device::native_custody::lifecycle::logind::fixture_tests::unlock_context_tests::prompt_join::native_credential_composition_in_owned_namespace";
    const COMPLETE: &str =
        "owned native credential composition passed; exact direct children reaped\n";
    const OUTPUT_LIMIT: usize = 64 * 1024;

    // A zero-test libtest exit, marker alone, diagnostics or a skipped test is
    // not evidence that the actual nonroot native/GTK/PAM owner chain ran.
    fn accepted_output(bytes: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return false;
        };
        let prefix = format!(
            "\nrunning 1 test\ntest {NATIVE} ... {COMPLETE}ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        );
        let Some(tail) = text
            .strip_prefix(&prefix)
            .and_then(|tail| tail.strip_suffix("s\n\n"))
        else {
            return false;
        };
        let Some((count, seconds)) = tail.split_once(" filtered out; finished in ") else {
            return false;
        };
        let Some((whole, fractional)) = seconds.split_once('.') else {
            return false;
        };
        bytes.len() <= OUTPUT_LIMIT
            && [count, whole, fractional].iter().all(|part| {
                !part.is_empty()
                    && part.len() <= 10
                    && part.bytes().all(|byte| byte.is_ascii_digit())
            })
    }

    #[test]
    fn actual_credential_output_requires_exact_non_skipped_test_and_completion() {
        let good = format!(
            "\nrunning 1 test\ntest {NATIVE} ... {COMPLETE}ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 2.10s\n\n"
        );
        assert!(accepted_output(good.as_bytes()));
        for bad in [
            String::new(),
            COMPLETE.into(),
            format!("{good}{good}"),
            format!("{good}extra"),
            format!("ERROR\n{good}"),
            good.replace("1 passed", "0 passed"),
            good.replace("0 ignored", "1 ignored"),
            good.replace(NATIVE, "substituted"),
            good.replace("running 1 test", "running 0 tests"),
            good.replace(COMPLETE, ""),
            good.replace("2.10s", "NaNs"),
            good.replace("900 filtered", "-1 filtered"),
        ] {
            assert!(!accepted_output(bad.as_bytes()));
        }
        assert!(!accepted_output(&[0xff]));
    }

    fn nonblocking(descriptor: &impl AsFd) {
        let flags = rustix::fs::fcntl_getfl(descriptor).unwrap();
        rustix::fs::fcntl_setfl(descriptor, flags | rustix::fs::OFlags::NONBLOCK).unwrap();
    }

    fn diagnostic_location(bytes: &[u8]) -> (&'static str, u32) {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return ("unknown", 0);
        };
        for diagnostic in text.lines() {
            let Some((_, panic_site)) = diagnostic.split_once("panicked at ") else {
                continue;
            };
            let panic_site = panic_site.rsplit('/').next().unwrap_or(panic_site);
            for source in [
                "client_abandonment_fixture_tests.rs",
                "client_contact_fixture_tests.rs",
                "client_content_fixture_tests.rs",
                "unlock_context_fixture_tests.rs",
                "fixture_tests.rs",
                "native_profile_lifecycle_tests.rs",
                "native_lifecycle.rs",
                "mod.rs",
                "lib.rs",
            ] {
                if let Some(tail) = panic_site.strip_prefix(source)
                    && let Some(tail) = tail.strip_prefix(':')
                    && let Some((line, _)) = tail.split_once(':')
                    && !line.is_empty()
                    && line.len() <= 6
                    && line.bytes().all(|byte| byte.is_ascii_digit())
                    && let Ok(line) = line.parse()
                {
                    return (source, line);
                }
            }
        }
        ("unknown", 0)
    }

    #[test]
    fn diagnostic_location_distinguishes_contact_from_generic_fixture() {
        assert_eq!(
            diagnostic_location(b"thread 'fixture' panicked at /src/client_contact_fixture_tests.rs:479:13: refusal"),
            ("client_contact_fixture_tests.rs", 479)
        );
        assert_eq!(
            diagnostic_location(
                b"thread 'fixture' panicked at /src/fixture_tests.rs:542:9: refusal"
            ),
            ("fixture_tests.rs", 542)
        );
        for path in [
            "private_fixture_tests.rs",
            "private_mod.rs",
            "private_lib.rs",
        ] {
            let diagnostic = format!("thread 'fixture' panicked at /src/{path}:479:9: refusal");
            assert_eq!(diagnostic_location(diagnostic.as_bytes()), ("unknown", 0));
        }
    }

    #[test]
    fn diagnostic_location_never_forwards_child_content() {
        assert_eq!(
            diagnostic_location(
                b"private backtrace fixture_tests.rs:479:9\nthread 'fixture' panicked at /src/unlock_context_fixture_tests.rs:123:5: assertion failed"
            ),
            ("unlock_context_fixture_tests.rs", 123)
        );
        for bad in [
            b"unknown content".as_slice(),
            b"unlock_context_fixture_tests.rs:123:5",
            b"thread 'fixture' panicked at /src/unlock_context_fixture_tests.rs:9999999:5: assertion failed",
            b"\xff",
        ] {
            assert_eq!(diagnostic_location(bad), ("unknown", 0));
        }
    }

    // Report only named refusal categories from bounded child diagnostics; never
    // forward an assertion message, stderr line, account detail or other text.
    const INITIAL_PROMPT_CAUSES: &[(&[u8], &str)] = &[
        (
            b"contact initial prompt refused: Err(Configuration)",
            "native-initial-prompt-configuration",
        ),
        (
            b"contact initial prompt refused: Err(SourceUnavailable)",
            "native-initial-prompt-source-unavailable",
        ),
        (
            b"contact initial prompt refused: Err(UnsupportedSession)",
            "native-initial-prompt-unsupported-session",
        ),
        (
            b"contact initial prompt refused: Err(SourceLost)",
            "native-initial-prompt-source-lost",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorUnavailable)",
            "native-initial-prompt-inhibitor-unavailable",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorAccessDenied)",
            "native-initial-prompt-inhibitor-access-denied",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorInvalidArguments)",
            "native-initial-prompt-inhibitor-invalid-arguments",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorSessionUnavailable)",
            "native-initial-prompt-inhibitor-session-unavailable",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorOperationInProgress)",
            "native-initial-prompt-inhibitor-operation-in-progress",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorLimitReached)",
            "native-initial-prompt-inhibitor-limit-reached",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorQueueFull)",
            "native-initial-prompt-inhibitor-queue-full",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusLimitsExceeded)",
            "native-initial-prompt-inhibitor-bus-limits-exceeded",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusLimitsExceededNoDetail)",
            "native-initial-prompt-inhibitor-bus-limits-exceeded-no-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusQueueDetail)",
            "native-initial-prompt-inhibitor-bus-queue-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusMatchRuleDetail)",
            "native-initial-prompt-inhibitor-bus-match-rule-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusMessageSizeDetail)",
            "native-initial-prompt-inhibitor-bus-message-size-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusConnectionDetail)",
            "native-initial-prompt-inhibitor-bus-connection-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusPendingReplyDetail)",
            "native-initial-prompt-inhibitor-bus-pending-reply-detail",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorBusRefused)",
            "native-initial-prompt-inhibitor-bus-refused",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorUnexpectedReplySource)",
            "native-initial-prompt-inhibitor-unexpected-reply-source",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorRefused)",
            "native-initial-prompt-inhibitor-refused",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorLimitUnavailable)",
            "native-initial-prompt-inhibitor-limit-unavailable",
        ),
        (
            b"contact initial prompt refused: Err(InhibitorDescriptorUnavailable)",
            "native-initial-prompt-inhibitor-descriptor-unavailable",
        ),
        (
            b"contact initial prompt refused: Err(CleanupUnconfirmed)",
            "native-initial-prompt-cleanup-unconfirmed",
        ),
    ];

    fn diagnostic_initial_prompt_cause(bytes: &[u8]) -> Option<&'static str> {
        INITIAL_PROMPT_CAUSES.iter().find_map(|(marker, label)| {
            bytes
                .windows(marker.len())
                .any(|value| value == *marker)
                .then_some(*label)
        })
    }

    #[test]
    fn initial_prompt_error_classification_retains_only_fixed_variants() {
        for (marker, label) in INITIAL_PROMPT_CAUSES {
            let mut input = b"private prefix ".to_vec();
            input.extend_from_slice(marker);
            input.extend_from_slice(b" private suffix");
            assert_eq!(diagnostic_initial_prompt_cause(&input), Some(*label));
            assert_eq!(diagnostic_failure_cause(&input), *label);
        }
        for input in [
            b"contact initial prompt refused: Err(PrivateError)".as_slice(),
            b"contact initial prompt refused: Err(SourceLostPrivate)",
            b"contact initial prompt refused: Err(SourceLost private)",
            b"private SourceLost private",
            b"contact initial prompt refused: Ok(private)",
            &[0xff],
        ] {
            assert_eq!(diagnostic_initial_prompt_cause(input), None);
            assert_eq!(diagnostic_failure_cause(input), "unclassified");
        }
    }

    fn diagnostic_failure_cause(bytes: &[u8]) -> &'static str {
        if let Some(label) = diagnostic_initial_prompt_cause(bytes) {
            return label;
        }
        for (marker, label) in [
            (
                b"RPC retained inhibitor mutex".as_slice(),
                "native-logind-inhibitor-mutex-check",
            ),
            (
                b"native fixture inhibitor socket pair failed; category=descriptor-limit",
                "native-logind-inhibitor-socket-pair-descriptor-limit",
            ),
            (
                b"native fixture inhibitor socket pair failed; category=system-file-table-limit",
                "native-logind-inhibitor-socket-pair-system-file-table-limit",
            ),
            (
                b"native fixture inhibitor socket pair failed; category=other",
                "native-logind-inhibitor-socket-pair-other",
            ),
            (
                b"native-client-child-launch-desktop-refusal=liveness",
                "native-client-child-launch-desktop-liveness",
            ),
            (
                b"native-client-child-launch-desktop-refusal=selection",
                "native-client-child-launch-desktop-selection",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=phase",
                "native-client-attachment-launch-desktop-phase",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=opening-check",
                "native-client-attachment-launch-desktop-opening-check",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=closing-check",
                "native-client-attachment-launch-desktop-closing-check",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=child-check",
                "native-client-attachment-launch-desktop-child-check",
            ),
            (
                b"native-unlock-prompt-configure-refusal=supervisor-state",
                "native-unlock-prompt-configure-supervisor-state",
            ),
            (
                b"native-unlock-prompt-configure-refusal=retained-child-desktop",
                "native-unlock-prompt-configure-retained-child-desktop",
            ),
            (
                b"native-unlock-prompt-configure-refusal=prompt-owner",
                "native-unlock-prompt-configure-prompt-owner",
            ),
        ] {
            if bytes.windows(marker.len()).any(|value| value == marker) {
                return label;
            }
        }
        "unclassified"
    }

    fn diagnostic_fixture_mutex_observation(
        bytes: &[u8],
    ) -> Option<(&'static str, &'static str, &'static str)> {
        fn owner(value: u32) -> Option<&'static str> {
            match value {
                0 => Some("unknown"),
                1 => Some("count"),
                2 => Some("inhibit"),
                3 => Some("test-control"),
                _ => None,
            }
        }

        for active in 0..=3 {
            for last in 0..=3 {
                let marker = format!(
                    "RPC retained inhibitor mutex; probe=Contended {{ active: {active}, last: {last} }}"
                );
                if bytes
                    .windows(marker.len())
                    .any(|value| value == marker.as_bytes())
                {
                    return Some(("contended", owner(active)?, owner(last)?));
                }
            }
        }
        for last in 0..=3 {
            let marker = format!("RPC retained inhibitor mutex; probe=Poisoned {{ last: {last} }}");
            if bytes
                .windows(marker.len())
                .any(|value| value == marker.as_bytes())
            {
                return Some(("poisoned", "none", owner(last)?));
            }
        }
        None
    }

    #[test]
    fn diagnostic_fixture_mutex_observation_returns_only_allowlisted_labels() {
        assert_eq!(
            diagnostic_fixture_mutex_observation(
                b"private RPC retained inhibitor mutex; probe=Contended { active: 2, last: 1 }; secret"
            ),
            Some(("contended", "inhibit", "count"))
        );
        assert_eq!(
            diagnostic_fixture_mutex_observation(
                b"RPC retained inhibitor mutex; probe=Poisoned { last: 3 }"
            ),
            Some(("poisoned", "none", "test-control"))
        );
        for bad in [
            b"RPC retained inhibitor mutex; probe=Contended { active: 4, last: 2 }".as_slice(),
            b"RPC retained inhibitor mutex; probe=Poisoned { last: 5 }",
            b"private mutex is held by a process named secret",
            b"\xff",
        ] {
            assert_eq!(diagnostic_fixture_mutex_observation(bad), None);
        }
    }

    #[test]
    fn diagnostic_failure_cause_only_returns_allowlisted_labels() {
        assert_eq!(
            diagnostic_failure_cause(b"private RPC retained inhibitor mutex private"),
            "native-logind-inhibitor-mutex-check"
        );
        for (diagnostic, expected) in [
            (
                b"private native fixture inhibitor socket pair failed; category=descriptor-limit; secret".as_slice(),
                "native-logind-inhibitor-socket-pair-descriptor-limit",
            ),
            (
                b"native fixture inhibitor socket pair failed; category=system-file-table-limit",
                "native-logind-inhibitor-socket-pair-system-file-table-limit",
            ),
            (
                b"native fixture inhibitor socket pair failed; category=other",
                "native-logind-inhibitor-socket-pair-other",
            ),
            (
                b"native-client-child-launch-desktop-refusal=liveness".as_slice(),
                "native-client-child-launch-desktop-liveness",
            ),
            (
                b"native-client-child-launch-desktop-refusal=selection",
                "native-client-child-launch-desktop-selection",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=phase",
                "native-client-attachment-launch-desktop-phase",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=opening-check",
                "native-client-attachment-launch-desktop-opening-check",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=closing-check",
                "native-client-attachment-launch-desktop-closing-check",
            ),
            (
                b"native-client-attachment-launch-desktop-refusal=child-check",
                "native-client-attachment-launch-desktop-child-check",
            ),
            (
                b"native-unlock-prompt-configure-refusal=supervisor-state",
                "native-unlock-prompt-configure-supervisor-state",
            ),
            (
                b"native-unlock-prompt-configure-refusal=retained-child-desktop",
                "native-unlock-prompt-configure-retained-child-desktop",
            ),
            (
                b"native-unlock-prompt-configure-refusal=prompt-owner",
                "native-unlock-prompt-configure-prompt-owner",
            ),
        ] {
            assert_eq!(diagnostic_failure_cause(diagnostic), expected);
        }
        assert_eq!(
            diagnostic_failure_cause(
                b"native-unlock-prompt-configure-refusal=retained-child-desktop\nnative-client-child-launch-desktop-refusal=liveness"
            ),
            "native-client-child-launch-desktop-liveness"
        );
        for other in [
            b"private assertion failed with arbitrary text".as_slice(),
            b"backtrace fixture_tests.rs:479:9\nthread 'other' panicked at /src/other.rs:479:9",
            b"thread 'fixture' panicked at /src/fixture_tests.rs:479:9: assertion failed",
            b"thread 'fixture' panicked at /src/fixture_tests.rs:541:5: setup failed",
            b"thread 'fixture' panicked at /src/fixture_tests.rs:480:9: assertion failed",
            b"native-unlock-prompt-configure-refusal=unrecognized",
            b"native-client-attachment-launch-desktop-refusal=unrecognized",
            b"native-client-child-launch-desktop-refusal=unrecognized",
            b"\xff",
        ] {
            assert_eq!(diagnostic_failure_cause(other), "unclassified");
        }
    }

    fn diagnostic_unlock_timings(bytes: &[u8]) -> Option<[u16; 4]> {
        let text = std::str::from_utf8(bytes).ok()?;
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("unlock-timing-ms [")?.strip_suffix(']'))?;
        let mut values = line.split(", ");
        let mut timings = [0; 4];
        for timing in &mut timings {
            let value = values.next()?;
            if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *timing = value.parse().ok()?;
            if *timing > 10001 {
                return None;
            }
        }
        values.next().is_none().then_some(timings)
    }

    fn diagnostic_contact_timings(bytes: &[u8]) -> Option<[u32; 4]> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text
            .lines()
            .filter(|line| line.starts_with("contact-owner timing ms "));
        let line = lines
            .next()?
            .strip_prefix("contact-owner timing ms [")?
            .strip_suffix(']')?;
        if lines.next().is_some() {
            return None;
        }
        let mut values = line.split(", ");
        let mut timings = [0; 4];
        for timing in &mut timings {
            let value = values.next()?;
            if value.is_empty() || value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *timing = value.parse().ok()?;
            if *timing > 60_001 {
                return None;
            }
        }
        values.next().is_none().then_some(timings)
    }

    fn diagnostic_only_contact_timing(bytes: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return false;
        };
        if text.is_empty() {
            return true;
        }
        let mut lines = text.lines().filter(|line| !line.is_empty());
        let Some(line) = lines.next() else {
            return false;
        };
        line.starts_with("contact-owner timing ms [")
            && lines.next().is_none()
            && diagnostic_contact_timings(bytes).is_some()
    }

    #[test]
    fn diagnostic_only_contact_timing_rejects_all_other_child_output() {
        assert!(diagnostic_only_contact_timing(b""));
        assert!(diagnostic_only_contact_timing(
            b"contact-owner timing ms [0, 1, 60001, 4]\n"
        ));
        for bad in [
            b"private output\ncontact-owner timing ms [0, 1, 2, 3]".as_slice(),
            b"contact-owner timing ms [0, 1, 2, 3]\nprivate output",
            b"contact-owner timing ms [0, 1, 2, 3]\ncontact-owner timing ms [1, 2, 3, 4]",
            b"contact-owner timing ms [0, 1, 2, 60002]",
            b"\xff",
        ] {
            assert!(!diagnostic_only_contact_timing(bad));
        }
    }

    #[test]
    fn diagnostic_contact_timings_only_returns_four_bounded_numbers() {
        assert_eq!(
            diagnostic_contact_timings(
                b"private\ncontact-owner timing ms [31, 4, 18221, 9]\nprivate"
            ),
            Some([31, 4, 18_221, 9])
        );
        for bad in [
            b"contact-owner timing ms [31, 4, 18221]".as_slice(),
            b"contact-owner timing ms [31, 4, 18221, 9, 0]",
            b"contact-owner timing ms [31, 4, 18221, 60002]",
            b"contact-owner timing ms [31, 4, 18221, +9]",
            b"contact-owner timing ms [31, 4, 18221, secret]",
            b"contact-owner timing ms [31, 4, 18221, 9] private",
            b"contact-owner timing ms [31, 4, 18221, 9]\ncontact-owner timing ms [1, 2, 3, 4]",
            b"contact-owner timing ms [31, 4, 18221, \xff]",
        ] {
            assert_eq!(diagnostic_contact_timings(bad), None);
        }
    }

    #[test]
    fn diagnostic_unlock_timings_only_returns_four_bounded_numbers() {
        assert_eq!(
            diagnostic_unlock_timings(b"private\nunlock-timing-ms [0, 23, 5010, 10001]\nprivate"),
            Some([0, 23, 5010, 10001])
        );
        for bad in [
            b"unlock-timing-ms [0, 23, 5010]".as_slice(),
            b"unlock-timing-ms [0, 23, 5010, 10001, 4]",
            b"unlock-timing-ms [0, 23, 5010, 10002]",
            b"unlock-timing-ms [0, 23, 5010, 10001] private",
            b"unlock-timing-ms [0, 23, 5010, +12]",
            b"unlock-timing-ms [0, 23, 5010, private]",
            b"unlock-timing-ms [0, 23, 5010, \xff]",
        ] {
            assert_eq!(diagnostic_unlock_timings(bad), None);
        }
    }

    // Peer/prompt milestone enums, three capped attempt counts and elapsed ms.
    // Accept one complete fixed record only; arbitrary child text never escapes.
    fn diagnostic_abandonment_state(bytes: &[u8]) -> Option<[u32; 6]> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut lines = text
            .lines()
            .filter(|line| line.starts_with("supervised-abandonment "));
        let line = lines
            .next()?
            .strip_prefix("supervised-abandonment [")?
            .strip_suffix(']')?;
        if lines.next().is_some() {
            return None;
        }
        let mut values = line.split(", ");
        let mut state = [0; 6];
        for (value, limit) in state.iter_mut().zip([3, 2, 64, 64, 64, 100_001]) {
            let text = values.next()?;
            if text.is_empty() || text.len() > 6 || !text.bytes().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            *value = text.parse().ok()?;
            if *value > limit {
                return None;
            }
        }
        values.next().is_none().then_some(state)
    }

    #[test]
    fn diagnostic_abandonment_state_rejects_unbounded_or_ambiguous_child_output() {
        let good = b"supervised-abandonment [2, 1, 2, 2, 1, 32100]";
        assert_eq!(
            diagnostic_abandonment_state(good),
            Some([2, 1, 2, 2, 1, 32100])
        );
        assert_eq!(diagnostic_abandonment_state(b"private prefix\nsupervised-abandonment [0, 0, 64, 64, 64, 100001]\nprivate suffix"), Some([0, 0, 64, 64, 64, 100_001]));
        for bad in [
            b"supervised-abandonment [4, 1, 2, 2, 1, 32100]".as_slice(),
            b"supervised-abandonment [2, 3, 2, 2, 1, 32100]",
            b"supervised-abandonment [2, 1, 65, 2, 1, 32100]",
            b"supervised-abandonment [2, 1, 2, 2, 1, 100002]",
            b"supervised-abandonment [2, 1, 2, 2, 1]",
            b"supervised-abandonment [2, 1, 2, 2, 1, 32100, 0]",
            b"supervised-abandonment [2, 1, 2, 2, 1, +32100]",
            b"supervised-abandonment [2, 1, 2, 2, 1, private]",
            b"supervised-abandonment [2, 1, 2, 2, 1, 32100] private",
            b"supervised-abandonment [2, 1, 2, 2, 1, 32100]\nsupervised-abandonment [2, 1, 2, 2, 1, 32100]",
            b"supervised-abandonment [2, 1, 2, 2, 1, 32100]\nsupervised-abandonment invalid",
            b"supervised-abandonment [2, 1, 2, 2, 1, \xff]",
        ] {
            assert_eq!(diagnostic_abandonment_state(bad), None);
        }
    }

    const SEND_PREPARATION_CHARGE_REFUSALS: &[(&str, &str)] = &[
        (
            "native-send-preparation-charge-refusal=capacity",
            "native-send-preparation-charge-capacity",
        ),
        (
            "native-send-preparation-charge-refusal=invalid-handle",
            "native-send-preparation-charge-invalid-handle",
        ),
        (
            "native-send-preparation-charge-refusal=unavailable",
            "native-send-preparation-charge-unavailable",
        ),
    ];

    // Bounded pool totals only. Rejected records are reduced to fixed labels;
    // never expose their values, paths, owner identity, or data.
    #[derive(Debug, PartialEq, Eq)]
    enum DiagnosticCapacityObservation {
        Absent,
        Malformed,
        Inconsistent,
        Valid([usize; 8]),
    }

    fn diagnostic_send_capacity_values(diagnostics: &[u8]) -> DiagnosticCapacityObservation {
        const DATA_LIMIT: usize = 1_040_384;
        const GLOBAL_LIMIT: usize = 4_194_304;
        const DATA_CLASS_LIMIT: usize = 4_161_536;
        let Ok(text) = std::str::from_utf8(diagnostics) else {
            return DiagnosticCapacityObservation::Malformed;
        };
        let mut records = text
            .lines()
            .filter(|line| line.starts_with("native-send-preparation-capacity="));
        let Some(record) = records.next() else {
            return DiagnosticCapacityObservation::Absent;
        };
        if records.next().is_some() {
            return DiagnosticCapacityObservation::Malformed;
        }
        let Some(record) = record
            .strip_prefix("native-send-preparation-capacity=[")
            .and_then(|record| record.strip_suffix(']'))
        else {
            return DiagnosticCapacityObservation::Malformed;
        };
        let mut fields = record.split(", ");
        let mut values = [0usize; 8];
        for (value, limit) in values.iter_mut().zip([
            1_048_576,
            DATA_LIMIT,
            DATA_LIMIT,
            GLOBAL_LIMIT,
            GLOBAL_LIMIT,
            DATA_CLASS_LIMIT,
            DATA_CLASS_LIMIT,
            63,
        ]) {
            let Some(field) = fields.next() else {
                return DiagnosticCapacityObservation::Malformed;
            };
            if field.is_empty()
                || field.len() > 7
                || !field.bytes().all(|byte| byte.is_ascii_digit())
                || (field.len() > 1 && field.starts_with('0'))
            {
                return DiagnosticCapacityObservation::Malformed;
            }
            let Ok(parsed) = field.parse() else {
                return DiagnosticCapacityObservation::Malformed;
            };
            *value = parsed;
            if *value > limit {
                return DiagnosticCapacityObservation::Malformed;
            }
        }
        if fields.next().is_some() {
            return DiagnosticCapacityObservation::Malformed;
        }
        if values[2] != DATA_LIMIT
            || values[4] != GLOBAL_LIMIT
            || values[6] != DATA_CLASS_LIMIT
            || values[1] > values[5]
            || values[5] > values[3]
        {
            return DiagnosticCapacityObservation::Inconsistent;
        }
        let mut expected = 0usize;
        match values[1].checked_add(values[0]) {
            None => expected |= 1,
            Some(total) if total > values[2] => expected |= 8,
            Some(_) => {}
        }
        match values[3].checked_add(values[0]) {
            None => expected |= 2,
            Some(total) if total > values[4] => expected |= 16,
            Some(_) => {}
        }
        match values[5].checked_add(values[0]) {
            None => expected |= 4,
            Some(total) if total > values[6] => expected |= 32,
            Some(_) => {}
        }
        if expected == 0 || values[7] != expected {
            return DiagnosticCapacityObservation::Inconsistent;
        }
        DiagnosticCapacityObservation::Valid(values)
    }

    fn diagnostic_contact_prompt_step(diagnostics: &[u8]) -> Option<&'static str> {
        let mut rows = diagnostics
            .split(|byte| *byte == b'\n')
            .filter_map(|line| line.strip_prefix(b"native-contact-prompt-step="));
        let value = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        match value {
            b"empty" => Some("empty"),
            b"ready" => Some("ready"),
            b"worker-checked" => Some("worker-checked"),
            b"acknowledged" => Some("acknowledged"),
            b"worker-reaped" => Some("worker-reaped"),
            b"entry-refused" => Some("entry-refused"),
            b"zero-exit" => Some("zero-exit"),
            b"restarting" => Some("restarting"),
            b"consent-pending" => Some("consent-pending"),
            b"startup-reaped" => Some("startup-reaped"),
            b"other" => Some("other"),
            _ => None,
        }
    }

    fn diagnostic_send_capacity(diagnostics: &[u8]) -> Option<&'static str> {
        let DiagnosticCapacityObservation::Valid(values) =
            diagnostic_send_capacity_values(diagnostics)
        else {
            return None;
        };
        Some(match values[7] {
            1..=7 => "native-send-preparation-capacity-overflow",
            8 => "native-send-preparation-capacity-local",
            16 => "native-send-preparation-capacity-global",
            32 => "native-send-preparation-capacity-data-class",
            _ => "native-send-preparation-capacity-multiple",
        })
    }

    const SEND_PREPARATION_REFUSALS: &[(&str, &str)] = &[
        (
            "native-send-preparation-refusal=draft",
            "native-send-preparation-draft",
        ),
        (
            "native-send-preparation-refusal=data",
            "native-send-preparation-data",
        ),
        (
            "native-send-preparation-refusal=drain",
            "native-send-preparation-drain",
        ),
        (
            "native-send-preparation-refusal=state",
            "native-send-preparation-state",
        ),
        (
            "native-send-preparation-refusal=size",
            "native-send-preparation-size",
        ),
        (
            "native-send-preparation-refusal=charge",
            "native-send-preparation-charge",
        ),
        (
            "native-send-preparation-refusal=closing",
            "native-send-preparation-closing",
        ),
    ];

    const SEND_COMMIT_REFUSALS: &[(&str, &str)] = &[
        (
            "native-send-commit-refusal=retained",
            "native-send-commit-retained",
        ),
        (
            "native-send-commit-refusal=child",
            "native-send-commit-child",
        ),
        ("native-send-commit-refusal=work", "native-send-commit-work"),
        (
            "native-send-commit-refusal=drain",
            "native-send-commit-drain",
        ),
        (
            "native-send-commit-refusal=owner",
            "native-send-commit-owner",
        ),
        (
            "native-send-commit-refusal=source",
            "native-send-commit-source",
        ),
        (
            "native-send-commit-refusal=source-check",
            "native-send-commit-source-check",
        ),
        (
            "native-send-commit-refusal=preparation",
            "native-send-commit-preparation",
        ),
        (
            "native-send-commit-refusal=adapter",
            "native-send-commit-adapter",
        ),
        (
            "native-send-commit-refusal=deadline",
            "native-send-commit-deadline",
        ),
        (
            "native-send-commit-refusal=shared",
            "native-send-commit-shared",
        ),
        (
            "native-send-commit-refusal=future",
            "native-send-commit-future",
        ),
    ];

    const DIAGNOSTIC_PHASES: &[&str] = &[
        "native-send-preparation-draft",
        "native-send-preparation-data",
        "native-send-preparation-drain",
        "native-send-preparation-state",
        "native-send-preparation-size",
        "native-send-preparation-charge",
        "native-send-preparation-charge-capacity",
        "native-send-preparation-capacity-overflow",
        "native-send-preparation-capacity-local",
        "native-send-preparation-capacity-global",
        "native-send-preparation-capacity-data-class",
        "native-send-preparation-capacity-multiple",
        "native-send-preparation-charge-invalid-handle",
        "native-send-preparation-charge-unavailable",
        "native-send-preparation-closing",
        "native-send-commit-retained",
        "native-send-commit-child",
        "native-send-commit-work",
        "native-send-commit-drain",
        "native-send-commit-owner",
        "native-send-commit-source",
        "native-send-commit-source-check",
        "native-send-commit-preparation",
        "native-send-commit-adapter",
        "native-send-commit-deadline",
        "native-send-commit-shared",
        "native-send-commit-future",
        "native-content-take-catalogue",
        "native-content-take-catalogue-done",
        "native-content-take-message",
        "native-content-take-message-done",
        "native-content-take-draft",
        "native-content-take-draft-done",
        "native-content-take-send",
        "native-content-take-send-done",
        "native-content-take-recovery",
        "native-content-take-recovery-done",
        "native-content-take-contact",
        "native-content-take-contact-done",
        "native-content-take-journal-done",
        "native-content-pending-check",
        "native-content-schedule-wait",
        "native-content-schedule-wait-catalogue",
        "native-content-schedule-wait-message",
        "native-content-schedule-wait-draft",
        "native-content-schedule-wait-send",
        "native-content-schedule-wait-journal",
        "native-content-schedule-wait-contact",
        "native-content-schedule-wait-done",
        "native-content-checked-last-pending-catalogue",
        "native-content-checked-last-pending-message",
        "native-content-checked-last-pending-draft",
        "native-content-checked-last-pending-send",
        "native-content-checked-last-pending-journal",
        "native-content-checked-last-pending-contact",
        "native-content-between-fence-check",
        "native-content-between-fence-check-done",
        "native-content-poll-catalogue",
        "native-content-poll-catalogue-done",
        "native-content-poll-message",
        "native-content-poll-message-done",
        "native-content-poll-draft",
        "native-content-poll-draft-done",
        "native-content-poll-send",
        "native-content-poll-send-done",
        "native-content-send-collect",
        "native-content-send-drain",
        "native-content-send-commit",
        "native-content-send-poll",
        "native-content-send-record",
        "native-content-send-dispose",
        "native-content-poll-contact",
        "native-content-poll-contact-done",
        "native-content-poll-journal-done",
        "native-content-message-take-entry",
        "native-content-message-take-existing-read",
        "native-content-message-request-absent",
        "native-content-message-request-taken",
        "native-content-message-read-started",
        "native-content-message-poll-entry",
        "native-content-message-poll-idle",
        "native-content-message-poll-pending",
        "native-history-row-absent",
        "native-history-row-unpublished",
        "native-history-row-not-ready",
        "native-history-row-expired",
        "native-history-row-reaped",
        "native-history-row-released",
        "native-cf-backing-binding",
        "native-cf-backing-current",
        "native-cf-backing-sticky",
        "native-cf-catalogue-error",
        "native-cf-catalogue-retired",
        "native-cf-clock-borrow",
        "native-cf-clock-loss",
        "native-cf-deadline-order",
        "native-cf-history-check",
        "native-cf-history-missing",
        "native-cf-history-owner",
        "native-cf-history-parent",
        "native-cf-input-loss",
        "native-cf-request-binding",
        "native-cf-request-expired",
        "native-cf-retained-clock-borrow",
        "native-cf-retained-clock-loss",
        "native-cf-retained-input",
        "native-cf-retained-source",
        "native-cf-retired-state",
        "native-cf-shared-loss",
        "native-cf-source-expired",
        "native-cf-source-publication",
        "native-cf-visible-source",
        "native-cf-work-not-held",
        "native-cf-work-state-queued",
        "native-cf-work-state-refused",
        "native-cf-work-state-retired",
        "native-cf-work-state-collected",
        "native-cf-work-state-abandoned",
        "native-cf-work-state-held",
        "native-expired-confirm-contact",
        "native-expired-verify-contact",
        "native-expired-other-command",
        "native-expired-phase-accept",
        "native-expired-phase-capture",
        "native-expired-phase-terminal",
        "native-expired-phase-native",
        "native-expired-phase-other",
        "native-confirm-scope-comparison-before",
        "native-confirm-scope-unlock-before",
        "native-confirm-scope-owner",
        "native-confirm-scope-read",
        "native-confirm-scope-unlock-after",
        "native-confirm-scope-comparison-after",
        "native-confirm-scope-child-unlock",
        "native-confirm-scope-desktop",
        "native-confirm-retained-scope",
        "native-confirm-completed-unlock",
        "native-contact-owner-failed",
        "native-contact-owner-expired",
        "native-contact-read-deadline",
        "native-confirmed-retired",
        "native-confirmed-work-borrow",
        "native-confirmed-comparison",
        "native-confirmed-backing",
        "native-confirmed-profile",
        "native-confirmed-read-before",
        "native-confirmed-renderer",
        "native-confirmed-receipt",
        "native-confirmed-time",
        "native-confirmed-read-after",
        "native-confirmed-work-current",
        "native-core-profile-work-refused",
        "native-core-protocol-clock-refused",
        "native-core-epilogue-expired",
        "native-core-unlock-refused",
        "native-core-catalogue-refused",
        "native-core-history-refused",
        "native-core-contact-refused",
        "native-core-journal-refused",
        "native-core-abandonment-refused",
        "native-core-abandonment-confirm-refused",
        "native-core-confirmation-refused",
        "native-core-selection-refused",
        "native-core-message-refused",
        "native-core-draft-refused",
        "native-core-send-refused",
        "native-core-completions-refused",
        "native-core-storage-clock-refused",
        "native-core-profile-refused",
        "native-core-observation-refused",
        "native-core-data-expired",
        "native-core-invalidation-expired",
        "native-core-control-expired",
        "native-core-request-expired",
        "native-core-state-absent",
        "native-core-before-refused",
        "native-core-action-refused",
        "native-core-after-refused",
        "native-child-clock-refused",
        "native-child-process-storage-refused",
        "native-child-unlock-before-refused",
        "native-child-unlock-core-refused",
        "native-child-unlock-after-refused",
        "native-core-unlock-work-absent",
        "native-core-unlock-identity-refused",
        "native-core-unlock-current-refused",
        "native-contact-commit-poll-refused",
        "native-contact-commit-record-refused",
        "native-contact-commit-selection-refused",
        "native-contact-commit-missing-operation",
        "native-contact-commit-outcome-refused",
        "native-contact-commit-backing-refused",
        "native-contact-commit-operation-refused",
        "native-contact-commit-owner-refused",
        "native-unlock-source-before-refused",
        "native-unlock-binding-refused",
        "native-unlock-core-owner-refused",
        "native-unlock-source-after-refused",
        "native-contact-handoff-refused",
        "native-content-journal-collect",
        "native-content-contact-collect",
        "native-content-native-owner-check",
        "native-content-desktop-owner-check",
        "native-contact-prompting-refused",
        "native-contact-draining-refused",
        "native-contact-committing-refused",
        "native-contact-delivering-refused",
        "native-contact-idle-refused",
        "seed-reopen-timeout",
        "joined-prompt-timeout",
        "joined-unlock-view-timeout",
        "joined-content-timeout",
        "native-content-idle",
        "native-content-draft-prepare",
        "native-content-draft-poll",
        "native-content-draft-complete",
        "native-content-recovery-dequeue",
        "native-content-recovery-unavailable",
        "native-content-check",
        "native-content-checked",
        "native-content-handoff-check",
        "native-content-catalogue-core",
        "native-content-catalogue-native",
        "native-content-idle-expired",
        "native-content-read-expired",
        "native-content-message-core",
        "native-content-message-native",
        "native-content-catalogue-prepare",
        "native-content-catalogue-continuation",
        "native-content-catalogue-poll",
        "native-content-catalogue-complete",
        "native-message-intake-scope-refused",
        "native-message-intake-borrow-refused",
        "native-message-intake-current-refused",
        "native-message-intake-charge-refused",
        "native-message-intake-work-refused",
        "native-message-charge-first-capacity",
        "native-message-charge-next-capacity",
        "native-message-charge-first-validity",
        "native-message-charge-next-validity",
        "native-pagination-request-refused",
        "native-pagination-slot-refused",
        "native-pagination-parent-refused",
        "native-pagination-shape-refused",
        "native-pagination-predecessor-refused",
        "native-content-message-prepare",
        "native-content-message-continuation",
        "native-content-message-poll",
        "native-content-message-complete",
        "native-selected-message-begin-refused",
        "native-selected-message-poll-refused",
        "native-selected-message-record-refused",
        "native-content-journal-prepare",
        "native-journal-take",
        "native-journal-pending-check",
        "native-journal-request-take",
        "native-journal-slot-select",
        "native-journal-continuation-check",
        "native-journal-predecessor-lookup",
        "native-journal-continuation-begin",
        "native-journal-initial-page-check",
        "native-journal-initial-begin",
        "native-journal-retain-read",
        "native-journal-abandonment-take",
        "native-journal-prepared",
        "native-content-journal-poll",
        "joined-observation-timeout",
        "joined-manual-lock-timeout",
        "joined-display-witness-missing",
        "joined-stepped-display-timeout",
        "gtk-unlock-stop",
        "gtk-unlock-sent",
        "gtk-unlock-accepted",
        "gtk-unlock-terminal",
        "gtk-unlock-consume",
        "gtk-unlock-await-view",
        "gtk-unlock-read",
        "gtk-unlock-retire",
        "gtk-unlock-await-ack",
        "gtk-lock-requesting",
        "gtk-lock-pending",
        "gtk-display-closed",
        "gtk-display-checked",
        "gtk-display-loss-observed",
        "gtk-child-sigkill",
        "gtk-child-zero",
        "gtk-child-refused",
        "gtk-child-other-exit",
        "gtk-observation",
        "gtk-other",
        "gtk-closed",
        "gtk-borrowed",
        "gtk-unknown",
        "check-not-retained",
        "opening-not-consumed",
        "opening-consumed",
        "unexpected-check-count",
        "joined-source-retirement-timeout",
        "joined-profile-retirement-timeout",
        "native-contact-unlock-prompt-stage=prompt-artifact-begin",
        "native-contact-unlock-prompt-stage=prompt-artifact-ready",
        "native-contact-unlock-prompt-stage=worker-artifact-begin",
        "native-contact-unlock-prompt-stage=worker-artifact-ready",
        "native-contact-unlock-prompt-stage=exec-artifact-begin",
        "native-contact-unlock-prompt-stage=exec-artifact-ready",
        "native-contact-unlock-prompt-stage=configure-begin",
        "native-contact-unlock-prompt-stage=configure-succeeded",
        "fixture child ended before connection",
        "native-peer-helper-stage=parent-spawned",
        "native-peer-helper-stage=helper-entered",
        "native-peer-helper-stage=socket-created",
        "native-peer-helper-stage=socket-path-loaded",
        "native-peer-helper-stage=address-validated",
        "native-peer-helper-stage=connect-begin",
        "native-peer-helper-stage=connected",
        "native-peer-helper-stage=challenge-received",
        "native-peer-helper-stage=response-sent",
        "native-peer-helper-stage=forwarded-child-retired",
        "native-peer-helper-stage=phase-unavailable",
    ];

    fn diagnostic_phases(diagnostics: &[u8]) -> String {
        DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|phase| {
                diagnostics
                    .windows(phase.len())
                    .any(|bytes| bytes == phase.as_bytes())
            })
            .collect::<Vec<_>>()
            .join(" | ")
    }

    fn diagnostic_contact_refusal_phase(diagnostics: &[u8]) -> Option<&'static str> {
        let text = std::str::from_utf8(diagnostics).ok()?;
        let (prefix, refusal) = text.rsplit_once("ordinary contact workflow refused:")?;
        let line = refusal.lines().next()?;
        let (_, phase) = line.rsplit_once("; ")?;
        if phase.trim() == "native-content-send-commit"
            && let Some(label) = prefix.lines().rev().find_map(|line| {
                SEND_COMMIT_REFUSALS
                    .iter()
                    .find_map(|(marker, label)| (line == *marker).then_some(*label))
            })
        {
            if label == "native-send-commit-preparation" {
                let mut lines = prefix.lines().rev();
                if lines.any(|line| line == "native-send-commit-refusal=preparation")
                    && let Some(detail) = lines.next().and_then(|line| {
                        SEND_PREPARATION_REFUSALS
                            .iter()
                            .find_map(|(marker, detail)| (line == *marker).then_some(*detail))
                    })
                {
                    if detail == "native-send-preparation-charge" {
                        if let Some(line) = lines.next() {
                            if let Some(category) = diagnostic_send_capacity(line.as_bytes()) {
                                return Some(category);
                            }
                            if let Some(category) =
                                SEND_PREPARATION_CHARGE_REFUSALS.iter().find_map(
                                    |(marker, category)| (line == *marker).then_some(*category),
                                )
                            {
                                return Some(category);
                            }
                        }
                        return Some(detail);
                    }
                    return Some(detail);
                }
            }
            return Some(label);
        }
        DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .find(|allowed| phase.trim() == *allowed)
    }

    fn diagnostic_send_stage_samples(
        diagnostics: &[u8],
    ) -> Option<Vec<(&'static str, &'static str)>> {
        if diagnostics.len() > 4 * 1024 * 1024 {
            return None;
        }
        let text = std::str::from_utf8(diagnostics).ok()?;
        let mut result = Vec::new();
        for row in text.split('\n') {
            if !row.contains("native-send-stage=") {
                continue;
            }
            let row = row.strip_suffix('\r').unwrap_or(row);
            if row.len() > 128 {
                return None;
            }
            let (stage, point) = row
                .strip_prefix("native-send-stage=")?
                .split_once(";sample=")?;
            let stage = ["absent", "draining", "committing", "recorded"]
                .into_iter()
                .find(|allowed| *allowed == stage)?;
            let point = ["entry", "after-take", "before-poll", "after-poll"]
                .into_iter()
                .find(|allowed| *allowed == point)?;
            result.push((stage, point));
            if result.len() > 4 {
                return None;
            }
        }
        Some(result)
    }

    #[test]
    fn diagnostic_send_stage_samples_are_fixed_and_bounded() {
        for stage in ["absent", "draining", "committing", "recorded"] {
            for point in ["entry", "after-take", "before-poll", "after-poll"] {
                let row = format!("native-send-stage={stage};sample={point}\n");
                assert_eq!(
                    diagnostic_send_stage_samples(row.as_bytes()),
                    Some(vec![(stage, point)])
                );
            }
        }
        let valid = "native-send-stage=draining;sample=before-poll\n";
        assert_eq!(
            diagnostic_send_stage_samples(valid.repeat(4).as_bytes())
                .unwrap()
                .len(),
            4
        );
        assert!(diagnostic_send_stage_samples(valid.repeat(5).as_bytes()).is_none());
        for bad in [
            "native-send-stage=private;sample=entry",
            "native-send-stage=draining;sample=private",
            "prefix native-send-stage=draining;sample=entry",
            "native-send-stage=draining;sample=entry;sample=entry",
            "native-send-stage=draining;sample=entry\rprivate",
        ] {
            assert!(diagnostic_send_stage_samples(format!("{valid}{bad}").as_bytes()).is_none());
        }
        assert!(diagnostic_send_stage_samples(&[0xff]).is_none());
        assert!(diagnostic_send_stage_samples(&vec![b'x'; 4 * 1024 * 1024 + 1]).is_none());
    }

    fn report_diagnostic_send_stage_samples(diagnostics: &[u8]) {
        if let Some(samples) = diagnostic_send_stage_samples(diagnostics) {
            for (stage, point) in samples {
                eprintln!("native-send-stage={stage};sample={point}");
            }
        }
    }

    fn diagnostic_message_observation(
        diagnostics: &[u8],
    ) -> Option<(&'static str, &'static str, &'static str)> {
        if diagnostics.len() > 4 * 1024 * 1024 {
            return None;
        }
        let text = std::str::from_utf8(diagnostics).ok()?;
        let mut rows = text
            .lines()
            .filter_map(|line| line.strip_prefix("native-message-observation="));
        let row = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        let mut fields = row.split(',');
        let state = fields.next()?;
        let progress = fields.next()?;
        let owner = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        let state = [
            "idle",
            "reading",
            "request-absent",
            "request-taken",
            "read-started",
            "poll-idle",
            "read-ready",
            "poll-pending",
            "recorded",
        ]
        .into_iter()
        .find(|allowed| *allowed == state)?;
        let progress = [
            "idle",
            "request-taken",
            "read-started",
            "read-ready",
            "recorded",
        ]
        .into_iter()
        .find(|allowed| *allowed == progress)?;
        let owner = ["idle", "prompting", "draining", "committing", "delivering"]
            .into_iter()
            .find(|allowed| *allowed == owner)?;
        Some((state, progress, owner))
    }

    #[test]
    fn diagnostic_message_observation_rejects_unrecognized_or_ambiguous_data() {
        assert_eq!(
            diagnostic_message_observation(b"private prefix\nnative-message-observation=poll-idle,recorded,delivering\nprivate suffix"),
            Some(("poll-idle", "recorded", "delivering"))
        );
        for input in [
            &b"native-message-observation=private,recorded,delivering"[..],
            &b"native-message-observation=poll-idle,private,delivering"[..],
            &b"native-message-observation=poll-idle,recorded,private"[..],
            &b"native-message-observation=poll-idle,recorded,delivering private"[..],
            &b"native-message-observation=poll-idle,recorded,delivering,private"[..],
            &b"native-message-observation=poll-idle,recorded"[..],
            &b"native-message-observation=poll-idle,recorded,delivering\nnative-message-observation=idle,idle,idle"[..],
            &b"native-message-observation=poll-idle,recorded,delivering\xff"[..],
        ] {
            assert_eq!(diagnostic_message_observation(input), None);
        }
        let row = b"native-message-observation=poll-idle,recorded,delivering\n";
        let mut frame = vec![b'x'; 4 * 1024 * 1024];
        frame[..row.len()].copy_from_slice(row);
        assert_eq!(
            diagnostic_message_observation(&frame),
            Some(("poll-idle", "recorded", "delivering"))
        );
        frame.push(b'x');
        assert!(diagnostic_message_observation(&frame).is_none());
    }

    fn diagnostic_contact_timeout_phase(diagnostics: &[u8]) -> Option<&'static str> {
        let text = std::str::from_utf8(diagnostics).ok()?;
        let timeout = text
            .rsplit_once("bounded actual GTK contact completion timed out; ")?
            .1;
        let phase = timeout.lines().next()?.trim();
        DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .find(|allowed| phase == *allowed)
    }

    #[test]
    fn diagnostic_contact_timeout_preserves_only_the_fixed_observed_phase() {
        let input = b"native-history-row-released\nnative-cf-work-state-collected\nbounded actual GTK contact completion timed out; native-content-draft-poll\nprivate suffix";
        assert_eq!(
            diagnostic_contact_timeout_phase(input),
            Some("native-content-draft-poll")
        );
        for input in [
            &b"bounded actual GTK contact completion timed out; private-path"[..],
            &b"bounded actual GTK contact completion timed out; native-content-idle private"[..],
            &b"native-content-idle"[..],
            &b"bounded actual GTK contact completion timed out; "[..],
            &[0xff][..],
        ] {
            assert_eq!(diagnostic_contact_timeout_phase(input), None);
        }
    }

    #[test]
    fn diagnostic_child_exit_preserves_only_the_fixed_assertion_label() {
        let input = b"thread 'fixture' panicked at native_authentication_attempt_peer_tests.rs:204:9: fixture child ended before connection; private child output";
        assert_eq!(
            diagnostic_phases(input),
            "fixture child ended before connection"
        );
        assert_eq!(
            diagnostic_phases(b"private child ended before connection").len(),
            0
        );
        assert_eq!(
            diagnostic_phases(b"fixture child ended before private connection").len(),
            0
        );
    }

    #[test]
    fn diagnostic_schedule_wait_pending_kinds_are_fixed_and_bounded() {
        let expected = [
            "native-content-schedule-wait-catalogue",
            "native-content-schedule-wait-message",
            "native-content-schedule-wait-draft",
            "native-content-schedule-wait-send",
            "native-content-schedule-wait-journal",
            "native-content-schedule-wait-contact",
        ];
        assert!(
            expected
                .iter()
                .all(|phase| DIAGNOSTIC_PHASES.contains(phase))
        );
        for phase in expected {
            let input = format!("bounded actual GTK contact completion timed out; {phase}");
            assert_eq!(
                diagnostic_contact_timeout_phase(input.as_bytes()),
                Some(phase)
            );
        }
        for (_, phase) in [
            ("catalogue", "native-content-checked-last-pending-catalogue"),
            ("message", "native-content-checked-last-pending-message"),
            ("draft", "native-content-checked-last-pending-draft"),
            ("send", "native-content-checked-last-pending-send"),
            ("journal", "native-content-checked-last-pending-journal"),
            ("contact", "native-content-checked-last-pending-contact"),
        ] {
            assert!(DIAGNOSTIC_PHASES.contains(&phase));
            let input = format!("bounded actual GTK contact completion timed out; {phase}");
            assert_eq!(
                diagnostic_contact_timeout_phase(input.as_bytes()),
                Some(phase)
            );
        }
        assert_eq!(
            diagnostic_contact_timeout_phase(
                b"bounded actual GTK contact completion timed out; native-content-schedule-wait-secret"
            ),
            None
        );
    }

    #[test]
    fn journal_preparation_phases_are_fixed_and_bounded() {
        let expected = [
            "native-journal-take",
            "native-journal-pending-check",
            "native-journal-request-take",
            "native-journal-slot-select",
            "native-journal-continuation-check",
            "native-journal-predecessor-lookup",
            "native-journal-continuation-begin",
            "native-journal-initial-page-check",
            "native-journal-initial-begin",
            "native-journal-retain-read",
            "native-journal-abandonment-take",
            "native-journal-prepared",
        ];
        let labels: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|phase| phase.starts_with("native-journal-"))
            .collect();
        assert_eq!(labels, expected);
        let aggregate = expected.join(" | ");
        assert!(aggregate.len() < 1024);
        assert_eq!(diagnostic_phases(expected.join("\n").as_bytes()), aggregate);
        assert_eq!(
            diagnostic_phases(b"private native-journal-unrecognized").len(),
            0
        );
    }

    #[test]
    fn diagnostic_contact_refusal_phase_uses_only_the_refusal_site_label() {
        assert_eq!(
            diagnostic_contact_refusal_phase(
                b"native-history-row-released\nnative-cf-work-not-held\nthread panicked: ordinary contact workflow refused: Err(SourceLost); native-pagination-request-refused"
            ),
            Some("native-pagination-request-refused")
        );
        assert_eq!(
            diagnostic_contact_refusal_phase(
                b"ordinary contact workflow refused: private error; native-pagination-private"
            ),
            None
        );
        assert_eq!(
            diagnostic_contact_refusal_phase(b"native-pagination-request-refused"),
            None
        );
        assert_eq!(diagnostic_contact_refusal_phase(&[0xff]), None);
    }

    #[test]
    fn diagnostic_draft_refusal_preserves_only_the_final_fixed_phase() {
        for phase in [
            "native-content-draft-prepare",
            "native-content-draft-poll",
            "native-content-draft-complete",
        ] {
            let input = format!(
                "native-history-row-released\nnative-cf-work-state-collected\nordinary contact workflow refused: private error; {phase}\nprivate suffix"
            );
            assert_eq!(
                diagnostic_contact_refusal_phase(input.as_bytes()),
                Some(phase)
            );
            assert_eq!(diagnostic_phases(phase.as_bytes()), phase);
        }
        assert_eq!(
            diagnostic_contact_refusal_phase(
                b"ordinary contact workflow refused: private error; native-content-draft-private"
            ),
            None
        );
        assert_eq!(diagnostic_phases(b"native-content-draft-private").len(), 0);
    }

    #[test]
    fn diagnostic_send_preparation_requires_adjacent_fixed_refusal_markers() {
        for (marker, label) in SEND_PREPARATION_REFUSALS {
            let input = format!(
                "{marker}\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit"
            );
            assert_eq!(
                diagnostic_contact_refusal_phase(input.as_bytes()),
                Some(*label)
            );
            assert!(DIAGNOSTIC_PHASES.contains(label));
            for malformed in [
                format!("{marker}-private"),
                format!("private {marker}"),
                format!("{marker}\nunrelated"),
                "native-send-preparation-refusal=unknown".to_owned(),
            ] {
                let input = format!(
                    "{malformed}\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit"
                );
                assert_eq!(
                    diagnostic_contact_refusal_phase(input.as_bytes()),
                    Some("native-send-commit-preparation")
                );
            }
            for (input, expected) in [
                (
                    format!(
                        "{marker}\nordinary contact workflow refused: private error; native-content-send-commit"
                    ),
                    "native-content-send-commit",
                ),
                (
                    format!(
                        "native-send-commit-refusal=preparation\n{marker}\nordinary contact workflow refused: private error; native-content-send-commit"
                    ),
                    "native-send-commit-preparation",
                ),
                (
                    format!(
                        "{marker}\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-poll"
                    ),
                    "native-content-send-poll",
                ),
                (
                    format!(
                        "native-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit\n{marker}"
                    ),
                    "native-send-commit-preparation",
                ),
            ] {
                assert_eq!(
                    diagnostic_contact_refusal_phase(input.as_bytes()),
                    Some(expected)
                );
            }
        }
    }

    #[test]
    fn diagnostic_send_charge_requires_adjacent_fixed_category() {
        for (marker, category) in SEND_PREPARATION_CHARGE_REFUSALS {
            let suffix = "native-send-preparation-refusal=charge\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit";
            assert_eq!(
                diagnostic_contact_refusal_phase(format!("{marker}\n{suffix}").as_bytes()),
                Some(*category)
            );
            assert!(DIAGNOSTIC_PHASES.contains(category));
            for malformed in [
                format!("{marker}-private"),
                format!("private {marker}"),
                format!("{marker}\nunrelated"),
                "native-send-preparation-charge-refusal=unknown".to_owned(),
            ] {
                assert_eq!(
                    diagnostic_contact_refusal_phase(format!("{malformed}\n{suffix}").as_bytes()),
                    Some("native-send-preparation-charge")
                );
            }
            for (input, expected) in [
                (
                    format!("{suffix}\n{marker}"),
                    "native-send-preparation-charge",
                ),
                (
                    format!(
                        "{marker}\n{}",
                        suffix.replace("refusal=charge", "refusal=draft")
                    ),
                    "native-send-preparation-draft",
                ),
                (
                    format!(
                        "{marker}\n{}",
                        suffix.replace("native-content-send-commit", "native-content-send-poll")
                    ),
                    "native-content-send-poll",
                ),
                (
                    format!(
                        "{marker}\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit"
                    ),
                    "native-send-commit-preparation",
                ),
            ] {
                assert_eq!(
                    diagnostic_contact_refusal_phase(input.as_bytes()),
                    Some(expected)
                );
            }
            assert_eq!(diagnostic_contact_refusal_phase(marker.as_bytes()), None);
        }
    }

    #[test]
    fn diagnostic_send_capacity_accepts_only_consistent_bounded_aggregate_totals() {
        assert_eq!(
            diagnostic_send_capacity_values(
                b"native-send-preparation-capacity=[8, 1040380, 1040384, 1040380, 4194304, 1040380, 4161536, 8]"
            ),
            DiagnosticCapacityObservation::Valid([
                8, 1_040_380, 1_040_384, 1_040_380, 4_194_304, 1_040_380, 4_161_536, 8,
            ])
        );
        for (record, expected) in [
            (
                "native-send-preparation-capacity=[8, 1040380, 1040384, 1040380, 4194304, 1040380, 4161536, 8]",
                "native-send-preparation-capacity-local",
            ),
            (
                "native-send-preparation-capacity=[8, 0, 1040384, 4194304, 4194304, 0, 4161536, 16]",
                "native-send-preparation-capacity-global",
            ),
            (
                "native-send-preparation-capacity=[8, 0, 1040384, 4161536, 4194304, 4161536, 4161536, 32]",
                "native-send-preparation-capacity-data-class",
            ),
            (
                "native-send-preparation-capacity=[786944, 300000, 1040384, 4100000, 4194304, 4000000, 4161536, 56]",
                "native-send-preparation-capacity-multiple",
            ),
        ] {
            assert_eq!(diagnostic_send_capacity(record.as_bytes()), Some(expected));
            let full = format!(
                "native-send-preparation-charge-refusal=capacity\n{record}\nnative-send-preparation-refusal=charge\nnative-send-commit-refusal=preparation\nordinary contact workflow refused: private error; native-content-send-commit"
            );
            assert_eq!(
                diagnostic_contact_refusal_phase(full.as_bytes()),
                Some(expected)
            );
        }
        for malformed in [
            "native-send-preparation-capacity=[8, 0, 1040384, 0, 4194304, 0, 4161536, 0]",
            "native-send-preparation-capacity=[8, 1040384, 1040384, 1040384, 4194304, 0, 4161536, 8]",
            "native-send-preparation-capacity=[8, 0, 1040384, 300000, 4194304, 300001, 4161536, 32]",
            "native-send-preparation-capacity=[8, 1040384, 1040384, 0, 4194304, 0, 4161536, 16]",
            "native-send-preparation-capacity=[8, 0, 1040384, 0, 4194304, 0, 4161536, 8, 0]",
            "native-send-preparation-capacity=[08, 0, 1040384, 0, 4194304, 0, 4161536, 0]",
            "native-send-preparation-capacity=[8, 0, 1040385, 0, 4194304, 0, 4161536, 0]",
            "native-send-preparation-capacity=[8, 0, 1040384, 0, 4194304, 0, 4161536, 63]",
            "native-send-preparation-capacity=[8, 0, 1040384, 0, 4194304, 0, 4161536, 1]\nnative-send-preparation-capacity=[8, 0, 1040384, 0, 4194304, 0, 4161536, 1]",
            "native-send-preparation-capacity=[8, private, 1040384, 0, 4194304, 0, 4161536, 0]",
        ] {
            assert_eq!(diagnostic_send_capacity(malformed.as_bytes()), None);
            assert!(matches!(
                diagnostic_send_capacity_values(malformed.as_bytes()),
                DiagnosticCapacityObservation::Malformed
                    | DiagnosticCapacityObservation::Inconsistent
            ));
        }
        assert_eq!(diagnostic_send_capacity(&[0xff]), None);
        assert_eq!(
            diagnostic_send_capacity_values(&[0xff]),
            DiagnosticCapacityObservation::Malformed
        );
    }

    #[test]
    fn diagnostic_send_capacity_distinguishes_absent_malformed_and_inconsistent_rows() {
        assert_eq!(
            diagnostic_send_capacity_values(b"ordinary refusal without a capacity row"),
            DiagnosticCapacityObservation::Absent
        );
        assert_eq!(
            diagnostic_send_capacity_values(
                b"native-send-preparation-capacity=[8, private, 1040384, 0, 4194304, 0, 4161536, 0]"
            ),
            DiagnosticCapacityObservation::Malformed
        );
        assert_eq!(
            diagnostic_send_capacity_values(
                b"native-send-preparation-capacity=[8, 100, 1040384, 200, 4194304, 50, 4161536, 8]"
            ),
            DiagnosticCapacityObservation::Inconsistent
        );
        for (label, expected) in [
            (b"empty".as_slice(), Some("empty")),
            (b"ready".as_slice(), Some("ready")),
            (b"worker-checked".as_slice(), Some("worker-checked")),
            (b"acknowledged".as_slice(), Some("acknowledged")),
            (b"worker-reaped".as_slice(), Some("worker-reaped")),
            (b"entry-refused".as_slice(), Some("entry-refused")),
            (b"zero-exit".as_slice(), Some("zero-exit")),
            (b"restarting".as_slice(), Some("restarting")),
            (b"consent-pending".as_slice(), Some("consent-pending")),
            (b"startup-reaped".as_slice(), Some("startup-reaped")),
            (b"other".as_slice(), Some("other")),
            (b"private-value".as_slice(), None),
        ] {
            let mut row = b"native-contact-prompt-step=".to_vec();
            row.extend_from_slice(label);
            assert_eq!(diagnostic_contact_prompt_step(&row), expected);
        }
        assert_eq!(
            diagnostic_contact_prompt_step(
                b"native-contact-prompt-step=empty\nnative-contact-prompt-step=other"
            ),
            None
        );
        assert_eq!(
            diagnostic_contact_prompt_step(b"private prompt contents"),
            None
        );
    }

    #[test]
    fn diagnostic_send_refusal_preserves_only_the_final_fixed_phase() {
        for (marker, label) in SEND_COMMIT_REFUSALS {
            let input = format!(
                "{marker}\nordinary contact workflow refused: private error; native-content-send-commit\nprivate suffix"
            );
            assert_eq!(
                diagnostic_contact_refusal_phase(input.as_bytes()),
                Some(*label)
            );
            assert!(DIAGNOSTIC_PHASES.contains(label));
            assert_eq!(diagnostic_contact_refusal_phase(marker.as_bytes()), None);
            for malformed in [format!("{marker}-private"), format!("private {marker}")] {
                let input = format!(
                    "{malformed}\nordinary contact workflow refused: private error; native-content-send-commit"
                );
                assert_eq!(
                    diagnostic_contact_refusal_phase(input.as_bytes()),
                    Some("native-content-send-commit")
                );
            }
        }
        assert_eq!(
            diagnostic_contact_refusal_phase(b"native-send-commit-refusal=child\nordinary contact workflow refused: private error; native-content-send-poll"),
            Some("native-content-send-poll")
        );
        assert_eq!(
            diagnostic_contact_refusal_phase(b"ordinary contact workflow refused: private error; native-content-send-commit\nnative-send-commit-refusal=child"),
            Some("native-content-send-commit")
        );
        for phase in [
            "native-content-send-collect",
            "native-content-send-drain",
            "native-content-send-commit",
            "native-content-send-poll",
            "native-content-send-record",
            "native-content-send-dispose",
        ] {
            let input = format!(
                "native-history-row-released\nnative-cf-work-state-collected\nordinary contact workflow refused: private error; {phase}\nprivate suffix"
            );
            assert_eq!(
                diagnostic_contact_refusal_phase(input.as_bytes()),
                Some(phase)
            );
            assert_eq!(diagnostic_phases(phase.as_bytes()), phase);
        }
        assert_eq!(
            diagnostic_contact_refusal_phase(
                b"ordinary contact workflow refused: private error; native-content-send-private"
            ),
            None
        );
        assert_eq!(diagnostic_phases(b"native-content-send-private").len(), 0);
    }

    #[test]
    fn diagnostic_confirmation_work_states_survive_the_fixed_phase_filter() {
        for state in [
            "queued",
            "refused",
            "retired",
            "collected",
            "abandoned",
            "held",
        ] {
            let label = format!("native-cf-work-state-{state}");
            let input = format!("private prefix\n{label}\nprivate suffix");
            assert_eq!(diagnostic_phases(input.as_bytes()), label);
        }
        assert_eq!(
            diagnostic_phases(b"private native-cf-work-state-unknown private").len(),
            0
        );
    }

    #[test]
    fn diagnostic_contact_lifetime_labels_are_fixed_and_bounded() {
        let labels: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-cf-"))
            .collect();
        assert_eq!(labels.len(), 31);
        let expected = labels.join(" | ");
        assert!(expected.len() < 2048);
        let input = format!(
            "private {} native-cf-unrecognized private",
            labels.join("\n")
        );
        assert_eq!(diagnostic_phases(input.as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-cf-unrecognized private").len(),
            0
        );
        let pagination: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-pagination-"))
            .collect();
        assert_eq!(pagination.len(), 5);
        let expected = pagination.join(" | ");
        assert!(expected.len() < 256);
        assert_eq!(
            diagnostic_phases(pagination.join("\n").as_bytes()),
            expected
        );
        assert_eq!(
            diagnostic_phases(b"private native-pagination-unknown private").len(),
            0
        );
        let selected: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-selected-message-"))
            .collect();
        assert_eq!(selected.len(), 3);
        let expected = selected.join(" | ");
        assert_eq!(diagnostic_phases(selected.join("\n").as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-selected-message-unknown private").len(),
            0
        );
        let intake: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-message-intake-"))
            .collect();
        assert_eq!(intake.len(), 5);
        let expected = intake.join(" | ");
        assert!(expected.len() < 256);
        assert_eq!(diagnostic_phases(intake.join("\n").as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-message-intake-unknown private").len(),
            0
        );
        let charge: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-message-charge-"))
            .collect();
        assert_eq!(charge.len(), 4);
        let expected = charge.join(" | ");
        assert!(expected.len() < 256);
        assert_eq!(diagnostic_phases(charge.join("\n").as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-message-charge-unknown private").len(),
            0
        );
    }

    #[test]
    fn diagnostic_history_lifetime_labels_are_fixed_and_bounded() {
        let labels: Vec<_> = DIAGNOSTIC_PHASES
            .iter()
            .copied()
            .filter(|label| label.starts_with("native-history-row-"))
            .collect();
        assert_eq!(labels.len(), 6);
        let expected = labels.join(" | ");
        assert!(expected.len() < 2048);
        assert_eq!(diagnostic_phases(labels.join("\n").as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-history-row-unknown private").len(),
            0
        );
    }

    #[test]
    fn diagnostic_phases_never_forward_unrecognized_content() {
        assert_eq!(
            diagnostic_phases(b"private native-expired-confirm-contact native-expired-verify-contact native-expired-other-command native-expired-phase-accept native-expired-phase-capture native-expired-phase-terminal native-expired-phase-native native-expired-phase-other secret native-expired-unknown"),
            "native-expired-confirm-contact | native-expired-verify-contact | native-expired-other-command | native-expired-phase-accept | native-expired-phase-capture | native-expired-phase-terminal | native-expired-phase-native | native-expired-phase-other"
        );
        assert_eq!(
            diagnostic_phases(b"private native-confirm-scope-comparison-before native-confirm-scope-unlock-before native-confirm-scope-owner native-confirm-scope-read native-confirm-scope-unlock-after native-confirm-scope-comparison-after native-confirm-scope-child-unlock native-confirm-scope-desktop native-confirm-retained-scope native-confirm-completed-unlock secret native-confirm-unknown"),
            "native-confirm-scope-comparison-before | native-confirm-scope-unlock-before | native-confirm-scope-owner | native-confirm-scope-read | native-confirm-scope-unlock-after | native-confirm-scope-comparison-after | native-confirm-scope-child-unlock | native-confirm-scope-desktop | native-confirm-retained-scope | native-confirm-completed-unlock"
        );
        assert_eq!(
            diagnostic_phases(b"private native-contact-owner-failed native-contact-owner-expired native-contact-read-deadline native-confirmed-retired native-confirmed-work-borrow native-confirmed-comparison native-confirmed-backing native-confirmed-profile native-confirmed-read-before native-confirmed-renderer native-confirmed-receipt native-confirmed-time native-confirmed-read-after native-confirmed-work-current secret native-confirmed-unknown"),
            "native-contact-owner-failed | native-contact-owner-expired | native-contact-read-deadline | native-confirmed-retired | native-confirmed-work-borrow | native-confirmed-comparison | native-confirmed-backing | native-confirmed-profile | native-confirmed-read-before | native-confirmed-renderer | native-confirmed-receipt | native-confirmed-time | native-confirmed-read-after | native-confirmed-work-current"
        );
        assert_eq!(
            diagnostic_phases(b"private native-core-profile-work-refused native-core-protocol-clock-refused native-core-epilogue-expired secret"),
            "native-core-profile-work-refused | native-core-protocol-clock-refused | native-core-epilogue-expired"
        );
        assert_eq!(
            diagnostic_phases(b"private native-core-unlock-refused native-core-catalogue-refused native-core-history-refused native-core-contact-refused native-core-journal-refused native-core-abandonment-refused native-core-abandonment-confirm-refused native-core-confirmation-refused native-core-selection-refused native-core-message-refused native-core-draft-refused native-core-send-refused native-core-completions-refused native-core-storage-clock-refused native-core-profile-refused native-core-observation-refused native-core-data-expired native-core-invalidation-expired native-core-control-expired native-core-request-expired native-core-state-absent native-core-before-refused native-core-action-refused native-core-after-refused native-child-clock-refused native-child-process-storage-refused native-child-unlock-before-refused native-child-unlock-core-refused native-child-unlock-after-refused native-core-unlock-work-absent native-core-unlock-identity-refused native-core-unlock-current-refused secret native-core-unknown"),
            "native-core-unlock-refused | native-core-catalogue-refused | native-core-history-refused | native-core-contact-refused | native-core-journal-refused | native-core-abandonment-refused | native-core-abandonment-confirm-refused | native-core-confirmation-refused | native-core-selection-refused | native-core-message-refused | native-core-draft-refused | native-core-send-refused | native-core-completions-refused | native-core-storage-clock-refused | native-core-profile-refused | native-core-observation-refused | native-core-data-expired | native-core-invalidation-expired | native-core-control-expired | native-core-request-expired | native-core-state-absent | native-core-before-refused | native-core-action-refused | native-core-after-refused | native-child-clock-refused | native-child-process-storage-refused | native-child-unlock-before-refused | native-child-unlock-core-refused | native-child-unlock-after-refused | native-core-unlock-work-absent | native-core-unlock-identity-refused | native-core-unlock-current-refused"
        );
        assert_eq!(
            diagnostic_phases(b"private native-contact-commit-poll-refused native-contact-commit-record-refused native-contact-commit-selection-refused native-contact-commit-missing-operation native-contact-commit-outcome-refused native-contact-commit-backing-refused native-contact-commit-operation-refused native-contact-commit-owner-refused secret native-contact-commit-unknown"),
            "native-contact-commit-poll-refused | native-contact-commit-record-refused | native-contact-commit-selection-refused | native-contact-commit-missing-operation | native-contact-commit-outcome-refused | native-contact-commit-backing-refused | native-contact-commit-operation-refused | native-contact-commit-owner-refused"
        );
        assert_eq!(
            diagnostic_phases(b"private native-unlock-source-before-refused native-unlock-binding-refused secret native-unlock-core-owner-refused native-unlock-source-after-refused native-unlock-unknown"),
            "native-unlock-source-before-refused | native-unlock-binding-refused | native-unlock-core-owner-refused | native-unlock-source-after-refused"
        );
        assert_eq!(
            diagnostic_phases(
                b"private native-contact-handoff-refused secret native-content-native-owner-check"
            ),
            "native-contact-handoff-refused | native-content-native-owner-check"
        );
        assert_eq!(
            diagnostic_phases(
                b"private native-contact-committing-refused secret native-contact-unknown"
            ),
            "native-contact-committing-refused"
        );
        assert_eq!(
            diagnostic_phases(b"private gtk-display-loss-observed secret gtk-child-sigkill \xff"),
            "gtk-display-loss-observed | gtk-child-sigkill"
        );
        assert_eq!(diagnostic_phases(b"private arbitrary content \xff"), "");
        assert_eq!(
            diagnostic_phases(b"gtk-child-sigkill gtk-child-sigkill"),
            "gtk-child-sigkill"
        );
    }

    #[test]
    fn contact_unlock_prompt_stage_labels_survive_only_the_fixed_allowlist() {
        let labels = [
            "native-contact-unlock-prompt-stage=prompt-artifact-begin",
            "native-contact-unlock-prompt-stage=prompt-artifact-ready",
            "native-contact-unlock-prompt-stage=worker-artifact-begin",
            "native-contact-unlock-prompt-stage=worker-artifact-ready",
            "native-contact-unlock-prompt-stage=exec-artifact-begin",
            "native-contact-unlock-prompt-stage=exec-artifact-ready",
            "native-contact-unlock-prompt-stage=configure-begin",
            "native-contact-unlock-prompt-stage=configure-succeeded",
        ];
        let expected = labels.join(" | ");
        let input = format!("private prefix\n{}\nprivate suffix", labels.join("\n"));
        assert!(expected.len() < 512);
        assert_eq!(diagnostic_phases(input.as_bytes()), expected);
        assert_eq!(
            diagnostic_phases(b"private native-contact-unlock-prompt-stage=unrecognized private")
                .len(),
            0
        );
        let peer_labels = [
            "native-peer-helper-stage=parent-spawned",
            "native-peer-helper-stage=helper-entered",
            "native-peer-helper-stage=socket-created",
            "native-peer-helper-stage=socket-path-loaded",
            "native-peer-helper-stage=address-validated",
            "native-peer-helper-stage=connect-begin",
            "native-peer-helper-stage=connected",
            "native-peer-helper-stage=challenge-received",
            "native-peer-helper-stage=response-sent",
            "native-peer-helper-stage=forwarded-child-retired",
            "native-peer-helper-stage=phase-unavailable",
        ];
        assert_eq!(
            diagnostic_phases(peer_labels.join(" private ").as_bytes()),
            peer_labels.join(" | ")
        );
        assert_eq!(
            diagnostic_phases(b"private native-peer-helper-stage=unknown secret").len(),
            0
        );
    }

    fn diagnostic_native_output(case: &str, bytes: &[u8]) -> bool {
        // Each refusal case may emit only the fixed label(s) of the refusal it
        // provokes; everything else must be empty or one timing line.
        const CANCEL: &[u8] = b"native-contact-prompting-refused\n";
        diagnostic_only_contact_timing(bytes)
            || (case == "native-unlock-gtk-content-display-stepped"
                && bytes == b"native-unlock-core-owner-refused\n")
            // Display loss is seen first by either the confirmed renderer or
            // the core owner check; both orders refuse, so both exact forms pass.
            || (case == "native-unlock-gtk-contact-display-stepped"
                && (bytes == b"native-confirmed-renderer\nnative-unlock-core-owner-refused\n"
                    || bytes == b"native-unlock-core-owner-refused\n"))
            || (case == "native-unlock-gtk-contact-cancel"
                && bytes
                    .strip_prefix(CANCEL)
                    .is_some_and(|rest| !rest.is_empty() && diagnostic_only_contact_timing(rest)))
    }

    #[test]
    fn diagnostic_contact_refusal_output_is_exact_and_case_scoped() {
        let stepped = "native-unlock-gtk-contact-display-stepped";
        let cancel = "native-unlock-gtk-contact-cancel";
        let lost = b"native-confirmed-renderer\nnative-unlock-core-owner-refused\n";
        let refused =
            b"native-contact-prompting-refused\ncontact-owner timing ms [1079, 60001, 60001, 60001]\n";
        assert!(diagnostic_native_output(stepped, lost));
        assert!(diagnostic_native_output(
            stepped,
            b"native-unlock-core-owner-refused\n"
        ));
        assert!(!diagnostic_native_output(
            cancel,
            b"native-unlock-core-owner-refused\n"
        ));
        assert!(diagnostic_native_output(cancel, refused));
        for case in [
            "native-unlock-gtk-contact",
            "native-unlock-gtk-contact-send",
            "native-unlock-gtk-contact-source",
            "native-unlock-gtk-content-display-stepped",
        ] {
            assert!(!diagnostic_native_output(case, lost));
            assert!(!diagnostic_native_output(case, refused));
        }
        assert!(!diagnostic_native_output(stepped, refused));
        assert!(!diagnostic_native_output(cancel, lost));
        for bad in [
            b"native-confirmed-renderer\n".as_slice(),
            b"native-unlock-core-owner-refused\nnative-confirmed-renderer\n",
            b"native-confirmed-renderer\nnative-unlock-core-owner-refused\nprivate output\n",
            b"native-confirmed-renderer\nnative-unlock-core-owner-refused",
        ] {
            assert!(!diagnostic_native_output(stepped, bad));
        }
        for bad in [
            b"native-contact-prompting-refused\n".as_slice(),
            b"native-contact-prompting-refused\nprivate output\n",
            b"native-contact-committing-refused\ncontact-owner timing ms [0, 1, 2, 3]\n",
            b"native-contact-prompting-refused\nnative-contact-prompting-refused\ncontact-owner timing ms [0, 1, 2, 3]\n",
            b"native-contact-prompting-refused\ncontact-owner timing ms [0, 1, 2, 3]\nprivate output\n",
            b"private output\nnative-contact-prompting-refused\ncontact-owner timing ms [0, 1, 2, 3]\n",
        ] {
            assert!(!diagnostic_native_output(cancel, bad));
        }
    }

    #[test]
    fn diagnostic_display_loss_output_is_exact_and_case_scoped() {
        let case = "native-unlock-gtk-content-display-stepped";
        let fixed = b"native-unlock-core-owner-refused\n";
        assert!(diagnostic_native_output(case, fixed));
        assert!(diagnostic_native_output(case, b""));
        for wrong in [
            "native-unlock",
            "native-unlock-gtk-content",
            "native-unlock-gtk-content-source",
            "native-unlock-gtk-content-display",
        ] {
            assert!(!diagnostic_native_output(wrong, fixed));
        }
        for bad in [
            b"native-unlock-core-owner-refused".as_slice(),
            b"native-unlock-core-owner-refused\nnative-unlock-core-owner-refused\n",
            b"native-unlock-core-owner-refused\nprivate output\n",
            b"private output\nnative-unlock-core-owner-refused\n",
            b"native-unlock-core-owner-refused\r\n",
            b"native-unlock-source-before-refused\n",
            b"native-unlock-core-owner-refused\ncontact-owner timing ms [0, 1, 2, 3]\n",
            b"\xff",
        ] {
            assert!(!diagnostic_native_output(case, bad));
        }
    }

    fn report_diagnostic_send_capacity(diagnostics: &[u8]) {
        match diagnostic_send_capacity_values(diagnostics) {
            DiagnosticCapacityObservation::Valid(values) => eprintln!(
                "native-send-preparation-capacity=[{}, {}, {}, {}, {}, {}, {}, {}]",
                values[0],
                values[1],
                values[2],
                values[3],
                values[4],
                values[5],
                values[6],
                values[7]
            ),
            DiagnosticCapacityObservation::Absent => {
                eprintln!("native-send-preparation-capacity-observation=absent");
            }
            DiagnosticCapacityObservation::Malformed => {
                eprintln!("native-send-preparation-capacity-observation=malformed");
            }
            DiagnosticCapacityObservation::Inconsistent => {
                eprintln!("native-send-preparation-capacity-observation=inconsistent");
            }
        }
    }

    fn wait_native(
        scenario: &str,
        child: &mut OwnedChild,
        mut output: std::process::ChildStdout,
        mut errors: std::process::ChildStderr,
        end: Instant,
    ) {
        let mut captured = Vec::new();
        let mut diagnostics = Vec::new();
        let mut eof = false;
        let mut errors_eof = false;
        loop {
            assert!(
                Instant::now() < end,
                "bounded exact native child retirement"
            );
            let mut bytes = [0; 4096];
            match output.read(&mut bytes) {
                Ok(0) => eof = true,
                Ok(count) => {
                    assert!(captured.len() + diagnostics.len() + count <= OUTPUT_LIMIT);
                    captured.extend_from_slice(&bytes[..count]);
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) => panic!("bounded native capture failed: {:?}", error.kind()),
            }
            match errors.read(&mut bytes) {
                Ok(0) => errors_eof = true,
                Ok(count) => {
                    assert!(captured.len() + diagnostics.len() + count <= OUTPUT_LIMIT);
                    diagnostics.extend_from_slice(&bytes[..count]);
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(error) => panic!(
                    "bounded native diagnostic capture failed: {:?}",
                    error.kind()
                ),
            }
            if eof
                && errors_eof
                && let Some(status) = child.0.try_wait().unwrap()
            {
                let classification = if diagnostics
                    .windows(b"has overflowed its stack".len())
                    .any(|value| value == b"has overflowed its stack")
                {
                    "stack-overflow"
                } else if diagnostics
                    .windows(b"panicked at".len())
                    .any(|value| value == b"panicked at")
                {
                    "panic"
                } else {
                    "unclassified"
                };
                let (source, line) = diagnostic_location(&diagnostics);
                let cause = diagnostic_failure_cause(&diagnostics);
                let fixture_mutex = diagnostic_fixture_mutex_observation(&diagnostics);
                let phase = diagnostic_contact_refusal_phase(&diagnostics)
                    .or_else(|| diagnostic_contact_timeout_phase(&diagnostics))
                    .map_or_else(|| diagnostic_phases(&diagnostics), str::to_owned);
                let prompt_step =
                    diagnostic_contact_prompt_step(&diagnostics).unwrap_or("unavailable");
                report_diagnostic_send_stage_samples(&diagnostics);
                report_diagnostic_send_capacity(&diagnostics);
                let timings = diagnostic_unlock_timings(&diagnostics);
                let contact_timings = diagnostic_contact_timings(&diagnostics);
                let abandonment = diagnostic_abandonment_state(&diagnostics);
                if let Some((state, progress, owner)) = diagnostic_message_observation(&diagnostics)
                {
                    eprintln!("native-message-observation={state},{progress},{owner}");
                }
                assert!(
                    diagnostic_native_output(scenario, &diagnostics) && status.success(),
                    "native diagnostic source {source} line {line} class {classification} cause {cause} phase {phase}; native-contact-prompt-step={prompt_step}; fixture mutex observation {fixture_mutex:?}; unlock timing ms {timings:?}; contact-owner timing ms {contact_timings:?}; abandonment state {abandonment:?}; no acceptance; helper-exit={}",
                    if status.success() {
                        "success"
                    } else if status.code().is_some() {
                        "nonzero"
                    } else {
                        "signal"
                    }
                );
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            accepted_output(&captured),
            "native completion evidence refused"
        );
    }

    #[test]
    #[ignore = "exact synthetic GTK/PAM runner with mapped root counter/nonroot native owner only"]
    #[allow(clippy::too_many_lines)] // Keep the exact artifact/case and charge/cleanup witness together.
    fn native_counter_and_credentials_in_owned_namespace() {
        assert_eq!(std::process::id(), 1, "private PID namespace init only");
        assert_eq!(
            stdfs::read("/synthetic-gtk-authentication-root").unwrap(),
            b"wobbegong-owned-gtk-authentication-v1\n"
        );
        assert!(!std::path::Path::new("/etc/shadow").exists());
        let case = stdfs::read_to_string("/native-case").unwrap();
        #[cfg(all(
            feature = "native-linux-authentication-host-tests",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if matches!(
            case.as_str(),
            "native-unlock-abandonment"
                | "native-unlock-abandonment-cooldown"
                | "native-unlock-gtk-abandonment"
                | "native-unlock-recovered-abandonment"
                | "native-unlock-recovered-abandonment-cooldown"
                | "native-unlock-recovered-abandonment-before-write"
                | "native-unlock-recovered-abandonment-after-write"
                | "native-unlock-gtk-recovered-abandonment-before-write-reopen"
                | "native-unlock-gtk-recovered-abandonment-after-write-reopen"
        ) {
            supervised_abandonment::run(&case);
            println!(
                "owned counter/native credential composition passed; exact children and worker joined"
            );
            return;
        }
        assert!(matches!(
            case.as_str(),
            "native-normal"
                | "native-wrong-password"
                | "native-cancel-ready"
                | "native-lock-after-check"
                | "native-account-after-check"
                | "native-storage-after-check"
                | "native-source-after-check"
                | "native-retained-lock"
                | "native-retained-account"
                | "native-retained-storage"
                | "native-retained-source"
                | "native-retained-cancel"
                | "native-cooldown"
                | "native-expiry"
                | "native-unlock"
                | "native-unlock-lock"
                | "native-unlock-storage"
                | "native-unlock-account"
                | "native-unlock-source"
                | "native-unlock-idle"
                | "native-unlock-cancel"
                | "native-unlock-missing-key"
                | "native-unlock-content"
                | "native-unlock-content-journal"
                | "native-unlock-content-catalogue"
                | "native-unlock-content-lock"
                | "native-unlock-content-source"
                | "native-unlock-content-invitation-offer"
                | "native-unlock-content-invitation-response"
                | "native-unlock-content-invitation-cancel"
                | "native-unlock-content-invitation-source"
                | "native-unlock-gtk-content"
                | "native-unlock-gtk-content-lock"
                | "native-unlock-gtk-content-source"
                | "native-unlock-gtk-content-display"
                | "native-unlock-gtk-content-display-stepped"
                | "native-unlock-gtk-content-catalogue"
                | "native-unlock-gtk-content-messages"
                | "native-unlock-gtk-content-expiry"
                | "native-unlock-gtk-content-manual-lock"
                | "native-unlock-gtk-content-literal"
                | "native-unlock-gtk-content-expiry-paint"
                | "native-unlock-gtk-contact"
                | "native-unlock-gtk-contact-cancel"
                | "native-unlock-gtk-contact-expiry"
                | "native-unlock-gtk-contact-source"
                | "native-unlock-gtk-contact-display-stepped"
                | "native-unlock-gtk-contact-send"
                | "native-unlock-gtk"
                | "native-unlock-gtk-lock"
                | "native-unlock-gtk-display-close"
                | "native-unlock-gtk-reentrant-display"
                | "native-unlock-gtk-display-close-stepped"
                | "native-unlock-gtk-reentrant-display-stepped"
                | "native-unlock-gtk-manual-lock"
                | "native-unlock-gtk-manual-lock-display"
                | "native-unlock-gtk-manual-lock-display-stepped"
                | "native-unlock-gtk-reunlock"
                | "native-unlock-gtk-reunlock-cooldown"
        ));
        let fixture = fixture(); // Rechecks two mapped identities; never host root.
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        if case == "native-cooldown" {
            ledger.debit(fixture.uid, deadline()).unwrap();
        }
        let before = fixture.bytes();
        let repeated = matches!(
            case.as_str(),
            "native-unlock-gtk-reunlock" | "native-unlock-gtk-reunlock-cooldown"
        );
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if repeated {
            retained_service_configuration_checks();
        }
        let end = Instant::now()
            + Duration::from_secs(
                if matches!(
                    case.as_str(),
                    "native-unlock-gtk-contact"
                        | "native-unlock-gtk-contact-cancel"
                        | "native-unlock-gtk-contact-expiry"
                        | "native-unlock-gtk-contact-source"
                        | "native-unlock-gtk-contact-display-stepped"
                        | "native-unlock-gtk-contact-send"
                ) {
                    100 // separately staged native seed, then two contact/GTK workflows
                } else if case == "native-unlock-gtk-reunlock" {
                    60
                } else if matches!(
                    case.as_str(),
                    "native-unlock-content"
                        | "native-unlock-content-journal"
                        | "native-unlock-content-catalogue"
                        | "native-unlock-content-lock"
                        | "native-unlock-content-source"
                        | "native-unlock-content-invitation-offer"
                        | "native-unlock-content-invitation-response"
                        | "native-unlock-content-invitation-cancel"
                        | "native-unlock-content-invitation-source"
                        | "native-unlock-gtk-content"
                        | "native-unlock-gtk-content-lock"
                        | "native-unlock-gtk-content-source"
                        | "native-unlock-gtk-content-display"
                        | "native-unlock-gtk-content-display-stepped"
                        | "native-unlock-gtk-content-catalogue"
                        | "native-unlock-gtk-content-messages"
                        | "native-unlock-gtk-content-expiry"
                        | "native-unlock-gtk-content-manual-lock"
                        | "native-unlock-gtk-content-literal"
                        | "native-unlock-gtk-content-expiry-paint"
                ) {
                    40
                } else {
                    20
                },
            );
        let mut child = OwnedChild(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    NATIVE,
                    "--exact",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env_clear()
                .env("PATH", "/usr/bin")
                .env("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", "1")
                .env("WBG_PEER_SOCKET", fixture.root.join("socket"))
                // Fixed owned-fixture bus; absent in legacy cases, which never
                // open custody. Never forward an ambient bus or user keyring.
                .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custody/bus")
                .uid(fixture.uid)
                .gid(fixture.gid)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let output = child.0.stdout.take().unwrap();
        let errors = child.0.stderr.take().unwrap();
        nonblocking(&output);
        nonblocking(&errors);
        if matches!(
            case.as_str(),
            "native-unlock-gtk-contact"
                | "native-unlock-gtk-contact-cancel"
                | "native-unlock-gtk-contact-expiry"
                | "native-unlock-gtk-contact-source"
                | "native-unlock-gtk-contact-display-stepped"
                | "native-unlock-gtk-contact-send"
        ) {
            // Start the existing short accept clock only after actual native
            // preparation. No account request or source owner exists yet.
            while stdfs::read("/native-peer-step").unwrap() != b"contact-seeded\n" {
                if child.0.try_wait().unwrap().is_some() {
                    wait_native(&case, &mut child, output, errors, end);
                    panic!("contact seed child ended before admission");
                }
                assert!(Instant::now() < end, "bounded native contact seed");
                std::thread::sleep(Duration::from_millis(2));
            }
            stdfs::write("/prompt-release", b"contact-seed-ack\n").unwrap();
        }
        // Native setup precedes the short counter accept phase. Synchronize the
        // fixed content fixture only; keep the original outer and accept clocks.
        if matches!(
            case.as_str(),
            "native-unlock-gtk-content"
                | "native-unlock-gtk-content-lock"
                | "native-unlock-gtk-content-source"
                | "native-unlock-gtk-content-display-stepped"
                | "native-unlock-gtk-content-expiry-paint"
                | "native-unlock-gtk-content-literal"
        ) {
            while stdfs::read("/native-peer-step").unwrap() != b"joined-driver-ready\n" {
                if child.0.try_wait().unwrap().is_some() {
                    wait_native(&case, &mut child, output, errors, end);
                    panic!("joined setup child ended before admission");
                }
                assert!(Instant::now() < end, "bounded joined native setup");
                std::thread::sleep(Duration::from_millis(2));
            }
            stdfs::write("/prompt-release", b"joined-driver-ack\n").unwrap();
        }
        let accepted =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fixture.accept(&mut child)));
        let mut pending = Some(if let Ok(socket) = accepted {
            socket
        } else {
            // The original accept assertion remains a failure. Reuse only
            // the bounded, redacted collector to locate an early child
            // refusal; even a later successful child cannot authorize it.
            wait_native(&case, &mut child, output, errors, end);
            panic!("native child accept failed; no acceptance");
        });
        if case != "native-expiry" {
            let mut channel = ledger
                .begin_encrypted_peer_debit(pending.take().unwrap(), deadline())
                .unwrap();
            assert_eq!(
                drive(&mut channel, &mut ledger),
                if case == "native-cooldown" {
                    Err(REFUSED)
                } else {
                    Ok(true)
                }
            );
        }
        if repeated {
            let first_charge = fixture.bytes();
            assert!(first_charge != before, "first persisted debit required");
            // The unprivileged native fixture drives Lock, then (only in the
            // success case) actually waits 31 seconds while still supervised.
            // Wait for its GUI's NEW request, not a reused counter response.
            loop {
                if stdfs::read("/native-peer-step").unwrap() == b"reunlock-requested\n" {
                    break;
                }
                if child.0.try_wait().unwrap().is_some() {
                    wait_native(&case, &mut child, output, errors, end);
                    panic!("native child ended before fresh debit");
                }
                assert!(Instant::now() < end, "second request fixture bound");
                std::thread::sleep(Duration::from_millis(2));
            }
            let mut next = ledger
                .begin_encrypted_peer_debit(fixture.accept(&mut child), deadline())
                .unwrap();
            assert_eq!(
                drive(&mut next, &mut ledger),
                if case == "native-unlock-gtk-reunlock" {
                    Ok(true)
                } else {
                    Err(REFUSED)
                }
            );
            assert_eq!(
                fixture.bytes() != first_charge,
                case == "native-unlock-gtk-reunlock",
                "fresh debit persists independently; cooldown never refunds or rewrites"
            );
        }
        let charged = !matches!(case.as_str(), "native-cooldown" | "native-expiry");
        let persisted = fixture.bytes();
        assert_eq!(persisted != before, charged, "persisted charge boundary");
        // Check fresh-owner refusal immediately after the final real debit.
        // The complete content transcript has a forty-second fixture bound and
        // may legitimately outlast the unchanged thirty-second cooldown.
        if charged || case == "native-cooldown" {
            drop(ledger);
            assert!(
                fixture.ledger().debit(fixture.uid, deadline()).is_err(),
                "no refund on success, refusal or cancellation"
            );
            assert!(
                fixture.bytes() == persisted,
                "refusal cannot rewrite the charge"
            );
        }
        // Keep the original service process and intentionally held expiry socket
        // alive until the actual native owner has retired, not just a marker.
        wait_native(&case, &mut child, output, errors, end);
        fixture.ledger().check_health(deadline()).unwrap();
        assert!(
            fixture.bytes() == persisted,
            "native cleanup cannot refund the charge"
        );
        drop(pending);
        println!(
            "owned counter/native credential composition passed; exact children and worker joined"
        );
    }
}

#[cfg(all(
    feature = "native-linux-core-unlock-composition-evidence",
    feature = "native-linux-core-credential-composition-tests",
    feature = "native-linux-core-attempt-composition-tests"
))]
fn retained_service_configuration_checks() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let fixture = fixture();
    let service = NativeAuthenticationAttemptServiceV1::from_directory(
        File::open(&fixture.root).unwrap(),
        "socket",
    )
    .unwrap();
    let duplicate = service.try_duplicate().unwrap();
    drop(service);
    assert!(
        duplicate.try_duplicate().is_ok(),
        "independent retained directory lifetime"
    );
    stdfs::rename(fixture.root.join("socket"), fixture.root.join("previous")).unwrap();
    let replacement = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .unwrap();
    net::bind(
        &replacement,
        &SocketAddrUnix::new(fixture.root.join("socket")).unwrap(),
    )
    .unwrap();
    stdfs::set_permissions(fixture.root.join("socket"), Permissions::from_mode(0o666)).unwrap();
    assert!(
        duplicate.try_duplicate().is_err(),
        "replacement must not be repinned"
    );
    let current = NativeAuthenticationAttemptServiceV1::from_directory(
        File::open(&fixture.root).unwrap(),
        "socket",
    )
    .unwrap();
    stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o777)).unwrap();
    assert!(
        current.try_duplicate().is_err(),
        "unsafe retained directory must fail"
    );
}

#[cfg(feature = "native-linux-core-attempt-composition-tests")]
#[test]
#[ignore = "actual isolated counter plus own-build native child/private source"]
fn native_composition_debit_precedes_prompt_and_retains_native_fences() {
    for fault in ["admitted", "prompt-lock", "prompt-account"] {
        composition(fault);
    }
}
#[cfg(feature = "native-linux-core-attempt-composition-tests")]
#[test]
#[ignore = "actual isolated counter plus own-build native child/private source"]
fn native_composition_pending_counter_cannot_block_source_or_outlive_cancelled_borrow() {
    for fault in [
        "pending-borrow",
        "pending-lock",
        "pending-account",
        "pending-storage",
        "pending-source",
        "pending-child",
    ] {
        composition(fault);
    }
}
#[cfg(feature = "native-linux-core-attempt-composition-tests")]
#[test]
#[ignore = "actual isolated counter plus own-build native child/private source"]
fn native_composition_refusal_expiry_and_post_debit_lock_do_not_spawn_or_refund() {
    for fault in ["cooldown", "expiry", "post-debit-lock"] {
        composition(fault);
    }
}
#[cfg(feature = "native-linux-core-attempt-composition-tests")]
#[test]
#[ignore = "actual isolated counter plus own-build native child/private source"]
fn native_desktop_configuration_refuses_before_connection_or_debit() {
    for fault in [
        "different",
        "missing",
        "child-exit",
        "storage",
        "deadline",
        "closed",
        "progressed",
    ] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let helper = "integration_evidence::first_device::native_custody::lifecycle::logind::fixture_tests::attempt_composition_tests::helper_native_attempt_desktop_configuration_refusal";
        let mut child = fixture.child_with_helper(fault, helper);
        let end = Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert!(status.success(), "desktop configuration refusal: {fault}");
                break;
            }
            assert!(Instant::now() < end, "bounded desktop refusal: {fault}");
            std::thread::sleep(Duration::from_millis(2));
        }
        fixture.assert_no_connection();
        assert_eq!(fixture.bytes(), before, "no counter mutation: {fault}");
        drop(ledger);
        // Reopening the actual retained ledger must still admit the first debit.
        fixture.ledger().debit(fixture.uid, deadline()).unwrap();
    }
}

#[cfg(feature = "native-linux-core-attempt-composition-tests")]
fn composition(fault: &str) {
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    if fault == "cooldown" {
        ledger.debit(fixture.uid, deadline()).unwrap();
    }
    let before = fixture.bytes();
    let helper = "integration_evidence::first_device::native_custody::lifecycle::logind::fixture_tests::attempt_composition_tests::helper_native_attempt_composition";
    let mut child = fixture.child_with_helper(fault, helper);
    let mut pending_socket = Some(fixture.accept(&mut child));
    let mut owner = None;
    if fault.starts_with("pending-") || fault == "expiry" {
        stdfs::write(fixture.root.join("phase"), b"owned-test-accepted\n").unwrap();
    } else {
        let mut channel = ledger
            .begin_encrypted_peer_debit(pending_socket.take().unwrap(), deadline())
            .unwrap();
        if fault == "post-debit-lock" {
            let end = deadline();
            while fixture.bytes() == before {
                assert_eq!(channel.poll_debit(&mut ledger), Ok(false));
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(1));
            }
            stdfs::write(fixture.root.join("phase"), b"owned-test-charged\n").unwrap();
            owner = Some(channel);
        } else {
            assert_eq!(
                drive(&mut channel, &mut ledger),
                if fault == "cooldown" {
                    Err(REFUSED)
                } else {
                    Ok(true)
                }
            );
        }
    }
    // Only the held pending socket/channel remains open; completed channels
    // close themselves before the native child may start its prompt.
    let end = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "native composition child: {fault}");
            break;
        }
        assert!(
            Instant::now() < end,
            "bounded native composition retirement: {fault}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Some(mut channel) = owner {
        assert!(channel.poll_debit(&mut ledger).is_err());
    }
    let charged = matches!(
        fault,
        "admitted" | "prompt-lock" | "prompt-account" | "post-debit-lock"
    );
    assert_eq!(
        fixture.bytes() != before,
        charged,
        "charge boundary: {fault}"
    );
    if charged || fault == "cooldown" {
        drop(ledger);
        assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    }
}

fn fixture() -> Fixture {
    let fixture = Fixture::new();
    stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::chown(fixture.root.join("socket"), Some(0), Some(0)).unwrap();
    stdfs::set_permissions(fixture.root.join("socket"), Permissions::from_mode(0o666)).unwrap();
    fixture
}
fn child(fixture: &Fixture, fault: &str) -> OwnedChild {
    fixture.child_with_helper(fault, HELPER)
}
fn drive(
    owner: &mut NativeAuthenticationAttemptChannelV1,
    ledger: &mut NativeAuthenticationAttemptLedgerV1,
) -> Result<bool> {
    let end = deadline();
    loop {
        let result = owner.poll_debit(ledger);
        if result != Ok(false) {
            return result;
        }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_retains_context_account_and_single_consumption() {
    for fault in [
        "good",
        "different-context",
        "consume-context",
        "consume-uid",
        "consume-thread",
        "consume-expired",
    ] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        assert_eq!(drive(&mut owner, &mut ledger), Ok(true), "{fault}");
        assert_ne!(fixture.bytes(), before, "{fault}");
        client.wait();
        let charged = fixture.bytes();
        let mut client = child(&fixture, "cooldown");
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED));
        client.wait();
        assert_eq!(fixture.bytes(), charged);
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_refuses_unsafe_endpoint_root_caller_and_invalid_start() {
    for fault in [
        "root-caller",
        "writable-directory",
        "socket-owner",
        "socket-symlink",
        "socket-regular",
        "zero-context",
        "expired-start",
    ] {
        let fixture = fixture();
        match fault {
            "writable-directory" => {
                stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o777)).unwrap();
            }
            "socket-owner" => std::os::unix::fs::chown(
                fixture.root.join("socket"),
                Some(fixture.uid),
                Some(fixture.gid),
            )
            .unwrap(),
            "socket-symlink" | "socket-regular" => {
                stdfs::rename(
                    fixture.root.join("socket"),
                    fixture.root.join("retained-socket"),
                )
                .unwrap();
                if fault == "socket-symlink" {
                    std::os::unix::fs::symlink("retained-socket", fixture.root.join("socket"))
                        .unwrap();
                } else {
                    File::create(fixture.root.join("socket")).unwrap();
                }
            }
            _ => {}
        }
        if fault == "root-caller" {
            let service = NativeAuthenticationAttemptServiceV1::from_directory(
                File::open(&fixture.root).unwrap(),
                "socket",
            )
            .unwrap();
            assert!(service.begin_debit(SCOPE, deadline()).is_err());
        } else {
            child(&fixture, fault).wait();
        }
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_post_debit_cancel_expiry_and_service_replacement_do_not_refund() {
    for fault in [
        "cancel-after",
        "drop-after",
        "expire-after",
        "replace-service",
        "peer-killed",
    ] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        let end = deadline();
        while fixture.bytes() == before {
            assert_eq!(owner.poll_debit(&mut ledger), Ok(false));
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        let charged = fixture.bytes();
        if fault == "replace-service" {
            stdfs::rename(
                fixture.root.join("socket"),
                fixture.root.join("retained-socket"),
            )
            .unwrap();
            File::create(fixture.root.join("socket")).unwrap();
        }
        // The server keeps its live connection without consuming the echo.
        // The client must cancel/expire/recheck the pinned service itself.
        if fault == "peer-killed" {
            client.kill_reap();
        } else {
            client.wait();
        }
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED));
        assert_eq!(fixture.bytes(), charged);
        drop(ledger);
        assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_checks_every_bootstrap_sender_and_closes_unwanted_rights() {
    for fault in [
        "extra",
        "role",
        "nonce",
        "oversize",
        "plaintext",
        "empty",
        "rights",
        "credentials",
        "close",
    ] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, "bad-server");
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        let mut packet = owner.offer.as_ref().unwrap().bytes.clone();
        match fault {
            "extra" => packet.push(0),
            "role" => packet[DOMAIN.len()] = 2,
            "nonce" => packet[DOMAIN.len() + 1..DOMAIN.len() + 33].fill(0),
            "oversize" => packet.resize(PUBLIC_MAX + 2, 0),
            "plaintext" => packet = application(1, &SCOPE, None).unwrap().to_vec(),
            "empty" => packet.clear(),
            _ => {}
        }
        let started = Instant::now();
        if fault == "close" {
            owner.cancel();
        } else if matches!(fault, "rights" | "credentials") {
            let mut space =
                [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(8))];
            let mut ancillary = SendAncillaryBuffer::new(&mut space);
            let file = File::open("/dev/null").unwrap();
            let fds = [file.as_fd(); 8];
            if fault == "rights" {
                assert!(ancillary.push(SendAncillaryMessage::ScmRights(&fds)));
            } else {
                let mut credential =
                    rustix::net::sockopt::socket_peercred(owner.peer.socket.as_ref().unwrap())
                        .unwrap();
                credential.pid = rustix::process::getpid();
                credential.uid = Uid::from_raw(fixture.uid); // Real kernel-accepted, deliberately wrong sender UID.
                assert!(ancillary.push(SendAncillaryMessage::ScmCredentials(credential)));
            }
            assert_eq!(
                net::sendmsg(
                    owner.peer.socket.as_ref().unwrap(),
                    &[IoSlice::new(&packet)],
                    &mut ancillary,
                    SendFlags::NOSIGNAL | SendFlags::DONTWAIT
                )
                .unwrap(),
                packet.len()
            );
        } else {
            assert!(owner.send(&packet).unwrap());
        }
        client.wait();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "immediate refusal, not the five-second deadline"
        );
        owner.cancel();
        assert_eq!(fixture.bytes(), before, "{fault}");
    }
}

// Read the actual client's request through the real bounded root transport, but
// deliberately replace only the test server's reply. This is not a runtime hook.
fn malicious_reply(
    owner: &mut NativeAuthenticationAttemptChannelV1,
    ledger: &mut NativeAuthenticationAttemptLedgerV1,
    fault: &str,
) {
    let end = deadline();
    loop {
        owner.peer.check(ledger).unwrap();
        assert!(Instant::now() < end);
        if owner.offer.is_some() {
            owner.bootstrap(ledger).unwrap();
        } else {
            owner.receive_tls().unwrap();
            let pair = owner.pair.as_mut().unwrap();
            assert!(pair.take_application(Lane::Data).unwrap().is_none());
            if let Some(request) = pair.take_application(Lane::Control).unwrap() {
                assert_eq!(*request_scope(request.as_bytes()).unwrap(), SCOPE);
                ledger
                    .debit_scoped(owner.peer.expected.uid.as_raw(), &owner.peer.deadline)
                    .unwrap();
                owner.peer.check(ledger).unwrap();
                if fault == "early-close" {
                    owner.cancel();
                    return;
                }
                let mut body = application(2, &SCOPE, Some(&[0x67; 32])).unwrap();
                match fault {
                    "context" => body[APPLICATION.len() + 1] ^= 1,
                    "nonce" => body[APPLICATION.len() + 33..].fill(0),
                    "extra" => body.push(0),
                    "role" => body[APPLICATION.len()] = 3,
                    _ => {}
                }
                let lane = if fault == "data" {
                    Lane::Data
                } else {
                    Lane::Control
                };
                assert_eq!(
                    owner
                        .pair
                        .as_mut()
                        .unwrap()
                        .queue_application(lane, &body)
                        .unwrap(),
                    TlsQueueResultV1::Queued
                );
                owner.flush().unwrap();
                if fault == "duplicate" {
                    assert_eq!(
                        owner
                            .pair
                            .as_mut()
                            .unwrap()
                            .queue_application(lane, &body)
                            .unwrap(),
                        TlsQueueResultV1::Queued
                    );
                    owner.flush().unwrap();
                } else if fault == "empty-after-reply" {
                    assert!(owner.send(&[]).unwrap());
                }
                return;
            }
            owner.flush().unwrap();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_rejects_uncorrelated_extra_and_wrong_lane_encrypted_replies() {
    for fault in [
        "context",
        "nonce",
        "extra",
        "role",
        "data",
        "duplicate",
        "early-close",
        "empty-after-reply",
    ] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, "bad-server");
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        malicious_reply(&mut owner, &mut ledger, fault);
        let charged = fixture.bytes();
        assert_ne!(charged, before);
        let started = Instant::now();
        client.wait();
        assert!(started.elapsed() < Duration::from_secs(2), "{fault}");
        owner.cancel();
        assert_eq!(fixture.bytes(), charged);
        assert!(ledger.debit(fixture.uid, deadline()).is_err());
    }
}

const ACTOR: &str = "integration_evidence::native_authentication_attempts::peer::encrypted::client_tests::helper_service_actor";
#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_pre_debit_expiry_and_owner_thread_change_leave_budget_untouched() {
    for fault in ["expire-after", "change-thread"] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        let mut client = child(&fixture, fault);
        let mut owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        assert_eq!(owner.poll_debit(&mut ledger), Ok(false)); // Offer only; no debit/request consumed.
        client.wait();
        assert_eq!(drive(&mut owner, &mut ledger), Err(REFUSED));
        assert_eq!(fixture.bytes(), before);
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_parallel_connections_have_one_durable_account_winner() {
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let mut clients = Vec::new();
    let mut owners = Vec::new();
    for _ in 0..4 {
        let mut client = child(&fixture, "concurrent");
        let owner = ledger
            .begin_encrypted_peer_debit(fixture.accept(&mut client), deadline())
            .unwrap();
        clients.push(client);
        owners.push(Some(owner));
    }
    let mut results = (0, 0);
    let end = deadline();
    while owners.iter().any(Option::is_some) {
        assert!(Instant::now() < end);
        for slot in &mut owners {
            if let Some(owner) = slot {
                match owner.poll_debit(&mut ledger) {
                    Ok(false) => {}
                    Ok(true) => {
                        results.0 += 1;
                        *slot = None;
                    }
                    Err(_) => {
                        results.1 += 1;
                        *slot = None;
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(results, (1, 3));
    assert_ne!(fixture.bytes(), before);
    for client in &mut clients {
        client.wait();
    }
    assert!(ledger.debit(fixture.uid, deadline()).is_err());
}

fn actor(fixture: &Fixture, mode: &str, input: Option<OwnedFd>) -> OwnedChild {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", ACTOR])
        .env_clear()
        .env("WBG_PEER_SOCKET", fixture.root.join("socket"))
        .env("WBG_SERVER_MODE", mode)
        .stdin(input.map_or_else(Stdio::null, Stdio::from))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if mode == "nonroot" {
        command.uid(fixture.uid).gid(fixture.gid);
    }
    OwnedChild(command.spawn().unwrap())
}
fn wait_for(path: &std::path::Path, child: &mut OwnedChild) {
    let end = deadline();
    while !path.exists() {
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[ignore = "actual isolated two-identity namespace and fresh persistent root required"]
fn native_real_client_requires_root_process_identity_not_just_socket_metadata() {
    for mode in ["nonroot", "root-death", "forward"] {
        let fixture = fixture();
        let mut ledger = fixture.ledger();
        ledger.provision(fixture.uid, deadline()).unwrap();
        let before = fixture.bytes();
        if mode == "forward" {
            let mut client = child(&fixture, "bad-server");
            let socket = fixture.accept(&mut client);
            let duplicate = rustix::io::fcntl_dupfd_cloexec(&socket, 3).unwrap();
            // The listening process remains alive; a distinct real root PID sends.
            actor(&fixture, mode, Some(duplicate)).wait();
            client.wait();
            assert_eq!(fixture.bytes(), before);
            continue;
        }
        drop(ledger);
        stdfs::rename(
            fixture.root.join("socket"),
            fixture.root.join("retained-socket"),
        )
        .unwrap();
        if mode == "nonroot" {
            stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o777)).unwrap();
        }
        let mut service = actor(&fixture, mode, None);
        wait_for(&fixture.root.join("listening"), &mut service);
        std::os::unix::fs::chown(fixture.root.join("socket"), Some(0), Some(0)).unwrap();
        stdfs::set_permissions(fixture.root.join("socket"), Permissions::from_mode(0o666)).unwrap();
        stdfs::set_permissions(&fixture.root, Permissions::from_mode(0o755)).unwrap();
        let mut client = child(
            &fixture,
            if mode == "nonroot" {
                "nonroot-server"
            } else {
                "bad-server"
            },
        );
        if mode == "nonroot" {
            client.wait();
            service.kill_reap();
            assert_eq!(fixture.bytes(), before);
        } else {
            wait_for(&fixture.root.join("charged"), &mut service);
            let charged = fixture.bytes();
            assert_ne!(charged, before);
            assert!(client.0.try_wait().unwrap().is_none());
            service.kill_reap();
            client.wait();
            assert_eq!(fixture.bytes(), charged);
            assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
        }
    }
}

#[test]
#[ignore = "exact isolated synthetic root/nonroot service process only"]
fn helper_service_actor() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
    let rows: Vec<[u32; 3]> = stdfs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .lines()
        .map(|line| super::super::numbers(line).unwrap())
        .collect();
    assert!((2..=3).contains(&rows.len()) && rows.iter().all(|row| row[1] != 0));
    let mode = std::env::var("WBG_SERVER_MODE").unwrap();
    if mode == "forward" {
        let socket = rustix::io::fcntl_dupfd_cloexec(std::io::stdin(), 3).unwrap();
        let identity = LocalTlsIdentityV1::authentication_broker().unwrap();
        let bytes = public_packet(1, &[0x23; 32], identity.public_identity()).unwrap();
        assert_eq!(
            net::send(&socket, &bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL).unwrap(),
            bytes.len()
        );
        return;
    }
    let path = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    let root = path.parent().unwrap();
    let listener = net::socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    net::bind(&listener, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    net::listen(&listener, 2).unwrap();
    File::create(root.join("listening")).unwrap(); // Public fixture witness, never runtime admission.
    let end = deadline();
    let socket = loop {
        assert!(Instant::now() < end);
        match net::accept_with(&listener, SocketFlags::NONBLOCK | SocketFlags::CLOEXEC) {
            Ok(fd) => break fd,
            Err(Errno::AGAIN | Errno::INTR) => std::thread::sleep(Duration::from_millis(1)),
            Err(error) => panic!("synthetic accept refused: {error}"),
        }
    };
    if mode == "nonroot" {
        while Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("owned nonroot actor must be stopped and reaped");
    }
    let mut ledger =
        NativeAuthenticationAttemptLedgerV1::open(File::open(root.join("ledger")).unwrap())
            .unwrap();
    let mut owner = ledger.begin_encrypted_peer_debit(socket, end).unwrap();
    let record = root
        .join("ledger")
        .join(format!("account-{}.v1", owner.peer.expected.uid.as_raw()));
    let before = stdfs::read(&record).unwrap();
    while stdfs::read(&record).unwrap() == before {
        assert_eq!(owner.poll_debit(&mut ledger), Ok(false));
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(1));
    }
    File::create(root.join("charged")).unwrap();
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!("owned root actor must be stopped and reaped");
}

fn expect_spent(client: &mut NativeAuthenticationAttemptClientV1) {
    assert!(client.poll_debit().is_err());
    assert!(client.poll_debit().is_err());
}
fn consume_fixture(
    debit: crate::integration_evidence::NativeAuthenticationAttemptDebitV1,
    fault: &str,
    scope: [u8; 32],
    end: Instant,
) {
    let uid = nix::unistd::getuid().as_raw();
    match fault {
        "consume-context" => assert!(debit.consume_matching(&[1; 32], uid).is_err()),
        "consume-uid" => assert!(debit.consume_matching(&scope, uid + 1).is_err()),
        "consume-thread" => assert!(
            std::thread::spawn(move || debit.consume_matching(&scope, uid))
                .join()
                .unwrap()
                .is_err()
        ),
        "consume-expired" => {
            std::thread::sleep(
                end.saturating_duration_since(Instant::now()) + Duration::from_millis(5),
            );
            assert!(debit.consume_matching(&scope, uid).is_err());
        }
        _ => debit.consume_matching(&scope, uid).unwrap(),
    }
}

fn client_service(
    path: &std::path::Path,
    fault: &str,
) -> Option<NativeAuthenticationAttemptServiceV1> {
    let service = NativeAuthenticationAttemptServiceV1::from_directory(
        File::open(path.parent().unwrap()).unwrap(),
        "socket",
    );
    if matches!(
        fault,
        "writable-directory" | "socket-owner" | "socket-symlink" | "socket-regular"
    ) {
        assert!(service.is_err());
        return None;
    }
    let service = service.unwrap();
    assert_eq!(
        format!("{service:?}"),
        "NativeAuthenticationAttemptServiceV1([REDACTED])"
    );
    Some(service)
}

#[test]
#[ignore = "exact owned subprocess running the real unprivileged client, not a login"]
fn helper_actual_client() {
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    let path = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    let fds_before = stdfs::read_dir("/proc/self/fd").unwrap().count();
    let Some(service) = client_service(&path, &fault) else {
        return;
    };
    let start = Instant::now();
    let end = if fault == "expired-start" {
        start
    } else if matches!(fault.as_str(), "consume-expired" | "expire-after") {
        start + Duration::from_millis(600)
    } else {
        start + Duration::from_secs(5)
    };
    let scope = if fault == "zero-context" {
        [0; 32]
    } else if fault == "different-context" {
        [0x7f; 32]
    } else {
        SCOPE
    };
    let client = service.begin_debit(scope, end);
    if matches!(
        fault.as_str(),
        "zero-context" | "expired-start" | "nonroot-server"
    ) {
        assert!(client.is_err());
        return;
    }
    let mut client = client.unwrap();
    assert_eq!(
        format!("{client:?}"),
        "NativeAuthenticationAttemptClientV1([REDACTED])"
    );
    loop {
        if fault == "cancel-after" && start.elapsed() >= Duration::from_millis(300) {
            client.cancel();
            expect_spent(&mut client);
            return;
        }
        if fault == "drop-after" && start.elapsed() >= Duration::from_millis(300) {
            drop(client);
            return;
        }
        if fault == "change-thread" && start.elapsed() >= Duration::from_millis(150) {
            std::thread::spawn(move || expect_spent(&mut client))
                .join()
                .unwrap();
            return;
        }
        match client.poll_debit() {
            Ok(None) => {}
            Ok(Some(debit)) => {
                assert!(!matches!(
                    fault.as_str(),
                    "cooldown"
                        | "cancel-after"
                        | "drop-after"
                        | "peer-killed"
                        | "expire-after"
                        | "replace-service"
                        | "bad-server"
                ));
                assert_eq!(
                    format!("{debit:?}"),
                    "NativeAuthenticationAttemptDebitV1([REDACTED])"
                );
                expect_spent(&mut client);
                consume_fixture(debit, &fault, scope, end);
                return;
            }
            Err(_) => {
                assert!(
                    matches!(
                        fault.as_str(),
                        "cooldown"
                            | "expire-after"
                            | "replace-service"
                            | "bad-server"
                            | "concurrent"
                    ),
                    "unexpected client refusal"
                );
                expect_spent(&mut client);
                assert_eq!(
                    stdfs::read_dir("/proc/self/fd").unwrap().count(),
                    fds_before
                );
                return;
            }
        }
        assert!(start.elapsed() < Duration::from_secs(6));
        std::thread::sleep(Duration::from_millis(1));
    }
}
