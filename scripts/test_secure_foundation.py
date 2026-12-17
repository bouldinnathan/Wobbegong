from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.validate_secure_foundation import EXPECTED_MEMBERS, validate

CHANNEL_SOURCE = '''pub const SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED: bool = false;
pub const SECURE_CLIENT_ISSUER_RUNTIME_ENABLED: bool = false;
#[cfg(feature = "tls-display-pair-v2-evidence")]
pub use tls::DisplayTlsPairV2;
#[cfg(all(target_os = "linux", feature = "linux-display-pipe-owner-v2-evidence"))]
pub use linux_owner::LinuxDisplayPipeOwnerV2;
#[cfg(feature = "tls-authentication-pair-v1-evidence")]
pub use tls::AuthenticationTlsPairV1;
#[cfg(all(
    target_os = "linux",
    feature = "linux-authentication-pipe-owner-v1-evidence"
))]
pub use linux_owner::LinuxAuthenticationPipeOwnerV1;
#[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
pub use tls::ContactConfirmationTlsPairV1;
#[cfg(all(
    target_os = "linux",
    feature = "linux-contact-confirmation-pipe-owner-v1-evidence"
))]
pub use linux_owner::LinuxContactConfirmationPipeOwnerV1;
#[cfg(feature = "tls-material-issuer-evidence")]
mod issuer;
#[cfg(feature = "tls-material-issuer-evidence")]
pub use issuer::{IssuedTlsMaterialV1, LocalTlsIdentityV1, TlsIssuerErrorV1, TlsPublicIdentityV1};
'''

SESSION_SOURCE = '''pub const SECURE_CLIENT_SESSION_RUNTIME_ENABLED: bool = false;
pub const SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED: bool = false;
pub const SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED: bool = false;
pub const SECURE_CLIENT_CHILD_RUNTIME_ENABLED: bool = false;
#[cfg(all(target_os = "linux", any(feature = "linux-protocol-owner-evidence", feature = "linux-client-artifact-evidence")))]
extern crate std;
#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
mod clock;
#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
mod linux;
#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]
pub use linux::{IncomingProtocolV1, LinuxProtocolOwnerV1, ProtocolErrorV1, ProtocolQueueResultV1};
#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]
mod retained;
#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]
pub use retained::{
    AttachmentStorageV1, BufferClassV1, RetainedBytesV1, StorageErrorV1, StoragePoolV1,
};
#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]
mod request_client;
#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]
pub use request_client::{
    LinuxRequestClientV1, PeerRequestEventV1, RequestClientCountsV1, RequestClientErrorV1,
    TerminalRetirementV1,
};
#[cfg(all(target_os = "linux", feature = "linux-client-view-evidence"))]
pub use request_client::views::{PeerViewEventV1, ViewControlResultV1};
#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]
mod core_session;
#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]
pub use core_session::{CoreClosureNoticeV1, CoreSessionErrorV1, LinuxCoreSessionV1};
#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::CoreUnlockIntentV1;
#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]
pub use core_session::CoreCompletedUnlockV1;
#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]
mod artifact;
#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]
pub use artifact::{
    ClientArtifactErrorV1, LinuxClientExecutableV1, MAX_CLIENT_EXECUTABLE_BYTES_V1,
};
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
mod child;
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
pub use child::{ClientChildErrorV1, ClientChildStopV1, LinuxClientChildV1};
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
mod trusted_desktop;
#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]
pub use trusted_desktop::{TrustedDesktopErrorV1, TrustedDesktopWaylandV1};
#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]
mod attachment;
#[cfg(all(
    target_os = "linux",
    feature = "linux-client-attachment-evidence",
    feature = "linux-core-profile-evidence"
))]
pub use attachment::ClientProfileExitV1;
#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]
pub use attachment::{
    ClientAttachmentErrorV1, ClientAttachmentProgressV1, LinuxClientAttachmentV1,
};
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
mod gui_peer;
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
pub use gui_peer::GuiContentBackingV1;
#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]
pub use gui_peer::{
    GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, GuiPeerSourceBindingV1, LinuxGuiPeerV1,
};
#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]
mod display_transcript;
#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]
pub use display_transcript::{
    DisplayTranscriptErrorV2, hash_display_offer_v2, hash_display_transcript_v2,
    verify_display_ready_bytes_v2,
};
#[cfg(all(target_os = "linux", feature = "linux-display-exchange-v2-evidence"))]
pub use display_transcript::exchange::{
    DisplayExchangeErrorV2, DisplayExchangeProgressV2, LinuxDisplayExchangeV2,
};
'''

NATIVE_REPOSITORY_SOURCE = '''pub const PROFILE_REGISTRY_RUNTIME_ENABLED: bool = false;
#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]
mod profiles;
#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]
pub use profiles::{
    NativeProfileAttachmentObservationV1, NativeProfileAttachmentV1,
    NativeProfileAttachmentWatchV1, NativeProfileRegistryV1, ProfileRegistryErrorV1,
    ProfileSelectionV1, ProfileSlotIntentV1, ProfileSlotV1,
};
'''

NATIVE_PROFILE_CLEANUP_SOURCES = {
    "crates/secure-endpoint/src/integration_evidence/native_logind/client.rs":
        '#[cfg(feature = "native-linux-core-profile-attachment-evidence")]\n'
        "pub use enabled::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};\n",
    "crates/secure-endpoint/src/integration_evidence/native_logind.rs":
        '#[cfg(feature = "native-linux-core-profile-attachment-evidence")]\n'
        "pub use client::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};\n",
    "crates/secure-endpoint/src/integration_evidence/native_lifecycle.rs":
        '#[cfg(feature = "native-linux-core-profile-attachment-evidence")]\n'
        "pub use logind::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};\n",
}

GTK_CONTROL_SOURCE = '''pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod diagnostics;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod surface;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
pub use surface::{GtkControlErrorV1, GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod trusted_desktop;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
pub use trusted_desktop::open_trusted_desktop_wayland_v1;
#[cfg(all(target_os = "linux", feature = "linux-gtk-authentication-prompt-evidence"))]
mod authentication_prompt;
#[cfg(all(target_os = "linux", feature = "linux-gtk-authentication-prompt-evidence"))]
pub use authentication_prompt::GtkAuthenticationPromptV1;
#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]
mod contact_prompt;
#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]
pub use contact_prompt::GtkContactComparisonPromptV1;
'''

ENDPOINT_MANIFEST = '''[package]
name = "wobbegong-secure-endpoint"
publish = false

[features]
default = []
native-linux-pam-policy-evidence = ["integration-evidence", "dep:rustix"]
native-linux-pam-transaction-evidence = ["native-linux-pam-policy-evidence", "dep:pam-client2", "dep:nix"]
native-linux-authentication-attempt-evidence = ["integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event"]
native-linux-authentication-attempt-channel-evidence = ["native-linux-authentication-attempt-evidence", "dep:wobbegong-secure-client-channel", "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence", "wobbegong-secure-client-channel/tls-material-issuer-evidence"]
native-linux-authentication-attempt-client-evidence = ["integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event", "dep:wobbegong-secure-client-channel", "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence", "wobbegong-secure-client-channel/tls-material-issuer-evidence"]
native-linux-authentication-attempt-service-evidence = ["native-linux-authentication-attempt-channel-evidence", "nix/signal", "rustix/thread"]
native-linux-contact-prompt-evidence = ["integration-evidence", "dep:rustix", "dep:nix", "dep:wobbegong-secure-client-session", "dep:wobbegong-secure-client-channel", "wobbegong-secure-client-channel/linux-contact-confirmation-pipe-owner-v1-evidence", "wobbegong-secure-client-channel/tls-material-issuer-evidence", "rustix/net", "rustix/pipe", "rustix/stdio", "rustix/event", "rustix/time"]
native-linux-contact-prompt-tests = ["native-linux-contact-prompt-evidence"]
native-linux-contact-ceremony-prompt-evidence = ["native-linux-core-unlock-composition-evidence", "native-linux-contact-prompt-evidence"]
native-linux-authentication-prompt-evidence = ["native-linux-authentication-worker-evidence"]
native-linux-authentication-host-evidence = ["native-linux-authentication-prompt-evidence"]
native-linux-authentication-host-tests = ["native-linux-authentication-host-evidence"]
native-linux-profile-creation-ceremony-evidence = ["native-linux-profile-initialization-evidence", "native-linux-client-launcher-evidence", "native-linux-authentication-host-evidence", "native-linux-core-unlock-context-evidence", "native-linux-authentication-attempt-client-evidence"]
native-linux-authentication-worker-evidence = [
    "native-linux-pam-transaction-evidence", "dep:wobbegong-secure-client-session",
    "wobbegong-secure-client-session/linux-client-exec-evidence", "dep:wobbegong-secure-client-channel",
    "wobbegong-secure-client-channel/linux-authentication-pipe-owner-v1-evidence",
    "wobbegong-secure-client-channel/tls-material-issuer-evidence",
    "rustix/net", "rustix/pipe", "rustix/stdio", "rustix/event", "rustix/time",
]
native-linux-client-session-evidence = ["native-linux-integration-evidence", "dep:wobbegong-secure-client-session", "dep:wobbegong-secure-client-contract", "wobbegong-secure-client-contract/response-contract-evidence", "dep:rustix", "rustix/event"]
native-linux-client-session-tests = ["native-linux-client-session-evidence"]
native-linux-profile-initialization-evidence = ["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-initialization-evidence"]
native-linux-selected-unlock-evidence = ["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-open-evidence"]
native-device-recovery-review = ["device-recovery-review", "native-linux-selected-unlock-evidence"]
native-linux-core-profile-evidence = ["native-linux-profile-lifecycle-evidence", "dep:wobbegong-secure-client-session", "wobbegong-secure-client-session/linux-core-profile-evidence"]
native-linux-core-profile-attachment-evidence = ["native-linux-core-profile-evidence", "native-linux-client-attachment-evidence"]
native-linux-core-unlock-context-evidence = ["native-linux-core-profile-attachment-evidence", "wobbegong-secure-client-session/linux-core-unlock-intent-evidence"]
native-linux-core-unlock-context-tests = ["native-linux-core-unlock-context-evidence", "native-linux-core-profile-attachment-tests"]
native-linux-core-credential-composition-tests = ["native-linux-core-unlock-context-tests", "native-linux-authentication-prompt-evidence"]
native-linux-core-attempt-composition-evidence = ["native-linux-core-unlock-context-evidence", "native-linux-authentication-prompt-evidence", "native-linux-authentication-attempt-client-evidence"]
native-linux-core-attempt-composition-tests = ["native-linux-core-attempt-composition-evidence", "native-linux-core-unlock-context-tests", "native-linux-authentication-attempt-channel-evidence"]
native-linux-core-unlock-composition-evidence = ["native-linux-core-attempt-composition-evidence", "native-linux-selected-unlock-evidence", "native-linux-renderer-startup-evidence"]
native-linux-core-profile-attachment-tests = ["native-linux-core-profile-attachment-evidence", "native-linux-client-attachment-tests", "wobbegong-secure-client-session/linux-gui-peer-evidence", "dep:wobbegong-secure-client-contract"]
native-linux-gtk-profile-tests = ["native-linux-core-profile-attachment-tests"]
native-linux-gtk-client-tests = ["native-linux-core-profile-attachment-tests", "native-linux-renderer-startup-evidence"]
native-linux-client-launcher-evidence = ["native-linux-core-profile-attachment-evidence", "native-linux-renderer-startup-evidence", "tokio/signal"]
native-linux-client-attachment-evidence = ["native-linux-client-session-evidence", "wobbegong-secure-client-session/linux-client-attachment-evidence"]
native-linux-client-attachment-tests = ["native-linux-client-attachment-evidence", "native-linux-client-session-tests"]
native-linux-renderer-startup-evidence = ["native-linux-client-attachment-evidence", "wobbegong-secure-client-session/linux-renderer-startup-evidence"]

[[bin]]
name = "wobbegong-native-attempt-service"
path = "src/bin/native-attempt-service.rs"
required-features = ["native-linux-authentication-attempt-service-evidence"]
test = true
bench = false

[[bin]]
name = "wobbegong-native-authentication-worker"
path = "src/bin/native-authentication-worker.rs"
required-features = ["native-linux-authentication-worker-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-authentication-ceremony-host"
path = "src/bin/authentication-ceremony-host.rs"
required-features = ["native-linux-authentication-host-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-authentication-prompt-peer-fixture"
path = "src/bin/authentication-prompt-peer-fixture.rs"
required-features = ["native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-authentication-abandonment-peer-fixture"
path = "src/bin/authentication-abandonment-peer-fixture.rs"
required-features = ["native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-native-profile-launcher"
path = "src/bin/native-profile-launcher.rs"
required-features = ["native-linux-client-launcher-evidence"]
test = true
bench = false

[[bin]]
name = "wobbegong-client-observation-peer-fixture"
path = "src/bin/client-observation-peer-fixture.rs"
required-features = ["native-linux-core-profile-attachment-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-profile-peer-fixture"
path = "src/bin/client-profile-peer-fixture.rs"
required-features = ["native-linux-core-profile-attachment-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-unlock-context-peer-fixture"
path = "src/bin/client-unlock-context-peer-fixture.rs"
required-features = ["native-linux-core-unlock-context-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-authentication-held-prompt-fixture"
path = "src/bin/authentication-held-prompt-fixture.rs"
required-features = ["native-linux-core-unlock-context-tests", "native-linux-authentication-prompt-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-abandonment-peer-fixture"
path = "src/bin/client-abandonment-peer-fixture.rs"
required-features = ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-abandonment-outcome-peer-fixture"
path = "src/bin/client-abandonment-outcome-peer-fixture.rs"
required-features = ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-abandonment-repeat-peer-fixture"
path = "src/bin/client-abandonment-repeat-peer-fixture.rs"
required-features = ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-supervised-abandonment-peer-fixture"
path = "src/bin/client-supervised-abandonment-peer-fixture.rs"
required-features = ["native-linux-core-credential-composition-tests", "native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-session-peer-fixture"
path = "src/bin/client-session-peer-fixture.rs"
required-features = ["native-linux-client-session-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-contact-prompt-peer-fixture"
path = "src/bin/contact-prompt-peer-fixture.rs"
required-features = ["native-linux-contact-prompt-tests"]
test = false
bench = false

[target.'cfg(target_os = "linux")'.dependencies]
pam-client2 = { version = "=0.5.5", default-features = false, optional = true }
wobbegong-secure-client-channel = { path = "../secure-client-channel", default-features = false, optional = true }
nix = { version = "=0.29.0", default-features = false, features = ["user"], optional = true }
wobbegong-secure-client-session = { path = "../secure-client-session", default-features = false, features = ["linux-child-owner-evidence"], optional = true }
wobbegong-secure-client-contract = { path = "../secure-client-contract", default-features = false, optional = true }
tokio = { version = "=1.54.1", default-features = false, features = ["macros", "rt", "sync", "time", "signal"], optional = true }

[target.'cfg(target_os = "linux")'.dev-dependencies]
wobbegong-secure-client-contract = { path = "../secure-client-contract", default-features = false, features = ["response-contract-evidence"] }

[[test]]
name = "native_parent_profile_fixture"
path = "tests/native_parent_profile_fixture.rs"
required-features = ["native-linux-profile-initialization-evidence", "native-linux-client-launcher-evidence"]
harness = false

[[test]]
name = "native_authentication_process"
path = "tests/native_authentication_process.rs"
required-features = ["native-linux-authentication-worker-evidence"]
harness = false

[[test]]
name = "native_pam_process"
path = "tests/native_pam_process.rs"
required-features = ["native-linux-pam-transaction-evidence"]
harness = false

[[test]]
name = "native_debian_pam_process"
path = "tests/native_debian_pam_process.rs"
required-features = ["native-linux-pam-transaction-evidence"]
harness = false
'''

NATIVE_REPOSITORY_MANIFEST = '''[package]
name = "wobbegong-secure-repository-linux"
publish = false

[features]
default = []
profile-registry-evidence = []
profile-creation-evidence = ["profile-registry-evidence"]
profile-initialization-evidence = ["profile-creation-evidence"]
profile-open-evidence = ["profile-registry-evidence"]

[dependencies]
getrandom = { version = "=0.4.3", default-features = false, features = [] }
wobbegong-secure-repository = { path = "../secure-repository" }

[target.'cfg(target_os = "linux")'.dependencies]
hmac = { version = "=0.12.1", default-features = false, features = [] }
nix = { version = "=0.29.0", default-features = false, features = ["fs", "user"] }
oo7 = { path = "../../third_party/oo7-0.5.0", version = "=0.5.0", default-features = false, features = ["native_crypto", "tokio"] }
rusqlite = { version = "=0.42.0", default-features = false, features = ["bundled-sqlcipher-vendored-openssl", "limits"] }
rustix = { version = "=1.1.6", default-features = false, features = ["fs", "process", "event"] }
sha2 = { version = "=0.10.9", default-features = false, features = [] }
zeroize = { version = "=1.9.0", default-features = false, features = [] }
zbus = { version = "=6.2.1", default-features = false, features = ["tokio", "proxy", "service", "object-manager", "tracing"] }

[target.'cfg(target_os = "linux")'.dev-dependencies]
tokio = { version = "=1.54.1", default-features = false, features = ["macros", "rt", "time"] }
'''


class SecureFoundationValidationTests(unittest.TestCase):
    def test_closure_and_recovery_gtk_features_remain_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        declarations = (
            'linux-gtk-closure-notice-client = ["linux-gtk-profile-evidence"]',
            'linux-gtk-recovery-ceremony = ["linux-gtk-control-evidence", "session/linux-core-unlock-intent-evidence"]',
        )
        self.assertEqual(validate(self.root), [])
        for declaration in declarations:
            feature = declaration.split(" = ")[0]
            mutations = (
                original.replace(declaration, feature + " = []"),
                original.replace(declaration, declaration[:-1] + ', "dep:endpoint"]'),
                original.replace(declaration, ""),
                original.replace("default = []", f'default = ["{feature}"]'),
                original.replace('linux-gtk-control-evidence = ["dep:gtk", "dep:session", "dep:contract"]',
                                 f'linux-gtk-control-evidence = ["dep:gtk", "dep:session", "dep:contract", "{feature}"]'),
            )
            for index, mutated in enumerate(mutations):
                with self.subTest(feature=feature, mutation=index):
                    self.assertNotEqual(mutated, original)
                    self._write(path, mutated)
                    errors = validate(self.root)
                    self.assertTrue(any("exact empty-default Linux GTK control" in e for e in errors), errors)
                    self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_closure_and_refusal_binaries_require_exact_paths_and_feature_gates(self) -> None:
        cases = (
            ("secure-client-session", "wobbegong-closure-notice-peer-fixture", "tests/support/closure-notice-peer.rs", "linux-process-tests"),
            ("secure-client-session", "wobbegong-closure-notice-desktop-peer-fixture", "tests/support/closure-notice-desktop-peer.rs", "linux-process-tests"),
            ("secure-client-gtk-control", "wobbegong-closure-notice", "src/bin/closure-notice.rs", "linux-gtk-closure-notice-client"),
            ("secure-client-gtk-control", "wobbegong-gtk-refusal-peer-fixture", "tests/support/gtk-refusal-peer.rs", "linux-gtk-renderer-startup-evidence"),
            ("secure-client-gtk-control", "wobbegong-gtk-unsupported-peer-fixture", "tests/support/gtk-unsupported-peer.rs", "linux-gtk-renderer-startup-evidence"),
        )
        self.assertEqual(validate(self.root), [])
        for crate, name, source, feature in cases:
            path = f"crates/{crate}/Cargo.toml"
            original = (self.root / path).read_text()
            block = f'[[bin]]\nname = "{name}"\npath = "{source}"\nrequired-features = ["{feature}"]\ntest = false\nbench = false'
            self.assertIn(block, original)
            replacements = (
                "", block + "\n\n" + block,
                block.replace(f'path = "{source}"', 'path = "src/bin/unreviewed.rs"'),
                block.replace(f'required-features = ["{feature}"]', 'required-features = []'),
                block.replace(f'required-features = ["{feature}"]', 'required-features = ["default"]'),
                block.replace("test = false", "test = true"),
                block.replace("bench = false", "bench = true"),
            )
            for index, replacement in enumerate(replacements):
                with self.subTest(binary=name, mutation=index):
                    self._write(path, original.replace(block, replacement))
                    errors = validate(self.root)
                    self.assertTrue(any(crate in e and "fixture bin shape" in e for e in errors), errors)
                    self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_native_recovery_review_composition_is_exact_and_cannot_be_inherited(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "native-device-recovery-review"
        declaration = f'{feature} = ["device-recovery-review", "native-linux-selected-unlock-evidence"]'
        self.assertIn(declaration, original)
        self.assertEqual(validate(self.root), [])
        for members in ('[]', '["device-recovery-review"]',
                        '["native-linux-selected-unlock-evidence"]',
                        '["device-recovery-review", "wobbegong-secure-repository-linux/profile-open-evidence"]',
                        '["device-recovery-review", "native-linux-selected-unlock-evidence", "native-linux-profile-initialization-evidence"]'):
            with self.subTest(members=members):
                self._write(path, original.replace(declaration, f"{feature} = {members}"))
                errors = validate(self.root)
                self.assertTrue(any(feature + " feature must remain exact" in e for e in errors), errors)
                self._write(path, original)
        for edge in (f'default = ["{feature}"]', f'default = []\nunreviewed-recovery = ["{feature}"]'):
            with self.subTest(edge=edge):
                self._write(path, original.replace("default = []", edge))
                errors = validate(self.root)
                self.assertTrue(any("native recovery review must remain separately opt-in" in e for e in errors), errors)
                self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        members = ",\n".join(f'    "{member}"' for member in sorted(EXPECTED_MEMBERS))
        self._write(
            "Cargo.toml",
            f'[workspace]\nmembers = [\n{members}\n]\n[workspace.package]\nrust-version = "1.91"\n',
        )
        self._write("rust-toolchain.toml", '[toolchain]\nchannel = "1.91.0"\n')
        for member in EXPECTED_MEMBERS:
            crate_name = member.removeprefix("crates/")
            self._write(
                f"{member}/Cargo.toml",
                f'[package]\nname = "wobbegong-{crate_name}"\npublish = false\n',
            )
        gates = "\n".join(
            f"pub const {gate}: bool = false;"
            for gate in (
                "ENDPOINT_ENCRYPTION_AVAILABLE",
                "PATH_ENCRYPTION_AVAILABLE",
                "ENCRYPTED_LOCAL_STATE_AVAILABLE",
                "PRODUCTION_REMOTE_SEND_ENABLED",
            )
        )
        self._write("crates/messaging-core/src/lib.rs", gates)
        self._write("crates/secure-repository-linux/Cargo.toml", NATIVE_REPOSITORY_MANIFEST)
        self._write("crates/secure-repository-linux/src/lib.rs", NATIVE_REPOSITORY_SOURCE)
        for path, source in NATIVE_PROFILE_CLEANUP_SOURCES.items():
            self._write(path, source)
        self._write("crates/secure-endpoint/Cargo.toml", ENDPOINT_MANIFEST)
        self._write(
            "crates/secure-client-gtk-control/Cargo.toml",
            '''[package]
name = "wobbegong-secure-client-gtk-control"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish = false
autobins = false
build = false
description = "Nondefault GTK4 encrypted diagnostic control candidate"
readme = "README.md"

[features]
default = []
linux-gtk-control-evidence = ["dep:gtk", "dep:session", "dep:contract"]
linux-gtk-window-tests = ["linux-gtk-control-evidence", "session/linux-client-attachment-evidence", "dep:sha2", "dep:rustix"]
linux-gtk-profile-evidence = ["linux-gtk-control-evidence", "dep:zeroize", "dep:rustix", "rustix/fs"]
linux-gtk-profile-window-tests = ["linux-gtk-profile-evidence", "linux-gtk-window-tests"]
linux-gtk-renderer-startup-evidence = ["linux-gtk-profile-evidence", "session/linux-renderer-startup-evidence"]
linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence"]
linux-gtk-closure-notice-client = ["linux-gtk-profile-evidence"]
linux-gtk-recovery-ceremony = ["linux-gtk-control-evidence", "session/linux-core-unlock-intent-evidence"]
linux-gtk-authentication-prompt-evidence = ["linux-gtk-control-evidence", "dep:endpoint", "dep:zeroize", "endpoint/native-linux-authentication-worker-evidence"]
linux-gtk-contact-prompt-client = ["linux-gtk-control-evidence", "dep:endpoint", "dep:zeroize", "endpoint/native-linux-contact-prompt-evidence"]
linux-gtk-contact-prompt-tests = ["linux-gtk-contact-prompt-client"]
linux-gtk-authentication-prompt-tests = ["linux-gtk-authentication-prompt-evidence", "dep:sha2"]
linux-gtk-authentication-prompt-client = ["linux-gtk-authentication-prompt-evidence", "endpoint/native-linux-authentication-prompt-evidence"]
linux-gtk-authentication-entry-tests = ["linux-gtk-authentication-prompt-tests", "linux-gtk-authentication-prompt-client", "dep:rustix"]
linux-gtk-abandonment-entry-tests = ["linux-gtk-authentication-entry-tests", "endpoint/native-linux-authentication-host-tests"]
linux-gtk-creation-prompt-client = ["linux-gtk-authentication-prompt-client", "endpoint/native-linux-profile-creation-ceremony-evidence"]

[[bin]]
name = "wobbegong-gtk-window-peer-fixture"
path = "tests/support/gtk-window.rs"
required-features = ["linux-gtk-window-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-gtk-profile-peer-fixture"
path = "tests/support/gtk-profile-window.rs"
required-features = ["linux-gtk-profile-window-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-encrypted-profile-client"
path = "src/bin/encrypted-profile-client.rs"
required-features = ["linux-gtk-profile-client"]
test = false
bench = false

[[bin]]
name = "wobbegong-closure-notice"
path = "src/bin/closure-notice.rs"
required-features = ["linux-gtk-closure-notice-client"]
test = false
bench = false

[[bin]]
name = "wobbegong-gtk-refusal-peer-fixture"
path = "tests/support/gtk-refusal-peer.rs"
required-features = ["linux-gtk-renderer-startup-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-gtk-unsupported-peer-fixture"
path = "tests/support/gtk-unsupported-peer.rs"
required-features = ["linux-gtk-renderer-startup-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-authentication-prompt"
path = "src/bin/authentication-prompt.rs"
required-features = ["linux-gtk-authentication-prompt-client"]
test = false
bench = false

[[bin]]
name = "wobbegong-gtk-authentication-prompt-fixture"
path = "tests/support/gtk-authentication-prompt.rs"
required-features = ["linux-gtk-authentication-prompt-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-contact-comparison-prompt"
path = "src/bin/contact-comparison-prompt.rs"
required-features = ["linux-gtk-contact-prompt-client"]
test = false
bench = false

[[bin]]
name = "wobbegong-gtk-contact-comparison-fixture"
path = "tests/support/gtk-contact-comparison.rs"
required-features = ["linux-gtk-contact-prompt-tests"]
test = false
bench = false

[target.'cfg(target_os = "linux")'.dependencies]
endpoint = { package = "wobbegong-secure-endpoint", path = "../secure-endpoint", default-features = false, features = [], optional = true }
zeroize = { version = "=1.9.0", default-features = false, features = ["alloc"], optional = true }
gtk = { package = "gtk4", version = "=0.10.3", default-features = false, features = ["v4_14"], optional = true }
session = { package = "wobbegong-secure-client-session", path = "../secure-client-session", default-features = false, features = ["linux-gui-peer-evidence"], optional = true }
contract = { package = "wobbegong-secure-client-contract", path = "../secure-client-contract", default-features = false, features = ["response-contract-evidence"], optional = true }
sha2 = { version = "=0.10.9", default-features = false, features = [], optional = true }
rustix = { version = "=1.1.6", default-features = false, features = ["std", "event", "net", "process"], optional = true }

[lints]
workspace = true
''',
        )
        self._write("crates/secure-client-gtk-control/src/lib.rs", GTK_CONTROL_SOURCE)
        codec_manifest = self.root / "crates/secure-client-contract/Cargo.toml"
        self._write("crates/secure-client-contract/Cargo.toml", codec_manifest.read_text()
                    + '\n[features]\ndefault = []\ncommand-contract-evidence = []\n'
                    + 'response-contract-evidence = ["command-contract-evidence"]\n'
                    + 'renderer-startup-evidence = ["response-contract-evidence"]\n'
                    + 'display-bootstrap-v2-evidence = []\n')
        self._write(
            "crates/secure-client-age/Cargo.toml",
            """[package]
name = "wobbegong-secure-client-age"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish = false

[features]
default = []
linux-view-age-evidence = ["dep:rustix"]

[target.'cfg(target_os = "linux")'.dependencies]
rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "time"], optional = true }
""",
        )
        self._write(
            "crates/secure-client-age/src/lib.rs",
            "pub const SECURE_CLIENT_AGE_RUNTIME_ENABLED: bool = false;\n",
        )
        self._write(
            "crates/secure-client-channel/Cargo.toml",
            """[package]
name = "wobbegong-secure-client-channel"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish = false

[features]
default = []
tls-pair-evidence = ["dep:rustls", "dep:subtle", "dep:zeroize"]
tls-display-pair-v2-evidence = ["tls-pair-evidence"]
tls-authentication-pair-v1-evidence = ["tls-pair-evidence"]
tls-contact-confirmation-pair-v1-evidence = ["tls-pair-evidence"]
linux-pipe-owner-evidence = ["tls-pair-evidence", "dep:rustix"]
linux-display-pipe-owner-v2-evidence = ["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence"]
linux-authentication-pipe-owner-v1-evidence = ["linux-pipe-owner-evidence", "tls-authentication-pair-v1-evidence"]
linux-contact-confirmation-pipe-owner-v1-evidence = ["linux-pipe-owner-evidence", "tls-contact-confirmation-pair-v1-evidence"]
tls-material-issuer-evidence = ["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom"]

[dependencies]
getrandom = { version = "=0.4.3", default-features = false, features = [], optional = true }
rcgen = { version = "=0.14.10", default-features = false, features = ["ring", "zeroize"], optional = true }
time = { version = "=0.3.55", default-features = false, features = ["std"], optional = true }
rustls = { version = "=0.23.46", default-features = false, features = ["std", "ring"], optional = true }
subtle = { version = "=2.6.1", default-features = false, features = [], optional = true }
zeroize = { version = "=1.9.0", default-features = false, features = ["alloc"], optional = true }

[target.'cfg(target_os = "linux")'.dependencies]
rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "time", "event"], optional = true }

[target.'cfg(target_os = "linux")'.dev-dependencies]
rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "pipe", "net"] }

[[test]]
name = "authentication_process"
path = "tests/authentication_process.rs"
harness = false
required-features = ["linux-authentication-pipe-owner-v1-evidence", "tls-material-issuer-evidence"]
""",
        )
        self._write(
            "crates/secure-client-channel/src/lib.rs",
            CHANNEL_SOURCE,
        )
        self._write(
            "crates/secure-client-session/Cargo.toml",
            """[package]
name = "wobbegong-secure-client-session"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
publish = false
description = "Nondefault owned Linux encrypted client protocol composition"
readme = "README.md"

[features]
default = []
linux-protocol-owner-evidence = ["dep:channel", "dep:contract", "dep:rustix", "dep:zeroize"]
linux-retained-storage-evidence = ["linux-protocol-owner-evidence"]
linux-request-client-evidence = ["linux-retained-storage-evidence"]
linux-client-view-evidence = ["linux-request-client-evidence", "dep:age"]
linux-core-session-evidence = ["linux-client-view-evidence", "dep:getrandom"]
linux-renderer-startup-evidence = ["linux-protocol-owner-evidence", "contract/renderer-startup-evidence"]
linux-core-profile-evidence = ["linux-core-session-evidence", "dep:profiles"]
linux-core-unlock-intent-evidence = ["linux-core-profile-evidence"]
linux-client-artifact-evidence = ["dep:rustix", "dep:sha2"]
linux-child-owner-evidence = ["linux-client-artifact-evidence", "rustix/net", "rustix/process"]
linux-client-exec-evidence = ["linux-child-owner-evidence", "dep:nix"]
linux-client-attachment-evidence = ["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]
linux-process-tests = ["linux-client-attachment-evidence", "linux-client-exec-evidence"]
linux-gui-peer-evidence = ["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]
linux-gui-peer-tests = ["linux-gui-peer-evidence", "linux-process-tests"]
linux-display-transcript-v2-evidence = ["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2"]
linux-display-exchange-v2-evidence = ["linux-display-transcript-v2-evidence", "linux-protocol-owner-evidence", "channel/linux-display-pipe-owner-v2-evidence", "channel/tls-material-issuer-evidence"]

[[bin]]
name = "wobbegong-client-launcher-peer-fixture"
path = "tests/support/launcher-peer.rs"
required-features = ["linux-process-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-closure-notice-peer-fixture"
path = "tests/support/closure-notice-peer.rs"
required-features = ["linux-process-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-closure-notice-desktop-peer-fixture"
path = "tests/support/closure-notice-desktop-peer.rs"
required-features = ["linux-process-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-client-exec-evidence"
path = "src/bin/client-exec-evidence.rs"
required-features = ["linux-client-exec-evidence"]
test = false
bench = false

[[bin]]
name = "wobbegong-gui-peer-fixture"
path = "tests/support/gui-peer.rs"
required-features = ["linux-gui-peer-tests"]
test = false
bench = false

[[bin]]
name = "wobbegong-renderer-peer-fixture"
path = "tests/support/renderer-peer.rs"
required-features = ["linux-gui-peer-tests", "linux-renderer-startup-evidence"]
test = false
bench = false

[target.'cfg(target_os = "linux")'.dependencies]
profiles = { package = "wobbegong-secure-repository-linux", path = "../secure-repository-linux", default-features = false, features = ["profile-registry-evidence"], optional = true }
channel = { package = "wobbegong-secure-client-channel", path = "../secure-client-channel", default-features = false, features = ["linux-pipe-owner-evidence"], optional = true }
contract = { package = "wobbegong-secure-client-contract", path = "../secure-client-contract", default-features = false, features = ["response-contract-evidence"], optional = true }
rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "time", "event"], optional = true }
zeroize = { version = "=1.9.0", default-features = false, features = ["alloc"], optional = true }
age = { package = "wobbegong-secure-client-age", path = "../secure-client-age", default-features = false, features = ["linux-view-age-evidence"], optional = true }
getrandom = { version = "=0.4.3", default-features = false, features = [], optional = true }
sha2 = { version = "=0.10.9", default-features = false, features = [], optional = true }
nix = { version = "=0.29.0", default-features = false, features = ["fs", "process"], optional = true }

[target.'cfg(target_os = "linux")'.dev-dependencies]
repository = { package = "wobbegong-secure-repository", path = "../secure-repository", default-features = false }
rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "pipe", "net", "process", "thread"] }

[lints]
workspace = true
""",
        )
        self._write(
            "crates/secure-client-session/src/lib.rs",
            SESSION_SOURCE,
        )
        self._write(
            "clients/wobbegong-local/wobbegong_local/server.py",
            'if address[0] != "127.0.0.1":\n    pass\nLocalClientHttpServer(("127.0.0.1", parsed.port), store, root)\n',
        )

    def _write(self, relative: str, contents: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")

    def test_valid_closed_fixture_passes(self) -> None:
        self.assertEqual(validate(self.root), [])

    def _assert_renderer_feature_is_exact(
        self, path: str, feature: str, edges: tuple[str, str],
        feature_error: str, default_error: str,
    ) -> None:
        original = (self.root / path).read_text()
        members = "[" + ", ".join(f'"{edge}"' for edge in edges) + "]"
        declaration = feature + " = " + members
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            ("missing-feature", original.replace(declaration + "\n", ""), feature_error),
            ("renamed-feature", original.replace(
                declaration, declaration.replace(feature, "other-renderer-evidence", 1)), feature_error),
            ("default-alias", original.replace(
                "default = []", 'default = ["renderer-alias"]\n'
                f'renderer-alias = ["{feature}"]'), default_error),
        ]
        for enabled in (feature, *edges):
            mutations.append(("default=" + enabled, original.replace(
                "default = []", f'default = ["{enabled}"]'), default_error))
        for label, changed_members in (
            ("empty", "[]"),
            ("boolean", "true"),
            ("integer", "0"),
            ("string", f'"{edges[0]}"'),
            ("table", "{}"),
            ("wrong-element-type", f'["{edges[0]}", false]'),
            ("missing-first", f'["{edges[1]}"]'),
            ("missing-second", f'["{edges[0]}"]'),
            ("reordered", f'["{edges[1]}", "{edges[0]}"]'),
            ("duplicate-first", members[:-1] + f', "{edges[0]}"]'),
            ("duplicate-second", members[:-1] + f', "{edges[1]}"]'),
            ("extra-edge", members[:-1] + ', "linux-protocol-owner-evidence"]'),
            ("production-edge", members[:-1] + ', "production"]'),
            ("wrong-first", f'["other-evidence", "{edges[1]}"]'),
            ("unqualified-second", f'["{edges[0]}", "linux-renderer-startup-evidence"]'),
            ("weak-second", members.replace("/", "?/", 1)),
        ):
            mutations.append((label, original.replace(
                declaration, feature + " = " + changed_members), feature_error))
        for label, changed, expected_error in mutations:
            with self.subTest(mutation=label):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertEqual(validate(self.root), [expected_error])
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_renderer_startup_feature_is_exact_and_default_closed(self) -> None:
        self._assert_renderer_feature_is_exact(
            "crates/secure-endpoint/Cargo.toml",
            "native-linux-renderer-startup-evidence",
            ("native-linux-client-attachment-evidence",
             "wobbegong-secure-client-session/linux-renderer-startup-evidence"),
            "secure-endpoint: native-linux-renderer-startup-evidence feature must remain exact",
            "secure-endpoint: default features must remain empty; client-session evidence stays opt-in",
        )

    def test_gtk_renderer_startup_feature_is_exact_and_default_closed(self) -> None:
        error = "secure-client-gtk-control: only the exact empty-default Linux GTK control evidence feature is allowed"
        self._assert_renderer_feature_is_exact(
            "crates/secure-client-gtk-control/Cargo.toml",
            "linux-gtk-renderer-startup-evidence",
            ("linux-gtk-profile-evidence", "session/linux-renderer-startup-evidence"),
            error, error,
        )

    def test_native_profile_registry_feature_is_exact_and_default_closed(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'profile-registry-evidence = []'
        mutations = [
            original.replace("default = []", 'default = ["profile-registry-evidence"]'),
            original.replace("default = []", 'default = ["dep:rustix"]'),
            original.replace("default = []", "default = false"),
            original.replace("default = []\n", ""),
            original.replace(declaration, ""),
            original.replace(declaration, 'registry-evidence = ["dep:rustix"]'),
            original.replace(declaration, declaration + '\nproduction = ["profile-registry-evidence"]'),
        ]
        for members in ('["dep:rustix"]', '["rustix"]', '["dep:rustix", "dep:rustix"]',
                        '["dep:rustix", "dep:oo7"]', 'true', '1'):
            mutations.append(original.replace(declaration, "profile-registry-evidence = " + members))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("empty-default profile-registry" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_creation_is_separate_exact_and_default_closed(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'profile-creation-evidence = ["profile-registry-evidence"]'
        mutations = [
            original.replace("default = []", 'default = ["profile-creation-evidence"]'),
            original.replace(declaration, ""),
            original.replace('profile-registry-evidence = []',
                             'profile-registry-evidence = ["profile-creation-evidence"]'),
        ]
        for members in ('[]', '["dep:rustix"]', '["profile-registry-evidence", "profile-registry-evidence"]',
                        '["profile-registry-evidence", "dep:oo7"]', 'true'):
            mutations.append(original.replace(declaration, "profile-creation-evidence = " + members))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                self.assertTrue(any("empty-default profile-registry" in error
                                    for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_initialization_is_exact_and_not_inherited(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'profile-initialization-evidence = ["profile-creation-evidence"]'
        mutations = [
            original.replace("default = []", 'default = ["profile-initialization-evidence"]'),
            original.replace(declaration, ""),
            original.replace('profile-creation-evidence = ["profile-registry-evidence"]',
                             'profile-creation-evidence = ["profile-registry-evidence", "profile-initialization-evidence"]'),
        ]
        for members in ('[]', '["profile-registry-evidence"]', '["profile-creation-evidence", "profile-creation-evidence"]',
                        '["profile-creation-evidence", "dep:oo7"]', 'true'):
            mutations.append(original.replace(declaration, "profile-initialization-evidence = " + members))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                self.assertTrue(any("empty-default profile-registry" in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_open_is_exact_and_not_inherited(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'profile-open-evidence = ["profile-registry-evidence"]'
        mutations = [
            original.replace("default = []", 'default = ["profile-open-evidence"]'),
            original.replace(declaration, ""),
            original.replace('profile-registry-evidence = []',
                             'profile-registry-evidence = ["profile-open-evidence"]'),
            original.replace('profile-initialization-evidence = ["profile-creation-evidence"]',
                             'profile-initialization-evidence = ["profile-creation-evidence", "profile-open-evidence"]'),
        ]
        for members in ('[]', '["profile-initialization-evidence"]',
                        '["profile-registry-evidence", "profile-registry-evidence"]',
                        '["profile-registry-evidence", "dep:oo7"]', 'true'):
            mutations.append(original.replace(declaration, "profile-open-evidence = " + members))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                self.assertTrue(any("empty-default profile-registry" in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_selected_profile_opening_is_exact_and_not_inherited(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        feature = "native-linux-selected-unlock-evidence"
        original = ENDPOINT_MANIFEST
        declaration = feature + ' = ["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-open-evidence"]'
        for members in ('[]', '["native-linux-integration-evidence"]',
                        '["native-linux-profile-lifecycle-evidence", "wobbegong-secure-repository-linux/profile-open-evidence"]',
                        '["native-linux-integration-evidence", "wobbegong-secure-repository-linux?/profile-open-evidence"]', 'true'):
            with self.subTest(members=members):
                self._write(path, original.replace(declaration, feature + " = " + members))
                self.assertTrue(any(feature in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])
        for edge in (feature, "wobbegong-secure-repository-linux/profile-open-evidence",
                     "wobbegong-secure-repository-linux?/profile-open-evidence"):
            for name in ("default", "unreviewed-profile-open"):
                original = ENDPOINT_MANIFEST
                replacement = (f'default = ["{edge}"]' if name == "default"
                               else f'default = []\n{name} = ["{edge}"]')
                with self.subTest(edge=edge, name=name):
                    self._write(path, original.replace("default = []", replacement))
                    self.assertTrue(any("selected-profile storage opening" in error
                                        for error in validate(self.root)))
                    self._write(path, original)
                    self.assertEqual(validate(self.root), [])

    def test_endpoint_profile_initialization_is_exact_and_separate_from_normal_features(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-profile-initialization-evidence"
        declaration = feature + ' = ["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-initialization-evidence"]'
        mutations = [original.replace(declaration, "")]
        for members in ('[]', '["native-linux-integration-evidence"]',
                        '["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-creation-evidence"]',
                        '["native-linux-integration-evidence", "wobbegong-secure-repository-linux/profile-initialization-evidence", "dep:tokio"]',
                        'true'):
            mutations.append(original.replace(declaration, feature + " = " + members))
        for edge in (feature, "wobbegong-secure-repository-linux/profile-initialization-evidence",
                     "wobbegong-secure-repository-linux/profile-creation-evidence",
                     "wobbegong-secure-repository-linux?/profile-initialization-evidence",
                     "wobbegong-secure-repository-linux?/profile-creation-evidence"):
            mutations.extend((
                original.replace("default = []", f'default = ["{edge}"]'),
                original.replace(declaration, declaration + f'\nnative-linux-integration-evidence = ["{edge}"]'),
                original.replace(declaration, declaration + f'\nother-evidence = ["{edge}"]'),
            ))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("initialization" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_profile_creation_ceremony_is_exact_and_only_explicit(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-profile-creation-ceremony-evidence"
        declaration = (feature + ' = ["native-linux-profile-initialization-evidence", '
                       '"native-linux-client-launcher-evidence", '
                       '"native-linux-authentication-host-evidence", '
                       '"native-linux-core-unlock-context-evidence", '
                       '"native-linux-authentication-attempt-client-evidence"]')
        mutations = [
            original.replace(declaration, ""),
            original.replace(declaration, declaration.replace(
                '"native-linux-authentication-attempt-client-evidence"', '"dep:tokio"')),
            original.replace(declaration, declaration[:-1] + ', "native-linux-pam-transaction-evidence"]'),
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace("default = []", f'default = []\nunreviewed-composition = ["{feature}"]'),
        ]
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                expected = ("default features" if index == 3 else
                            "profile creation ceremony" if index == 4 else feature)
                self.assertTrue(any(expected in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_pam_policy_is_exact_and_separate_from_normal_features(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-pam-policy-evidence"
        declaration = feature + ' = ["integration-evidence", "dep:rustix"]'
        mutations = [original.replace(declaration, "")]
        for members in ('[]', '["integration-evidence"]', '["dep:rustix"]',
                        '["dep:rustix", "integration-evidence"]',
                        '["integration-evidence", "dep:rustix", "production"]', 'true'):
            mutations.append(original.replace(declaration, feature + " = " + members))
        mutations.extend((
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace(declaration, declaration + f'\nother-evidence = ["{feature}"]'),
            original.replace('"tokio/signal"]', f'"tokio/signal", "{feature}"]'),
            original.replace(declaration, declaration + f'\nintegration-evidence = ["{feature}"]'),
        ))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("pam-policy" in error or "PAM policy" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_debian_pam_process_remains_exact_and_isolated(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        target = '''[[test]]
name = "native_debian_pam_process"
path = "tests/native_debian_pam_process.rs"
required-features = ["native-linux-pam-transaction-evidence"]
harness = false
'''
        mutations = [
            original.replace(target, ""),
            original.replace(target, target.replace("tests/native_debian_pam_process.rs", "tests/native_pam_process.rs")),
            original.replace(target, target.replace('required-features = ["native-linux-pam-transaction-evidence"]', "required-features = []")),
            original.replace(target, target.replace("harness = false", "harness = true")),
        ]
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                self.assertTrue(any("PAM hardening test" in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_normal_parent_profile_helper_is_exact_test_only_and_separately_gated(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        declaration = 'required-features = ["native-linux-profile-initialization-evidence", "native-linux-client-launcher-evidence"]'
        self.assertEqual(validate(self.root), [])
        for mutation in (original.replace('name = "native_parent_profile_fixture"', 'name = "other"'),
                         original.replace(declaration, 'required-features = []'),
                         original.replace(declaration, 'required-features = ["native-linux-client-launcher-evidence"]'),
                         original.replace('path = "tests/native_parent_profile_fixture.rs"',
                                          'path = "src/bin/native-parent-profile.rs"')):
            with self.subTest(mutation=mutation != original):
                self.assertNotEqual(mutation, original)
                self._write(path, mutation)
                self.assertTrue(any("exact isolated opt-in process" in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_endpoint_pam_transaction_cannot_enable_cli_other_features_or_shared_process(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-pam-transaction-evidence"
        declaration = feature + ' = ["native-linux-pam-policy-evidence", "dep:pam-client2", "dep:nix"]'
        dependency = 'pam-client2 = { version = "=0.5.5", default-features = false, optional = true }'
        mutations = [original.replace(declaration, ""), original.replace(declaration, feature + ' = []'),
                     original.replace('harness = false', 'harness = true'),
                     original.replace('required-features = ["' + feature + '"]', 'required-features = []'),
                     original.replace('name = "native_pam_process"', 'name = "other-process"'),
                     original.replace('features = ["user"]', 'features = ["user", "process"]'),
                     original.replace(dependency, '')]
        for fields in ['version = "0.5"', 'version = "=0.5.5", default-features = true, optional = true',
                       'version = "=0.5.5", default-features = false, optional = false',
                       'version = "=0.5.5", default-features = false, optional = true, features = ["cli"]']:
            mutations.append(original.replace(dependency, 'pam-client2 = { ' + fields + ' }'))
        for edge in [feature, 'dep:pam-client2', 'pam-client2', 'pam-client2/cli', 'pam-client2?/cli',
                     'pam-client2/full_test', 'pam-sys2/generate-bindings', 'dep:nix']:
            mutations.append(original.replace('default = []', 'default = ["' + edge + '"]'))
            mutations.append(original.replace(declaration, declaration + '\nother-evidence = ["' + edge + '"]'))
        mutations.append(original.replace(dependency, dependency + '\nalias = { package = "pam-client2", version = "=0.5.5" }'))
        mutations.append(original.replace(dependency, dependency + '\npam-sys2 = { version = "=1.0.2", features = ["generate-bindings"] }'))
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("PAM" in error or "pam-transaction" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_authentication_worker_and_credential_transport_cannot_leak_into_normal_features(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-authentication-worker-evidence"
        for edge in (feature, "native-linux-authentication-prompt-evidence",
                     "native-linux-authentication-attempt-evidence",
                     "native-linux-authentication-attempt-channel-evidence",
                     "native-linux-authentication-attempt-client-evidence",
                     "native-linux-core-credential-composition-tests", "dep:wobbegong-secure-client-channel",
                     "wobbegong-secure-client-channel/linux-authentication-pipe-owner-v1-evidence",
                     "wobbegong-secure-client-channel?/tls-material-issuer-evidence"):
            for replacement in (f'default = ["{edge}"]', f'default = []\nother-feature = ["{edge}"]'):
                self._write(path, original.replace("default = []", replacement))
                self.assertTrue(any("authentication" in error or "default" in error for error in validate(self.root)))
        for before, after in [
            ('"wobbegong-secure-client-session/linux-client-exec-evidence", ', ''),
            ('name = "native_authentication_process"', 'name = "other-process"'),
            ('name = "wobbegong-native-authentication-worker"', 'name = "other-worker"'),
            (f'required-features = ["{feature}"]', 'required-features = []'),
            ('path = "../secure-client-channel", default-features = false, optional = true',
             'path = "../secure-client-channel", default-features = false, optional = false'),
        ]:
            changed = original.replace(before, after)
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertNotEqual(validate(self.root), [])
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_authentication_host_and_false_peer_remain_exact_and_separately_opted_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        host = "native-linux-authentication-host-evidence"
        fixture = "native-linux-authentication-host-tests"
        mutations = []
        for edge in (host, fixture):
            mutations.extend(original.replace("default = []", value) for value in (
                f'default = ["{edge}"]',
                f'default = []\nother-feature = ["{edge}"]',
            ))
            for feature in ("native-linux-client-launcher-evidence",
                            "native-linux-core-unlock-composition-evidence",
                            "native-linux-contact-prompt-evidence"):
                mutations.append(original.replace(feature + ' = [', feature + f' = ["{edge}", '))
        for feature, dependency in ((host, "native-linux-authentication-prompt-evidence"),
                                    (fixture, host)):
            declaration = feature + f' = ["{dependency}"]'
            for value in ("", feature + ' = []',
                          feature + ' = ["native-linux-core-unlock-context-evidence"]',
                          declaration[:-1] + ', "native-linux-profile-initialization-evidence"]'):
                mutations.append(original.replace(declaration, value))
        for name, source, gate in (
            ("wobbegong-authentication-ceremony-host", "authentication-ceremony-host.rs", host),
            ("wobbegong-authentication-prompt-peer-fixture", "authentication-prompt-peer-fixture.rs", fixture),
        ):
            for before, after in (
                (f'name = "{name}"', 'name = "other-program"'),
                (f'path = "src/bin/{source}"', 'path = "src/bin/native-profile-launcher.rs"'),
                (f'required-features = ["{gate}"]', 'required-features = []'),
                (f'required-features = ["{gate}"]', 'required-features = ["native-linux-authentication-worker-evidence"]'),
            ):
                mutations.append(original.replace(before, after))
        for changed in mutations:
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertNotEqual(validate(self.root), [])
            self._write(path, original)
            self.assertEqual(validate(self.root), [])

    def test_root_attempt_ledger_remains_exact_and_separately_opted_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-authentication-attempt-evidence"
        declaration = feature + ' = ["integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event"]'
        for replacement in ("", feature + ' = []',
                            feature + ' = ["integration-evidence", "dep:rustix"]',
                            declaration.replace(', "rustix/net"', ''),
                            declaration.replace(', "rustix/event"', ''),
                            declaration.replace(', "rustix/time"', ''),
                            declaration[:-1] + ', "native-linux-authentication-worker-evidence"]'):
            with self.subTest(replacement=replacement):
                self._write(path, original.replace(declaration, replacement))
                self.assertTrue(any("authentication" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_root_attempt_channel_keeps_exact_crypto_and_separate_enablement(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-authentication-attempt-channel-evidence"
        members = ["native-linux-authentication-attempt-evidence", "dep:wobbegong-secure-client-channel",
                   "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence",
                   "wobbegong-secure-client-channel/tls-material-issuer-evidence"]
        declaration = feature + ' = [' + ', '.join('"' + member + '"' for member in members) + ']'
        self.assertIn(declaration, original)
        for omitted in members:
            changed = declaration.replace('"' + omitted + '"', '"native-linux-authentication-worker-evidence"')
            self._write(path, original.replace(declaration, changed))
            self.assertTrue(any("authentication" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_attempt_client_does_not_inherit_privileged_ledger_or_credential_worker(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-authentication-attempt-client-evidence"
        members = ["integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event",
                   "dep:wobbegong-secure-client-channel",
                   "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence",
                   "wobbegong-secure-client-channel/tls-material-issuer-evidence"]
        declaration = feature + ' = [' + ', '.join('"' + member + '"' for member in members) + ']'
        self.assertIn(declaration, original)
        mutations = [declaration.replace('"' + member + '"', '"native-linux-authentication-attempt-evidence"')
                     for member in members]
        mutations.extend(declaration[:-1] + ', "' + extra + '"]' for extra in
                         ("native-linux-authentication-worker-evidence", "native-linux-authentication-attempt-channel-evidence"))
        for replacement in mutations:
            self._write(path, original.replace(declaration, replacement))
            self.assertTrue(any("authentication" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_native_attempt_composition_stays_unprivileged_exact_and_opt_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = ENDPOINT_MANIFEST
        feature = "native-linux-core-attempt-composition-evidence"
        declaration = feature + ' = ["native-linux-core-unlock-context-evidence", "native-linux-authentication-prompt-evidence", "native-linux-authentication-attempt-client-evidence"]'
        tests = 'native-linux-core-attempt-composition-tests = ["native-linux-core-attempt-composition-evidence", "native-linux-core-unlock-context-tests", "native-linux-authentication-attempt-channel-evidence"]'
        mutations = [
            original.replace(declaration, declaration[:-1] + ', "native-linux-authentication-attempt-evidence"]'),
            original.replace(declaration, feature + ' = []'),
            original.replace(tests, 'native-linux-core-attempt-composition-tests = []'),
            original.replace('default = []', 'default = ["' + feature + '"]'),
            original.replace('native-linux-client-launcher-evidence = [', 'native-linux-client-launcher-evidence = ["' + feature + '", '),
        ]
        for changed in mutations:
            self._write(path, changed)
            self.assertTrue(any("secure-endpoint" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_native_unlock_composition_requires_each_boundary_and_stays_out_of_launchers(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        feature = "native-linux-core-unlock-composition-evidence"
        members = ["native-linux-core-attempt-composition-evidence", "native-linux-selected-unlock-evidence",
                   "native-linux-renderer-startup-evidence"]
        declaration = feature + ' = [' + ', '.join('"' + member + '"' for member in members) + ']'
        mutations = [ENDPOINT_MANIFEST.replace(declaration, declaration.replace('"' + member + '"', '"integration-evidence"'))
                     for member in members]
        mutations.extend(ENDPOINT_MANIFEST.replace(parent + ' = [', parent + ' = ["' + feature + '", ')
                         for parent in ("default", "native-linux-client-launcher-evidence", "native-linux-core-profile-evidence"))
        for changed in mutations:
            self._write(path, changed)
            self.assertTrue(any("secure-endpoint" in error for error in validate(self.root)))
        self._write(path, ENDPOINT_MANIFEST)
        self.assertEqual(validate(self.root), [])

    def test_attempt_service_is_exact_separate_and_not_a_credential_worker(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        feature = "native-linux-authentication-attempt-service-evidence"
        declaration = feature + ' = ["native-linux-authentication-attempt-channel-evidence", "nix/signal", "rustix/thread"]'
        mutations = [
            ENDPOINT_MANIFEST.replace(declaration, feature + ' = []'),
            ENDPOINT_MANIFEST.replace(declaration, declaration[:-1] + ', "native-linux-authentication-worker-evidence"]'),
            ENDPOINT_MANIFEST.replace('default = []', 'default = ["' + feature + '"]'),
            ENDPOINT_MANIFEST.replace('native-linux-client-launcher-evidence = [', 'native-linux-client-launcher-evidence = ["' + feature + '", '),
            ENDPOINT_MANIFEST.replace('name = "wobbegong-native-attempt-service"', 'name = "renamed-service"'),
            ENDPOINT_MANIFEST.replace('required-features = ["' + feature + '"]', 'required-features = []'),
        ]
        for changed in mutations:
            with self.subTest(changed=changed[:30]):
                self._write(path, changed)
                self.assertTrue(any("secure-endpoint" in error for error in validate(self.root)))
        self._write(path, ENDPOINT_MANIFEST)
        self.assertEqual(validate(self.root), [])

    def test_contact_prompt_remains_separate_from_authentication_launcher_and_defaults(self) -> None:
        for path, feature, parents, substitutions in (
            ("crates/secure-endpoint/Cargo.toml", "native-linux-contact-prompt-evidence",
             ("default", "native-linux-client-launcher-evidence", "native-linux-authentication-prompt-evidence"),
             (("native-linux-contact-prompt-tests = [\"native-linux-contact-prompt-evidence\"]",
               "native-linux-contact-prompt-tests = [\"native-linux-authentication-worker-evidence\"]"),
              ('required-features = ["native-linux-contact-prompt-tests"]', 'required-features = []'))),
            ("crates/secure-client-gtk-control/Cargo.toml", "linux-gtk-contact-prompt-client",
             ("default", "linux-gtk-profile-client", "linux-gtk-authentication-prompt-evidence"),
             (('"endpoint/native-linux-contact-prompt-evidence"', '"endpoint/native-linux-authentication-prompt-evidence"'),
              ('required-features = ["linux-gtk-contact-prompt-tests"]', 'required-features = ["linux-gtk-contact-prompt-client"]'),
              ('required-features = ["linux-gtk-contact-prompt-client"]', 'required-features = []'),
              ('linux-gtk-contact-prompt-tests = ["linux-gtk-contact-prompt-client"]', 'linux-gtk-contact-prompt-tests = []'))),
        ):
            original = (self.root / path).read_text()
            mutations = [original.replace(parent + " = [", parent + ' = ["' + feature + '", ')
                         for parent in parents]
            mutations += [original.replace(before, after) for before, after in substitutions]
            for changed in mutations:
                with self.subTest(path=path):
                    self.assertNotEqual(changed, original)
                    self._write(path, changed)
                    self.assertNotEqual(validate(self.root), [])
                    self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_contact_native_prompt_join_requires_both_exact_components_and_stays_opt_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        feature = "native-linux-contact-ceremony-prompt-evidence"
        declaration = feature + ' = ["native-linux-core-unlock-composition-evidence", "native-linux-contact-prompt-evidence"]'
        mutations = [ENDPOINT_MANIFEST.replace(declaration, feature + ' = ["' + only + '"]')
                     for only in ("native-linux-core-unlock-composition-evidence", "native-linux-contact-prompt-evidence")]
        mutations += [ENDPOINT_MANIFEST.replace(parent + " = [", parent + ' = ["' + feature + '", ')
                      for parent in ("default", "native-linux-client-launcher-evidence", "native-linux-authentication-prompt-evidence")]
        mutations.append(ENDPOINT_MANIFEST.replace('[features]\n', '[features]\nunreviewed-join = ["' + feature + '"]\n'))
        for changed in mutations:
            self.assertNotEqual(changed, ENDPOINT_MANIFEST)
            self._write(path, changed)
            self.assertNotEqual(validate(self.root), [])
        self._write(path, ENDPOINT_MANIFEST)
        self.assertEqual(validate(self.root), [])

    def test_contact_gtk_export_requires_exact_linux_opt_in(self) -> None:
        path = "crates/secure-client-gtk-control/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]'
        formatted = '#[cfg(all(\n    target_os = "linux",\n    feature = "linux-gtk-contact-prompt-client"\n))]'
        for layout in (guard, formatted):
            source = GTK_CONTROL_SOURCE.replace(guard, layout)
            self._write(path, source)
            self.assertEqual(validate(self.root), [])
            for item in ("mod contact_prompt;", "pub use contact_prompt::GtkContactComparisonPromptV1;"):
                block = layout + "\n" + item
                for changed in (item, block + "\n" + item,
                                layout.replace("all(", "any(") + "\n" + item,
                                layout.replace('"linux"', '"windows"') + "\n" + item):
                    self._write(path, source.replace(block, changed))
                    self.assertNotEqual(validate(self.root), [])
                    self._write(path, source)
        self._write(path, GTK_CONTROL_SOURCE)
        self.assertEqual(validate(self.root), [])

    def test_gtk_authentication_prompt_stays_separate_and_exact(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-gtk-authentication-prompt-evidence"
        mutations = [
            ('default = []', f'default = ["{feature}"]'),
            ('linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence"]',
             f'linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence", "{feature}"]'),
            (f'{feature} = ["linux-gtk-control-evidence", "dep:endpoint", "dep:zeroize", "endpoint/native-linux-authentication-worker-evidence"]',
             f'{feature} = ["linux-gtk-control-evidence", "dep:endpoint"]'),
            ('required-features = ["linux-gtk-authentication-prompt-tests"]',
             'required-features = ["linux-gtk-profile-client"]'),
            ('path = "../secure-endpoint", default-features = false, features = [], optional = true',
             'path = "../secure-endpoint", default-features = false, features = [], optional = false'),
        ]
        for before, after in mutations:
            with self.subTest(mutation=before):
                changed = original.replace(before, after)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertNotEqual(validate(self.root), [])
                self._write(path, original)
        path = "crates/secure-client-gtk-control/src/lib.rs"
        guard = f'#[cfg(all(target_os = "linux", feature = "{feature}"))]'
        formatted_guard = f'#[cfg(all(\n    target_os = "linux",\n    feature = "{feature}"\n))]'
        for layout in (guard, formatted_guard):
            source = GTK_CONTROL_SOURCE.replace(guard, layout)
            self._write(path, source)
            self.assertEqual(validate(self.root), [])
            for item in ("mod authentication_prompt;", "pub use authentication_prompt::GtkAuthenticationPromptV1;"):
                block = layout + "\n" + item
                for replacement in (item, block + "\n" + item,
                                    layout.replace('"linux"', '"windows"') + "\n" + item,
                                    layout.replace("all(", "any(") + "\n" + item):
                    self._write(path, source.replace(block, replacement))
                    self.assertNotEqual(validate(self.root), [])
                    self._write(path, source)
        self._write(path, GTK_CONTROL_SOURCE)
        self.assertEqual(validate(self.root), [])

    def test_inherited_prompt_client_and_fixture_are_not_normal_profile_features(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        for edge in ("linux-gtk-authentication-prompt-client", "linux-gtk-authentication-entry-tests",
                     "endpoint/native-linux-authentication-prompt-evidence"):
            for before, after in (("default = []", f'default = ["{edge}"]'),
                                  ('linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence"]',
                                   f'linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence", "{edge}"]')):
                self._write(path, original.replace(before, after))
                self.assertNotEqual(validate(self.root), [])
        for before, after in (('path = "src/bin/authentication-prompt.rs"', 'path = "tests/support/gtk-authentication-prompt.rs"'),
                              ('required-features = ["linux-gtk-authentication-prompt-client"]', 'required-features = []'),
                              ('"endpoint/native-linux-authentication-prompt-evidence"', '"endpoint/native-linux-authentication-worker-evidence"')):
            changed = original.replace(before, after)
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertNotEqual(validate(self.root), [])
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_secure_endpoint_client_session_join_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        dependency = 'wobbegong-secure-client-session = { path = "../secure-client-session", default-features = false, features = ["linux-child-owner-evidence"], optional = true }'
        profile = 'native-linux-core-profile-evidence = ["native-linux-profile-lifecycle-evidence", "dep:wobbegong-secure-client-session", "wobbegong-secure-client-session/linux-core-profile-evidence"]'
        profile_attachment = 'native-linux-core-profile-attachment-evidence = ["native-linux-core-profile-evidence", "native-linux-client-attachment-evidence"]'
        profile_tests = 'native-linux-core-profile-attachment-tests = ["native-linux-core-profile-attachment-evidence", "native-linux-client-attachment-tests", "wobbegong-secure-client-session/linux-gui-peer-evidence", "dep:wobbegong-secure-client-contract"]'
        gtk_client = 'native-linux-gtk-client-tests = ["native-linux-core-profile-attachment-tests", "native-linux-renderer-startup-evidence"]'
        launcher = 'native-linux-client-launcher-evidence = ["native-linux-core-profile-attachment-evidence", "native-linux-renderer-startup-evidence", "tokio/signal"]'
        contract_dependency = 'wobbegong-secure-client-contract = { path = "../secure-client-contract", default-features = false, optional = true }'
        attachment = 'native-linux-client-attachment-evidence = ["native-linux-client-session-evidence", "wobbegong-secure-client-session/linux-client-attachment-evidence"]'
        attachment_tests = 'native-linux-client-attachment-tests = ["native-linux-client-attachment-evidence", "native-linux-client-session-tests"]'
        unrelated = original + '\n[dependencies]\nendpoint-unrelated = { version = "=1.0.0", default-features = false }\n'
        mutations = (
            original.replace(', "wobbegong-secure-client-contract/response-contract-evidence"', ''),
            original.replace("default = []", 'default = ["native-linux-client-session-evidence"]'),
            original.replace("default = []", 'default = ["native-linux-client-session-tests"]'),
            original.replace("default = []", 'default = ["native-linux-client-attachment-evidence"]'),
            original.replace("default = []", 'default = ["native-linux-client-attachment-tests"]'),
            original.replace("default = []", 'default = ["native-linux-core-profile-attachment-tests"]'),
            original.replace("default = []", 'default = ["alias"]\nalias = ["native-linux-client-session-evidence"]'),
            original.replace('"dep:rustix", "rustix/event"', '"dep:rustix"'),
            original.replace('"dep:rustix", "rustix/event"', '"rustix/event", "dep:rustix"'),
            original.replace("native-linux-client-session-tests = [\"native-linux-client-session-evidence\"]", "native-linux-client-session-tests = []"),
            original.replace(profile, "native-linux-core-profile-evidence = []"),
            original.replace(profile, 'native-linux-core-profile-evidence = ["native-linux-profile-lifecycle-evidence", "dep:wobbegong-secure-client-session"]'),
            original.replace(profile, profile + ', "unexpected"]'),
            original.replace(profile, profile.replace("native-linux-profile-lifecycle-evidence", "native-linux-client-session-evidence")),
            original.replace(profile_attachment, "native-linux-core-profile-attachment-evidence = []"),
            original.replace(profile_tests, 'native-linux-core-profile-attachment-tests = ["native-linux-core-profile-evidence"]'),
            original.replace(profile_tests, profile_tests.replace("native-linux-client-attachment-tests", "native-linux-client-session-tests")),
            original.replace(attachment + "\n", ""),
            original.replace(
                attachment,
                'native-linux-client-attachment-evidence = ["native-linux-client-session-evidence"]',
            ),
            original.replace(
                attachment,
                'native-linux-client-attachment-evidence = ["wobbegong-secure-client-session/linux-client-attachment-evidence"]',
            ),
            original.replace(
                attachment,
                'native-linux-client-attachment-evidence = ["wobbegong-secure-client-session/linux-client-attachment-evidence", "native-linux-client-session-evidence"]',
            ),
            original.replace(
                attachment,
                attachment[:-1] + ', "production"]',
            ),
            original.replace(
                "native-linux-client-attachment-evidence =",
                "native-linux-attachment-evidence =",
                1,
            ),
            original.replace(attachment_tests + "\n", ""),
            original.replace(
                attachment_tests,
                'native-linux-client-attachment-tests = ["native-linux-client-attachment-evidence"]',
            ),
            original.replace(
                attachment_tests,
                'native-linux-client-attachment-tests = ["native-linux-client-session-tests"]',
            ),
            original.replace(
                attachment_tests,
                'native-linux-client-attachment-tests = ["native-linux-client-session-tests", "native-linux-client-attachment-evidence"]',
            ),
            original.replace(
                attachment_tests,
                attachment_tests[:-1] + ', "production"]',
            ),
            original.replace(
                "native-linux-client-attachment-tests =",
                "native-linux-attachment-tests =",
                1,
            ),
            original.replace('features = ["linux-child-owner-evidence"]', 'features = []'),
            original.replace('default-features = false, features = ["linux-child-owner-evidence"]', 'default-features = true, features = ["linux-child-owner-evidence"]'),
            original.replace('optional = true', 'optional = false'),
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")'),
            original.replace('path = "../secure-client-session"', 'path = "../secure-endpoint"'),
            original + "\n[dependencies]\n" + dependency + "\n",
            original + "\n[dev-dependencies]\n" + dependency + "\n",
            original + "\n[build-dependencies]\n" + dependency + "\n",
            original + '\n[dependencies]\nrenamed-session = { package = "wobbegong-secure-client-session", path = "../secure-client-session" }\n',
            original.replace(profile_tests, profile_tests.replace('"dep:wobbegong-secure-client-contract"', '"native-linux-core-profile-evidence"')),
            original.replace(gtk_client + "\n", ""),
            original.replace(gtk_client, 'native-linux-gtk-client-tests = []'),
            original.replace(gtk_client, 'native-linux-gtk-client-tests = ["native-linux-core-profile-attachment-tests"]'),
            original.replace(gtk_client, 'native-linux-gtk-client-tests = ["native-linux-core-profile-attachment-tests", "native-linux-renderer-startup-evidence", "production"]'),
            original.replace(gtk_client, 'native-linux-gtk-client-tests = ["native-linux-renderer-startup-evidence", "native-linux-core-profile-attachment-tests"]'),
            original.replace(launcher + "\n", ""),
            original.replace(launcher, 'native-linux-client-launcher-evidence = []'),
            original.replace(launcher, 'native-linux-client-launcher-evidence = ["native-linux-core-profile-attachment-evidence", "native-linux-renderer-startup-evidence"]'),
            original.replace(launcher, 'native-linux-client-launcher-evidence = ["native-linux-core-profile-attachment-evidence", "native-linux-renderer-startup-evidence", "tokio/signal", "production"]'),
            original.replace(launcher, 'native-linux-client-launcher-evidence = ["native-linux-renderer-startup-evidence", "native-linux-core-profile-attachment-evidence", "tokio/signal"]'),
            original.replace(contract_dependency + "\n", ""),
            original.replace(contract_dependency, contract_dependency.replace("default-features = false", "default-features = true")),
            original.replace(contract_dependency, contract_dependency.replace("optional = true", "optional = false")),
            original.replace(contract_dependency, contract_dependency.replace("../secure-client-contract", "../secure-endpoint")),
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")'),
            original + "\n[dependencies]\n" + contract_dependency + "\n",
            original + "\n[dev-dependencies]\n" + contract_dependency + "\n",
            original + "\n[build-dependencies]\n" + contract_dependency + "\n",
            original + '\n[dependencies]\nrenamed-contract = { package = "wobbegong-secure-client-contract", path = "../secure-client-contract" }\n',
            original.replace('required-features = ["native-linux-client-session-tests"]', 'required-features = []'),
            original.replace('name = "wobbegong-client-profile-peer-fixture"', 'name = "wrong-client-profile-peer-fixture"'),
            original.replace('path = "src/bin/client-profile-peer-fixture.rs"', 'path = "src/bin/wrong-client-profile-peer-fixture.rs"'),
            original.replace('required-features = ["native-linux-core-profile-attachment-tests"]', 'required-features = []'),
            original.replace('name = "wobbegong-client-session-peer-fixture"', 'name = "wrong-client-session-peer-fixture"'),
            original.replace('path = "src/bin/client-session-peer-fixture.rs"', 'path = "src/bin/wrong-client-session-peer-fixture.rs"'),
            original.replace('test = false', 'test = true'),
            original.replace('bench = false', 'bench = true'),
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(any("secure-endpoint" in error for error in validate(self.root)))
                self._write(path, original)
        self._write(path, unrelated)
        self.assertEqual(validate(self.root), [])
        self._write(path, original)

    def test_secure_endpoint_observation_fixture_bin_is_exact(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        block = '''[[bin]]
name = "wobbegong-client-observation-peer-fixture"
path = "src/bin/client-observation-peer-fixture.rs"
required-features = ["native-linux-core-profile-attachment-tests"]
test = false
bench = false
'''
        gate = 'required-features = ["native-linux-core-profile-attachment-tests"]'
        self.assertEqual(original.count(block), 1)
        self.assertEqual(validate(self.root), [])
        mutations = (
            ("missing", original.replace(block, "")),
            ("duplicate", original.replace(block, block + block)),
            ("name", original.replace(block, block.replace(
                "wobbegong-client-observation-peer-fixture", "wrong-observation-fixture"))),
            ("path", original.replace(block, block.replace(
                "src/bin/client-observation-peer-fixture.rs", "src/main.rs"))),
            ("missing-gate", original.replace(block, block.replace(gate + "\n", ""))),
            ("empty-gate", original.replace(block, block.replace(gate, "required-features = []"))),
            ("weaker-gate", original.replace(block, block.replace(
                gate, 'required-features = ["native-linux-core-profile-evidence"]'))),
            ("wrong-gate", original.replace(block, block.replace(
                gate, 'required-features = ["native-linux-client-session-tests"]'))),
            ("extra-gate", original.replace(block, block.replace(
                gate, 'required-features = ["native-linux-core-profile-attachment-tests", "production"]'))),
            ("test-exposure", original.replace(block, block.replace("test = false", "test = true"))),
            ("bench-exposure", original.replace(block, block.replace("bench = false", "bench = true"))),
            ("test-implicit", original.replace(block, block.replace("test = false\n", ""))),
            ("bench-implicit", original.replace(block, block.replace("bench = false\n", ""))),
            ("test-wrong-type", original.replace(block, block.replace("test = false", "test = 0"))),
            ("extra-field", original.replace(block, block + "harness = false\n")),
        )
        for name, changed in mutations:
            with self.subTest(mutation=name):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any(
                    "secure-endpoint: client-session fixture bin shape" in error
                    for error in errors
                ), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_endpoint_native_launcher_bin_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        block = '''[[bin]]
name = "wobbegong-native-profile-launcher"
path = "src/bin/native-profile-launcher.rs"
required-features = ["native-linux-client-launcher-evidence"]
test = true
bench = false
'''
        self.assertEqual(original.count(block), 1)
        self.assertEqual(validate(self.root), [])
        mutations = (
            original.replace(block, ""),
            original.replace(block, block + block),
            original.replace(block, block.replace("wobbegong-native-profile-launcher", "wrong-launcher")),
            original.replace(block, block.replace("src/bin/native-profile-launcher.rs", "src/main.rs")),
            original.replace(block, block.replace(
                'required-features = ["native-linux-client-launcher-evidence"]',
                'required-features = []')),
            original.replace(block, block.replace(
                'required-features = ["native-linux-client-launcher-evidence"]',
                'required-features = ["native-linux-core-profile-attachment-evidence"]')),
            original.replace(block, block.replace("test = true", "test = false")),
            original.replace(block, block.replace("bench = false", "bench = true")),
            original.replace(block, block.replace("test = true\n", "")),
            original.replace(block, block.replace("bench = false\n", "")),
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, changed)
                self.assertTrue(any("secure-endpoint" in error for error in validate(self.root)))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_endpoint_observation_fixture_cannot_be_default_enabled(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        defaults = (
            'default = ["native-linux-core-profile-attachment-tests"]',
            'default = ["observation-fixture"]\n'
            'observation-fixture = ["native-linux-core-profile-attachment-tests"]',
        )
        self.assertEqual(validate(self.root), [])
        for default in defaults:
            with self.subTest(default=default):
                changed = original.replace("default = []", default)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any(
                    "secure-endpoint: default features must remain empty" in error
                    for error in errors
                ), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_gtk_control_is_required_and_manifest_is_exact(self) -> None:
        workspace_path = "Cargo.toml"
        workspace = (self.root / workspace_path).read_text()
        member = '    "crates/secure-client-gtk-control",\n'
        changed_workspace = workspace.replace(member, "")
        self.assertNotEqual(changed_workspace, workspace)
        self._write(workspace_path, changed_workspace)
        self.assertTrue(any("secure-client-gtk-control" in error for error in validate(self.root)))
        self._write(workspace_path, workspace)
        self.assertEqual(validate(self.root), [])

        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        mutations = (
            original.replace("wobbegong-secure-client-gtk-control", "wobbegong-gtk-control", 1),
            original.replace("autobins = false", "autobins = true"),
            original.replace("build = false", "build = true"),
            original.replace("build = false", 'build = "build.rs"'),
            original.replace('version = "0.1.0"', 'version = "0.1.1"'),
            original.replace("edition.workspace = true", "edition.workspace = false"),
            original.replace("edition.workspace = true", "edition.workspace = 1"),
            original.replace("rust-version.workspace = true", "rust-version.workspace = false"),
            original.replace("publish = false", "publish = true"),
            original.replace("publish = false", "publish = 0"),
            original.replace("readme = \"README.md\"\n", ""),
            original.replace("workspace = true", "workspace = false"),
            original + '\n[dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[dev-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[build-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[[bin]]\nname = "gtk-control"\npath = "src/main.rs"\n',
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-gtk-control" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_gtk_control_feature_and_linux_dependencies_are_exact(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'linux-gtk-control-evidence = ["dep:gtk", "dep:session", "dep:contract"]'
        gtk = 'gtk = { package = "gtk4", version = "=0.10.3", default-features = false, features = ["v4_14"], optional = true }'
        session = 'session = { package = "wobbegong-secure-client-session", path = "../secure-client-session", default-features = false, features = ["linux-gui-peer-evidence"], optional = true }'
        contract = 'contract = { package = "wobbegong-secure-client-contract", path = "../secure-client-contract", default-features = false, features = ["response-contract-evidence"], optional = true }'
        window_feature = 'linux-gtk-window-tests = ["linux-gtk-control-evidence", "session/linux-client-attachment-evidence", "dep:sha2", "dep:rustix"]'
        profile_feature = 'linux-gtk-profile-evidence = ["linux-gtk-control-evidence", "dep:zeroize", "dep:rustix", "rustix/fs"]'
        profile_window_feature = 'linux-gtk-profile-window-tests = ["linux-gtk-profile-evidence", "linux-gtk-window-tests"]'
        renderer_feature = 'linux-gtk-renderer-startup-evidence = ["linux-gtk-profile-evidence", "session/linux-renderer-startup-evidence"]'
        client_feature = 'linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence"]'
        creation_client_feature = 'linux-gtk-creation-prompt-client = ["linux-gtk-authentication-prompt-client", "endpoint/native-linux-profile-creation-ceremony-evidence"]'
        sha2 = 'sha2 = { version = "=0.10.9", default-features = false, features = [], optional = true }'
        rustix = 'rustix = { version = "=1.1.6", default-features = false, features = ["std", "event", "net", "process"], optional = true }'
        mutations = [
            original.replace(profile_feature, profile_feature.replace(', "rustix/fs"', '')),
            original.replace(feature, feature[:-1] + ', "rustix/fs"]'),
            original.replace(rustix, rustix.replace('"process"]', '"process", "fs"]')),
            original.replace("default = []", 'default = ["linux-gtk-control-evidence"]'),
            original.replace("default = []", 'default = ["linux-gtk-window-tests"]'),
            original.replace("default = []", 'default = ["dep:rustix"]'),
            original.replace(feature + "\n", ""),
            original.replace("linux-gtk-control-evidence", "gtk-control-evidence", 1),
            original.replace(feature, 'linux-gtk-control-evidence = ["dep:gtk", "dep:session"]'),
            original.replace(feature, 'linux-gtk-control-evidence = ["dep:session", "dep:gtk", "dep:contract"]'),
            original.replace(feature, feature[:-1] + ', "production"]'),
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")'),
            original.replace(gtk, gtk.replace('version = "=0.10.3"', 'version = "0.10.3"')),
            original.replace(gtk, gtk.replace('version = "=0.10.3"', 'version = "=0.10.2"')),
            original.replace(gtk, gtk.replace("default-features = false", "default-features = true")),
            original.replace(gtk, gtk.replace('["v4_14"]', '["v4_14", "unsafe-assume-initialized"]')),
            original.replace(gtk, gtk.replace("optional = true", "optional = false")),
            original.replace(session, session.replace('path = "../secure-client-session"', 'path = "../secure-client-channel"')),
            original.replace(session, session.replace('["linux-gui-peer-evidence"]', '[]')),
            original.replace(contract, contract.replace('path = "../secure-client-contract"', 'path = "../secure-client-session"')),
            original.replace(contract, contract.replace('["response-contract-evidence"]', '["command-contract-evidence"]')),
            original.replace(window_feature + "\n", ""),
            original.replace("linux-gtk-window-tests", "gtk-window-tests", 1),
            original.replace(window_feature, 'linux-gtk-window-tests = ["linux-gtk-control-evidence", "session/linux-client-attachment-evidence", "dep:sha2"]'),
            original.replace(window_feature, 'linux-gtk-window-tests = ["linux-gtk-control-evidence", "dep:sha2", "dep:rustix"]'),
            original.replace(window_feature, 'linux-gtk-window-tests = ["session/linux-client-attachment-evidence", "linux-gtk-control-evidence", "dep:sha2", "dep:rustix"]'),
            original.replace(window_feature, 'linux-gtk-window-tests = ["linux-gtk-control-evidence", "linux-client-attachment-evidence", "dep:sha2", "dep:rustix"]'),
            original.replace(window_feature, window_feature[:-1] + ', "production"]'),
            original.replace(profile_feature, 'linux-gtk-profile-evidence = []'),
            original.replace(profile_feature, 'linux-gtk-profile-evidence = ["linux-gtk-control-evidence"]'),
            original.replace(profile_feature, 'linux-gtk-profile-evidence = ["linux-gtk-control-evidence", "production"]'),
            original.replace(profile_window_feature, 'linux-gtk-profile-window-tests = ["linux-gtk-window-tests"]'),
            original.replace(profile_window_feature, profile_window_feature.replace("linux-gtk-profile-evidence", "linux-gtk-control-evidence")),
            original.replace(profile_window_feature, profile_window_feature + ', "production"]'),
            original.replace(client_feature + "\n", ""),
            original.replace(client_feature, 'linux-gtk-profile-client = []'),
            original.replace(client_feature, 'linux-gtk-profile-client = ["linux-gtk-profile-evidence"]'),
            original.replace(client_feature, 'linux-gtk-profile-client = ["linux-gtk-renderer-startup-evidence", "production"]'),
            original.replace(renderer_feature, renderer_feature.replace("session/linux-renderer-startup-evidence", "session/linux-gui-peer-evidence")),
            original.replace(sha2, sha2.replace('version = "=0.10.9"', 'version = "0.10.9"')),
            original.replace(sha2, sha2.replace('version = "=0.10.9"', 'version = "=0.10.8"')),
            original.replace(sha2, sha2.replace("default-features = false", "default-features = true")),
            original.replace(sha2, sha2.replace("default-features = false", "default-features = 0")),
            original.replace(sha2, sha2.replace("features = []", 'features = ["std"]')),
            original.replace(sha2, sha2.replace("optional = true", "optional = false")),
            original.replace(sha2, sha2.replace("optional = true", "optional = 1")),
            original.replace(rustix + "\n", ""),
            original.replace(rustix, rustix.replace('version = "=1.1.6"', 'version = "1.1.6"')),
            original.replace(rustix, rustix.replace('version = "=1.1.6"', 'version = "=1.1.3"')),
            original.replace(rustix, rustix.replace("default-features = false", "default-features = true")),
            original.replace(rustix, rustix.replace("optional = true", "optional = false")),
            original.replace(rustix, rustix.replace('["std", "event", "net", "process"]', '["std", "event", "process"]')),
            original.replace(rustix, rustix.replace('["std", "event", "net", "process"]', '["event", "std", "net", "process"]')),
            original.replace(feature, feature[:-1] + ', "dep:rustix"]'),
            original.replace("default = []", 'default = ["linux-gtk-creation-prompt-client"]'),
            original.replace(creation_client_feature, creation_client_feature.replace(
                "endpoint/native-linux-profile-creation-ceremony-evidence", "endpoint/native-linux-authentication-host-tests")),
            original.replace(creation_client_feature, creation_client_feature[:-1] + ', "production"]'),
            original.replace(creation_client_feature + "\n", ""),
        ]
        without_gtk = original.replace(gtk + "\n", "")
        mutations.extend(
            (
                without_gtk + "\n[dependencies]\n" + gtk + "\n",
                without_gtk + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + gtk + "\n",
                original.replace(contract + "\n", contract + '\nextra = { version = "=1.0.0", default-features = false }\n'),
                original.replace(sha2 + "\n", "") + "\n[dependencies]\n" + sha2 + "\n",
                original.replace(sha2 + "\n", "") + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + sha2 + "\n",
                original.replace(rustix + "\n", "") + "\n[dependencies]\n" + rustix + "\n",
                original.replace(rustix + "\n", "") + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + rustix + "\n",
            )
        )
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-gtk-control" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_gtk_control_window_fixture_bin_is_exact(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        block = '''[[bin]]
name = "wobbegong-gtk-window-peer-fixture"
path = "tests/support/gtk-window.rs"
required-features = ["linux-gtk-window-tests"]
test = false
bench = false
'''
        profile_block = '''[[bin]]
name = "wobbegong-gtk-profile-peer-fixture"
path = "tests/support/gtk-profile-window.rs"
required-features = ["linux-gtk-profile-window-tests"]
test = false
bench = false
'''
        client_block = '''[[bin]]
name = "wobbegong-encrypted-profile-client"
path = "src/bin/encrypted-profile-client.rs"
required-features = ["linux-gtk-profile-client"]
test = false
bench = false
'''
        mutations = (
            original.replace(block, ""),
            original.replace(block, block.replace("wobbegong-gtk-window-peer-fixture", "other")),
            original.replace(block, block.replace("tests/support/gtk-window.rs", "src/main.rs")),
            original.replace(block, block.replace('["linux-gtk-window-tests"]', '["linux-gtk-control-evidence"]')),
            original.replace(block, block.replace("test = false", "test = true")),
            original.replace(block, block.replace("bench = false", "bench = true")),
            original.replace(block, block + block),
            original.replace(profile_block, ""),
            original.replace(profile_block, profile_block.replace("wobbegong-gtk-profile-peer-fixture", "other-profile")),
            original.replace(profile_block, profile_block.replace("tests/support/gtk-profile-window.rs", "src/main.rs")),
            original.replace(profile_block, profile_block.replace("linux-gtk-profile-window-tests", "linux-gtk-profile-evidence")),
            original.replace(profile_block, profile_block.replace("test = false", "test = true")),
            original.replace(profile_block, profile_block.replace("bench = false", "bench = true")),
            original.replace(profile_block, profile_block + profile_block),
            original.replace(client_block, ""),
            original.replace(client_block, client_block.replace("wobbegong-encrypted-profile-client", "other-profile-client")),
            original.replace(client_block, client_block.replace("src/bin/encrypted-profile-client.rs", "src/main.rs")),
            original.replace(client_block, client_block.replace("linux-gtk-profile-client", "linux-gtk-profile-window-tests")),
            original.replace(client_block, client_block.replace("test = false", "test = true")),
            original.replace(client_block, client_block.replace("bench = false", "bench = true")),
            original.replace(client_block, client_block + client_block),
        )
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("GTK window fixture bin shape" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_gtk_control_gate_and_source_guards_are_exact(self) -> None:
        path = "crates/secure-client-gtk-control/src/lib.rs"
        original = GTK_CONTROL_SOURCE
        guard = '#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]'
        export = "pub use surface::{GtkControlErrorV1, GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};"
        mutations = [
            original.replace("PRODUCTION_GTK_CONTROL_ENABLED: bool = false", "PRODUCTION_GTK_CONTROL_ENABLED: bool = true"),
            original.replace("pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;\n", ""),
            original.replace(
                "pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;",
                "pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;\npub const ARBITRARY_RUNTIME_ENABLED: bool = false;",
            ),
        ]
        for item in ("mod diagnostics;", "mod surface;", export):
            block = guard + "\n" + item
            for replacement in (
                item,
                '#[cfg(target_os = "linux")]\n' + item,
                '#[cfg(feature = "linux-gtk-control-evidence")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                "",
            ):
                mutations.append(original.replace(block, replacement))
        for wrong in (
            "pub use surface::{GtkControlErrorV1};",
            "pub use surface::{GtkDiagnosticSurfaceV1};",
            "pub use surface::{GtkControlErrorV1, GtkDiagnosticSurfaceV1};",
            "pub use surface::{GtkSurfaceMappingV1};",
            "pub use surface::*;",
            "pub use diagnostics::{GtkControlErrorV1, GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};",
        ):
            mutations.append(original.replace(export, wrong))
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("GTK control" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def assert_trusted_desktop_source_guards(self, path, original, feature, export, wrong_exports):
        guard = f'#[cfg(all(target_os = "linux", feature = "{feature}"))]'
        mutations = []
        for item in ("mod trusted_desktop;", export):
            block = guard + "\n" + item
            for replacement in (
                item,
                "",
                '#[cfg(target_os = "linux")]\n' + item,
                f'#[cfg(feature = "{feature}")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                guard.replace(feature, "production") + "\n" + item,
            ):
                mutations.append(original.replace(block, replacement))
            # An intact guarded declaration must not hide a second exposure.
            mutations.append(original + "\n" + item + "\n")
            mutations.append(original + "\n" + block + "\n")
        mutations.append(original + "\npub mod trusted_desktop;\n")
        for wrong in wrong_exports:
            mutations.append(original.replace(export, wrong))
            mutations.append(original + "\n" + wrong + "\n")
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(source=path, mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any(path in error and "trusted-desktop opt-in source boundary"
                                    in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_session_trusted_desktop_module_and_exports_require_exact_child_guard(self):
        self.assert_trusted_desktop_source_guards(
            "crates/secure-client-session/src/lib.rs", SESSION_SOURCE,
            "linux-child-owner-evidence",
            "pub use trusted_desktop::{TrustedDesktopErrorV1, TrustedDesktopWaylandV1};",
            (
                "pub use trusted_desktop::TrustedDesktopErrorV1;",
                "pub use trusted_desktop::TrustedDesktopWaylandV1;",
                "pub use trusted_desktop::{TrustedDesktopWaylandV1, TrustedDesktopErrorV1};",
                "pub use trusted_desktop::*;",
                "pub use child::{TrustedDesktopErrorV1, TrustedDesktopWaylandV1};",
                "pub use crate::trusted_desktop::TrustedDesktopWaylandV1 as AlternateDesktop;",
            ),
        )

    def test_gtk_trusted_desktop_module_and_export_require_exact_control_guard(self):
        self.assert_trusted_desktop_source_guards(
            "crates/secure-client-gtk-control/src/lib.rs", GTK_CONTROL_SOURCE,
            "linux-gtk-control-evidence",
            "pub use trusted_desktop::open_trusted_desktop_wayland_v1;",
            (
                "pub use trusted_desktop::*;",
                "pub use surface::open_trusted_desktop_wayland_v1;",
                "pub use crate::trusted_desktop::open_trusted_desktop_wayland_v1 as alternate_open;",
            ),
        )

    def test_native_backend_rustix_is_exact_required_and_linux_only(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'rustix = { version = "=1.1.6", default-features = false, features = ["fs", "process", "event"] }'
        variants = [
            '',
            'rustix = "=1.1.6"',
            declaration.replace('"=1.1.6"', '"1.1.6"'),
            declaration.replace('"=1.1.6"', '"=1.1.3"'),
            declaration.replace("default-features = false", "default-features = true"),
            declaration.replace("default-features = false", "default-features = 0"),
            declaration.replace("default-features = false, ", ""),
            declaration.replace(" }", ", optional = true }"),
            declaration.replace(" }", ", optional = false }"),
            declaration.replace(" }", ", optional = 1 }"),
            declaration.replace("rustix =", "renamed ="),
            declaration.replace("{ version", '{ package = "other", version'),
        ]
        for features in ('[]', '["fs"]', '["process"]', '["event"]', '["process", "fs", "event"]',
                         '["fs", "process", "std"]', '["fs", "process", "net"]',
                         '["fs", "process", "event", "event"]'):
            variants.append(declaration.replace('["fs", "process", "event"]', features))
        mutations = [original.replace(declaration, variant) for variant in variants]
        without = original.replace(declaration + "\n", "")
        mutations.extend([
            without.replace("[dependencies]\n", "[dependencies]\n" + declaration + "\n"),
            without + '\n[dev-dependencies]\n' + declaration + '\n',
            without + '\n[build-dependencies]\n' + declaration + '\n',
            without + '\n[target.\'cfg(target_os = "windows")\'.dependencies]\n' + declaration + '\n',
            original + '\n[target.\'cfg(target_os = "windows")\'.dependencies]\n' + declaration + '\n',
            without.replace("[target.'cfg(target_os = \"linux\")'.dev-dependencies]\n",
                            "[target.'cfg(target_os = \"linux\")'.dev-dependencies]\n" + declaration + "\n"),
        ])
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("required Linux backend rustix" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_registry_preserves_existing_dependency_graph(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        mutations = [
            original.replace('"=0.4.3"', '"=0.4.2"'),
            original.replace('path = "../secure-repository"', 'path = "../secure-endpoint"'),
            original.replace('"=0.5.0"', '"=0.5.1"'),
            original.replace('features = ["fs", "user"]', 'features = ["fs"]'),
            original.replace('features = ["fs", "user"]', 'features = ["fs", "user", "process"]'),
            original.replace('["native_crypto", "tokio"]', '["tokio"]'),
            original.replace('["bundled-sqlcipher-vendored-openssl", "limits"]', '["bundled"]'),
            original.replace('["macros", "rt", "time"]', '["macros", "rt", "time", "test-util"]'),
            original + '\n[build-dependencies]\n',
            original + '\n[dev-dependencies]\n',
        ]
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("secure-repository-linux:" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_current_dependency_bindings_refuse_each_pre_upgrade_version(self) -> None:
        cases = (
            ("secure-client-age", "1.1.6", "1.1.4", "exact optional Linux rustix"),
            ("secure-client-channel", "1.1.6", "1.1.4", "exact Linux runtime and test rustix"),
            ("secure-client-channel", "0.23.46", "0.23.45", "exact optional rustls"),
            ("secure-client-session", "1.1.6", "1.1.4", "exact optional Linux protocol-owner"),
            ("secure-client-gtk-control", "1.1.6", "1.1.4", "exact optional Linux GTK"),
            ("secure-repository-linux", "1.1.6", "1.1.4", "required Linux backend rustix"),
            ("secure-repository-linux", "6.2.1", "5.19.0", "required Linux backend rustix"),
            ("secure-repository-linux", "1.54.1", "1.53.1", "required Linux backend rustix"),
        )
        self.assertEqual(validate(self.root), [])
        for crate, current, previous, error in cases:
            path = f"crates/{crate}/Cargo.toml"
            original = (self.root / path).read_text()
            needle = f'version = "={current}"'
            self.assertIn(needle, original)
            offset = 0
            for occurrence in range(original.count(needle)):
                start = original.index(needle, offset)
                mutated = original[:start] + original[start:].replace(
                    needle, f'version = "={previous}"', 1
                )
                offset = start + len(needle)
                with self.subTest(crate=crate, current=current, occurrence=occurrence):
                    self.assertNotEqual(mutated, original)
                    self._write(path, mutated)
                    errors = validate(self.root)
                    self.assertTrue(any(error in value for value in errors), errors)
                    self._write(path, original)
                    self.assertEqual(validate(self.root), [])

    def test_vendored_oo7_source_binding_cannot_move_or_fall_back_to_registry(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        declaration = 'path = "../../third_party/oo7-0.5.0", '
        self.assertEqual(original.count(declaration), 1)
        variants = (
            "",
            'path = "../../third_party/other-oo7", ',
            'path = "/tmp/oo7-0.5.0", ',
            'path = "../../third_party/oo7-0.5.0/../oo7-0.5.0", ',
            declaration + 'git = "https://example.invalid/oo7", ',
            declaration + 'package = "other-oo7", ',
        )
        self.assertEqual(validate(self.root), [])
        for replacement in variants:
            with self.subTest(replacement=replacement):
                mutated = original.replace(declaration, replacement)
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("required Linux backend rustix" in value for value in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_zbus_explicit_current_feature_set_remains_exact(self) -> None:
        path = "crates/secure-repository-linux/Cargo.toml"
        original = NATIVE_REPOSITORY_MANIFEST
        required = ["tokio", "proxy", "service", "object-manager", "tracing"]
        declaration = 'features = ["tokio", "proxy", "service", "object-manager", "tracing"]'
        self.assertEqual(original.count(declaration), 1)
        variants = [[], ["tokio"], list(reversed(required)), required + ["tokio"],
                    required + ["async-io"], required + ["blocking-api"]]
        variants += [required[:index] + required[index + 1:] for index in range(len(required))]
        self.assertEqual(validate(self.root), [])
        for features in variants:
            with self.subTest(features=features):
                replacement = "features = [" + ", ".join(f'"{value}"' for value in features) + "]"
                mutated = original.replace(declaration, replacement)
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("required Linux backend rustix" in value for value in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_registry_requires_both_exact_linux_source_guards(self) -> None:
        path = "crates/secure-repository-linux/src/lib.rs"
        original = NATIVE_REPOSITORY_SOURCE
        guard = '#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]'
        export = ('pub use profiles::{\n'
                  '    NativeProfileAttachmentObservationV1, NativeProfileAttachmentV1,\n'
                  '    NativeProfileAttachmentWatchV1, NativeProfileRegistryV1, ProfileRegistryErrorV1,\n'
                  '    ProfileSelectionV1, ProfileSlotIntentV1, ProfileSlotV1,\n};')
        mutations = []
        for item in ("mod profiles;", export):
            for replacement in (
                "", item,
                '#[cfg(feature = "profile-registry-evidence")]\n' + item,
                '#[cfg(target_os = "linux")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace("profile-registry-evidence", "other-evidence") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
            ):
                mutations.append(original.replace(guard + "\n" + item, replacement))
        for name in ("NativeProfileAttachmentObservationV1", "NativeProfileAttachmentV1",
                     "NativeProfileAttachmentWatchV1", "NativeProfileRegistryV1",
                     "ProfileRegistryErrorV1", "ProfileSelectionV1", "ProfileSlotIntentV1",
                     "ProfileSlotV1"):
            mutations.append(original.replace(name, "OtherName"))
        mutations.extend([
            original.replace(export, "pub use profiles::*;"),
            original.replace("mod profiles;", "pub mod profiles;"),
        ])
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("profile-registry opt-in source boundary" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_registry_runtime_gate_must_remain_false(self) -> None:
        path = "crates/secure-repository-linux/src/lib.rs"
        original = NATIVE_REPOSITORY_SOURCE
        declaration = "pub const PROFILE_REGISTRY_RUNTIME_ENABLED: bool = false;"
        for replacement in ("", declaration.replace("false", "true"), "// " + declaration):
            with self.subTest(replacement=replacement):
                self._write(path, original.replace(declaration, replacement))
                errors = validate(self.root)
                self.assertTrue(any("closed profile-registry runtime gate" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_profile_cleanup_exports_require_exact_feature_guard(self) -> None:
        self.assertEqual(validate(self.root), [])
        guard = '#[cfg(feature = "native-linux-core-profile-attachment-evidence")]'
        for path, original in NATIVE_PROFILE_CLEANUP_SOURCES.items():
            export = original.split("\n", 1)[1].rstrip("\n")
            block = guard + "\n" + export
            mutations = [
                original.replace(block, export),
                original.replace(block, guard),
                original.replace(block, ""),
                original.replace(block, '#[cfg(target_os = "linux")]\n' + export),
                original.replace(block, '#[cfg(feature = "native-linux-client-session-evidence")]\n' + export),
                original.replace(block, '#[cfg(any(feature = "native-linux-core-profile-attachment-evidence", test))]\n' + export),
                original + block,
                original + export,
                original + export.replace("NativeProfileSupervisorV1", "NativeProfileSupervisorV1 as SecondSupervisor"),
                original.replace(export, "// " + export),
                original.replace(export, export.replace("NativeProfileCleanupStateV1", "OtherState")),
                original.replace(export, export.replace("NativeProfileSupervisorV1", "OtherType")),
            ]
            with self.subTest(path=path):
                for index, changed in enumerate(mutations):
                    with self.subTest(mutation=index):
                        self._write(path, changed)
                        errors = validate(self.root)
                        self.assertTrue(any("profile-cleanup export guard" in error for error in errors), errors)
                        self._write(path, original)
                        self.assertEqual(validate(self.root), [])

    def test_msrv_is_exact(self) -> None:
        self._write("rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n')
        self.assertTrue(any("channel" in error for error in validate(self.root)))

    def test_missing_member_fails(self) -> None:
        manifest = (self.root / "Cargo.toml").read_text(encoding="utf-8")
        self._write("Cargo.toml", manifest.replace('    "crates/secure-wire"\n', ""))
        self.assertTrue(any("missing secure workspace" in error for error in validate(self.root)))

    def test_identity_wire_member_is_required(self) -> None:
        manifest = (self.root / "Cargo.toml").read_text(encoding="utf-8")
        self._write(
            "Cargo.toml",
            manifest.replace('    "crates/secure-identity-wire",\n', ""),
        )
        self.assertTrue(any("secure-identity-wire" in error for error in validate(self.root)))

    def test_recovery_wire_member_is_required(self) -> None:
        manifest = (self.root / "Cargo.toml").read_text(encoding="utf-8")
        self._write(
            "Cargo.toml",
            manifest.replace('    "crates/secure-recovery-wire",\n', ""),
        )
        self.assertTrue(any("secure-recovery-wire" in error for error in validate(self.root)))

    def test_secure_client_codec_is_required_and_cannot_join_plaintext_client(self) -> None:
        manifest = (self.root / "Cargo.toml").read_text()
        self._write("Cargo.toml", manifest.replace('    "crates/secure-client-contract",\n', ""))
        self.assertTrue(any("missing secure workspace" in error for error in validate(self.root)))
        self._write("clients/wobbegong-local/wobbegong_local/bridge.py", 'dependency = "secure-client-contract"\n')
        self.assertTrue(any("plaintext client references" in error for error in validate(self.root)))

    def test_secure_client_codec_defaults_and_feature_shape_stay_exact(self) -> None:
        path = "crates/secure-client-contract/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        for changed in (
            original.replace("default = []", 'default = ["command-contract-evidence"]'),
            original.replace("command-contract-evidence = []", 'command-contract-evidence = ["production"]'),
            original.replace("default = []", 'default = ["display-bootstrap-v2-evidence"]'),
            original.replace("default = []", 'default = ["renderer-startup-evidence"]'),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]',
                'renderer-startup-evidence = []',
            ),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]',
                'renderer-startup-evidence = ["response-contract-evidence", "production"]',
            ),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]\n',
                "",
            ),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]',
                'renderer-startup-evidence = ["command-contract-evidence"]',
            ),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]',
                'renderer-startup-evidence = ["response-contract-evidence", "response-contract-evidence"]',
            ),
            original.replace(
                'renderer-startup-evidence = ["response-contract-evidence"]',
                'renderer-startup-evidence = "response-contract-evidence"',
            ),
            original.replace("renderer-startup-evidence", "startup-evidence", 1),
            original.replace("display-bootstrap-v2-evidence = []", 'display-bootstrap-v2-evidence = ["command-contract-evidence"]'),
            original.replace("display-bootstrap-v2-evidence = []", 'display-bootstrap-v2-evidence = ["production"]'),
            original.replace("display-bootstrap-v2-evidence = []\n", ""),
            original.replace(
                'response-contract-evidence = ["command-contract-evidence"]',
                "response-contract-evidence = []",
            ),
            original.replace(
                'response-contract-evidence = ["command-contract-evidence"]',
                'response-contract-evidence = ["production"]',
            ),
            original.replace(
                'response-contract-evidence = ["command-contract-evidence"]',
                'response-contract-evidence = ["command-contract-evidence", "production"]',
            ),
            original.replace(
                'response-contract-evidence = ["command-contract-evidence"]',
                'response-contract-evidence = ["command-contract-evidence", "command-contract-evidence"]',
            ),
            original.replace(
                'response-contract-evidence = ["command-contract-evidence"]\n',
                "",
            ),
            original + "production = []\n",
            original.split("[features]")[0],
        ):
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(
                any("exact empty-default" in error for error in validate(self.root))
            )

    def test_secure_client_codec_has_no_dependency_or_native_bridge_edge(self) -> None:
        path = "crates/secure-client-contract/Cargo.toml"
        original = (self.root / path).read_text()
        for section in ("dependencies", "dev-dependencies", "build-dependencies",
                        'target.\'cfg(target_os = "linux")\'.dependencies'):
            self._write(path, original + f'\n[{section}]\nbridge = {{ path = "../secure-endpoint" }}\n')
            self.assertTrue(any("dependency-free" in error for error in validate(self.root)))

    def test_secure_client_age_is_required_and_package_identity_is_exact(self) -> None:
        workspace = (self.root / "Cargo.toml").read_text()
        self._write("Cargo.toml", workspace.replace('    "crates/secure-client-age",\n', ""))
        self.assertTrue(any("secure-client-age" in error for error in validate(self.root)))
        self._write("Cargo.toml", workspace)
        self.assertEqual(validate(self.root), [])

        path = "crates/secure-client-age/Cargo.toml"
        original = (self.root / path).read_text()
        for changed, expected in (
            (
                original.replace("wobbegong-secure-client-age", "wobbegong-secure-client-ages"),
                "package name must remain exact",
            ),
            (
                original.replace('version = "0.1.0"', 'version = "0.1.1"'),
                "package version must remain exact",
            ),
            (
                original.replace("edition.workspace = true", 'edition = "2024"'),
                "edition must remain workspace-owned",
            ),
            (
                original.replace("edition.workspace = true", "edition.workspace = 1"),
                "edition must remain workspace-owned",
            ),
            (
                original.replace("rust-version.workspace = true", 'rust-version = "1.91"'),
                "rust-version must remain workspace-owned",
            ),
        ):
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any(expected in error for error in errors), errors)

    def test_secure_client_age_feature_shape_stays_exact(self) -> None:
        path = "crates/secure-client-age/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        for changed in (
            original.replace("default = []", 'default = ["linux-view-age-evidence"]'),
            original.replace('["dep:rustix"]', "[]"),
            original.replace('["dep:rustix"]', '["dep:rustix", "production"]'),
            original.replace(
                'linux-view-age-evidence = ["dep:rustix"]\n',
                'linux-view-age-evidence = ["dep:rustix"]\nproduction = []\n',
            ),
            original.replace("[features]\n", "[features-renamed]\n"),
        ):
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("view-age evidence feature" in error for error in errors), errors)

    def test_secure_client_age_dependency_and_target_shape_stay_exact(self) -> None:
        path = "crates/secure-client-age/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        mutations = (
            original + '\n[dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[dev-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[build-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")'),
            original.replace('version = "=1.1.6"', 'version = "=1.1.5"'),
            original.replace("default-features = false", "default-features = true"),
            original.replace("default-features = false", "default-features = 0"),
            original.replace('["std", "fs", "time"]', '["std", "fs"]'),
            original.replace("optional = true", "optional = false"),
            original.replace("optional = true", "optional = 1"),
            original.replace("rustix = {", "other = {"),
            original.replace(
                "optional = true }",
                'optional = true }\nextra = { version = "=1.0.0", default-features = false }',
            ),
        )
        for changed in mutations:
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(
                any("secure-client-age" in error for error in errors),
                errors,
            )

    def test_secure_client_age_runtime_gate_must_remain_false(self) -> None:
        path = "crates/secure-client-age/src/lib.rs"
        self._write(path, "pub const SECURE_CLIENT_AGE_RUNTIME_ENABLED: bool = true;\n")
        self.assertTrue(any("closed runtime gate" in error for error in validate(self.root)))

    def test_secure_client_age_cannot_join_plaintext_client(self) -> None:
        self._write(
            "clients/wobbegong-local/wobbegong_local/bridge.py",
            'dependency = "secure-client-age"\n',
        )
        self.assertTrue(any("plaintext client references" in error for error in validate(self.root)))

    def test_authentication_transport_features_and_fixture_cannot_broaden(self):
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        for feature, members in (
            ("tls-authentication-pair-v1-evidence", '["tls-pair-evidence"]'),
            ("linux-authentication-pipe-owner-v1-evidence", '["linux-pipe-owner-evidence", "tls-authentication-pair-v1-evidence"]'),
        ):
            declaration = feature + " = " + members
            for changed in (
                original.replace('default = []', f'default = ["{feature}"]'),
                original.replace(declaration, feature + ' = []'),
                original.replace(declaration, declaration.replace(feature, "production", 1)),
                original.replace(declaration, declaration[:-1] + ', "tls-material-issuer-evidence"]'),
                original.replace(declaration, ""),
            ):
                with self.subTest(feature=feature, changed=changed):
                    self.assertNotEqual(original, changed)
                    self._write(path, changed)
                    self.assertTrue(any("secure-client-channel:" in error for error in validate(self.root)))
        for before, after in (
            ('harness = false', 'harness = true'),
            ('name = "authentication_process"', 'name = "authentication_worker"'),
            ('path = "tests/authentication_process.rs"', 'path = "src/main.rs"'),
            ('required-features = ["linux-authentication-pipe-owner-v1-evidence", "tls-material-issuer-evidence"]', 'required-features = []'),
        ):
            self._write(path, original.replace(before, after))
            self.assertTrue(any("authentication process fixture" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_contact_confirmation_transport_features_remain_separate_and_opt_in(self):
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        for feature, members in (
            ("tls-contact-confirmation-pair-v1-evidence", '["tls-pair-evidence"]'),
            ("linux-contact-confirmation-pipe-owner-v1-evidence", '["linux-pipe-owner-evidence", "tls-contact-confirmation-pair-v1-evidence"]'),
        ):
            declaration = feature + " = " + members
            for changed in (
                original.replace('default = []', f'default = ["{feature}"]'),
                original.replace(declaration, feature + ' = []'),
                original.replace(declaration, ""),
                original.replace(declaration, declaration.replace(feature, "production", 1)),
                original.replace(declaration, declaration[:-1] + ', "tls-authentication-pair-v1-evidence"]'),
                original.replace(declaration, declaration[:-1] + ', "tls-material-issuer-evidence"]'),
            ):
                with self.subTest(feature=feature):
                    self.assertNotEqual(original, changed)
                    self._write(path, changed)
                    self.assertTrue(any("secure-client-channel:" in error for error in validate(self.root)))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_contact_confirmation_transport_exports_have_exact_independent_guards(self):
        path = "crates/secure-client-channel/src/lib.rs"
        for feature, name in (
            ("tls-contact-confirmation-pair-v1-evidence", "ContactConfirmationTlsPairV1"),
            ("linux-contact-confirmation-pipe-owner-v1-evidence", "LinuxContactConfirmationPipeOwnerV1"),
        ):
            for changed in (
                CHANNEL_SOURCE.replace(feature, "tls-pair-evidence"),
                CHANNEL_SOURCE.replace(feature, "tls-authentication-pair-v1-evidence"),
                CHANNEL_SOURCE.replace(feature, "test"),
                CHANNEL_SOURCE.replace(name, "UndeclaredContactConfirmation"),
                CHANNEL_SOURCE + f"\npub use other::{name};\n",
            ):
                with self.subTest(feature=feature):
                    self._write(path, changed)
                    self.assertTrue(any("contact confirmation transport opt-in" in error for error in validate(self.root)))
        self._write(path, CHANNEL_SOURCE)
        self.assertEqual(validate(self.root), [])

    def test_authentication_transport_exports_have_exact_independent_guards(self):
        path = "crates/secure-client-channel/src/lib.rs"
        for feature, name in (
            ("tls-authentication-pair-v1-evidence", "AuthenticationTlsPairV1"),
            ("linux-authentication-pipe-owner-v1-evidence", "LinuxAuthenticationPipeOwnerV1"),
        ):
            original = CHANNEL_SOURCE
            for changed in (
                original.replace(feature, "tls-pair-evidence"),
                original.replace(feature, "test"),
                original.replace(name, "UndeclaredAuthentication"),
                original + f"\npub use other::{name};\n",
            ):
                self._write(path, changed)
                self.assertTrue(any("authentication transport opt-in" in error for error in validate(self.root)))
        self._write(path, CHANNEL_SOURCE)
        self.assertEqual(validate(self.root), [])

    def test_secure_client_channel_is_required_and_package_identity_is_exact(self) -> None:
        workspace = (self.root / "Cargo.toml").read_text()
        self._write("Cargo.toml", workspace.replace('    "crates/secure-client-channel",\n', ""))
        self.assertTrue(any("secure-client-channel" in error for error in validate(self.root)))
        self._write("Cargo.toml", workspace)
        self.assertEqual(validate(self.root), [])

        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        for changed, expected in (
            (
                original.replace("wobbegong-secure-client-channel", "wobbegong-secure-client-channels"),
                "package name must remain exact",
            ),
            (original.replace('version = "0.1.0"', 'version = "0.1.1"'), "package version must remain exact"),
            (original.replace("edition.workspace = true", 'edition = "2024"'), "edition must remain workspace-owned"),
            (original.replace("edition.workspace = true", "edition.workspace = 1"), "edition must remain workspace-owned"),
            (original.replace("rust-version.workspace = true", 'rust-version = "1.91"'), "rust-version must remain workspace-owned"),
            (original.replace("rust-version.workspace = true", "rust-version.workspace = 1"), "rust-version must remain workspace-owned"),
            (original.replace("publish = false", "publish = true"), "publish = false"),
        ):
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any(expected in error for error in errors), errors)

    def test_secure_client_channel_feature_shape_stays_exact(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        for changed in (
            original.replace("default = []", 'default = ["tls-pair-evidence"]'),
            original.replace('["dep:rustls", "dep:subtle", "dep:zeroize"]', '["dep:rustls", "dep:zeroize"]'),
            original.replace('["dep:rustls", "dep:subtle", "dep:zeroize"]', '["dep:subtle", "dep:rustls", "dep:zeroize"]'),
            original.replace(
                '["tls-pair-evidence", "dep:rustix"]',
                '["dep:rustix"]',
            ),
            original.replace(
                '["tls-pair-evidence", "dep:rustix"]',
                '["dep:rustix", "tls-pair-evidence"]',
            ),
            original.replace("[features]", "[features-renamed]"),
            original.replace(
                'tls-pair-evidence = ["dep:rustls", "dep:subtle", "dep:zeroize"]\n',
                'tls-pair-evidence = ["dep:rustls", "dep:subtle", "dep:zeroize"]\nproduction = []\n',
            ),
        ):
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)

    def test_display_tls_feature_cannot_activate_by_default_or_alias(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "tls-display-pair-v2-evidence"
        declaration = feature + ' = ["tls-pair-evidence"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace(declaration, declaration + f'\nalias = ["{feature}"]'),
            original.replace("default = []", 'default = ["alias"]').replace(
                declaration, declaration + f'\nalias = ["{feature}"]'),
        ]
        for existing in (
            'tls-pair-evidence = ["dep:rustls", "dep:subtle", "dep:zeroize"]',
            'linux-pipe-owner-evidence = ["tls-pair-evidence", "dep:rustix"]',
            'tls-material-issuer-evidence = ["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom"]',
        ):
            self.assertEqual(original.count(existing), 1)
            mutations.append(original.replace(existing, existing[:-1] + f', "{feature}"]'))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_tls_feature_has_only_the_exact_v1_dependency_edge(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "tls-display-pair-v2-evidence"
        declaration = feature + ' = ["tls-pair-evidence"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace(declaration + "\n", ""),
            original.replace(declaration, declaration.replace(feature, "tls-display-pair-evidence", 1)),
        ]
        for members in (
            '[]', 'true', '1', '"tls-pair-evidence"',
            '["tls-pairs-evidence"]', '["dep:tls-pair-evidence"]',
            '["dep:rustls", "dep:subtle", "dep:zeroize"]',
            '["tls-pair-evidence", "tls-pair-evidence"]',
            '["tls-pair-evidence", "linux-pipe-owner-evidence"]',
            '["linux-pipe-owner-evidence", "tls-pair-evidence"]',
            '["tls-pair-evidence", "tls-material-issuer-evidence"]',
            '["tls-pair-evidence", "dep:rustls"]',
            '["tls-pair-evidence", "rustls/aws_lc_rs"]',
        ):
            mutations.append(original.replace(declaration, feature + " = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_tls_export_requires_its_exact_feature_guard(self) -> None:
        path = "crates/secure-client-channel/src/lib.rs"
        original = CHANNEL_SOURCE
        guard = '#[cfg(feature = "tls-display-pair-v2-evidence")]'
        export = "pub use tls::DisplayTlsPairV2;"
        block = guard + "\n" + export
        self.assertEqual(original.count(block), 1)
        self.assertEqual(validate(self.root), [])
        replacements = [
            "", guard, export, "// " + guard + "\n" + export,
            '#[cfg(feature = "tls-pair-evidence")]\n' + export,
            '#[cfg(feature = "tls-material-issuer-evidence")]\n' + export,
            '#[cfg(feature = "tls-display-pair-evidence")]\n' + export,
            '#[cfg(test)]\n' + export,
            '#[cfg(any(feature = "tls-display-pair-v2-evidence", test))]\n' + export,
            '#[cfg(not(feature = "tls-display-pair-v2-evidence"))]\n' + export,
            '#[cfg(all(target_os = "windows", feature = "tls-display-pair-v2-evidence"))]\n' + export,
            guard + "\n// " + export,
            guard + "\nuse tls::DisplayTlsPairV2;",
            guard + "\npub use tls::*;",
            guard + "\npub use tls::SecureClientTlsPairV1;",
            guard + "\npub use issuer::DisplayTlsPairV2;",
            guard + "\npub use tls::DisplayTlsPairV2 as DisplayTlsPairV1;",
        ]
        for index, replacement in enumerate(replacements):
            with self.subTest(mutation=index):
                changed = original.replace(block, replacement)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("exact display TLS v2 opt-in source boundary missing" in error
                                    for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_pipe_feature_cannot_activate_by_default_or_other_features(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-display-pipe-owner-v2-evidence"
        declaration = feature + ' = ["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace(declaration, declaration + f'\nalias = ["{feature}"]'),
            original.replace("default = []", 'default = ["alias"]').replace(
                declaration, declaration + f'\nalias = ["{feature}"]'),
        ]
        for existing in (
            'tls-pair-evidence = ["dep:rustls", "dep:subtle", "dep:zeroize"]',
            'tls-display-pair-v2-evidence = ["tls-pair-evidence"]',
            'linux-pipe-owner-evidence = ["tls-pair-evidence", "dep:rustix"]',
            'tls-material-issuer-evidence = ["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom"]',
        ):
            self.assertEqual(original.count(existing), 1)
            mutations.append(original.replace(existing, existing[:-1] + f', "{feature}"]'))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_pipe_feature_requires_only_both_exact_ordered_edges(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-display-pipe-owner-v2-evidence"
        declaration = feature + ' = ["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace(declaration + "\n", ""),
            original.replace(declaration, declaration.replace(feature, "display-pipe-owner-v2-evidence", 1)),
        ]
        for members in (
            '[]', 'true', '1', '"linux-pipe-owner-evidence"',
            '["linux-pipe-owner-evidence"]',
            '["tls-display-pair-v2-evidence"]',
            '["tls-display-pair-v2-evidence", "linux-pipe-owner-evidence"]',
            '["linux-pipe-owner-evidence", "tls-pair-evidence"]',
            '["dep:rustix", "tls-display-pair-v2-evidence"]',
            '["dep:linux-pipe-owner-evidence", "tls-display-pair-v2-evidence"]',
            '["linux-pipe-owner-evidence", "dep:tls-display-pair-v2-evidence"]',
            '["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence", "linux-pipe-owner-evidence"]',
            '["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence", "tls-display-pair-v2-evidence"]',
            '["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence", "tls-material-issuer-evidence"]',
            '["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence", "dep:rustix"]',
            '["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence", "rustls/aws_lc_rs"]',
        ):
            mutations.append(original.replace(declaration, feature + " = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_pipe_export_requires_one_exact_linux_feature_guard(self) -> None:
        path = "crates/secure-client-channel/src/lib.rs"
        original = CHANNEL_SOURCE
        feature = "linux-display-pipe-owner-v2-evidence"
        guard = f'#[cfg(all(target_os = "linux", feature = "{feature}"))]'
        export = "pub use linux_owner::LinuxDisplayPipeOwnerV2;"
        block = guard + "\n" + export
        self.assertEqual(original.count(block), 1)
        self.assertEqual(validate(self.root), [])
        replacements = [
            "", guard, export, "// " + guard + "\n" + export,
            f'#[cfg(feature = "{feature}")]\n' + export,
            '#[cfg(target_os = "linux")]\n' + export,
            '#[cfg(test)]\n' + export,
            guard.replace('target_os = "linux"', 'target_os = "windows"') + "\n" + export,
            guard.replace('target_os = "linux"', 'target_family = "unix"') + "\n" + export,
            guard.replace(feature, "linux-pipe-owner-evidence") + "\n" + export,
            guard.replace(feature, "tls-display-pair-v2-evidence") + "\n" + export,
            guard.replace("all(", "any(") + "\n" + export,
            f'#[cfg(any(all(target_os = "linux", feature = "{feature}"), test))]\n' + export,
            f'#[cfg(all(target_os = "linux", not(feature = "{feature}")))]\n' + export,
            guard + "\n// " + export,
            guard + "\nuse linux_owner::LinuxDisplayPipeOwnerV2;",
            guard + "\npub use linux_owner::*;",
            guard + "\npub use linux_owner::LinuxPipeOwnerV1;",
            guard + "\npub use tls::LinuxDisplayPipeOwnerV2;",
            guard + "\npub use linux_owner::LinuxDisplayPipeOwnerV2 as LinuxPipeOwnerV1;",
            block + "\n" + block,
            block + "\n" + export,
            block + "\npub use linux_owner::LinuxDisplayPipeOwnerV2 as OtherDisplayOwner;",
            block + "\npub use linux_owner::{\n    LinuxDisplayPipeOwnerV2,\n};",
            block + "\npub use linux_owner::{\n    LinuxDisplayPipeOwnerV2 as OtherDisplayOwner,\n};",
        ]
        for index, replacement in enumerate(replacements):
            with self.subTest(mutation=index):
                changed = original.replace(block, replacement)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("exact display pipe v2 opt-in source boundary missing or duplicated"
                                    in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_channel_dependencies_stay_exact(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        rustls = 'rustls = { version = "=0.23.46", default-features = false, features = ["std", "ring"], optional = true }'
        mutations = (
            original.replace('version = "=0.23.46"', 'version = "=0.23.43"'),
            original.replace('version = "=2.6.1"', 'version = "=2.6.0"'),
            original.replace('version = "=1.9.0"', 'version = "=1.8.2"'),
            original.replace(rustls, rustls.replace("default-features = false", "default-features = true")),
            original.replace(rustls, rustls.replace("default-features = false", "default-features = 0")),
            original.replace('features = ["std", "ring"]', 'features = ["ring", "std"]'),
            original.replace(rustls, rustls.replace("optional = true", "optional = false")),
            original.replace(rustls, rustls.replace("optional = true", "optional = 1")),
            original.replace("rustls = {", "tokio-rustls = {", 1),
            original.replace("subtle = {", "constant-time-eq = {", 1),
            original.replace("zeroize = {", "secrecy = {", 1),
            original.replace(
                "[dependencies]\n",
                '[dependencies]\nsecure-endpoint = { path = "../secure-endpoint" }\n',
            ),
        )
        for changed in mutations:
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("exact optional rustls, subtle and zeroize" in error for error in errors), errors)

    def test_tls_material_issuer_feature_is_exact_and_default_closed(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'tls-material-issuer-evidence = ["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom"]'
        mutations = [
            original.replace("default = []", 'default = ["tls-material-issuer-evidence"]'),
            original.replace("default = []", 'default = ["dep:rcgen"]'),
            original.replace("default = []", "default = false"),
            original.replace("default = []\n", ""),
            original.replace(declaration, ""),
            original.replace(declaration, declaration.replace("tls-material-issuer-evidence =", "issuer-evidence =")),
            original.replace(declaration, declaration + '\nproduction = ["tls-material-issuer-evidence"]'),
        ]
        for members in (
            '[]', 'true', '1',
            '["dep:rcgen", "dep:time", "dep:getrandom"]',
            '["tls-pair-evidence", "dep:time", "dep:getrandom"]',
            '["tls-pair-evidence", "dep:rcgen", "dep:getrandom"]',
            '["tls-pair-evidence", "dep:rcgen", "dep:time"]',
            '["tls-pair-evidence", "rcgen", "dep:time", "dep:getrandom"]',
            '["dep:rcgen", "tls-pair-evidence", "dep:time", "dep:getrandom"]',
            '["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom", "dep:rcgen"]',
            '["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom", "linux-pipe-owner-evidence"]',
        ):
            mutations.append(original.replace(declaration, "tls-material-issuer-evidence = " + members))
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("TLS-pair evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_tls_material_issuer_dependencies_are_exact_and_optional(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        for name, version, features, changed_features in (
            ("getrandom", "0.4.3", "[]", ('["std"]', '["sys_rng"]', 'false', '0')),
            ("rcgen", "0.14.10", '["ring", "zeroize"]',
             ('[]', '["ring"]', '["zeroize"]', '["zeroize", "ring"]',
              '["ring", "zeroize", "pem"]', '["ring", "zeroize", "aws_lc_rs"]',
              '["ring", "zeroize", "ring"]', 'false', '0')),
            ("time", "0.3.55", '["std"]',
             ('[]', '["std", "local-offset"]', '["std", "formatting"]',
              '["std", "std"]', 'false', '0')),
        ):
            declaration = (f'{name} = {{ version = "={version}", default-features = false, '
                           f'features = {features}, optional = true }}')
            self.assertIn(declaration, original)
            variants = [
                "", f'{name} = "={version}"',
                declaration.replace(f'"={version}"', f'"{version}"'),
                declaration.replace(f'"={version}"', '"=0.0.1"'),
                declaration.replace("default-features = false", "default-features = true"),
                declaration.replace("default-features = false", "default-features = 0"),
                declaration.replace("default-features = false, ", ""),
                declaration.replace("optional = true", "optional = false"),
                declaration.replace("optional = true", "optional = 1"),
                declaration.replace(", optional = true", ""),
                declaration.replace(f"{name} =", "renamed ="),
                declaration.replace("{ version", '{ package = "other-package", version'),
                declaration.replace(f"features = {features}, ", ""),
            ]
            variants.extend(declaration.replace(f"features = {features}", f"features = {values}")
                            for values in changed_features)
            for index, variant in enumerate(variants):
                with self.subTest(dependency=name, mutation=index):
                    mutated = original.replace(declaration, variant)
                    self.assertNotEqual(mutated, original)
                    self._write(path, mutated)
                    errors = validate(self.root)
                    self.assertTrue(any("issuer rcgen, time and getrandom" in error for error in errors), errors)
                    self._write(path, original)
                    self.assertEqual(validate(self.root), [])

    def test_tls_material_issuer_dependencies_cannot_move_to_other_tables(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        for name in ("getrandom", "rcgen", "time"):
            declaration = next(line for line in original.splitlines() if line.startswith(name + " = "))
            without = original.replace(declaration + "\n", "")
            mutations = [
                without + "\n[dev-dependencies]\n" + declaration + "\n",
                without + "\n[build-dependencies]\n" + declaration + "\n",
                without.replace('[target.\'cfg(target_os = "linux")\'.dependencies]\n',
                                '[target.\'cfg(target_os = "linux")\'.dependencies]\n' + declaration + "\n"),
                original + "\n[dev-dependencies]\n" + declaration + "\n",
            ]
            for index, mutated in enumerate(mutations):
                with self.subTest(dependency=name, mutation=index):
                    self.assertNotEqual(mutated, original)
                    self._write(path, mutated)
                    errors = validate(self.root)
                    self.assertTrue(any("secure-client-channel:" in error for error in errors), errors)
                    self._write(path, original)
                    self.assertEqual(validate(self.root), [])

    def test_tls_material_issuer_requires_both_exact_source_guards(self) -> None:
        path = "crates/secure-client-channel/src/lib.rs"
        original = CHANNEL_SOURCE
        guard = '#[cfg(feature = "tls-material-issuer-evidence")]'
        export = "pub use issuer::{IssuedTlsMaterialV1, LocalTlsIdentityV1, TlsIssuerErrorV1, TlsPublicIdentityV1};"
        mutations = []
        for item in ("mod issuer;", export):
            for replacement in (
                "", item, "// " + guard + "\n" + item,
                '#[cfg(feature = "tls-pair-evidence")]\n' + item,
                '#[cfg(test)]\n' + item,
                '#[cfg(any(feature = "tls-material-issuer-evidence", test))]\n' + item,
                '#[cfg(not(feature = "tls-material-issuer-evidence"))]\n' + item,
            ):
                mutations.append(original.replace(guard + "\n" + item, replacement))
        mutations.extend([
            original.replace("mod issuer;", "pub mod issuer;"),
            original.replace(export, "pub use issuer::*;"),
            original.replace("IssuedTlsMaterialV1", "OtherMaterialV1"),
            original.replace("TlsIssuerErrorV1", "OtherIssuerErrorV1"),
            original.replace("LocalTlsIdentityV1, ", ""),
            original.replace(", TlsPublicIdentityV1", ""),
            original.replace(export, "pub use issuer::{TlsIssuerErrorV1, IssuedTlsMaterialV1};"),
        ])
        self.assertEqual(validate(self.root), [])
        for index, mutated in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(mutated, original)
                self._write(path, mutated)
                errors = validate(self.root)
                self.assertTrue(any("exact issuer opt-in source boundary" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_tls_material_issuer_runtime_gate_is_closed(self) -> None:
        path = "crates/secure-client-channel/src/lib.rs"
        original = CHANNEL_SOURCE
        declaration = "pub const SECURE_CLIENT_ISSUER_RUNTIME_ENABLED: bool = false;"
        self.assertEqual(validate(self.root), [])
        for replacement in ("", declaration.replace("false", "true"),
                            "// " + declaration, declaration.replace("ISSUER", "OTHER_ISSUER")):
            with self.subTest(replacement=replacement):
                self._write(path, original.replace(declaration, replacement))
                errors = validate(self.root)
                self.assertTrue(any("closed issuer runtime gate" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_channel_target_and_other_tables_stay_exact(self) -> None:
        path = "crates/secure-client-channel/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        runtime = 'rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "time", "event"], optional = true }'
        development = 'rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "pipe", "net"] }'
        mutations = (
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")'),
            original.replace(
                runtime,
                runtime.replace('version = "=1.1.6"', 'version = "=1.1.5"'),
            ),
            original.replace(
                runtime,
                runtime.replace("default-features = false", "default-features = 0"),
            ),
            original.replace(
                runtime,
                runtime.replace('["std", "fs", "time", "event"]', '["std", "fs", "event", "time"]'),
            ),
            original.replace(
                runtime,
                runtime.replace("optional = true", "optional = 1"),
            ),
            original.replace(
                development,
                development.replace('version = "=1.1.6"', 'version = "=1.1.5"'),
            ),
            original.replace(
                development,
                development.replace("default-features = false", "default-features = 0"),
            ),
            original.replace(
                development,
                development.replace('["std", "fs", "pipe", "net"]', '["std", "pipe", "fs", "net"]'),
            ),
            original + '\n[dev-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[build-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[target.\'cfg(target_os = "linux")\'.build-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
        )
        for changed in mutations:
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("secure-client-channel" in error for error in errors), errors)

    def test_secure_client_channel_runtime_gate_must_remain_false(self) -> None:
        path = "crates/secure-client-channel/src/lib.rs"
        self._write(path, "pub const SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED: bool = true;\n")
        self.assertTrue(any("closed runtime gate" in error for error in validate(self.root)))

    def test_secure_client_channel_cannot_join_plaintext_client(self) -> None:
        self._write(
            "clients/wobbegong-local/wobbegong_local/bridge.py",
            'dependency = "secure-client-channel"\n',
        )
        self.assertTrue(any("plaintext client references" in error for error in validate(self.root)))

    def test_secure_client_session_is_required_and_package_identity_is_exact(self) -> None:
        workspace = (self.root / "Cargo.toml").read_text()
        self._write("Cargo.toml", workspace.replace('    "crates/secure-client-session",\n', ""))
        self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
        self._write("Cargo.toml", workspace)
        self.assertEqual(validate(self.root), [])
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        for changed in (
            original.replace("wobbegong-secure-client-session", "wobbegong-secure-client-sessions", 1),
            original.replace('version = "0.1.0"', 'version = "0.1.1"', 1),
            original.replace("edition.workspace = true", "edition.workspace = 1"),
            original.replace("rust-version.workspace = true", "rust-version.workspace = 1"),
            original.replace("publish = false", "publish = true"),
            original.replace("workspace = true", "workspace = false", 1),
        ):
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))

    def test_secure_client_session_feature_shape_is_exact_and_default_closed(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = '["dep:channel", "dep:contract", "dep:rustix", "dep:zeroize"]'
        for changed in (
            original.replace("default = []", 'default = ["linux-protocol-owner-evidence"]'),
            original.replace(feature, "[]"),
            original.replace(feature, '["dep:contract", "dep:channel", "dep:rustix", "dep:zeroize"]'),
            original.replace(feature, '["dep:channel", "dep:contract", "dep:rustix"]'),
            original.replace(feature, feature[:-1] + ', "production"]'),
            original.replace("linux-protocol-owner-evidence", "protocol-owner-evidence", 1),
            original.replace(
                'linux-retained-storage-evidence = ["linux-protocol-owner-evidence"]',
                'linux-retained-storage-evidence = []',
            ),
            original.replace(
                'linux-retained-storage-evidence = ["linux-protocol-owner-evidence"]',
                'linux-retained-storage-evidence = ["linux-protocol-owner-evidence", "production"]',
            ),
            original.replace("linux-retained-storage-evidence", "retained-storage-evidence", 1),
            original.replace(
                'linux-request-client-evidence = ["linux-retained-storage-evidence"]',
                'linux-request-client-evidence = []',
            ),
            original.replace(
                'linux-request-client-evidence = ["linux-retained-storage-evidence"]',
                'linux-request-client-evidence = ["linux-protocol-owner-evidence"]',
            ),
            original.replace(
                'linux-request-client-evidence = ["linux-retained-storage-evidence"]',
                'linux-request-client-evidence = ["linux-retained-storage-evidence", "production"]',
            ),
            original.replace("linux-request-client-evidence", "request-client-evidence", 1),
        ):
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("protocol-owner evidence" in error for error in errors), errors)

    def test_secure_client_session_renderer_startup_feature_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-renderer-startup-evidence = ["linux-protocol-owner-evidence", "contract/renderer-startup-evidence"]'
        self.assertEqual(validate(self.root), [])
        mutations = (
            original.replace("default = []", 'default = ["linux-renderer-startup-evidence"]'),
            original.replace(declaration + "\n", ""),
            original.replace(declaration, 'linux-renderer-startup-evidence = []'),
            original.replace(declaration, 'linux-renderer-startup-evidence = ["contract/renderer-startup-evidence", "linux-protocol-owner-evidence"]'),
            original.replace(declaration, 'linux-renderer-startup-evidence = ["linux-protocol-owner-evidence", "contract/renderer-startup-evidence", "production"]'),
            original.replace(declaration, 'linux-renderer-startup-evidence = ["linux-protocol-owner-evidence", "linux-protocol-owner-evidence", "contract/renderer-startup-evidence"]'),
            original.replace(declaration, 'linux-renderer-startup-evidence = ["linux-protocol-owner-evidence"]'),
            original.replace(declaration, 'linux-renderer-startup-evidence = "contract/renderer-startup-evidence"'),
            original.replace("linux-renderer-startup-evidence", "renderer-startup-evidence", 1),
            original.replace("contract/renderer-startup-evidence", "response-contract-evidence", 1),
            original.replace("contract/renderer-startup-evidence", "contract?/renderer-startup-evidence", 1),
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("protocol-owner evidence" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_target_dependencies_are_exact(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        self.assertEqual(validate(self.root), [])
        mutations = (
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")', 1),
            original.replace("channel = {", "transport = {", 1),
            original.replace("contract = {", "codec = {", 1),
            original.replace("zeroize = {", "erasure = {", 1),
            original.replace('package = "wobbegong-secure-client-channel"', 'package = "wobbegong-secure-client-contract"'),
            original.replace('path = "../secure-client-channel"', 'path = "../secure-client-contract"'),
            original.replace('["linux-pipe-owner-evidence"]', '[]'),
            original.replace('["response-contract-evidence"]', '["command-contract-evidence"]'),
            original.replace('version = "=1.1.6"', 'version = "=1.1.5"', 1),
            original.replace(
                'rustix = { version = "=1.1.6", default-features = false, features = ["std", "fs", "pipe", "net", "process", "thread"] }',
                'rustix = { version = "=1.1.5", default-features = false, features = ["std", "fs", "pipe", "net", "process", "thread"] }',
            ),
            original.replace('version = "=1.9.0"', 'version = "=1.8.0"'),
            original.replace("default-features = false", "default-features = true", 1),
            original.replace("default-features = false", "default-features = 0", 1),
            original.replace("optional = true", "optional = false", 1),
            original.replace("optional = true", "optional = 1", 1),
            original.replace('["std", "fs", "time", "event"]', '["std", "fs", "event", "time"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "pipe", "fs", "net", "process", "thread"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "net", "thread"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "process", "thread"]'),
            # Namespace entry is needed by the separate Linux test probe only.
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "net", "process"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "net", "thread", "process"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "net", "process", "thread", "thread"]'),
            original.replace('["std", "fs", "pipe", "net", "process", "thread"]', '["std", "fs", "pipe", "net", "process", "thread", "mount"]'),
            original.replace('["std", "fs", "time", "event"]', '["std", "fs", "time", "event", "thread"]'),
            original.replace('["std", "fs", "time", "event"]', '["std", "fs", "time", "event", "net", "process"]'),
            original + '\n[dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[dev-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
            original + '\n[build-dependencies]\nextra = { version = "=1.0.0", default-features = false }\n',
        )
        for changed in mutations:
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            errors = validate(self.root)
            self.assertTrue(any("secure-client-session" in error for error in errors), errors)

    def test_secure_client_session_view_feature_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-client-view-evidence = ["linux-request-client-evidence", "dep:age"]'
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", 'default = ["linux-client-view-evidence"]'),
            original.replace(declaration + "\n", ""),
            original.replace("linux-client-view-evidence", "client-view-evidence", 1),
        ]
        for members in (
            '[]',
            '["linux-request-client-evidence"]',
            '["dep:age"]',
            '["linux-retained-storage-evidence", "dep:age"]',
            '["dep:age", "linux-request-client-evidence"]',
            '["linux-request-client-evidence", "age"]',
            '["linux-request-client-evidence", "dep:age", "production"]',
            '["linux-request-client-evidence", "dep:age", "dep:age"]',
        ):
            mutations.append(original.replace(declaration, "linux-client-view-evidence = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("client-view evidence features" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_age_dependency_is_exact_optional_and_linux_only(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'age = { package = "wobbegong-secure-client-age", path = "../secure-client-age", default-features = false, features = ["linux-view-age-evidence"], optional = true }'
        self.assertEqual(validate(self.root), [])
        changes = (
            "",
            declaration.replace("age = {", "clock = {", 1),
            declaration.replace('package = "wobbegong-secure-client-age"', 'package = "wobbegong-secure-client-channel"'),
            declaration.replace('path = "../secure-client-age"', 'path = "../secure-client-channel"'),
            declaration.replace("default-features = false", "default-features = true"),
            declaration.replace("default-features = false", "default-features = 0"),
            declaration.replace("default-features = false, ", ""),
            declaration.replace("optional = true", "optional = false"),
            declaration.replace("optional = true", "optional = 1"),
            declaration.replace(", optional = true", ""),
            declaration.replace('["linux-view-age-evidence"]', '[]'),
            declaration.replace('["linux-view-age-evidence"]', '["linux-view-age-evidence", "production"]'),
            declaration.replace('path = "../secure-client-age"', 'version = "=0.1.0"'),
        )
        mutations = [original.replace(declaration, changed) for changed in changes]
        without_age = original.replace(declaration + "\n", "")
        mutations.extend((
            without_age + "\n[dependencies]\n" + declaration + "\n",
            without_age + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + declaration + "\n",
            without_age + "\n[target.'cfg(target_os = \"linux\")'.build-dependencies]\n" + declaration + "\n",
        ))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("exact optional Linux protocol-owner dependency graph" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_core_feature_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-core-session-evidence = ["linux-client-view-evidence", "dep:getrandom"]'
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", 'default = ["linux-core-session-evidence"]'),
            original.replace(declaration + "\n", ""),
            original.replace("linux-core-session-evidence", "core-session-evidence", 1),
        ]
        for members in (
            '[]',
            'true',
            '"linux-client-view-evidence"',
            '["linux-client-view-evidence"]',
            '["dep:getrandom"]',
            '["linux-request-client-evidence", "dep:getrandom"]',
            '["dep:getrandom", "linux-client-view-evidence"]',
            '["linux-client-view-evidence", "getrandom"]',
            '["linux-client-view-evidence", "dep:getrandom", "production"]',
            '["linux-client-view-evidence", "dep:getrandom", "dep:getrandom"]',
        ):
            mutations.append(original.replace(declaration, "linux-core-session-evidence = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("core-session evidence feature" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_unlock_context_requires_separate_feature_and_test_only_peer(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'native-linux-core-unlock-context-evidence = ["native-linux-core-profile-attachment-evidence", "wobbegong-secure-client-session/linux-core-unlock-intent-evidence"]'
        tests = 'native-linux-core-unlock-context-tests = ["native-linux-core-unlock-context-evidence", "native-linux-core-profile-attachment-tests"]'
        launcher = 'native-linux-client-launcher-evidence = ["native-linux-core-profile-attachment-evidence", "native-linux-renderer-startup-evidence", "tokio/signal"]'
        mutations = [
            original.replace(feature, ""),
            original.replace(feature, 'native-linux-core-unlock-context-evidence = []'),
            original.replace(tests, ""),
            original.replace(tests, 'native-linux-core-unlock-context-tests = []'),
            original.replace("default = []", 'default = ["native-linux-core-unlock-context-evidence"]'),
            original.replace(launcher, launcher[:-1] + ', "native-linux-core-unlock-context-evidence"]'),
            original.replace('required-features = ["native-linux-core-unlock-context-tests"]', 'required-features = ["native-linux-core-unlock-context-evidence"]'),
            original.replace('name = "wobbegong-client-unlock-context-peer-fixture"', 'name = "wrong-unlock-fixture"'),
        ]
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_native_credential_composition_is_separate_and_exact(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'native-linux-core-credential-composition-tests = ["native-linux-core-unlock-context-tests", "native-linux-authentication-prompt-evidence"]'
        for replacement in ('', 'native-linux-core-credential-composition-tests = []',
                            'native-linux-core-credential-composition-tests = ["native-linux-authentication-prompt-evidence"]',
                            'native-linux-core-credential-composition-tests = ["native-linux-core-unlock-context-tests"]'):
            self._write(path, original.replace(declaration, replacement))
            self.assertTrue(validate(self.root))
        self._write(path, original.replace('default = []', 'default = ["native-linux-core-credential-composition-tests"]'))
        self.assertTrue(validate(self.root))
        self._write(path, original)
        self.assertEqual(validate(self.root), [])

    def test_held_credential_fixture_requires_both_explicit_test_features(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'required-features = ["native-linux-core-unlock-context-tests", "native-linux-authentication-prompt-evidence"]'
        for changed in (
            original.replace(declaration, 'required-features = []'),
            original.replace(declaration, 'required-features = ["native-linux-authentication-prompt-evidence"]'),
            original.replace(declaration, 'required-features = ["native-linux-core-unlock-context-tests"]'),
            original.replace('path = "src/bin/authentication-held-prompt-fixture.rs"', 'path = "src/bin/native-profile-launcher.rs"'),
        ):
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(validate(self.root))
            self._write(path, original)
            self.assertEqual(validate(self.root), [])

    def test_abandonment_peer_requires_exact_explicit_fixture_admission(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        features = ["native-linux-core-attempt-composition-tests",
                    "native-linux-contact-ceremony-prompt-evidence",
                    "native-linux-authentication-host-tests"]
        declaration = 'required-features = [' + ', '.join(f'"{feature}"' for feature in features) + ']'
        block = ('[[bin]]\nname = "wobbegong-client-abandonment-peer-fixture"\n'
                 'path = "src/bin/client-abandonment-peer-fixture.rs"\n' + declaration +
                 '\ntest = false\nbench = false\n')
        self.assertIn(block, original)
        mutations = [original.replace(block, ""), original + "\n" + block]
        for replacement in ("required-features = []", *(
            'required-features = [' + ', '.join(f'"{other}"' for other in features if other != feature) + ']'
            for feature in features
        )):
            mutations.append(original.replace(declaration, replacement))
        for before, after in (
            ('name = "wobbegong-client-abandonment-peer-fixture"', 'name = "other-program"'),
            ('path = "src/bin/client-abandonment-peer-fixture.rs"', 'path = "src/bin/native-profile-launcher.rs"'),
            ('test = false', 'test = true'), ('bench = false', 'bench = true'),
        ):
            mutations.append(original.replace(block, block.replace(before, after)))
        for feature in features:
            mutations.append(original.replace('default = []', f'default = ["{feature}"]'))
            mutations.append(original.replace('native-linux-client-launcher-evidence = [',
                                               f'native-linux-client-launcher-evidence = ["{feature}", '))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_outcome_peer_requires_exact_explicit_fixture_admission(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        features = ["native-linux-core-attempt-composition-tests",
                    "native-linux-contact-ceremony-prompt-evidence",
                    "native-linux-authentication-host-tests"]
        declaration = 'required-features = [' + ', '.join(f'"{feature}"' for feature in features) + ']'
        block = ('[[bin]]\nname = "wobbegong-client-abandonment-outcome-peer-fixture"\n'
                 'path = "src/bin/client-abandonment-outcome-peer-fixture.rs"\n' + declaration +
                 '\ntest = false\nbench = false\n')
        self.assertEqual(original.count(block), 1)
        mutations = [original.replace(block, ""), original + "\n" + block]
        for replacement in ("required-features = []", *(
            'required-features = [' + ', '.join(f'"{other}"' for other in features if other != feature) + ']'
            for feature in features
        )):
            mutations.append(original.replace(block, block.replace(declaration, replacement)))
        for before, after in (
            ('name = "wobbegong-client-abandonment-outcome-peer-fixture"', 'name = "other-program"'),
            ('path = "src/bin/client-abandonment-outcome-peer-fixture.rs"', 'path = "src/bin/native-profile-launcher.rs"'),
            ('test = false', 'test = true'), ('bench = false', 'bench = true'),
        ):
            mutations.append(original.replace(block, block.replace(before, after)))
        for feature in features:
            mutations.append(original.replace('default = []', f'default = ["{feature}"]'))
            mutations.append(original.replace('native-linux-client-launcher-evidence = [',
                                               f'native-linux-client-launcher-evidence = ["{feature}", '))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_repeat_peer_requires_exact_explicit_fixture_admission(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        features = ["native-linux-core-attempt-composition-tests",
                    "native-linux-contact-ceremony-prompt-evidence",
                    "native-linux-authentication-host-tests"]
        declaration = 'required-features = [' + ', '.join(f'"{feature}"' for feature in features) + ']'
        block = ('[[bin]]\nname = "wobbegong-client-abandonment-repeat-peer-fixture"\n'
                 'path = "src/bin/client-abandonment-repeat-peer-fixture.rs"\n' + declaration +
                 '\ntest = false\nbench = false\n')
        self.assertEqual(original.count(block), 1)
        mutations = [original.replace(block, ""), original + "\n" + block]
        for replacement in ("required-features = []", *(
            'required-features = [' + ', '.join(f'"{other}"' for other in features if other != feature) + ']'
            for feature in features
        )):
            mutations.append(original.replace(block, block.replace(declaration, replacement)))
        for before, after in (
            ('name = "wobbegong-client-abandonment-repeat-peer-fixture"', 'name = "other-program"'),
            ('path = "src/bin/client-abandonment-repeat-peer-fixture.rs"', 'path = "src/bin/native-profile-launcher.rs"'),
            ('test = false', 'test = true'), ('bench = false', 'bench = true'),
        ):
            mutations.append(original.replace(block, block.replace(before, after)))
        for feature in features:
            mutations.append(original.replace('default = []', f'default = ["{feature}"]'))
            mutations.append(original.replace('native-linux-client-launcher-evidence = [',
                                               f'native-linux-client-launcher-evidence = ["{feature}", '))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])


    def test_supervised_abandonment_peer_requires_exact_explicit_fixture_admission(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        features = ["native-linux-core-credential-composition-tests",
                    "native-linux-core-attempt-composition-tests",
                    "native-linux-contact-ceremony-prompt-evidence",
                    "native-linux-authentication-host-tests"]
        declaration = 'required-features = [' + ', '.join(f'"{feature}"' for feature in features) + ']'
        block = ('[[bin]]\nname = "wobbegong-client-supervised-abandonment-peer-fixture"\n'
                 'path = "src/bin/client-supervised-abandonment-peer-fixture.rs"\n' + declaration +
                 '\ntest = false\nbench = false\n')
        self.assertEqual(original.count(block), 1)
        mutations = [original.replace(block, ""), original + "\n" + block]
        for replacement in ("required-features = []", *(
            'required-features = [' + ', '.join(f'"{other}"' for other in features if other != feature) + ']'
            for feature in features
        )):
            mutations.append(original.replace(block, block.replace(declaration, replacement)))
        for before, after in (
            ('name = "wobbegong-client-supervised-abandonment-peer-fixture"', 'name = "other-program"'),
            ('path = "src/bin/client-supervised-abandonment-peer-fixture.rs"', 'path = "src/bin/native-profile-launcher.rs"'),
            ('test = false', 'test = true'), ('bench = false', 'bench = true'),
        ):
            mutations.append(original.replace(block, block.replace(before, after)))
        for index, changed in enumerate(mutations):
            with self.subTest(bin_mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertIn("secure-endpoint: client-session fixture bin shape must remain exact and opt-in",
                              validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])
        for feature in features:
            for before, after in (
                ('default = []', f'default = ["{feature}"]'),
                ('native-linux-client-launcher-evidence = [',
                 f'native-linux-client-launcher-evidence = ["{feature}", '),
            ):
                with self.subTest(feature=feature, consumer=before):
                    changed = original.replace(before, after)
                    self.assertNotEqual(changed, original)
                    self._write(path, changed)
                    self.assertTrue(validate(self.root))
                    self._write(path, original)
                    self.assertEqual(validate(self.root), [])

    def test_false_abandonment_consent_peer_cannot_be_ordinary_or_implicitly_enabled(self) -> None:
        path = "crates/secure-endpoint/Cargo.toml"
        original = (self.root / path).read_text()
        block = ('[[bin]]\nname = "wobbegong-authentication-abandonment-peer-fixture"\n'
                 'path = "src/bin/authentication-abandonment-peer-fixture.rs"\n'
                 'required-features = ["native-linux-authentication-host-tests"]\n'
                 'test = false\nbench = false\n')
        self.assertIn(block, original)
        changes = [original.replace(block, ""), original + "\n" + block]
        for before, after in (("native-linux-authentication-host-tests", "native-linux-authentication-host-evidence"),
                              ('required-features = ["native-linux-authentication-host-tests"]', 'required-features = []'),
                              ('test = false', 'test = true'), ('bench = false', 'bench = true'),
                              ('src/bin/authentication-abandonment-peer-fixture.rs', 'src/bin/native-profile-launcher.rs')):
            changes.append(original.replace(block, block.replace(before, after)))
        changes.append(original.replace('default = []', 'default = ["native-linux-authentication-host-tests"]'))
        for changed in changes:
            self._write(path, changed)
            self.assertTrue(validate(self.root))
            self._write(path, original)
            self.assertEqual(validate(self.root), [])

    def test_gtk_abandonment_entry_fixture_requires_exact_separate_test_feature(self) -> None:
        path = "crates/secure-client-gtk-control/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = ('linux-gtk-abandonment-entry-tests = ["linux-gtk-authentication-entry-tests", '
                       '"endpoint/native-linux-authentication-host-tests"]')
        self.assertIn(declaration, original)
        for changed in (
            original.replace(declaration, ''),
            original.replace(declaration, 'linux-gtk-abandonment-entry-tests = []'),
            original.replace(declaration, 'linux-gtk-abandonment-entry-tests = ["linux-gtk-authentication-entry-tests"]'),
            original.replace('default = []', 'default = ["linux-gtk-abandonment-entry-tests"]'),
            original.replace('linux-gtk-authentication-prompt-client = [',
                             'linux-gtk-authentication-prompt-client = ["linux-gtk-abandonment-entry-tests", '),
        ):
            self._write(path, changed)
            self.assertTrue(validate(self.root))
            self._write(path, original)
            self.assertEqual(validate(self.root), [])

    def test_core_unlock_intent_requires_separate_exact_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'linux-core-unlock-intent-evidence = ["linux-core-profile-evidence"]'
        parent = 'linux-core-profile-evidence = ["linux-core-session-evidence", "dep:profiles"]'
        mutations = [
            original.replace(feature, ""),
            original.replace(feature, 'linux-core-unlock-intent-evidence = []'),
            original.replace(feature, feature.replace('"linux-core-profile-evidence"', '"linux-core-session-evidence"')),
            original.replace(feature, feature.replace('"linux-core-profile-evidence"', '"linux-core-profile-evidence", "production"')),
            original.replace(feature, feature.replace("linux-core-unlock-intent-evidence", "unlock-evidence")),
            original.replace("default = []", 'default = ["linux-core-unlock-intent-evidence"]'),
            original.replace(parent, parent[:-1] + ', "linux-core-unlock-intent-evidence"]'),
        ]
        self.assertEqual(validate(self.root), [])
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(validate(self.root))
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_core_profile_feature_and_dependency_are_exact(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'linux-core-profile-evidence = ["linux-core-session-evidence", "dep:profiles"]'
        dependency = ('profiles = { package = "wobbegong-secure-repository-linux", '
                      'path = "../secure-repository-linux", default-features = false, '
                      'features = ["profile-registry-evidence"], optional = true }')
        dev_dependency = ('repository = { package = "wobbegong-secure-repository", '
                          'path = "../secure-repository", default-features = false }')
        mutations = [
            original.replace("default = []", 'default = ["linux-core-profile-evidence"]'),
            original.replace(feature, ""),
            original.replace(feature, 'linux-core-profile-evidence = ["linux-core-session-evidence"]'),
            original.replace(feature, 'linux-core-profile-evidence = ["dep:profiles"]'),
            original.replace(feature, 'linux-core-profile-evidence = ["linux-core-session-evidence", "profiles"]'),
            original.replace(feature, 'linux-core-profile-evidence = ["linux-core-session-evidence", "dep:profiles", "production"]'),
            original.replace(feature, feature.replace("linux-core-profile-evidence", "core-profile-evidence")),
            original.replace(dependency, dependency.replace("profiles =", "registry =")),
            original.replace(dependency, dependency.replace('package = "wobbegong-secure-repository-linux"', 'package = "wobbegong-secure-repository"')),
            original.replace(dependency, dependency.replace('path = "../secure-repository-linux"', 'path = "../secure-repository"')),
            original.replace(dependency, dependency.replace("default-features = false", "default-features = true")),
            original.replace(dependency, dependency.replace('["profile-registry-evidence"]', '[]')),
            original.replace(dependency, dependency.replace("optional = true", "optional = false")),
            original.replace(dependency + "\n", "") + "\n[dependencies]\n" + dependency + "\n",
            original.replace(dependency + "\n", "") + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + dependency + "\n",
            original.replace(dependency + "\n", "") + "\n[target.'cfg(target_os = \"linux\")'.dev-dependencies]\n" + dependency + "\n",
            original.replace(dev_dependency, ""),
            original.replace(dev_dependency, dev_dependency.replace("repository =", "other =")),
            original.replace(dev_dependency, dev_dependency.replace("default-features = false", "default-features = true")),
            original.replace(dev_dependency, dev_dependency.replace('path = "../secure-repository"', 'path = "../secure-client-session"')),
        ]
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_process_test_feature_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-process-tests = ["linux-client-attachment-evidence", "linux-client-exec-evidence"]'
        self.assertEqual(validate(self.root), [])
        mutations = (
            original.replace("default = []", 'default = ["linux-process-tests"]'),
            original.replace(declaration + "\n", ""),
            original.replace(declaration, 'linux-process-tests = ["linux-client-attachment-evidence"]'),
            original.replace(declaration, 'linux-process-tests = ["linux-client-exec-evidence", "linux-client-attachment-evidence"]'),
            original.replace(declaration, 'linux-process-tests = ["linux-client-attachment-evidence", "linux-client-exec-evidence", "production"]'),
            original.replace("linux-process-tests", "process-tests", 1),
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_attachment_feature_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-client-attachment-evidence = ["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]'
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", 'default = ["linux-client-attachment-evidence"]'),
            original.replace(declaration + "\n", ""),
            original.replace("linux-client-attachment-evidence", "client-attachment-evidence", 1),
        ]
        for members in (
            '[]',
            'true',
            '"linux-core-session-evidence"',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence"]',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "rustix/pipe"]',
            '["linux-core-session-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]',
            '["linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]',
            '["linux-child-owner-evidence", "linux-core-session-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "tls-material-issuer-evidence", "rustix/pipe"]',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "pipe"]',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe", "production"]',
            '["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe", "rustix/pipe"]',
        ):
            mutations.append(
                original.replace(declaration, "linux-client-attachment-evidence = " + members)
            )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("client-attachment" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_gui_peer_features_and_bin_are_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'linux-gui-peer-evidence = ["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]'
        tests_feature = 'linux-gui-peer-tests = ["linux-gui-peer-evidence", "linux-process-tests"]'
        bin_block = '''[[bin]]
name = "wobbegong-gui-peer-fixture"
path = "tests/support/gui-peer.rs"
required-features = ["linux-gui-peer-tests"]
test = false
bench = false
'''
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", 'default = ["linux-gui-peer-evidence"]'),
            original.replace("default = []", 'default = ["linux-gui-peer-tests"]'),
            original.replace(feature + "\n", ""),
            original.replace("linux-gui-peer-evidence =", "gui-peer-evidence =", 1),
            original.replace(tests_feature + "\n", ""),
            original.replace("linux-gui-peer-tests =", "gui-peer-tests =", 1),
            original.replace(bin_block, ""),
            original.replace(bin_block, bin_block.replace("wobbegong-gui-peer-fixture", "other")),
            original.replace(bin_block, bin_block.replace("tests/support/gui-peer.rs", "tests/support/other.rs")),
            original.replace(bin_block, bin_block.replace('["linux-gui-peer-tests"]', "[]")),
            original.replace(bin_block, bin_block.replace("test = false", "test = true")),
            original.replace(bin_block, bin_block.replace("bench = false", "bench = true")),
            original.replace(bin_block, bin_block + bin_block),
        ]
        for members in (
            '[]',
            'true',
            '"linux-client-view-evidence"',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence"]',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "rustix/stdio"]',
            '["linux-client-view-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]',
            '["linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]',
            '["linux-child-owner-evidence", "linux-client-view-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "tls-material-issuer-evidence", "rustix/stdio"]',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "stdio"]',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio", "production"]',
            '["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio", "rustix/stdio"]',
        ):
            mutations.append(original.replace(feature, "linux-gui-peer-evidence = " + members))
        for members in (
            '[]',
            'true',
            '["linux-gui-peer-evidence"]',
            '["linux-process-tests"]',
            '["linux-process-tests", "linux-gui-peer-evidence"]',
            '["linux-gui-peer-evidence", "linux-client-attachment-evidence"]',
            '["linux-gui-peer-evidence", "linux-process-tests", "production"]',
            '["linux-gui-peer-evidence", "linux-process-tests", "linux-process-tests"]',
        ):
            mutations.append(original.replace(tests_feature, "linux-gui-peer-tests = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_renderer_peer_bin_is_exact_and_opt_in(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        bin_block = '''[[bin]]
name = "wobbegong-renderer-peer-fixture"
path = "tests/support/renderer-peer.rs"
required-features = ["linux-gui-peer-tests", "linux-renderer-startup-evidence"]
test = false
bench = false
'''
        gate = 'required-features = ["linux-gui-peer-tests", "linux-renderer-startup-evidence"]'
        self.assertEqual(original.count(bin_block), 1)
        self.assertEqual(original.count("[[bin]]"), 6)
        self.assertEqual(validate(self.root), [])
        mutations = [
            ("missing-bin", original.replace(bin_block, "")),
            ("duplicate-bin", original.replace(bin_block, bin_block + bin_block)),
            ("wrong-name", original.replace(bin_block, bin_block.replace(
                "wobbegong-renderer-peer-fixture", "wobbegong-other-peer-fixture"))),
            ("wrong-path", original.replace(bin_block, bin_block.replace(
                "tests/support/renderer-peer.rs", "tests/support/gui-peer.rs"))),
            ("missing-gate", original.replace(bin_block, bin_block.replace(gate + "\n", ""))),
            ("reordered-bin", original.replace(bin_block, "").replace(
                "[[bin]]", bin_block + "\n[[bin]]", 1)),
        ]
        for label, members in (
            ("empty-features", '[]'),
            ("missing-gui-feature", '["linux-renderer-startup-evidence"]'),
            ("missing-renderer-feature", '["linux-gui-peer-tests"]'),
            ("extra-feature", '["linux-gui-peer-tests", "linux-renderer-startup-evidence", "linux-process-tests"]'),
            ("reordered-features", '["linux-renderer-startup-evidence", "linux-gui-peer-tests"]'),
            ("duplicate-gui-feature", '["linux-gui-peer-tests", "linux-renderer-startup-evidence", "linux-gui-peer-tests"]'),
            ("duplicate-renderer-feature", '["linux-gui-peer-tests", "linux-renderer-startup-evidence", "linux-renderer-startup-evidence"]'),
            ("boolean-features", 'true'),
            ("string-features", '"linux-gui-peer-tests"'),
        ):
            mutations.append((label, original.replace(bin_block, bin_block.replace(
                gate, "required-features = " + members))))
        for field in ("test", "bench"):
            declaration = field + " = false"
            mutations.append(("missing-" + field, original.replace(
                bin_block, bin_block.replace(declaration + "\n", ""))))
            for value in ("true", "0", '"false"', "[]", "{}"):
                mutations.append((field + "=" + value, original.replace(
                    bin_block, bin_block.replace(declaration, field + " = " + value))))
        for label, changed in mutations:
            with self.subTest(mutation=label):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertEqual(validate(self.root), [
                    "secure-client-session: launcher fixture bin shape must remain exact and opt-in",
                ])
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_artifact_feature_and_source_boundary_are_exact(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'linux-client-artifact-evidence = ["dep:rustix", "dep:sha2"]'
        for changed in (
            original.replace("default = []", 'default = ["linux-client-artifact-evidence"]'),
            original.replace(declaration, 'linux-client-artifact-evidence = ["dep:sha2"]'),
            original.replace(declaration, 'linux-client-artifact-evidence = ["dep:rustix", "sha2"]'),
            original.replace(declaration, 'linux-client-artifact-evidence = ["dep:rustix", "dep:sha2", "production"]'),
        ):
            self._write(path, changed)
            self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
            self._write(path, original)
        source_path = "crates/secure-client-session/src/lib.rs"
        source = SESSION_SOURCE
        guard = '#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]'
        export = "pub use artifact::{\n    ClientArtifactErrorV1, LinuxClientExecutableV1, MAX_CLIENT_EXECUTABLE_BYTES_V1,\n};"
        for item in ("mod artifact;", export):
            changed = source.replace(guard + "\n" + item, item)
            self._write(source_path, changed)
            self.assertTrue(any("client-artifact opt-in source boundary" in error for error in validate(self.root)))
            self._write(source_path, source)
        changed_source = source.replace(
            "pub const SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED: bool = false;",
            "pub const SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED: bool = true;",
        )
        self._write(source_path, changed_source)
        self.assertTrue(any("closed artifact runtime gate" in error for error in validate(self.root)))
        self._write(source_path, source)

    def test_secure_client_session_child_owner_and_fixture_bin_are_exact(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        child = 'linux-child-owner-evidence = ["linux-client-artifact-evidence", "rustix/net", "rustix/process"]'
        bin_block = '''[[bin]]
name = "wobbegong-client-launcher-peer-fixture"
path = "tests/support/launcher-peer.rs"
required-features = ["linux-process-tests"]
test = false
bench = false
'''
        mutations = (
            original.replace("default = []", 'default = ["linux-child-owner-evidence"]'),
            original.replace(child, 'linux-child-owner-evidence = ["linux-client-artifact-evidence"]'),
            original.replace(child, 'linux-child-owner-evidence = ["linux-client-artifact-evidence", "rustix/process"]'),
            original.replace(bin_block, ""),
            original.replace('name = "wobbegong-client-launcher-peer-fixture"', 'name = "other"'),
            original.replace('path = "tests/support/launcher-peer.rs"', 'path = "tests/support/other.rs"'),
            original.replace('required-features = ["linux-process-tests"]', 'required-features = []'),
            original.replace('test = false', 'test = true'),
            original.replace('bench = false', 'bench = true'),
            original.replace(bin_block, bin_block + bin_block),
        )
        for changed in mutations:
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
            self._write(path, original)

    def test_secure_client_session_child_source_guards_and_gate_are_closed(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        original = SESSION_SOURCE
        guard = '#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]'
        export = "pub use child::{ClientChildErrorV1, ClientChildStopV1, LinuxClientChildV1};"
        for item in ("mod child;", export):
            for replacement in ("", '#[cfg(target_os = "linux")]\n' + item, '#[cfg(feature = "linux-child-owner-evidence")]\n' + item):
                changed = original.replace(guard + "\n" + item, replacement)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(any("child-owner opt-in source boundary" in error for error in validate(self.root)))
                self._write(path, original)
        changed = original.replace("SECURE_CLIENT_CHILD_RUNTIME_ENABLED: bool = false", "SECURE_CLIENT_CHILD_RUNTIME_ENABLED: bool = true")
        self._write(path, changed)
        self.assertTrue(any("closed child runtime gate" in error for error in validate(self.root)))
        self._write(path, original)

    def test_secure_client_session_exec_feature_and_bin_are_exact(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = 'linux-client-exec-evidence = ["linux-child-owner-evidence", "dep:nix"]'
        block = '''[[bin]]
name = "wobbegong-client-exec-evidence"
path = "src/bin/client-exec-evidence.rs"
required-features = ["linux-client-exec-evidence"]
test = false
bench = false
'''
        for changed in (
            original.replace("default = []", 'default = ["linux-client-exec-evidence"]'),
            original.replace(feature, 'linux-client-exec-evidence = ["dep:nix"]'),
            original.replace(feature, 'linux-client-exec-evidence = ["linux-child-owner-evidence", "nix"]'),
            original.replace(block, ""),
            original.replace('name = "wobbegong-client-exec-evidence"', 'name = "other"'),
            original.replace('path = "src/bin/client-exec-evidence.rs"', 'path = "src/bin/other.rs"'),
            original.replace('required-features = ["linux-client-exec-evidence"]', 'required-features = []'),
        ):
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
            self._write(path, original)

    def test_secure_client_session_getrandom_is_exact_optional_and_linux_only(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'getrandom = { version = "=0.4.3", default-features = false, features = [], optional = true }'
        self.assertEqual(validate(self.root), [])
        changes = (
            "",
            declaration.replace("getrandom = {", "entropy = {", 1),
            declaration.replace('version = "=0.4.3"', 'version = "0.4.3"'),
            declaration.replace('version = "=0.4.3"', 'version = "=0.4.2"'),
            declaration.replace('version = "=0.4.3"', 'path = "../getrandom"'),
            declaration.replace("default-features = false", "default-features = true"),
            declaration.replace("default-features = false", "default-features = 0"),
            declaration.replace("default-features = false, ", ""),
            declaration.replace("optional = true", "optional = false"),
            declaration.replace("optional = true", "optional = 1"),
            declaration.replace(", optional = true", ""),
            declaration.replace('features = []', 'features = ["std"]'),
            declaration.replace('features = []', 'features = false'),
            declaration.replace('features = [], ', ''),
        )
        mutations = [original.replace(declaration, changed) for changed in changes]
        without_dependency = original.replace(declaration + "\n", "")
        mutations.extend((
            without_dependency + "\n[dependencies]\n" + declaration + "\n",
            without_dependency + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + declaration + "\n",
            without_dependency.replace(
                "[target.'cfg(target_os = \"linux\")'.dev-dependencies]",
                "[target.'cfg(target_os = \"linux\")'.dev-dependencies]\n" + declaration,
            ),
            without_dependency + "\n[target.'cfg(target_os = \"linux\")'.build-dependencies]\n" + declaration + "\n",
        ))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("exact optional Linux protocol-owner dependency graph" in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_nix_is_exact_optional_and_linux_only(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'nix = { version = "=0.29.0", default-features = false, features = ["fs", "process"], optional = true }'
        changes = (
            declaration.replace("nix = {", "proc = {", 1),
            declaration.replace('version = "=0.29.0"', 'version = "=0.29.1"'),
            declaration.replace('version = "=0.29.0"', 'version = "0.29.0"'),
            declaration.replace('version = "=0.29.0"', 'path = "../nix"'),
            declaration.replace("default-features = false", "default-features = true"),
            declaration.replace("default-features = false", "default-features = 0"),
            declaration.replace("default-features = false, ", ""),
            declaration.replace("optional = true", "optional = false"),
            declaration.replace("optional = true", "optional = 1"),
            declaration.replace(", optional = true", ""),
            declaration.replace('features = ["fs", "process"]', 'features = ["process", "fs"]'),
            declaration.replace('features = ["fs", "process"]', 'features = ["fs"]'),
            declaration.replace('features = ["fs", "process"]', 'features = ["fs", "process", "signal"]'),
            declaration.replace('features = ["fs", "process"]', 'features = false'),
            declaration.replace('features = ["fs", "process"], ', ''),
        )
        mutations = [original.replace(declaration, changed) for changed in changes]
        without_dependency = original.replace(declaration + "\n", "")
        mutations.extend((
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")', 1),
            without_dependency,
            without_dependency + "\n[dependencies]\n" + declaration + "\n",
            without_dependency + "\n[dev-dependencies]\n" + declaration + "\n",
            without_dependency + "\n[build-dependencies]\n" + declaration + "\n",
            without_dependency + "\n[target.'cfg(target_os = \"windows\")'.dependencies]\n" + declaration + "\n",
            without_dependency.replace(
                "[target.'cfg(target_os = \"linux\")'.dev-dependencies]",
                "[target.'cfg(target_os = \"linux\")'.dev-dependencies]\n" + declaration,
            ),
        ))
        for changed in mutations:
            self.assertNotEqual(changed, original)
            self._write(path, changed)
            self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
            self._write(path, original)

    def test_secure_client_session_sha2_is_exact_optional_and_linux_only(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declaration = 'sha2 = { version = "=0.10.9", default-features = false, features = [], optional = true }'
        mutations = (
            original.replace(declaration, declaration.replace('version = "=0.10.9"', 'version = "=0.10.8"')),
            original.replace(declaration, declaration.replace("default-features = false", "default-features = true")),
            original.replace(declaration, declaration.replace("optional = true", "optional = false")),
            original.replace(declaration, declaration.replace('features = []', 'features = ["std"]')),
            original.replace('cfg(target_os = "linux")', 'cfg(target_os = "windows")', 1),
        )
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                self.assertTrue(any("secure-client-session" in error for error in validate(self.root)))
                self._write(path, original)

    def test_secure_client_session_runtime_gate_and_plaintext_isolation(self) -> None:
        self._write(
            "crates/secure-client-session/src/lib.rs",
            "pub const SECURE_CLIENT_SESSION_RUNTIME_ENABLED: bool = true;\n",
        )
        self.assertTrue(any("closed runtime gate" in error for error in validate(self.root)))
        self._write(
            "crates/secure-client-session/src/lib.rs",
            SESSION_SOURCE,
        )
        self.assertEqual(validate(self.root), [])
        self._write(
            "clients/wobbegong-local/wobbegong_local/bridge.py",
            'dependency = "secure-client-session"\n',
        )
        self.assertTrue(any("plaintext client references" in error for error in validate(self.root)))

    def test_secure_client_session_resource_runtime_gate_must_remain_false(self) -> None:
        changed = SESSION_SOURCE.replace(
            "pub const SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED: bool = false;",
            "pub const SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED: bool = true;",
        )
        self.assertNotEqual(changed, SESSION_SOURCE)
        self._write("crates/secure-client-session/src/lib.rs", changed)
        self.assertTrue(any("closed resource runtime gate" in error for error in validate(self.root)))

    def test_secure_client_session_requires_each_linux_opt_in_source_guard(self) -> None:
        guard = '#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]'
        for item in ("mod clock;", "mod linux;", "pub use linux::"):
            for replacement in ("", '#[cfg(target_os = "linux")]', '#[cfg(feature = "linux-protocol-owner-evidence")]', guard.replace("all(", "any(")):
                changed = SESSION_SOURCE.replace(guard + "\n" + item, replacement + "\n" + item)
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write("crates/secure-client-session/src/lib.rs", changed)
                self.assertTrue(any("Linux opt-in source boundary" in error for error in validate(self.root)))

    def test_secure_client_session_requires_retained_storage_source_guards(self) -> None:
        guard = '#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]'
        for item in ("mod retained;", "pub use retained::"):
            for replacement in (
                "",
                '#[cfg(target_os = "linux")]',
                '#[cfg(feature = "linux-retained-storage-evidence")]',
                guard.replace("all(", "any("),
            ):
                changed = SESSION_SOURCE.replace(guard + "\n" + item, replacement + "\n" + item)
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write("crates/secure-client-session/src/lib.rs", changed)
                self.assertTrue(
                    any("retained-storage opt-in source boundary" in error for error in validate(self.root))
                )

    def test_secure_client_session_requires_request_client_source_guards(self) -> None:
        guard = '#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]'
        for item in ("mod request_client;", "pub use request_client::"):
            for replacement in (
                "",
                '#[cfg(target_os = "linux")]',
                '#[cfg(feature = "linux-request-client-evidence")]',
                guard.replace("all(", "any("),
            ):
                changed = SESSION_SOURCE.replace(guard + "\n" + item, replacement + "\n" + item)
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write("crates/secure-client-session/src/lib.rs", changed)
                self.assertTrue(
                    any("request-client opt-in source boundary" in error for error in validate(self.root))
                )

    def test_secure_client_session_requires_exact_client_view_export_guard(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-client-view-evidence"))]'
        export = "pub use request_client::views::{PeerViewEventV1, ViewControlResultV1};"
        block = guard + "\n" + export
        self.assertEqual(validate(self.root), [])
        replacements = [
            export,
            '#[cfg(target_os = "linux")]\n' + export,
            '#[cfg(feature = "linux-client-view-evidence")]\n' + export,
            guard.replace("all(", "any(") + "\n" + export,
            guard.replace('"linux"', '"windows"') + "\n" + export,
            guard.replace("linux-client-view-evidence", "linux-request-client-evidence") + "\n" + export,
            "",
        ]
        for wrong in (
            "pub use request_client::views::{PeerViewEventV1};",
            "pub use request_client::views::{ViewControlResultV1};",
            "pub use request_client::views::*;",
            "pub use request_client::{PeerViewEventV1, ViewControlResultV1};",
        ):
            replacements.append(guard + "\n" + wrong)
        for index, replacement in enumerate(replacements):
            with self.subTest(mutation=index):
                changed = SESSION_SOURCE.replace(block, replacement)
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("client-view opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_requires_both_exact_core_session_guards(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]'
        export = "pub use core_session::{CoreClosureNoticeV1, CoreSessionErrorV1, LinuxCoreSessionV1};"
        self.assertEqual(validate(self.root), [])
        mutations = []
        for item in ("mod core_session;", export):
            block = guard + "\n" + item
            for replacement in (
                item,
                '#[cfg(target_os = "linux")]\n' + item,
                '#[cfg(feature = "linux-core-session-evidence")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                guard.replace("linux-core-session-evidence", "linux-client-view-evidence") + "\n" + item,
                "",
            ):
                mutations.append(SESSION_SOURCE.replace(block, replacement))
        for wrong in (
            "pub use core_session::{CoreSessionErrorV1};",
            "pub use core_session::{LinuxCoreSessionV1};",
            "pub use core_session::*;",
            "pub use request_client::{CoreSessionErrorV1, LinuxCoreSessionV1};",
        ):
            mutations.append(SESSION_SOURCE.replace(export, wrong))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("core-session opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_requires_both_exact_attachment_guards(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]'
        export = (
            "pub use attachment::{\n"
            "    ClientAttachmentErrorV1, ClientAttachmentProgressV1, LinuxClientAttachmentV1,\n"
            "};"
        )
        self.assertEqual(validate(self.root), [])
        mutations = []
        for item in ("mod attachment;", export):
            block = guard + "\n" + item
            for replacement in (
                item,
                '#[cfg(target_os = "linux")]\n' + item,
                '#[cfg(feature = "linux-client-attachment-evidence")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                guard.replace("linux-client-attachment-evidence", "linux-child-owner-evidence") + "\n" + item,
                "",
            ):
                mutations.append(SESSION_SOURCE.replace(block, replacement))
        for wrong in (
            "pub use attachment::{ClientAttachmentErrorV1, LinuxClientAttachmentV1};",
            "pub use attachment::{ClientAttachmentProgressV1, LinuxClientAttachmentV1};",
            "pub use attachment::*;",
            "pub use child::{ClientAttachmentErrorV1, ClientAttachmentProgressV1, LinuxClientAttachmentV1};",
        ):
            mutations.append(SESSION_SOURCE.replace(export, wrong))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("client-attachment opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_core_unlock_intent_export_requires_unique_exact_linux_guard(self) -> None:
        self._check_core_unlock_export_guard("CoreUnlockIntentV1")

    def test_completed_unlock_scope_export_requires_unique_exact_linux_guard(self) -> None:
        self._check_core_unlock_export_guard("CoreCompletedUnlockV1")

    def _check_core_unlock_export_guard(self, name: str) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]'
        export = f"pub use core_session::{name};"
        block = guard + "\n" + export
        replacements = [
            export, guard, "", block + "\n" + block,
            guard.replace('"linux"', '"windows"') + "\n" + export,
            guard.replace("all(", "any(") + "\n" + export,
            guard.replace("linux-core-unlock-intent-evidence", "linux-core-profile-evidence") + "\n" + export,
            guard + "\n" + export.replace("core_session::", "attachment::"),
        ]
        self.assertEqual(validate(self.root), [])
        for index, replacement in enumerate(replacements):
            with self.subTest(mutation=index):
                changed = SESSION_SOURCE.replace(block, replacement)
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("core-unlock-intent opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_profile_exit_export_requires_both_exact_linux_guards(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = (
            "#[cfg(all(\n"
            "    target_os = \"linux\",\n"
            "    feature = \"linux-client-attachment-evidence\",\n"
            "    feature = \"linux-core-profile-evidence\"\n"
            "))]"
        )
        export = "pub use attachment::ClientProfileExitV1;"
        block = guard + "\n" + export
        self.assertEqual(validate(self.root), [])
        mutations = [
            SESSION_SOURCE.replace(block, export),
            SESSION_SOURCE.replace(block, guard),
            SESSION_SOURCE.replace(block, ""),
            SESSION_SOURCE.replace(
                block,
                '#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]\n' + export,
            ),
            SESSION_SOURCE.replace(
                block,
                '#[cfg(all(target_os = "linux", feature = "linux-core-profile-evidence"))]\n' + export,
            ),
            SESSION_SOURCE.replace(
                block,
                guard.replace('target_os = "linux"', 'target_os = "windows"') + "\n" + export,
            ),
            SESSION_SOURCE.replace(
                block,
                guard.replace("linux-client-attachment-evidence", "linux-child-owner-evidence")
                + "\n"
                + export,
            ),
            SESSION_SOURCE.replace(
                block,
                guard.replace("linux-core-profile-evidence", "linux-core-session-evidence")
                + "\n"
                + export,
            ),
            SESSION_SOURCE.replace(block, guard + "\n// " + export),
            SESSION_SOURCE.replace(block, guard + "\npub use attachment::ClientAttachmentProgressV1;"),
            SESSION_SOURCE.replace(block, guard + "\npub use child::ClientProfileExitV1;"),
        ]
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("client-profile-exit opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_secure_client_session_requires_both_exact_gui_peer_guards(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]'
        export = (
            "pub use gui_peer::{\n"
            "    GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, GuiPeerSourceBindingV1, LinuxGuiPeerV1,\n"
            "};"
        )
        self.assertEqual(validate(self.root), [])
        mutations = []
        for item in ("mod gui_peer;", "pub use gui_peer::GuiContentBackingV1;", export):
            block = guard + "\n" + item
            for replacement in (
                item,
                '#[cfg(target_os = "linux")]\n' + item,
                '#[cfg(feature = "linux-gui-peer-evidence")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                guard.replace("linux-gui-peer-evidence", "linux-client-view-evidence") + "\n" + item,
                "",
            ):
                mutations.append(SESSION_SOURCE.replace(block, replacement))
        for wrong in (
            "pub use gui_peer::{GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, LinuxGuiPeerV1};",
            "pub use gui_peer::{GuiPeerErrorV1, GuiPeerProgressV1, LinuxGuiPeerV1};",
            "pub use gui_peer::{GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1};",
            "pub use gui_peer::{GuiCommandQueuedV1, GuiPeerErrorV1, LinuxGuiPeerV1};",
            "pub use gui_peer::*;",
            "pub use attachment::{GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, LinuxGuiPeerV1};",
        ):
            mutations.append(SESSION_SOURCE.replace(export, wrong))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("gui-peer opt-in source boundary" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_display_transcript_feature_is_exact_opt_in_and_not_an_alias(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-display-transcript-v2-evidence"
        declaration = feature + ' = ["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace(declaration + "\n", ""),
            original.replace(declaration, declaration.replace(feature, "display-transcript-v2-evidence", 1)),
            original.replace(declaration, declaration + f'\nalias = ["{feature}"]'),
            original.replace("default = []", 'default = ["alias"]').replace(
                declaration, declaration + f'\nalias = ["{feature}"]'),
            original.replace('linux-retained-storage-evidence = ["linux-protocol-owner-evidence"]',
                             'linux-retained-storage-evidence = ["linux-protocol-owner-evidence", '
                             f'"{feature}"]'),
        ]
        for members in (
            '[]', 'true', '"dep:contract"',
            '["contract/display-bootstrap-v2-evidence", "dep:sha2"]',
            '["dep:contract", "dep:sha2"]',
            '["dep:contract", "contract/display-bootstrap-v2-evidence"]',
            '["contract/display-bootstrap-v2-evidence", "dep:contract", "dep:sha2"]',
            '["dep:sha2", "contract/display-bootstrap-v2-evidence", "dep:contract"]',
            '["contract", "contract/display-bootstrap-v2-evidence", "dep:sha2"]',
            '["dep:contract", "contract/display-bootstrap-v2-evidence", "sha2"]',
            '["dep:contract", "contract?/display-bootstrap-v2-evidence", "dep:sha2"]',
            '["dep:contract", "contract/response-contract-evidence", "dep:sha2"]',
            '["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2", "dep:sha2"]',
            '["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2", "linux-protocol-owner-evidence"]',
            '["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2", "sha2/std"]',
        ):
            mutations.append(original.replace(declaration, feature + " = " + members))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session:" in error and "features" in error
                                    for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_transcript_does_not_widen_existing_dependency_tables(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        declarations = (
            'contract = { package = "wobbegong-secure-client-contract", path = "../secure-client-contract", default-features = false, features = ["response-contract-evidence"], optional = true }',
            'sha2 = { version = "=0.10.9", default-features = false, features = [], optional = true }',
        )
        self.assertEqual(validate(self.root), [])
        mutations = []
        for declaration in declarations:
            self.assertEqual(original.count(declaration), 1)
            name = declaration.split(" =", 1)[0]
            replacements = (
                "",
                declaration.replace("optional = true", "optional = false"),
                declaration.replace(", optional = true", ""),
                declaration.replace("default-features = false", "default-features = true"),
                declaration.replace("default-features = false, ", ""),
                declaration.replace(name + " =", "renamed =", 1),
            )
            mutations.extend(original.replace(declaration, replacement) for replacement in replacements)
            without = original.replace(declaration + "\n", "")
            mutations.extend((
                without + "\n[dependencies]\n" + declaration + "\n",
                without + '\n[target.\'cfg(target_os = "windows")\'.dependencies]\n' + declaration + "\n",
                without + '\n[target.\'cfg(target_os = "linux")\'.build-dependencies]\n' + declaration + "\n",
            ))
        mutations.extend((
            original.replace(declarations[0], declarations[0].replace(
                '["response-contract-evidence"]',
                '["response-contract-evidence", "display-bootstrap-v2-evidence"]')),
            original.replace(declarations[0], declarations[0].replace(
                '["response-contract-evidence"]', '["display-bootstrap-v2-evidence"]')),
            original.replace(declarations[1], declarations[1].replace('features = []', 'features = ["std"]')),
        ))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session:" in error and "dependency graph" in error
                                    for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_transcript_requires_both_exact_linux_source_guards(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        guard = '#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]'
        export = (
            "pub use display_transcript::{\n"
            "    DisplayTranscriptErrorV2, hash_display_offer_v2, hash_display_transcript_v2,\n"
            "    verify_display_ready_bytes_v2,\n};"
        )
        self.assertEqual(validate(self.root), [])
        mutations = []
        for item in ("mod display_transcript;", export):
            block = guard + "\n" + item
            self.assertEqual(SESSION_SOURCE.count(block), 1)
            for replacement in (
                item,
                '#[cfg(target_os = "linux")]\n' + item,
                '#[cfg(feature = "linux-display-transcript-v2-evidence")]\n' + item,
                guard.replace("all(", "any(") + "\n" + item,
                guard.replace('"linux"', '"windows"') + "\n" + item,
                guard.replace("linux-display-transcript-v2-evidence", "linux-protocol-owner-evidence") + "\n" + item,
                guard.replace("linux-display-transcript-v2-evidence", "display-bootstrap-v2-evidence") + "\n" + item,
                "",
            ):
                mutations.append(SESSION_SOURCE.replace(block, replacement))
        for wrong in (
            "pub use display_transcript::*;",
            export.replace("DisplayTranscriptErrorV2, ", ""),
            export.replace("hash_display_offer_v2, ", ""),
            export.replace(" hash_display_transcript_v2,", ""),
            export.replace("    verify_display_ready_bytes_v2,\n", ""),
            export.replace("display_transcript::", "linux::"),
        ):
            mutations.append(SESSION_SOURCE.replace(export, wrong))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, SESSION_SOURCE)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session/src/lib.rs" in error and
                                    "display-transcript" in error for error in errors), errors)
                self._write(path, SESSION_SOURCE)
                self.assertEqual(validate(self.root), [])

    def test_display_transcript_does_not_activate_std(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        old = 'feature = "linux-client-artifact-evidence")))]\nextern crate std;'
        changed = SESSION_SOURCE.replace(old,
            'feature = "linux-client-artifact-evidence", '
            'feature = "linux-display-transcript-v2-evidence")))]\nextern crate std;')
        self.assertEqual(validate(self.root), [])
        self.assertNotEqual(changed, SESSION_SOURCE)
        self._write(path, changed)
        errors = validate(self.root)
        self.assertTrue(any("exact Linux std opt-in source boundary" in error for error in errors), errors)
        self._write(path, SESSION_SOURCE)
        self.assertEqual(validate(self.root), [])

    def test_display_exchange_feature_cannot_activate_by_default_or_alias(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-display-exchange-v2-evidence"
        declaration = feature + ' = ["linux-display-transcript-v2-evidence", "linux-protocol-owner-evidence", "channel/linux-display-pipe-owner-v2-evidence", "channel/tls-material-issuer-evidence"]'
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace("default = []", f'default = ["{feature}"]'),
            original.replace(declaration, declaration + f'\nalias = ["{feature}"]'),
            original.replace("default = []", 'default = ["alias"]').replace(
                declaration, declaration + f'\nalias = ["{feature}"]'),
        ]
        for existing in (
            'linux-protocol-owner-evidence = ["dep:channel", "dep:contract", "dep:rustix", "dep:zeroize"]',
            'linux-display-transcript-v2-evidence = ["dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2"]',
            'linux-core-session-evidence = ["linux-client-view-evidence", "dep:getrandom"]',
            'linux-client-artifact-evidence = ["dep:rustix", "dep:sha2"]',
            'linux-client-attachment-evidence = ["linux-core-session-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/pipe"]',
            'linux-gui-peer-evidence = ["linux-client-view-evidence", "linux-child-owner-evidence", "channel/tls-material-issuer-evidence", "rustix/stdio"]',
        ):
            self.assertEqual(original.count(existing), 1)
            mutations.append(original.replace(existing, existing[:-1] + f', "{feature}"]'))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session:" in error and "features" in error
                                    for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_exchange_feature_requires_four_exact_ordered_edges(self) -> None:
        path = "crates/secure-client-session/Cargo.toml"
        original = (self.root / path).read_text()
        feature = "linux-display-exchange-v2-evidence"
        edges = [
            "linux-display-transcript-v2-evidence",
            "linux-protocol-owner-evidence",
            "channel/linux-display-pipe-owner-v2-evidence",
            "channel/tls-material-issuer-evidence",
        ]
        declaration = feature + " = [" + ", ".join(f'"{edge}"' for edge in edges) + "]"
        self.assertEqual(original.count(declaration), 1)
        self.assertEqual(validate(self.root), [])
        mutations = [
            original.replace(declaration + "\n", ""),
            original.replace(declaration, declaration.replace(feature, "display-exchange-v2-evidence", 1)),
        ]
        for members in ('[]', 'true', '1', '"linux-display-transcript-v2-evidence"'):
            mutations.append(original.replace(declaration, feature + " = " + members))
        variants = []
        for index, edge in enumerate(edges):
            variants.append(edges[:index] + edges[index + 1:])
            variants.append(edges + [edge])
        for index in range(len(edges) - 1):
            reordered = edges.copy()
            reordered[index], reordered[index + 1] = reordered[index + 1], reordered[index]
            variants.append(reordered)
        for index, replacement in (
            (0, "linux-client-view-evidence"),
            (1, "dep:channel"),
            (2, "channel?/linux-display-pipe-owner-v2-evidence"),
            (3, "channel?/tls-material-issuer-evidence"),
            (2, "linux-display-pipe-owner-v2-evidence"),
            (3, "tls-material-issuer-evidence"),
            (2, "channel/linux-pipe-owner-evidence"),
            (3, "channel/tls-pair-evidence"),
        ):
            changed_edges = edges.copy()
            changed_edges[index] = replacement
            variants.append(changed_edges)
        for extra in ("linux-client-attachment-evidence", "dep:channel", "rustix/net"):
            variants.append(edges + [extra])
        for variant in variants:
            changed_declaration = feature + " = [" + ", ".join(f'"{edge}"' for edge in variant) + "]"
            mutations.append(original.replace(declaration, changed_declaration))
        for index, changed in enumerate(mutations):
            with self.subTest(mutation=index):
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("secure-client-session:" in error and "features" in error
                                    for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_display_exchange_export_requires_one_exact_linux_feature_guard(self) -> None:
        path = "crates/secure-client-session/src/lib.rs"
        original = SESSION_SOURCE
        feature = "linux-display-exchange-v2-evidence"
        guard = f'#[cfg(all(target_os = "linux", feature = "{feature}"))]'
        export = (
            "pub use display_transcript::exchange::{\n"
            "    DisplayExchangeErrorV2, DisplayExchangeProgressV2, LinuxDisplayExchangeV2,\n};"
        )
        block = guard + "\n" + export
        self.assertEqual(original.count(block), 1)
        self.assertEqual(validate(self.root), [])
        replacements = [
            "", guard, export, "// " + guard + "\n" + export,
            f'#[cfg(feature = "{feature}")]\n' + export,
            '#[cfg(target_os = "linux")]\n' + export,
            '#[cfg(test)]\n' + export,
            guard.replace('target_os = "linux"', 'target_os = "windows"') + "\n" + export,
            guard.replace('target_os = "linux"', 'target_family = "unix"') + "\n" + export,
            guard.replace(feature, "linux-display-transcript-v2-evidence") + "\n" + export,
            guard.replace(feature, "linux-protocol-owner-evidence") + "\n" + export,
            guard.replace("all(", "any(") + "\n" + export,
            f'#[cfg(any(all(target_os = "linux", feature = "{feature}"), test))]\n' + export,
            f'#[cfg(all(target_os = "linux", not(feature = "{feature}")))]\n' + export,
            guard + "\n" + export.replace("pub use", "use", 1),
            guard + "\npub use display_transcript::exchange::*;",
            guard + "\n" + export.replace("display_transcript::exchange::", "display_transcript::"),
            guard + "\n" + export.replace("display_transcript::exchange::", "linux::"),
            guard + "\n" + export.replace("DisplayExchangeErrorV2, ", ""),
            guard + "\n" + export.replace("DisplayExchangeProgressV2, ", ""),
            guard + "\n" + export.replace(" LinuxDisplayExchangeV2,", ""),
            guard + "\n" + export.replace("DisplayExchangeErrorV2", "DisplayTranscriptErrorV2"),
            guard + "\n" + export.replace("DisplayExchangeProgressV2", "GuiPeerProgressV1"),
            guard + "\n" + export.replace("LinuxDisplayExchangeV2", "LinuxProtocolOwnerV1"),
            guard + "\n" + export.replace("LinuxDisplayExchangeV2,", "LinuxDisplayExchangeV2 as OtherExchange,"),
            block + "\n" + block,
        ]
        for index, replacement in enumerate(replacements):
            with self.subTest(mutation=index):
                changed = original.replace(block, replacement)
                self.assertNotEqual(changed, original)
                self._write(path, changed)
                errors = validate(self.root)
                self.assertTrue(any("exact Linux display-exchange opt-in source boundary missing or duplicated"
                                    in error for error in errors), errors)
                self._write(path, original)
                self.assertEqual(validate(self.root), [])

    def test_external_dependency_requires_table(self) -> None:
        path = "crates/secure-wire/Cargo.toml"
        manifest = (self.root / path).read_text(encoding="utf-8")
        self._write(path, manifest + '\n[dependencies]\nsha2 = "0.10"\n')
        self.assertTrue(any("must use a table" in error for error in validate(self.root)))

    def test_external_dependency_requires_exact_version(self) -> None:
        path = "crates/secure-wire/Cargo.toml"
        manifest = (self.root / path).read_text(encoding="utf-8")
        self._write(
            path,
            manifest + '\n[dependencies]\nsha2 = { version = "0.10.9", default-features = false }\n',
        )
        self.assertTrue(any("not exactly version-pinned" in error for error in validate(self.root)))

    def test_external_dependency_disables_defaults(self) -> None:
        path = "crates/secure-wire/Cargo.toml"
        manifest = (self.root / path).read_text(encoding="utf-8")
        self._write(path, manifest + '\n[dependencies]\nsha2 = { version = "=0.10.9" }\n')
        self.assertTrue(any("disable default features" in error for error in validate(self.root)))

    def test_forbidden_crypto_feature_fails(self) -> None:
        path = "crates/secure-wire/Cargo.toml"
        manifest = (self.root / path).read_text(encoding="utf-8")
        self._write(
            path,
            manifest
            + '\n[dependencies]\ncrypto = { version = "=1.2.3", default-features = false, features = ["draft-pq"] }\n',
        )
        self.assertTrue(any("forbidden feature" in error for error in validate(self.root)))

    def test_production_gate_must_remain_false(self) -> None:
        path = "crates/messaging-core/src/lib.rs"
        source = (self.root / path).read_text(encoding="utf-8")
        self._write(path, source.replace("PRODUCTION_REMOTE_SEND_ENABLED: bool = false", "PRODUCTION_REMOTE_SEND_ENABLED: bool = true"))
        self.assertTrue(any("PRODUCTION_REMOTE_SEND_ENABLED" in error for error in validate(self.root)))

    def test_plaintext_client_dependency_edge_fails(self) -> None:
        self._write(
            "clients/wobbegong-local/wobbegong_local/bridge.py",
            'dependency = "secure-endpoint"\n',
        )
        self.assertTrue(any("plaintext client references" in error for error in validate(self.root)))

    def test_non_loopback_server_change_fails(self) -> None:
        self._write("clients/wobbegong-local/wobbegong_local/server.py", "pass\n")
        self.assertTrue(any("numeric IPv4 loopback" in error for error in validate(self.root)))


if __name__ == "__main__":
    unittest.main()
