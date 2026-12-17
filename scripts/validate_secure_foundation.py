#!/usr/bin/env python3
"""Validate the closed, dependency-isolated Linux secure-text foundation."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path


EXPECTED_MEMBERS = {
    "crates/secure-client-age",
    "crates/secure-client-channel",
    "crates/secure-client-contract",
    "crates/secure-client-gtk-control",
    "crates/secure-client-session",
    "crates/secure-wire",
    "crates/secure-identity",
    "crates/secure-identity-wire",
    "crates/secure-recovery-wire",
    "crates/secure-endpoint",
    "crates/secure-foundation-tests",
    "crates/secure-group",
    "crates/secure-repository",
    "crates/secure-repository-linux",
    "crates/carrier-api",
    "crates/carrier-file",
    "crates/carrier-host",
    "crates/carrier-quic",
}
EXTERNAL_DEPENDENCY_SECTIONS = {
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
}
FORBIDDEN_CRYPTO_FEATURE_FRAGMENTS = {
    "debug",
    "draft",
    "experimental",
    "libolm-compat",
    "post-quantum",
    "pq",
    "test-utils",
}
PRODUCTION_GATES = (
    "ENDPOINT_ENCRYPTION_AVAILABLE",
    "PATH_ENCRYPTION_AVAILABLE",
    "ENCRYPTED_LOCAL_STATE_AVAILABLE",
    "PRODUCTION_REMOTE_SEND_ENABLED",
)

NATIVE_REPOSITORY_FEATURES = {
    "default": [],
    "profile-registry-evidence": [],
    "profile-creation-evidence": ["profile-registry-evidence"],
    "profile-initialization-evidence": ["profile-creation-evidence"],
    "profile-open-evidence": ["profile-registry-evidence"],
}
NATIVE_REPOSITORY_DEPENDENCIES = {
    "getrandom": {"version": "=0.4.3", "default-features": False, "features": []},
    "wobbegong-secure-repository": {"path": "../secure-repository"},
}
NATIVE_REPOSITORY_TARGET = {
    'cfg(target_os = "linux")': {
        "dependencies": {
            "hmac": {"version": "=0.12.1", "default-features": False, "features": []},
            "nix": {"version": "=0.29.0", "default-features": False, "features": ["fs", "user"]},
            "oo7": {"path": "../../third_party/oo7-0.5.0", "version": "=0.5.0", "default-features": False, "features": ["native_crypto", "tokio"]},
            "rusqlite": {"version": "=0.42.0", "default-features": False, "features": ["bundled-sqlcipher-vendored-openssl", "limits"]},
            # The bounded backend writer uses event/process/fs without profile
            # opt-in. Keep this required dependency Linux-only and exact.
            "rustix": {"version": "=1.1.6", "default-features": False, "features": ["fs", "process", "event"]},
            "sha2": {"version": "=0.10.9", "default-features": False, "features": []},
            "zeroize": {"version": "=1.9.0", "default-features": False, "features": []},
            "zbus": {"version": "=6.2.1", "default-features": False, "features": ["tokio", "proxy", "service", "object-manager", "tracing"]},
        },
        "dev-dependencies": {
            "tokio": {"version": "=1.54.1", "default-features": False, "features": ["macros", "rt", "time"]},
        },
    },
}

NATIVE_PROFILE_CLEANUP_GUARD = '#[cfg(feature = "native-linux-core-profile-attachment-evidence")]'
NATIVE_PROFILE_CLEANUP_EXPORTS = {
    "crates/secure-endpoint/src/integration_evidence/native_logind/client.rs":
        "pub use enabled::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};",
    "crates/secure-endpoint/src/integration_evidence/native_logind.rs":
        "pub use client::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};",
    "crates/secure-endpoint/src/integration_evidence/native_lifecycle.rs":
        "pub use logind::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};",
}

SECURE_CLIENT_AGE_FEATURES = {
    "default": [],
    "linux-view-age-evidence": ["dep:rustix"],
}
SECURE_CLIENT_AGE_TARGET = {
    'cfg(target_os = "linux")': {
        "dependencies": {
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "fs", "time"],
                "optional": True,
            }
        }
    }
}
SECURE_CLIENT_CHANNEL_FEATURES = {
    "default": [],
    "tls-pair-evidence": ["dep:rustls", "dep:subtle", "dep:zeroize"],
    "tls-display-pair-v2-evidence": ["tls-pair-evidence"],
    "tls-authentication-pair-v1-evidence": ["tls-pair-evidence"],
    "tls-contact-confirmation-pair-v1-evidence": ["tls-pair-evidence"],
    "linux-pipe-owner-evidence": ["tls-pair-evidence", "dep:rustix"],
    "linux-display-pipe-owner-v2-evidence": ["linux-pipe-owner-evidence", "tls-display-pair-v2-evidence"],
    "linux-authentication-pipe-owner-v1-evidence": ["linux-pipe-owner-evidence", "tls-authentication-pair-v1-evidence"],
    "linux-contact-confirmation-pipe-owner-v1-evidence": ["linux-pipe-owner-evidence", "tls-contact-confirmation-pair-v1-evidence"],
    "tls-material-issuer-evidence": ["tls-pair-evidence", "dep:rcgen", "dep:time", "dep:getrandom"],
}
SECURE_CLIENT_CHANNEL_DEPENDENCIES = {
    "getrandom": {
        "version": "=0.4.3",
        "default-features": False,
        "features": [],
        "optional": True,
    },
    "rcgen": {
        "version": "=0.14.10",
        "default-features": False,
        "features": ["ring", "zeroize"],
        "optional": True,
    },
    "time": {
        "version": "=0.3.55",
        "default-features": False,
        "features": ["std"],
        "optional": True,
    },
    "rustls": {
        "version": "=0.23.46",
        "default-features": False,
        "features": ["std", "ring"],
        "optional": True,
    },
    "subtle": {
        "version": "=2.6.1",
        "default-features": False,
        "features": [],
        "optional": True,
    },
    "zeroize": {
        "version": "=1.9.0",
        "default-features": False,
        "features": ["alloc"],
        "optional": True,
    },
}
SECURE_CLIENT_CHANNEL_TARGET = {
    'cfg(target_os = "linux")': {
        "dependencies": {
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "fs", "time", "event"],
                "optional": True,
            }
        },
        "dev-dependencies": {
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "fs", "pipe", "net"],
            }
        }
    }
}
SECURE_CLIENT_SESSION_PACKAGE = {
    "name": "wobbegong-secure-client-session",
    "version": "0.1.0",
    "edition": {"workspace": True},
    "rust-version": {"workspace": True},
    "publish": False,
    "description": "Nondefault owned Linux encrypted client protocol composition",
    "readme": "README.md",
}
SECURE_CLIENT_SESSION_FEATURES = {
    "default": [],
    "linux-renderer-startup-evidence": [
        "linux-protocol-owner-evidence", "contract/renderer-startup-evidence",
    ],
    "linux-display-transcript-v2-evidence": [
        "dep:contract", "contract/display-bootstrap-v2-evidence", "dep:sha2",
    ],
    "linux-display-exchange-v2-evidence": [
        "linux-display-transcript-v2-evidence", "linux-protocol-owner-evidence",
        "channel/linux-display-pipe-owner-v2-evidence", "channel/tls-material-issuer-evidence",
    ],
    "linux-protocol-owner-evidence": [
        "dep:channel",
        "dep:contract",
        "dep:rustix",
        "dep:zeroize",
    ],
    "linux-retained-storage-evidence": ["linux-protocol-owner-evidence"],
    "linux-request-client-evidence": ["linux-retained-storage-evidence"],
    "linux-client-view-evidence": ["linux-request-client-evidence", "dep:age"],
    "linux-core-session-evidence": ["linux-client-view-evidence", "dep:getrandom"],
    "linux-core-profile-evidence": ["linux-core-session-evidence", "dep:profiles"],
    "linux-core-unlock-intent-evidence": ["linux-core-profile-evidence"],
    "linux-client-artifact-evidence": ["dep:rustix", "dep:sha2"],
    "linux-child-owner-evidence": ["linux-client-artifact-evidence", "rustix/net", "rustix/process"],
    "linux-client-exec-evidence": ["linux-child-owner-evidence", "dep:nix"],
    "linux-client-attachment-evidence": [
        "linux-core-session-evidence",
        "linux-child-owner-evidence",
        "channel/tls-material-issuer-evidence",
        "rustix/pipe",
    ],
    "linux-process-tests": ["linux-client-attachment-evidence", "linux-client-exec-evidence"],
    "linux-gui-peer-evidence": [
        "linux-client-view-evidence",
        "linux-child-owner-evidence",
        "channel/tls-material-issuer-evidence",
        "rustix/stdio",
    ],
    "linux-gui-peer-tests": ["linux-gui-peer-evidence", "linux-process-tests"],
}
SECURE_CLIENT_SESSION_BIN = [{
    "name": "wobbegong-client-launcher-peer-fixture",
    "path": "tests/support/launcher-peer.rs",
    "required-features": ["linux-process-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-closure-notice-peer-fixture",
    "path": "tests/support/closure-notice-peer.rs",
    "required-features": ["linux-process-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-closure-notice-desktop-peer-fixture",
    "path": "tests/support/closure-notice-desktop-peer.rs",
    "required-features": ["linux-process-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-exec-evidence",
    "path": "src/bin/client-exec-evidence.rs",
    "required-features": ["linux-client-exec-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gui-peer-fixture",
    "path": "tests/support/gui-peer.rs",
    "required-features": ["linux-gui-peer-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-renderer-peer-fixture",
    "path": "tests/support/renderer-peer.rs",
    "required-features": ["linux-gui-peer-tests", "linux-renderer-startup-evidence"],
    "test": False,
    "bench": False,
}]
ENDPOINT_CLIENT_SESSION_FEATURES = {
    "native-device-recovery-review": ["device-recovery-review", "native-linux-selected-unlock-evidence"],
    "native-linux-contact-ceremony-prompt-evidence": ["native-linux-core-unlock-composition-evidence", "native-linux-contact-prompt-evidence"],
    "native-linux-contact-prompt-evidence": ["integration-evidence", "dep:rustix", "dep:nix", "dep:wobbegong-secure-client-session", "dep:wobbegong-secure-client-channel", "wobbegong-secure-client-channel/linux-contact-confirmation-pipe-owner-v1-evidence", "wobbegong-secure-client-channel/tls-material-issuer-evidence", "rustix/net", "rustix/pipe", "rustix/stdio", "rustix/event", "rustix/time"],
    "native-linux-contact-prompt-tests": ["native-linux-contact-prompt-evidence"],
    "native-linux-authentication-attempt-service-evidence": [
        "native-linux-authentication-attempt-channel-evidence", "nix/signal", "rustix/thread",
    ],
    "native-linux-authentication-attempt-evidence": ["integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event"],
    "native-linux-authentication-attempt-channel-evidence": [
        "native-linux-authentication-attempt-evidence", "dep:wobbegong-secure-client-channel",
        "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence",
        "wobbegong-secure-client-channel/tls-material-issuer-evidence",
    ],
    "native-linux-authentication-attempt-client-evidence": [
        "integration-evidence", "dep:rustix", "dep:nix", "rustix/time", "rustix/net", "rustix/event",
        "dep:wobbegong-secure-client-channel",
        "wobbegong-secure-client-channel/tls-authentication-pair-v1-evidence",
        "wobbegong-secure-client-channel/tls-material-issuer-evidence",
    ],
    "native-linux-authentication-prompt-evidence": ["native-linux-authentication-worker-evidence"],
    "native-linux-authentication-host-evidence": ["native-linux-authentication-prompt-evidence"],
    "native-linux-authentication-host-tests": ["native-linux-authentication-host-evidence"],
    "native-linux-profile-creation-ceremony-evidence": [
        "native-linux-profile-initialization-evidence",
        "native-linux-client-launcher-evidence",
        "native-linux-authentication-host-evidence",
        "native-linux-core-unlock-context-evidence",
        "native-linux-authentication-attempt-client-evidence",
    ],
    "native-linux-authentication-worker-evidence": [
        "native-linux-pam-transaction-evidence", "dep:wobbegong-secure-client-session",
        "wobbegong-secure-client-session/linux-client-exec-evidence", "dep:wobbegong-secure-client-channel",
        "wobbegong-secure-client-channel/linux-authentication-pipe-owner-v1-evidence",
        "wobbegong-secure-client-channel/tls-material-issuer-evidence",
        "rustix/net", "rustix/pipe", "rustix/stdio", "rustix/event", "rustix/time",
    ],
    "native-linux-pam-policy-evidence": ["integration-evidence", "dep:rustix"],
    "native-linux-pam-transaction-evidence": ["native-linux-pam-policy-evidence", "dep:pam-client2", "dep:nix"],
    "native-linux-profile-initialization-evidence": [
        "native-linux-integration-evidence",
        "wobbegong-secure-repository-linux/profile-initialization-evidence",
    ],
    "native-linux-selected-unlock-evidence": [
        "native-linux-integration-evidence",
        "wobbegong-secure-repository-linux/profile-open-evidence",
    ],
    "native-linux-renderer-startup-evidence": [
        "native-linux-client-attachment-evidence",
        "wobbegong-secure-client-session/linux-renderer-startup-evidence",
    ],
    "native-linux-core-profile-evidence": [
        "native-linux-profile-lifecycle-evidence",
        "dep:wobbegong-secure-client-session",
        "wobbegong-secure-client-session/linux-core-profile-evidence",
    ],
    "native-linux-core-profile-attachment-evidence": [
        "native-linux-core-profile-evidence",
        "native-linux-client-attachment-evidence",
    ],
    "native-linux-core-unlock-context-evidence": [
        "native-linux-core-profile-attachment-evidence",
        "wobbegong-secure-client-session/linux-core-unlock-intent-evidence",
    ],
    "native-linux-core-unlock-context-tests": [
        "native-linux-core-unlock-context-evidence",
        "native-linux-core-profile-attachment-tests",
    ],
    "native-linux-core-credential-composition-tests": [
        "native-linux-core-unlock-context-tests",
        "native-linux-authentication-prompt-evidence",
    ],
    "native-linux-core-attempt-composition-evidence": [
        "native-linux-core-unlock-context-evidence",
        "native-linux-authentication-prompt-evidence",
        "native-linux-authentication-attempt-client-evidence",
    ],
    "native-linux-core-attempt-composition-tests": [
        "native-linux-core-attempt-composition-evidence",
        "native-linux-core-unlock-context-tests",
        "native-linux-authentication-attempt-channel-evidence",
    ],
    "native-linux-core-unlock-composition-evidence": [
        "native-linux-core-attempt-composition-evidence",
        "native-linux-selected-unlock-evidence",
        "native-linux-renderer-startup-evidence",
    ],
    "native-linux-core-profile-attachment-tests": [
        "native-linux-core-profile-attachment-evidence",
        "native-linux-client-attachment-tests",
        "wobbegong-secure-client-session/linux-gui-peer-evidence",
        "dep:wobbegong-secure-client-contract",
    ],
    "native-linux-gtk-profile-tests": ["native-linux-core-profile-attachment-tests"],
    "native-linux-gtk-client-tests": [
        "native-linux-core-profile-attachment-tests",
        "native-linux-renderer-startup-evidence",
    ],
    "native-linux-client-launcher-evidence": [
        "native-linux-core-profile-attachment-evidence",
        "native-linux-renderer-startup-evidence",
        "tokio/signal",
    ],
    "native-linux-client-session-evidence": ["native-linux-integration-evidence", "dep:wobbegong-secure-client-session", "dep:wobbegong-secure-client-contract", "wobbegong-secure-client-contract/response-contract-evidence", "dep:rustix", "rustix/event"],
    "native-linux-client-session-tests": ["native-linux-client-session-evidence"],
    "native-linux-client-attachment-evidence": [
        "native-linux-client-session-evidence",
        "wobbegong-secure-client-session/linux-client-attachment-evidence",
    ],
    "native-linux-client-attachment-tests": [
        "native-linux-client-attachment-evidence",
        "native-linux-client-session-tests",
    ],
}
ENDPOINT_CLIENT_SESSION_BIN = [{
    "name": "wobbegong-native-attempt-service",
    "path": "src/bin/native-attempt-service.rs",
    "required-features": ["native-linux-authentication-attempt-service-evidence"],
    "test": True,
    "bench": False,
}, {
    "name": "wobbegong-native-authentication-worker",
    "path": "src/bin/native-authentication-worker.rs",
    "required-features": ["native-linux-authentication-worker-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-authentication-ceremony-host",
    "path": "src/bin/authentication-ceremony-host.rs",
    "required-features": ["native-linux-authentication-host-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-authentication-prompt-peer-fixture",
    "path": "src/bin/authentication-prompt-peer-fixture.rs",
    "required-features": ["native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-authentication-abandonment-peer-fixture",
    "path": "src/bin/authentication-abandonment-peer-fixture.rs",
    "required-features": ["native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-native-profile-launcher",
    "path": "src/bin/native-profile-launcher.rs",
    "required-features": ["native-linux-client-launcher-evidence"],
    "test": True,
    "bench": False,
}, {
    "name": "wobbegong-client-observation-peer-fixture",
    "path": "src/bin/client-observation-peer-fixture.rs",
    "required-features": ["native-linux-core-profile-attachment-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-profile-peer-fixture",
    "path": "src/bin/client-profile-peer-fixture.rs",
    "required-features": ["native-linux-core-profile-attachment-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-unlock-context-peer-fixture",
    "path": "src/bin/client-unlock-context-peer-fixture.rs",
    "required-features": ["native-linux-core-unlock-context-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-authentication-held-prompt-fixture",
    "path": "src/bin/authentication-held-prompt-fixture.rs",
    "required-features": ["native-linux-core-unlock-context-tests", "native-linux-authentication-prompt-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-abandonment-peer-fixture",
    "path": "src/bin/client-abandonment-peer-fixture.rs",
    "required-features": ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-abandonment-outcome-peer-fixture",
    "path": "src/bin/client-abandonment-outcome-peer-fixture.rs",
    "required-features": ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-abandonment-repeat-peer-fixture",
    "path": "src/bin/client-abandonment-repeat-peer-fixture.rs",
    "required-features": ["native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-supervised-abandonment-peer-fixture",
    "path": "src/bin/client-supervised-abandonment-peer-fixture.rs",
    "required-features": ["native-linux-core-credential-composition-tests", "native-linux-core-attempt-composition-tests", "native-linux-contact-ceremony-prompt-evidence", "native-linux-authentication-host-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-client-session-peer-fixture",
    "path": "src/bin/client-session-peer-fixture.rs",
    "required-features": ["native-linux-client-session-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-contact-prompt-peer-fixture",
    "path": "src/bin/contact-prompt-peer-fixture.rs",
    "required-features": ["native-linux-contact-prompt-tests"],
    "test": False,
    "bench": False,
}]
SECURE_CLIENT_SESSION_TARGET = {
    'cfg(target_os = "linux")': {
        "dependencies": {
            "age": {
                "package": "wobbegong-secure-client-age",
                "path": "../secure-client-age",
                "default-features": False,
                "features": ["linux-view-age-evidence"],
                "optional": True,
            },
            "channel": {
                "package": "wobbegong-secure-client-channel",
                "path": "../secure-client-channel",
                "default-features": False,
                "features": ["linux-pipe-owner-evidence"],
                "optional": True,
            },
            "contract": {
                "package": "wobbegong-secure-client-contract",
                "path": "../secure-client-contract",
                "default-features": False,
                "features": ["response-contract-evidence"],
                "optional": True,
            },
            "getrandom": {
                "version": "=0.4.3",
                "default-features": False,
                "features": [],
                "optional": True,
            },
            "nix": {
                "version": "=0.29.0",
                "default-features": False,
                "features": ["fs", "process"],
                "optional": True,
            },
            "profiles": {
                "package": "wobbegong-secure-repository-linux",
                "path": "../secure-repository-linux",
                "default-features": False,
                "features": ["profile-registry-evidence"],
                "optional": True,
            },
            "sha2": {
                "version": "=0.10.9",
                "default-features": False,
                "features": [],
                "optional": True,
            },
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "fs", "time", "event"],
                "optional": True,
            },
            "zeroize": {
                "version": "=1.9.0",
                "default-features": False,
                "features": ["alloc"],
                "optional": True,
            },
        },
        "dev-dependencies": {
            "repository": {
                "package": "wobbegong-secure-repository",
                "path": "../secure-repository",
                "default-features": False,
            },
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "fs", "pipe", "net", "process", "thread"],
            }
        },
    }
}

SECURE_CLIENT_GTK_CONTROL_PACKAGE = {
    "name": "wobbegong-secure-client-gtk-control",
    "version": "0.1.0",
    "edition": {"workspace": True},
    "rust-version": {"workspace": True},
    "publish": False,
    "autobins": False,
    "build": False,
    "description": "Nondefault GTK4 encrypted diagnostic control candidate",
    "readme": "README.md",
}
SECURE_CLIENT_GTK_CONTROL_FEATURES = {
    "linux-gtk-contact-prompt-client": ["linux-gtk-control-evidence", "dep:endpoint", "dep:zeroize", "endpoint/native-linux-contact-prompt-evidence"],
    "linux-gtk-contact-prompt-tests": ["linux-gtk-contact-prompt-client"],
    "default": [],
    "linux-gtk-control-evidence": ["dep:gtk", "dep:session", "dep:contract"],
    "linux-gtk-window-tests": [
        "linux-gtk-control-evidence",
        "session/linux-client-attachment-evidence",
        "dep:sha2",
        "dep:rustix",
    ],
    "linux-gtk-profile-evidence": ["linux-gtk-control-evidence", "dep:zeroize", "dep:rustix", "rustix/fs"],
    "linux-gtk-profile-window-tests": ["linux-gtk-profile-evidence", "linux-gtk-window-tests"],
    "linux-gtk-renderer-startup-evidence": [
        "linux-gtk-profile-evidence",
        "session/linux-renderer-startup-evidence",
    ],
    "linux-gtk-profile-client": ["linux-gtk-renderer-startup-evidence"],
    "linux-gtk-closure-notice-client": ["linux-gtk-profile-evidence"],
    "linux-gtk-recovery-ceremony": ["linux-gtk-control-evidence", "session/linux-core-unlock-intent-evidence"],
    "linux-gtk-authentication-prompt-evidence": ["linux-gtk-control-evidence", "dep:endpoint", "dep:zeroize", "endpoint/native-linux-authentication-worker-evidence"],
    "linux-gtk-authentication-prompt-tests": ["linux-gtk-authentication-prompt-evidence", "dep:sha2"],
    "linux-gtk-authentication-prompt-client": ["linux-gtk-authentication-prompt-evidence", "endpoint/native-linux-authentication-prompt-evidence"],
    "linux-gtk-authentication-entry-tests": ["linux-gtk-authentication-prompt-tests", "linux-gtk-authentication-prompt-client", "dep:rustix"],
    "linux-gtk-abandonment-entry-tests": ["linux-gtk-authentication-entry-tests", "endpoint/native-linux-authentication-host-tests"],
    "linux-gtk-creation-prompt-client": ["linux-gtk-authentication-prompt-client", "endpoint/native-linux-profile-creation-ceremony-evidence"],
}
SECURE_CLIENT_GTK_CONTROL_BIN = [{
    "name": "wobbegong-gtk-window-peer-fixture",
    "path": "tests/support/gtk-window.rs",
    "required-features": ["linux-gtk-window-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gtk-profile-peer-fixture",
    "path": "tests/support/gtk-profile-window.rs",
    "required-features": ["linux-gtk-profile-window-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-encrypted-profile-client",
    "path": "src/bin/encrypted-profile-client.rs",
    "required-features": ["linux-gtk-profile-client"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-closure-notice",
    "path": "src/bin/closure-notice.rs",
    "required-features": ["linux-gtk-closure-notice-client"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gtk-refusal-peer-fixture",
    "path": "tests/support/gtk-refusal-peer.rs",
    "required-features": ["linux-gtk-renderer-startup-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gtk-unsupported-peer-fixture",
    "path": "tests/support/gtk-unsupported-peer.rs",
    "required-features": ["linux-gtk-renderer-startup-evidence"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-authentication-prompt",
    "path": "src/bin/authentication-prompt.rs",
    "required-features": ["linux-gtk-authentication-prompt-client"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gtk-authentication-prompt-fixture",
    "path": "tests/support/gtk-authentication-prompt.rs",
    "required-features": ["linux-gtk-authentication-prompt-tests"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-contact-comparison-prompt",
    "path": "src/bin/contact-comparison-prompt.rs",
    "required-features": ["linux-gtk-contact-prompt-client"],
    "test": False,
    "bench": False,
}, {
    "name": "wobbegong-gtk-contact-comparison-fixture",
    "path": "tests/support/gtk-contact-comparison.rs",
    "required-features": ["linux-gtk-contact-prompt-tests"],
    "test": False,
    "bench": False,
}]
SECURE_CLIENT_GTK_CONTROL_TARGET = {
    'cfg(target_os = "linux")': {
        "dependencies": {
            "endpoint": {
                "package": "wobbegong-secure-endpoint",
                "path": "../secure-endpoint",
                "default-features": False,
                "features": [],
                "optional": True,
            },
            "zeroize": {
                "version": "=1.9.0",
                "default-features": False,
                "features": ["alloc"],
                "optional": True,
            },
            "gtk": {
                "package": "gtk4",
                "version": "=0.10.3",
                "default-features": False,
                "features": ["v4_14"],
                "optional": True,
            },
            "session": {
                "package": "wobbegong-secure-client-session",
                "path": "../secure-client-session",
                "default-features": False,
                "features": ["linux-gui-peer-evidence"],
                "optional": True,
            },
            "contract": {
                "package": "wobbegong-secure-client-contract",
                "path": "../secure-client-contract",
                "default-features": False,
                "features": ["response-contract-evidence"],
                "optional": True,
            },
            "sha2": {
                "version": "=0.10.9",
                "default-features": False,
                "features": [],
                "optional": True,
            },
            "rustix": {
                "version": "=1.1.6",
                "default-features": False,
                "features": ["std", "event", "net", "process"],
                "optional": True,
            },
        }
    }
}


def _same_typed_value(actual: object, expected: object) -> bool:
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(
            _same_typed_value(actual[key], value) for key, value in expected.items()
        )
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _same_typed_value(left, right) for left, right in zip(actual, expected)
        )
    return actual == expected


def _load_toml(path: Path, errors: list[str]) -> dict:
    try:
        with path.open("rb") as source:
            return tomllib.load(source)
    except (OSError, tomllib.TOMLDecodeError) as error:
        errors.append(f"{path}: cannot read valid TOML: {error}")
        return {}


def _dependency_tables(manifest: dict) -> list[tuple[str, dict]]:
    tables: list[tuple[str, dict]] = []
    for name in EXTERNAL_DEPENDENCY_SECTIONS:
        value = manifest.get(name)
        if isinstance(value, dict):
            tables.append((name, value))
    target = manifest.get("target", {})
    if isinstance(target, dict):
        for target_name, target_table in target.items():
            if not isinstance(target_table, dict):
                continue
            for name in EXTERNAL_DEPENDENCY_SECTIONS:
                value = target_table.get(name)
                if isinstance(value, dict):
                    tables.append((f"target.{target_name}.{name}", value))
    return tables


def _check_dependency(
    manifest_path: Path,
    section: str,
    name: str,
    spec: object,
    errors: list[str],
) -> None:
    if isinstance(spec, str):
        errors.append(
            f"{manifest_path}: {section}.{name} must use a table with an exact "
            "version and default-features = false"
        )
        return
    if not isinstance(spec, dict) or "path" in spec or "workspace" in spec:
        return
    version = spec.get("version")
    if not isinstance(version, str) or re.fullmatch(r"=\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version) is None:
        errors.append(f"{manifest_path}: {section}.{name} is not exactly version-pinned")
    if spec.get("default-features") is not False:
        errors.append(f"{manifest_path}: {section}.{name} must disable default features")
    features = spec.get("features", [])
    if not isinstance(features, list) or any(not isinstance(item, str) for item in features):
        errors.append(f"{manifest_path}: {section}.{name}.features must be a string list")
        return
    for feature in features:
        normalized = feature.lower().replace("_", "-")
        if any(fragment in normalized for fragment in FORBIDDEN_CRYPTO_FEATURE_FRAGMENTS):
            errors.append(
                f"{manifest_path}: {section}.{name} enables forbidden feature {feature!r}"
            )


def validate(root: Path) -> list[str]:
    errors: list[str] = []
    workspace_path = root / "Cargo.toml"
    workspace = _load_toml(workspace_path, errors)
    package = workspace.get("workspace", {}).get("package", {})
    if package.get("rust-version") != "1.91":
        errors.append("Cargo.toml: workspace rust-version must be 1.91")
    members = set(workspace.get("workspace", {}).get("members", []))
    missing_members = sorted(EXPECTED_MEMBERS - members)
    if missing_members:
        errors.append(f"Cargo.toml: missing secure workspace members: {missing_members}")

    toolchain = _load_toml(root / "rust-toolchain.toml", errors)
    if toolchain.get("toolchain", {}).get("channel") != "1.91.0":
        errors.append("rust-toolchain.toml: channel must be exactly 1.91.0")

    for member in sorted(EXPECTED_MEMBERS):
        manifest_path = root / member / "Cargo.toml"
        manifest = _load_toml(manifest_path, errors)
        if not manifest:
            continue
        package = manifest.get("package", {})
        if package.get("publish") is not False:
            errors.append(f"{manifest_path}: secure foundation crates must be publish = false")
        for section, dependencies in _dependency_tables(manifest):
            if member == "crates/secure-client-contract" and dependencies:
                errors.append("secure-client-contract: command syntax must remain dependency-free")
            for name, spec in dependencies.items():
                _check_dependency(manifest_path, section, name, spec, errors)
        if member == "crates/secure-repository-linux":
            if not _same_typed_value(manifest.get("features"), NATIVE_REPOSITORY_FEATURES):
                errors.append("secure-repository-linux: only the exact empty-default profile-registry, profile-creation and profile-initialization evidence features are allowed")
            if not _same_typed_value(manifest.get("dependencies"), NATIVE_REPOSITORY_DEPENDENCIES):
                errors.append("secure-repository-linux: existing native dependencies must remain exact")
            if not _same_typed_value(manifest.get("target"), NATIVE_REPOSITORY_TARGET):
                errors.append("secure-repository-linux: native dependency graph and required Linux backend rustix must remain exact")
            if any(name in manifest for name in ("dev-dependencies", "build-dependencies")):
                errors.append("secure-repository-linux: other development and build dependency tables are forbidden")
        if member == "crates/secure-client-contract":
            if manifest.get("features") != {
                "default": [],
                "command-contract-evidence": [],
                "response-contract-evidence": ["command-contract-evidence"],
                "renderer-startup-evidence": ["response-contract-evidence"],
                "display-bootstrap-v2-evidence": [],
            }:
                errors.append(
                    "secure-client-contract: only the exact empty-default command, response, renderer-startup and display syntax features are allowed"
                )
        if member == "crates/secure-client-age":
            if package.get("name") != "wobbegong-secure-client-age":
                errors.append("secure-client-age: package name must remain exact")
            if package.get("version") != "0.1.0":
                errors.append("secure-client-age: package version must remain exact")
            if not _same_typed_value(package.get("edition"), {"workspace": True}):
                errors.append("secure-client-age: edition must remain workspace-owned")
            if not _same_typed_value(package.get("rust-version"), {"workspace": True}):
                errors.append("secure-client-age: rust-version must remain workspace-owned")
            if not _same_typed_value(manifest.get("features"), SECURE_CLIENT_AGE_FEATURES):
                errors.append("secure-client-age: only the explicit empty-default Linux view-age evidence feature is allowed")
            if not _same_typed_value(manifest.get("target"), SECURE_CLIENT_AGE_TARGET):
                errors.append("secure-client-age: only the exact optional Linux rustix dependency is allowed")
            if any(name in manifest for name in EXTERNAL_DEPENDENCY_SECTIONS):
                errors.append("secure-client-age: normal, development and build dependencies are forbidden")
        if member == "crates/secure-client-channel":
            if package.get("name") != "wobbegong-secure-client-channel":
                errors.append("secure-client-channel: package name must remain exact")
            if package.get("version") != "0.1.0":
                errors.append("secure-client-channel: package version must remain exact")
            if not _same_typed_value(package.get("edition"), {"workspace": True}):
                errors.append("secure-client-channel: edition must remain workspace-owned")
            if not _same_typed_value(package.get("rust-version"), {"workspace": True}):
                errors.append("secure-client-channel: rust-version must remain workspace-owned")
            if not _same_typed_value(manifest.get("features"), SECURE_CLIENT_CHANNEL_FEATURES):
                errors.append("secure-client-channel: only the exact empty-default TLS-pair evidence feature is allowed")
            if not _same_typed_value(
                manifest.get("dependencies"), SECURE_CLIENT_CHANNEL_DEPENDENCIES
            ):
                errors.append("secure-client-channel: only the exact optional rustls, subtle and zeroize dependencies plus issuer rcgen, time and getrandom are allowed")
            if not _same_typed_value(manifest.get("target"), SECURE_CLIENT_CHANNEL_TARGET):
                errors.append("secure-client-channel: only the exact Linux runtime and test rustix dependencies are allowed")
            if any(name in manifest for name in ("dev-dependencies", "build-dependencies")):
                errors.append("secure-client-channel: other development and build dependency tables are forbidden")
            if not _same_typed_value(manifest.get("test"), [{
                "name": "authentication_process", "path": "tests/authentication_process.rs",
                "harness": False,
                "required-features": ["linux-authentication-pipe-owner-v1-evidence", "tls-material-issuer-evidence"],
            }]):
                errors.append("secure-client-channel: exact opt-in authentication process fixture required")
        if member == "crates/secure-client-session":
            if not _same_typed_value(package, SECURE_CLIENT_SESSION_PACKAGE):
                errors.append("secure-client-session: package identity must remain exact")
            if not _same_typed_value(manifest.get("features"), SECURE_CLIENT_SESSION_FEATURES):
                errors.append("secure-client-session: only the exact empty-default Linux protocol-owner evidence, retained-storage evidence, request-client evidence, client-view evidence features and core-session evidence feature, artifact, child-owner, exec, client-attachment, process-test, gui-peer and display-transcript evidence features are allowed")
            if not _same_typed_value(manifest.get("target"), SECURE_CLIENT_SESSION_TARGET):
                errors.append("secure-client-session: only the exact optional Linux protocol-owner dependency graph is allowed")
            if not _same_typed_value(manifest.get("bin"), SECURE_CLIENT_SESSION_BIN):
                errors.append("secure-client-session: launcher fixture bin shape must remain exact and opt-in")
            if any(name in manifest for name in ("dependencies", "dev-dependencies", "build-dependencies")):
                errors.append("secure-client-session: normal/top-level development and build dependency tables are forbidden")
            if not _same_typed_value(manifest.get("lints"), {"workspace": True}):
                errors.append("secure-client-session: workspace lints must remain exact")
        if member == "crates/secure-client-gtk-control":
            if not _same_typed_value(package, SECURE_CLIENT_GTK_CONTROL_PACKAGE):
                errors.append("secure-client-gtk-control: package identity must remain exact")
            if not _same_typed_value(
                manifest.get("features"), SECURE_CLIENT_GTK_CONTROL_FEATURES
            ):
                errors.append(
                    "secure-client-gtk-control: only the exact empty-default Linux GTK control evidence feature is allowed"
                )
            if not _same_typed_value(
                manifest.get("target"), SECURE_CLIENT_GTK_CONTROL_TARGET
            ):
                errors.append(
                    "secure-client-gtk-control: only the exact optional Linux GTK, session, contract, SHA-2, rustix, endpoint and zeroize dependencies are allowed"
                )
            if not _same_typed_value(manifest.get("bin"), SECURE_CLIENT_GTK_CONTROL_BIN):
                errors.append(
                    "secure-client-gtk-control: GTK window fixture bin shape must remain exact and opt-in"
                )
            if any(name in manifest for name in EXTERNAL_DEPENDENCY_SECTIONS):
                errors.append(
                    "secure-client-gtk-control: normal, development and build dependency tables are forbidden"
                )
            if not _same_typed_value(manifest.get("lints"), {"workspace": True}):
                errors.append("secure-client-gtk-control: workspace lints must remain exact")
        if member == "crates/secure-endpoint":
            features = manifest.get("features", {})
            if not _same_typed_value(features.get("default"), []):
                errors.append("secure-endpoint: default features must remain empty; client-session evidence stays opt-in")
            for name, expected in ENDPOINT_CLIENT_SESSION_FEATURES.items():
                if features.get(name) != expected:
                    errors.append(f"secure-endpoint: {name} feature must remain exact")
            initialization = "native-linux-profile-initialization-evidence"
            creation_ceremony = "native-linux-profile-creation-ceremony-evidence"
            isolated_edges = (initialization, "wobbegong-secure-repository-linux/profile-initialization-evidence",
                              "wobbegong-secure-repository-linux/profile-creation-evidence",
                              "wobbegong-secure-repository-linux?/profile-initialization-evidence",
                              "wobbegong-secure-repository-linux?/profile-creation-evidence")
            for name, members in features.items():
                if name not in (initialization, creation_ceremony) and isinstance(members, list) and any(edge in members for edge in isolated_edges):
                    errors.append("secure-endpoint: profile initialization must remain separately opt-in, not inherited by another feature")
                if name != creation_ceremony and isinstance(members, list) and creation_ceremony in members:
                    errors.append("secure-endpoint: profile creation ceremony must remain the single exact composition")
            selected_unlock = "native-linux-selected-unlock-evidence"
            opening_edges = (selected_unlock, "wobbegong-secure-repository-linux/profile-open-evidence",
                             "wobbegong-secure-repository-linux?/profile-open-evidence")
            unlock_composition = "native-linux-core-unlock-composition-evidence"
            recovery_review = "native-device-recovery-review"
            if any(isinstance(members, list) and recovery_review in members
                   for members in features.values()):
                errors.append("secure-endpoint: native recovery review must remain separately opt-in, not inherited")
            if any(name not in (selected_unlock, unlock_composition, recovery_review) and isinstance(members, list)
                   and any(edge in members for edge in opening_edges)
                   for name, members in features.items()):
                errors.append("secure-endpoint: selected-profile storage opening must remain separately opt-in, not inherited")
            pam_policy = "native-linux-pam-policy-evidence"
            pam_transaction = "native-linux-pam-transaction-evidence"
            auth_worker = "native-linux-authentication-worker-evidence"
            auth_prompt = "native-linux-authentication-prompt-evidence"
            auth_host = "native-linux-authentication-host-evidence"
            auth_host_tests = "native-linux-authentication-host-tests"
            auth_composition = "native-linux-core-credential-composition-tests"
            auth_attempt = "native-linux-authentication-attempt-evidence"
            auth_attempt_channel = "native-linux-authentication-attempt-channel-evidence"
            auth_attempt_client = "native-linux-authentication-attempt-client-evidence"
            auth_attempt_composition = "native-linux-core-attempt-composition-evidence"
            auth_attempt_tests = "native-linux-core-attempt-composition-tests"
            auth_attempt_service = "native-linux-authentication-attempt-service-evidence"
            contact_prompt = "native-linux-contact-prompt-evidence"
            contact_tests = "native-linux-contact-prompt-tests"
            contact_join = "native-linux-contact-ceremony-prompt-evidence"
            for name, members in features.items():
                if not isinstance(members, list):
                    continue
                pam_edge = any(isinstance(edge, str) and (edge in (
                    pam_policy, pam_transaction, "dep:pam-client2", "pam-client2")
                    or edge.startswith(("pam-client2/", "pam-client2?/", "pam-sys2/", "pam-sys2?/")))
                    for edge in members)
                if name not in (pam_transaction, auth_worker, auth_attempt, auth_attempt_client) and pam_edge:
                    errors.append("secure-endpoint: PAM policy/transaction evidence must remain separately opt-in, not inherited by another feature")
                if name not in (pam_transaction, auth_attempt, auth_attempt_client, contact_prompt) and "dep:nix" in members:
                    errors.append("secure-endpoint: PAM/OS identity dependency must remain separately opt-in")
                contact_edge = any(isinstance(edge, str) and (edge in (contact_prompt, contact_tests, contact_join)
                    or "contact-confirmation-" in edge) for edge in members)
                if name not in (contact_prompt, contact_tests, contact_join) and contact_edge:
                    errors.append("secure-endpoint: contact comparison must remain independently opt-in, never inherited by launcher/authentication/default")
                worker_edge = any(isinstance(edge, str) and (edge in (auth_worker, auth_prompt, auth_host, auth_host_tests, auth_composition, auth_attempt, auth_attempt_channel, auth_attempt_client, auth_attempt_composition, auth_attempt_tests, auth_attempt_service, unlock_composition)
                    or edge == "dep:wobbegong-secure-client-channel"
                    or edge.startswith(("wobbegong-secure-client-channel/", "wobbegong-secure-client-channel?/"))) for edge in members)
                if name not in (auth_worker, auth_prompt, auth_host, auth_host_tests, auth_composition, auth_attempt_channel, auth_attempt_client, auth_attempt_composition, auth_attempt_tests, auth_attempt_service, unlock_composition, contact_prompt, contact_join, creation_ceremony) and worker_edge:
                    errors.append("secure-endpoint: authentication worker must remain independently opt-in, never inherited by launcher/GUI/default")
            target = manifest.get("target", {}).get('cfg(target_os = "linux")', {})
            pam_location = [('target.cfg(target_os = "linux").dependencies', 'pam-client2')]
            pam_locations = [
                (section, name) for section, dependencies in _dependency_tables(manifest)
                for name, spec in dependencies.items()
                if name in ("pam-client2", "pam-sys2")
                or (isinstance(spec, dict) and spec.get("package") in ("pam-client2", "pam-sys2"))
            ]
            if (pam_locations != pam_location or not _same_typed_value(
                    target.get("dependencies", {}).get("pam-client2"),
                    {"version": "=0.5.5", "default-features": False, "optional": True})):
                errors.append("secure-endpoint: PAM dependency must remain exact optional Linux-only without CLI or binding generation")
            if not _same_typed_value(target.get("dependencies", {}).get("nix"),
                    {"version": "=0.29.0", "default-features": False, "features": ["user"], "optional": True}):
                errors.append("secure-endpoint: PAM process identity dependency must remain exact optional Linux-only")
            if not _same_typed_value(manifest.get("test"), [{
                    "name": "native_parent_profile_fixture", "path": "tests/native_parent_profile_fixture.rs",
                    "required-features": ["native-linux-profile-initialization-evidence",
                                          "native-linux-client-launcher-evidence"], "harness": False}, {
                    "name": "native_authentication_process", "path": "tests/native_authentication_process.rs",
                    "required-features": [auth_worker], "harness": False}, {
                    "name": "native_pam_process", "path": "tests/native_pam_process.rs",
                    "required-features": [pam_transaction], "harness": False}, {
                    "name": "native_debian_pam_process", "path": "tests/native_debian_pam_process.rs",
                    "required-features": [pam_transaction], "harness": False}]):
                errors.append("secure-endpoint: PAM hardening test must stay an exact isolated opt-in process")
            if not _same_typed_value(target.get("dependencies", {}).get("wobbegong-secure-client-channel"),
                    {"path": "../secure-client-channel", "default-features": False, "optional": True}):
                errors.append("secure-endpoint: authentication channel dependency must remain exact optional Linux-only")
            dependency = target.get("dependencies", {}).get("wobbegong-secure-client-session")
            expected_dependency = {
                "path": "../secure-client-session", "default-features": False,
                "features": ["linux-child-owner-evidence"], "optional": True,
            }
            dependency_locations = [
                (section, name)
                for section, dependencies in _dependency_tables(manifest)
                for name, spec in dependencies.items()
                if name == "wobbegong-secure-client-session"
                or (isinstance(spec, dict) and spec.get("package") == "wobbegong-secure-client-session")
            ]
            expected_location = [('target.cfg(target_os = "linux").dependencies', 'wobbegong-secure-client-session')]
            if dependency_locations != expected_location or not _same_typed_value(dependency, expected_dependency):
                errors.append("secure-endpoint: client-session dependency must remain exact and optional Linux-only")
            contract_dependency = target.get("dependencies", {}).get("wobbegong-secure-client-contract")
            expected_contract_dependency = {
                "path": "../secure-client-contract", "default-features": False, "optional": True,
            }
            expected_contract_dev_dependency = {
                "path": "../secure-client-contract", "default-features": False,
                "features": ["response-contract-evidence"],
            }
            contract_dependency_locations = [
                (section, name)
                for section, dependencies in _dependency_tables(manifest)
                for name, spec in dependencies.items()
                if name == "wobbegong-secure-client-contract"
                or (isinstance(spec, dict) and spec.get("package") == "wobbegong-secure-client-contract")
            ]
            expected_contract_location = [
                ('target.cfg(target_os = "linux").dependencies', 'wobbegong-secure-client-contract'),
                ('target.cfg(target_os = "linux").dev-dependencies', 'wobbegong-secure-client-contract'),
            ]
            contract_dev_dependency = manifest.get("target", {}).get('cfg(target_os = "linux")', {}).get(
                "dev-dependencies", {}
            ).get("wobbegong-secure-client-contract")
            if (sorted(contract_dependency_locations) != sorted(expected_contract_location)
                    or not _same_typed_value(contract_dependency, expected_contract_dependency)
                    or not _same_typed_value(contract_dev_dependency, expected_contract_dev_dependency)):
                errors.append("secure-endpoint: client-contract dependency must remain exact and optional Linux-only")
            if not _same_typed_value(manifest.get("bin"), ENDPOINT_CLIENT_SESSION_BIN):
                errors.append("secure-endpoint: client-session fixture bin shape must remain exact and opt-in")

    for relative, export in NATIVE_PROFILE_CLEANUP_EXPORTS.items():
        source_path = root / relative
        try:
            source = source_path.read_text(encoding="utf-8")
        except OSError as error:
            errors.append(f"{source_path}: cannot read: {error}")
            continue
        block = NATIVE_PROFILE_CLEANUP_GUARD + "\n" + export
        exports = re.findall(
            r"(?m)^pub use [^;]*\b(?:NativeProfileCleanupStateV1|NativeProfileSupervisorV1)\b[^;]*;",
            source,
        )
        if len(re.findall(r"(?m)^" + re.escape(block) + r"$", source)) != 1 or len(exports) != 1:
            errors.append(f"{source_path}: exact profile-cleanup export guard missing or duplicated")

    native_source_path = root / "crates/secure-repository-linux/src/lib.rs"
    try:
        native_source = native_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{native_source_path}: cannot read: {error}")
    else:
        declaration = "pub const PROFILE_REGISTRY_RUNTIME_ENABLED: bool = false;"
        if not re.search(r"(?m)^" + re.escape(declaration) + r"$", native_source):
            errors.append(f"{native_source_path}: closed profile-registry runtime gate missing")
        # Narrow layout regression only; independent compilation still checks
        # Rust semantics and feature/default symbol visibility.
        guard = '#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]'
        for item in (
            "mod profiles;",
            "pub use profiles::{\n"
            "    NativeProfileAttachmentObservationV1, NativeProfileAttachmentV1,\n"
            "    NativeProfileAttachmentWatchV1, NativeProfileRegistryV1, ProfileRegistryErrorV1,\n"
            "    ProfileSelectionV1, ProfileSlotIntentV1, ProfileSlotV1,\n"
            "};",
        ):
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", native_source):
                errors.append(f"{native_source_path}: exact Linux profile-registry opt-in source boundary missing")

    age_source_path = root / "crates/secure-client-age/src/lib.rs"
    try:
        age_source = age_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{age_source_path}: cannot read: {error}")
    else:
        declaration = "pub const SECURE_CLIENT_AGE_RUNTIME_ENABLED: bool = false;"
        if declaration not in age_source:
            errors.append(f"{age_source_path}: closed runtime gate missing")

    channel_source_path = root / "crates/secure-client-channel/src/lib.rs"
    try:
        channel_source = channel_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{channel_source_path}: cannot read: {error}")
    else:
        declaration = "pub const SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED: bool = false;"
        if declaration not in channel_source:
            errors.append(f"{channel_source_path}: closed runtime gate missing")
        declaration = "pub const SECURE_CLIENT_ISSUER_RUNTIME_ENABLED: bool = false;"
        if not re.search(r"(?m)^" + re.escape(declaration) + r"$", channel_source):
            errors.append(f"{channel_source_path}: closed issuer runtime gate missing")
        # Exact source-layout regression only, not a Rust parser or an admission
        # proof. Feature/default symbol visibility still needs independent builds.
        guard = '#[cfg(feature = "tls-material-issuer-evidence")]'
        for item in (
            "mod issuer;",
            "pub use issuer::{IssuedTlsMaterialV1, LocalTlsIdentityV1, TlsIssuerErrorV1, TlsPublicIdentityV1};",
        ):
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", channel_source):
                errors.append(f"{channel_source_path}: exact issuer opt-in source boundary missing")
        display_export = '#[cfg(feature = "tls-display-pair-v2-evidence")]\npub use tls::DisplayTlsPairV2;'
        if not re.search(r"(?m)^" + re.escape(display_export) + r"$", channel_source):
            errors.append(f"{channel_source_path}: exact display TLS v2 opt-in source boundary missing")
        pipe_export = '#[cfg(all(target_os = "linux", feature = "linux-display-pipe-owner-v2-evidence"))]\npub use linux_owner::LinuxDisplayPipeOwnerV2;'
        pipe_uses = re.findall(r"(?m)^pub use [^;]*\bLinuxDisplayPipeOwnerV2\b[^;]*;", channel_source)
        if not re.search(r"(?m)^" + re.escape(pipe_export) + r"$", channel_source) or len(pipe_uses) != 1:
            errors.append(f"{channel_source_path}: exact display pipe v2 opt-in source boundary missing or duplicated")
        for guard, item in (
            ('#[cfg(feature = "tls-authentication-pair-v1-evidence")]',
             "pub use tls::AuthenticationTlsPairV1;"),
            ('#[cfg(all(\n    target_os = "linux",\n    feature = "linux-authentication-pipe-owner-v1-evidence"\n))]',
             "pub use linux_owner::LinuxAuthenticationPipeOwnerV1;"),
        ):
            name = item.split("::")[-1].removesuffix(";")
            uses = re.findall(r"(?m)^pub use [^;]*\b" + re.escape(name) + r"\b[^;]*;", channel_source)
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", channel_source) or len(uses) != 1:
                errors.append(f"{channel_source_path}: exact authentication transport opt-in boundary missing or duplicated")
        for guard, item in (
            ('#[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]',
             "pub use tls::ContactConfirmationTlsPairV1;"),
            ('#[cfg(all(\n    target_os = "linux",\n    feature = "linux-contact-confirmation-pipe-owner-v1-evidence"\n))]',
             "pub use linux_owner::LinuxContactConfirmationPipeOwnerV1;"),
        ):
            name = item.split("::")[-1].removesuffix(";")
            uses = re.findall(r"(?m)^pub use [^;]*\b" + re.escape(name) + r"\b[^;]*;", channel_source)
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", channel_source) or len(uses) != 1:
                errors.append(f"{channel_source_path}: exact contact confirmation transport opt-in boundary missing or duplicated")

    session_source_path = root / "crates/secure-client-session/src/lib.rs"
    try:
        session_source = session_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{session_source_path}: cannot read: {error}")
    else:
        declaration = "pub const SECURE_CLIENT_SESSION_RUNTIME_ENABLED: bool = false;"
        if declaration not in session_source:
            errors.append(f"{session_source_path}: closed runtime gate missing")
        resource_declaration = "pub const SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED: bool = false;"
        if resource_declaration not in session_source:
            errors.append(f"{session_source_path}: closed resource runtime gate missing")
        child_declaration = "pub const SECURE_CLIENT_CHILD_RUNTIME_ENABLED: bool = false;"
        if child_declaration not in session_source:
            errors.append(f"{session_source_path}: closed child runtime gate missing")
        artifact_declaration = "pub const SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED: bool = false;"
        if artifact_declaration not in session_source:
            errors.append(f"{session_source_path}: closed artifact runtime gate missing")
        # A narrow source-layout regression guard, not a Rust parser or proof
        # of native non-Linux execution. Compile checks remain independent.
        guard = '#[cfg(all(target_os = "linux", feature = "linux-protocol-owner-evidence"))]'
        std_guard_pattern = r"#\[cfg\(all\(\s*target_os = \"linux\",\s*any\(\s*feature = \"linux-protocol-owner-evidence\",\s*feature = \"linux-client-artifact-evidence\"\s*\)\s*\)\s*\)\]\s*extern crate std;"
        if not re.search(std_guard_pattern, session_source):
            errors.append(f"{session_source_path}: exact Linux std opt-in source boundary missing")
        for item in (
            "mod clock;",
            "mod linux;",
            "pub use linux::{IncomingProtocolV1, LinuxProtocolOwnerV1, ProtocolErrorV1, ProtocolQueueResultV1};",
        ):
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", session_source):
                errors.append(f"{session_source_path}: exact Linux opt-in source boundary missing")
        retained_guard = '#[cfg(all(target_os = "linux", feature = "linux-retained-storage-evidence"))]'
        for item in (
            "mod retained;",
            "pub use retained::{\n"
            "    AttachmentStorageV1, BufferClassV1, RetainedBytesV1, StorageErrorV1, StoragePoolV1,\n"
            "};",
        ):
            if not re.search(
                r"(?m)^" + re.escape(retained_guard + "\n" + item) + r"$", session_source
            ):
                errors.append(
                    f"{session_source_path}: exact Linux retained-storage opt-in source boundary missing"
                )
        request_guard = '#[cfg(all(target_os = "linux", feature = "linux-request-client-evidence"))]'
        for item in (
            "mod request_client;",
            "pub use request_client::{\n"
            "    LinuxRequestClientV1, PeerRequestEventV1, RequestClientCountsV1, RequestClientErrorV1,\n"
            "    TerminalRetirementV1,\n"
            "};",
        ):
            if not re.search(
                r"(?m)^" + re.escape(request_guard + "\n" + item) + r"$", session_source
            ):
                errors.append(
                    f"{session_source_path}: exact Linux request-client opt-in source boundary missing"
                )
        view_guard = '#[cfg(all(target_os = "linux", feature = "linux-client-view-evidence"))]'
        view_export = "pub use request_client::views::{PeerViewEventV1, ViewControlResultV1};"
        if not re.search(
            r"(?m)^" + re.escape(view_guard + "\n" + view_export) + r"$", session_source
        ):
            errors.append(
                f"{session_source_path}: exact Linux client-view opt-in source boundary missing"
            )
        core_guard = '#[cfg(all(target_os = "linux", feature = "linux-core-session-evidence"))]'
        for item in (
            "mod core_session;",
            "pub use core_session::{CoreClosureNoticeV1, CoreSessionErrorV1, LinuxCoreSessionV1};",
        ):
            if not re.search(
                r"(?m)^" + re.escape(core_guard + "\n" + item) + r"$", session_source
            ):
                errors.append(
                    f"{session_source_path}: exact Linux core-session opt-in source boundary missing"
                )
        intent_guard = '#[cfg(all(target_os = "linux", feature = "linux-core-unlock-intent-evidence"))]'
        for intent_type in ("CoreUnlockIntentV1", "CoreCompletedUnlockV1"):
            intent_export = f"pub use core_session::{intent_type};"
            if (not re.search(r"(?m)^" + re.escape(intent_guard + "\n" + intent_export) + r"$", session_source)
                    or len(re.findall(r"(?m)^pub use [^;]*\b" + intent_type + r"\b[^;]*;", session_source)) != 1):
                errors.append(
                    f"{session_source_path}: exact Linux core-unlock-intent opt-in source boundary missing or duplicated"
                )
        artifact_guard = '#[cfg(all(target_os = "linux", feature = "linux-client-artifact-evidence"))]'
        for item in (
            "mod artifact;",
            "pub use artifact::{\n    ClientArtifactErrorV1, LinuxClientExecutableV1, MAX_CLIENT_EXECUTABLE_BYTES_V1,\n};",
        ):
            if not re.search(r"(?m)^" + re.escape(artifact_guard + "\n" + item) + r"$", session_source):
                errors.append(f"{session_source_path}: exact Linux client-artifact opt-in source boundary missing")
        child_guard = '#[cfg(all(target_os = "linux", feature = "linux-child-owner-evidence"))]'
        for item in (
            "mod child;",
            "pub use child::{ClientChildErrorV1, ClientChildStopV1, LinuxClientChildV1};",
        ):
            if not re.search(r"(?m)^" + re.escape(child_guard + "\n" + item) + r"$", session_source):
                errors.append(f"{session_source_path}: exact Linux child-owner opt-in source boundary missing")
        for item, occurrences in (
            ("mod trusted_desktop;", r"(?m)^(?:pub(?:\([^\n)]*\))? )?mod trusted_desktop\b[^;]*;"),
            ("pub use trusted_desktop::{TrustedDesktopErrorV1, TrustedDesktopWaylandV1};",
             r"(?m)^pub use [^;]*\b(?:trusted_desktop|TrustedDesktopErrorV1|TrustedDesktopWaylandV1)\b[^;]*;"),
        ):
            if (not re.search(r"(?m)^" + re.escape(child_guard + "\n" + item) + r"$", session_source)
                    or len(re.findall(occurrences, session_source)) != 1):
                errors.append(
                    f"{session_source_path}: exact Linux trusted-desktop opt-in source boundary missing or duplicated"
                )
        attachment_guard = '#[cfg(all(target_os = "linux", feature = "linux-client-attachment-evidence"))]'
        for item in (
            "mod attachment;",
            "pub use attachment::{\n"
            "    ClientAttachmentErrorV1, ClientAttachmentProgressV1, LinuxClientAttachmentV1,\n"
            "};",
        ):
            if not re.search(
                r"(?m)^" + re.escape(attachment_guard + "\n" + item) + r"$", session_source
            ):
                errors.append(
                    f"{session_source_path}: exact Linux client-attachment opt-in source boundary missing"
                )
        profile_exit_guard = (
            "#[cfg(all(\n"
            "    target_os = \"linux\",\n"
            "    feature = \"linux-client-attachment-evidence\",\n"
            "    feature = \"linux-core-profile-evidence\"\n"
            "))]"
        )
        profile_exit_export = "pub use attachment::ClientProfileExitV1;"
        if not re.search(
            r"(?m)^" + re.escape(profile_exit_guard + "\n" + profile_exit_export) + r"$",
            session_source,
        ):
            errors.append(
                f"{session_source_path}: exact Linux client-profile-exit opt-in source boundary missing"
            )
        gui_guard = '#[cfg(all(target_os = "linux", feature = "linux-gui-peer-evidence"))]'
        for item in (
            "mod gui_peer;",
            "pub use gui_peer::GuiContentBackingV1;",
            "pub use gui_peer::{\n"
            "    GuiCommandQueuedV1, GuiPeerErrorV1, GuiPeerProgressV1, GuiPeerSourceBindingV1, LinuxGuiPeerV1,\n"
            "};",
        ):
            if not re.search(r"(?m)^" + re.escape(gui_guard + "\n" + item) + r"$", session_source):
                errors.append(
                    f"{session_source_path}: exact Linux gui-peer opt-in source boundary missing"
                )
        transcript_guard = '#[cfg(all(target_os = "linux", feature = "linux-display-transcript-v2-evidence"))]'
        for item in (
            "mod display_transcript;",
            "pub use display_transcript::{\n"
            "    DisplayTranscriptErrorV2, hash_display_offer_v2, hash_display_transcript_v2,\n"
            "    verify_display_ready_bytes_v2,\n"
            "};",
        ):
            if not re.search(r"(?m)^" + re.escape(transcript_guard + "\n" + item) + r"$", session_source):
                errors.append(
                    f"{session_source_path}: exact Linux display-transcript opt-in source boundary missing"
                )

        exchange_export = (
            '#[cfg(all(target_os = "linux", feature = "linux-display-exchange-v2-evidence"))]\n'
            'pub use display_transcript::exchange::{\n'
            '    DisplayExchangeErrorV2, DisplayExchangeProgressV2, LinuxDisplayExchangeV2,\n};'
        )
        exchange_uses = re.findall(r"(?m)^pub use [^;]*\bLinuxDisplayExchangeV2\b[^;]*;", session_source)
        if not re.search(r"(?m)^" + re.escape(exchange_export) + r"$", session_source) or len(exchange_uses) != 1:
            errors.append(f"{session_source_path}: exact Linux display-exchange opt-in source boundary missing or duplicated")

    gtk_source_path = root / "crates/secure-client-gtk-control/src/lib.rs"
    try:
        gtk_source = gtk_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{gtk_source_path}: cannot read: {error}")
    else:
        declaration = "pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;"
        if not re.search(r"(?m)^" + re.escape(declaration) + r"$", gtk_source):
            errors.append(f"{gtk_source_path}: closed GTK control production gate missing")
        enabled_exports = re.findall(
            r"(?m)^pub const ([A-Z][A-Z0-9_]*_ENABLED): bool = (?:true|false);$",
            gtk_source,
        )
        if enabled_exports != ["PRODUCTION_GTK_CONTROL_ENABLED"]:
            errors.append(f"{gtk_source_path}: GTK control gate exports must remain exact")
        guard = '#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]'
        for item in (
            "mod diagnostics;",
            "mod surface;",
            "pub use surface::{GtkControlErrorV1, GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};",
        ):
            if not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", gtk_source):
                errors.append(
                    f"{gtk_source_path}: exact Linux GTK control opt-in source boundary missing"
                )
        for item, occurrences in (
            ("mod trusted_desktop;", r"(?m)^(?:pub(?:\([^\n)]*\))? )?mod trusted_desktop\b[^;]*;"),
            ("pub use trusted_desktop::open_trusted_desktop_wayland_v1;",
             r"(?m)^pub use [^;]*\b(?:trusted_desktop|open_trusted_desktop_wayland_v1)\b[^;]*;"),
        ):
            if (not re.search(r"(?m)^" + re.escape(guard + "\n" + item) + r"$", gtk_source)
                    or len(re.findall(occurrences, gtk_source)) != 1):
                errors.append(
                    f"{gtk_source_path}: exact Linux GTK trusted-desktop opt-in source boundary missing or duplicated"
                )

        prompt_guard = '#[cfg(all(target_os = "linux", feature = "linux-gtk-authentication-prompt-evidence"))]'
        prompt_formatted_guard = '#[cfg(all(\n    target_os = "linux",\n    feature = "linux-gtk-authentication-prompt-evidence"\n))]'
        for item, occurrences in (
            ("mod authentication_prompt;", r"(?m)^(?:pub(?:\([^\n)]*\))? )?mod authentication_prompt\b[^;]*;"),
            ("pub use authentication_prompt::GtkAuthenticationPromptV1;",
             r"(?m)^pub use [^;]*\b(?:authentication_prompt|GtkAuthenticationPromptV1)\b[^;]*;"),
        ):
            matches = sum(len(re.findall(r"(?m)^" + re.escape(layout + "\n" + item) + r"$", gtk_source))
                          for layout in (prompt_guard, prompt_formatted_guard))
            if matches != 1 or len(re.findall(occurrences, gtk_source)) != 1:
                errors.append(f"{gtk_source_path}: exact Linux GTK authentication-prompt opt-in boundary missing or duplicated")

        contact_guard = '#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]'
        contact_formatted_guard = '#[cfg(all(\n    target_os = "linux",\n    feature = "linux-gtk-contact-prompt-client"\n))]'
        for item, occurrences in (
            ("mod contact_prompt;", r"(?m)^(?:pub(?:\([^\n)]*\))? )?mod contact_prompt\b[^;]*;"),
            ("pub use contact_prompt::GtkContactComparisonPromptV1;",
             r"(?m)^pub use [^;]*\b(?:contact_prompt|GtkContactComparisonPromptV1)\b[^;]*;"),
        ):
            matches = sum(len(re.findall(r"(?m)^" + re.escape(layout + "\n" + item) + r"$", gtk_source))
                          for layout in (contact_guard, contact_formatted_guard))
            if matches != 1 or len(re.findall(occurrences, gtk_source)) != 1:
                errors.append(f"{gtk_source_path}: exact Linux GTK contact-comparison opt-in boundary missing or duplicated")

    messaging_source_path = root / "crates/messaging-core/src/lib.rs"
    try:
        messaging_source = messaging_source_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{messaging_source_path}: cannot read: {error}")
    else:
        for gate in PRODUCTION_GATES:
            declaration = f"pub const {gate}: bool = false;"
            if declaration not in messaging_source:
                errors.append(f"{messaging_source_path}: closed gate missing: {gate}")

    local_root = root / "clients/wobbegong-local"
    local_runtime = local_root / "wobbegong_local"
    local_files = [
        *local_runtime.rglob("*.py"),
        *(local_root / "web").rglob("*.js"),
        *(local_root / "web").rglob("*.html"),
    ]
    forbidden_edges = tuple(name.removeprefix("crates/").replace("/", "-") for name in EXPECTED_MEMBERS)
    for path in local_files:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            errors.append(f"{path}: cannot read: {error}")
            continue
        for dependency in forbidden_edges:
            if dependency in text:
                errors.append(f"{path}: plaintext client references secure dependency {dependency}")
    server_path = local_runtime / "server.py"
    try:
        server_source = server_path.read_text(encoding="utf-8")
    except OSError as error:
        errors.append(f"{server_path}: cannot read: {error}")
    else:
        required_loopback_markers = (
            'address[0] != "127.0.0.1"',
            'LocalClientHttpServer(("127.0.0.1", parsed.port)',
        )
        for marker in required_loopback_markers:
            if marker not in server_source:
                errors.append(f"{server_path}: numeric IPv4 loopback boundary is missing")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    arguments = parser.parse_args(argv)
    errors = validate(arguments.root.resolve())
    if errors:
        for error in errors:
            print(f"secure-foundation error: {error}", file=sys.stderr)
        return 1
    print("Secure foundation contract passed: closed gates, exact dependencies, isolated client.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
