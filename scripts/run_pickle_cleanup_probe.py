#!/usr/bin/env python3
"""Run the fixed synthetic Linux/glibc pickle cleanup comparison in isolation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

if __package__:
    from . import validate_vodozemac_patch as patch
else:
    import validate_vodozemac_patch as patch

CASES = ("account", "session", "json", "padding", "bad-mac", "wrong-key", "truncated")
COUNTER = re.compile(r"WOBBEGONG_PICKLE_CLEANUP_MATCHES=([0-9]+)\n")

# These overlays exist only in owned, disposable fixture copies. The real kdf
# body and both production callers remain unchanged by the diagnostic overlay.
ROOT_WRAPPER = r'''
#[doc(hidden)]
#[inline(never)]
pub(crate) fn cleanup_probe(low_order: bool) -> Option<[u8; 64]> {
    use crate::types::Curve25519SecretKey;
    let local = RatchetKey::from(Curve25519SecretKey::from_slice(&[41; 32]));
    let remote = if low_order {
        RemoteRatchetKey::from([0; 32])
    } else {
        let secret = Curve25519SecretKey::from_slice(&[73; 32]);
        RemoteRatchetKey::from(crate::Curve25519PublicKey::from(&secret))
    };
    // Keep the returned allocation observable in this synthetic experiment.
    // This is not a claim about allocation elision in every production build.
    let output = std::hint::black_box(kdf(&[19; 32], &local, &remote))?;
    let mut copy = [0u8; 64];
    copy.copy_from_slice(output.as_slice());
    drop(output);
    Some(copy)
}
'''
ROOT_MAIN = r'''
fn main() {
    let mode = std::env::args().nth(1).expect("fixed mode");
    let output = candidate::root_ratchet_cleanup_probe(mode == "low-order");
    if mode == "low-order" {
        assert!(output.is_none());
        println!("root-ratchet=low-order:passed");
        return;
    }
    // Only ASCII hex is heap allocated here. The raw 64-byte output stays on
    // the stack, avoiding a second heap allocation containing the marker.
    let hex: String = output.expect("contributory fixture").iter()
        .map(|byte| format!("{byte:02x}")).collect();
    if mode == "tag" {
        println!("{hex}");
    } else {
        assert_eq!(mode, "normal");
        assert_eq!(hex, std::env::var("WOBBEGONG_PUBLIC_RATCHET_HEX").unwrap());
        println!("root-ratchet=normal:passed");
    }
}
'''
ROOT_OBSERVER = r'''
#define _GNU_SOURCE
#include <malloc.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern void __libc_free(void *pointer);
static unsigned char marker[64];
static int ready;
static _Atomic unsigned long matches;
static int nibble(char c) {
    return c >= '0' && c <= '9' ? c - '0' :
           c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}
__attribute__((constructor)) static void setup(void) {
    const char *hex = getenv("WOBBEGONG_PUBLIC_RATCHET_HEX");
    if (hex == NULL || strlen(hex) != 128) _exit(91);
    for (size_t i = 0; i < sizeof(marker); ++i) {
        int a = nibble(hex[i * 2]), b = nibble(hex[i * 2 + 1]);
        if (a < 0 || b < 0) _exit(92);
        marker[i] = (unsigned char)((a << 4) | b);
    }
    ready = 1;
}
void free(void *pointer) {
    if (ready && pointer != NULL) {
        const size_t length = malloc_usable_size(pointer);
        /* Read only the still-live allocation, bounded to 1 MiB. No contents
         * are printed. The exact marker is derived from public fixed seeds. */
        if (length >= sizeof(marker) && length <= 1024 * 1024) {
            const unsigned char *bytes = pointer;
            for (size_t i = 0; i <= length - sizeof(marker); ++i) {
                if (memcmp(bytes + i, marker, sizeof(marker)) == 0) {
                    atomic_fetch_add_explicit(&matches, 1, memory_order_relaxed);
                    break;
                }
            }
        }
    }
    __libc_free(pointer);
}
__attribute__((destructor)) static void report(void) {
    dprintf(STDERR_FILENO, "WOBBEGONG_PICKLE_CLEANUP_MATCHES=%lu\n",
            atomic_load_explicit(&matches, memory_order_relaxed));
}
'''


def source_hashes() -> dict[str, str]:
    paths = patch.packet.VODOZEMAC_PATCH_SOURCES | {
        "Cargo.toml", "Cargo.lock", "crates/secure-endpoint/Cargo.toml",
        "scripts/run_pickle_cleanup_probe.py", "scripts/validate_vodozemac_patch.py",
        "scripts/security_review_packet.py",
    }
    fd = patch.packet._open_directory(patch.ROOT)
    try:
        return {p: hashlib.sha256(patch.packet._read_file(fd, p)).hexdigest()
                for p in sorted(paths)}
    finally:
        os.close(fd)


def check_result(result: subprocess.CompletedProcess, label: str, baseline: bool) -> int:
    match = COUNTER.fullmatch(result.stderr)
    if result.returncode != 0 or result.stdout != label + "\n" or match is None:
        raise ValueError("fixed fixture output refused")
    count = int(match[1])
    if (count > 0) != baseline:
        raise ValueError("fixed cleanup expectation failed")
    return count


def run(*, offline: bool) -> dict[str, object]:
    if platform.system() != "Linux" or platform.libc_ver()[0] != "glibc":
        raise ValueError("probe requires Linux/glibc")
    provenance = patch.validate()
    before = source_hashes()
    env = {k: v for k, v in os.environ.items() if not k.startswith("LD_")}
    env.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
               CARGO_PROFILE_DEV_STRIP="symbols", CARGO_PROFILE_TEST_STRIP="symbols",
               CARGO_PROFILE_RELEASE_DEBUG="0", CARGO_PROFILE_RELEASE_STRIP="symbols",
               CARGO_PROFILE_RELEASE_OPT_LEVEL="3")
    # Only the fixed fixture process receives LD_PRELOAD. Neither cargo nor cc,
    # the agent, the endpoint or any installed service receives the observer.
    with tempfile.TemporaryDirectory(prefix="wobbegong-pickle-cleanup-") as directory:
        scratch = Path(directory)
        observer = scratch / "observer.so"
        binary = scratch / "target/release/wobbegong-pickle-cleanup-probe"
        commands = [
            ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
             "-shared", "testing/pickle_cleanup/probe.c", "-o", str(observer)],
            ["cargo", "build", "--release", "--locked", *(["--offline"] if offline else []),
             "--manifest-path", "testing/pickle_cleanup/Cargo.toml",
             "--target-dir", str(scratch / "target")],
        ]
        for command in commands:
            result = subprocess.run(command, cwd=patch.ROOT, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=600, check=False)
            if result.returncode:
                raise ValueError("fixed fixture build failed")
        fixture_env = dict(env, LD_PRELOAD=str(observer))
        results = []
        for implementation in ("original", "patched"):
            for case in CASES:
                result = subprocess.run([str(binary), implementation, case],
                                        cwd=scratch, env=fixture_env, text=True,
                                        stdin=subprocess.DEVNULL, capture_output=True,
                                        timeout=30, check=False)
                count = check_result(result, f"fixture={implementation}:{case}:passed",
                                     implementation == "original" and case in {"json", "padding"})
                results.append({"implementation": implementation, "case": case,
                                "marker_deallocations": count})
        result = subprocess.run([str(binary), "exchange"], cwd=scratch, env=fixture_env,
                                text=True, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=30, check=False)
        check_result(result, "exchange=passed", False)
        artifacts = {"fixture_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                     "observer_sha256": hashlib.sha256(observer.read_bytes()).hexdigest()}
    if before != source_hashes() or provenance != patch.validate():
        raise ValueError("source changed during comparison")
    return {"schema": "wobbegong-pickle-cleanup-probe-v1", "platform": "Linux/glibc",
            "profile": "release", "opt_level": 3,
            "cases": results, "exchange": "passed", "processes": 15,
            "source_sha256": before, **artifacts,
            "production_enabled": False, "independent_implementation_review": False}


def check_root_tag(result: subprocess.CompletedProcess) -> str:
    if (result.returncode or result.stderr or
            re.fullmatch(r"[0-9a-f]{128}\n", result.stdout) is None):
        raise ValueError("fixed root-ratchet tag refused")
    return result.stdout.strip()


def run_root_ratchet(*, offline: bool) -> dict[str, object]:
    if platform.system() != "Linux" or platform.libc_ver()[0] != "glibc":
        raise ValueError("probe requires Linux/glibc")
    provenance = patch.validate()
    before = source_hashes()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("LD_", "WOBBEGONG_PUBLIC_RATCHET_"))}
    env.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_DEBUG="0",
               CARGO_PROFILE_RELEASE_STRIP="symbols", CARGO_PROFILE_RELEASE_OPT_LEVEL="3")

    def command(args, cwd):
        result = subprocess.run(args, cwd=cwd, env=env, text=True,
                                stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=600, check=False)
        if result.returncode:
            raise ValueError("fixed root-ratchet fixture build failed:\n" + result.stderr)
        return result

    metadata = json.loads(command(
        ["cargo", "metadata", "--locked", *(["--offline"] if offline else []),
         "--format-version", "1", "--manifest-path", "testing/pickle_cleanup/Cargo.toml"],
        patch.ROOT).stdout)
    reference = [p for p in metadata["packages"] if p["name"] == "vodozemac"
                 and p["version"] == "0.10.0" and p["source"] ==
                 "registry+https://github.com/rust-lang/crates.io-index"]
    if len(reference) != 1:
        raise ValueError("fixed root-ratchet reference refused")
    root_path = "src/olm/session/root_key.rs"
    original = (Path(reference[0]["manifest_path"]).parent / root_path).read_bytes()
    manifest = json.loads((patch.ROOT / patch.PROVENANCE).read_text())
    if hashlib.sha256(original).hexdigest() != manifest["upstream_files"][root_path]:
        raise ValueError("fixed root-ratchet reference bytes refused")

    with tempfile.TemporaryDirectory(prefix="wobbegong-root-ratchet-") as directory:
        scratch = Path(directory)
        vendor = scratch / patch.VENDOR
        shutil.copytree(patch.ROOT / patch.VENDOR, vendor)
        fixture = scratch / "testing/pickle_cleanup"
        fixture.mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(patch.ROOT / "testing/pickle_cleanup" / name, fixture / name)
        (fixture / "src").mkdir()
        (fixture / "src/main.rs").write_text(ROOT_MAIN)
        session = (vendor / "src/olm/mod.rs").read_text().splitlines()
        if session.count("pub(crate) mod session;") != 1:
            raise ValueError("fixed root-ratchet session visibility refused")
        target = vendor / "src/olm/session/mod.rs"
        lines = target.read_text().splitlines(keepends=True)
        if lines.count("mod root_key;\n") != 1:
            raise ValueError("fixed root-ratchet visibility overlay refused")
        target.write_text("".join("pub(crate) mod root_key;\n" if line == "mod root_key;\n"
                                  else line for line in lines))
        with (vendor / "src/lib.rs").open("a") as output:
            output.write('\n#[doc(hidden)]\npub fn root_ratchet_cleanup_probe(low_order: bool)'
                         ' -> Option<[u8; 64]> {\n'
                         '    olm::session::root_key::cleanup_probe(low_order)\n}\n')
        (scratch / "observer.c").write_text(ROOT_OBSERVER)
        observer = scratch / "observer.so"
        command(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
                 "-shared", str(scratch / "observer.c"), "-o", str(observer)], scratch)
        binaries = {}
        patched = (vendor / root_path).read_bytes()
        for implementation, source in (("original", original), ("patched", patched)):
            (vendor / root_path).write_bytes(source + ROOT_WRAPPER.encode())
            command(["cargo", "build", "--release", "--locked",
                     *(["--offline"] if offline else []), "--manifest-path", str(fixture / "Cargo.toml"),
                     "--target-dir", str(scratch / "target")], scratch)
            binary = scratch / implementation
            shutil.copyfile(scratch / "target/release/wobbegong-pickle-cleanup-probe", binary)
            binary.chmod(0o700)
            binaries[implementation] = binary

        def execute(implementation, case, observed):
            # As in the original comparison, neither compiler receives LD_PRELOAD.
            fixture_env = dict(env)
            if observed:
                fixture_env.update(LD_PRELOAD=str(observer), WOBBEGONG_PUBLIC_RATCHET_HEX=tag)
            return subprocess.run([str(binaries[implementation]), case], cwd=scratch,
                                  env=fixture_env, text=True, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=30, check=False)

        tag = check_root_tag(execute("original", "tag", False))
        results = []
        for implementation in ("original", "patched"):
            for case in ("normal", "low-order"):
                count = check_result(execute(implementation, case, True),
                                     f"root-ratchet={case}:passed",
                                     implementation == "original" and case == "normal")
                results.append({"implementation": implementation, "case": case,
                                "marker_deallocations": count})
        artifacts = {name + "_fixture_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()
                     for name, binary in binaries.items()}
        artifacts["observer_sha256"] = hashlib.sha256(observer.read_bytes()).hexdigest()
    if before != source_hashes() or provenance != patch.validate():
        raise ValueError("source changed during root-ratchet comparison")
    return {"schema": "wobbegong-root-ratchet-cleanup-probe-v1", "platform": "Linux/glibc",
            "profile": "release", "opt_level": 3, "processes": 5, "cases": results,
            "synthetic_public_output_hex": tag, "source_sha256": before, **artifacts,
            "fixture_only_visibility_overlay": True, "production_enabled": False,
            "independent_implementation_review": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true",
                        help="require the prepopulated, locked Cargo dependency cache")
    parser.add_argument("--root-ratchet", action="store_true",
                        help="compare the fixed synthetic HKDF buffer and low-order refusal")
    args = parser.parse_args()
    try:
        result = (run_root_ratchet if args.root_ratchet else run)(offline=args.offline)
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as error:
        print("Pickle cleanup comparison refused; check platform, source integrity and build prerequisites")
        print(str(error))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
