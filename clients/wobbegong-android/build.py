#!/usr/bin/env python3
"""Build an internally signed Wobbegong APK on x86-64 Linux."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import zipfile


APP = Path(__file__).resolve().parent
ROOT = APP.parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from package_sbom import cargo_build_packages, read_native_imports, sbom_path, write_sbom
from packaged_ui import (
    SOURCE_COMMIT_ENV, UI_DIGEST_ENV, read_ui_assets, ui_digest, verify_embedded_source_commit,
    verify_embedded_ui,
)

ABIS = {"arm64-v8a": "aarch64-linux-android", "x86_64": "x86_64-linux-android"}
BUILD_TOOLS = "35.0.1"
NDK = "28.2.13676358"
MIN_API = 26
SDK_API = 35


def run(*command, **kwargs):
    subprocess.run(command, cwd=ROOT, check=True, **kwargs)


def git(*command):
    return subprocess.check_output(("git", *command), cwd=ROOT, text=True).strip()


def source_state():
    # The wrapper build reads these directories directly, including ignored files.
    app_dir = APP.relative_to(ROOT)
    untracked = subprocess.check_output(
        ("git", "ls-files", "-z", "--others", "--",
         app_dir / "src", app_dir / "res", app_dir / "AndroidManifest.xml"),
        cwd=ROOT,
    )
    if untracked:
        raise SystemExit("Track Android source and resource inputs before packaging")
    changes = subprocess.check_output(
        ("git", "diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD", "--"),
        cwd=ROOT,
    )
    return git("rev-parse", "HEAD"), hashlib.sha256(changes).digest() if changes else None


def need(path):
    if not path.is_file():
        raise SystemExit(f"Required Android SDK component is missing: {path}")
    return path


def build_engine(abi, toolchain, target_dir, jobs, ui_sha256, source_commit):
    target = ABIS[abi]
    linker = need(toolchain / f"{target}{MIN_API}-clang")
    variable = target.replace("-", "_")
    env = dict(os.environ)
    env[f"CARGO_TARGET_{variable.upper()}_LINKER"] = str(linker)
    env[f"CARGO_TARGET_{variable.upper()}_RUSTFLAGS"] = "-C link-arg=-Wl,-z,max-page-size=16384"
    env[f"CC_{variable}"] = str(linker)
    env[f"AR_{variable}"] = str(need(toolchain / "llvm-ar"))
    env[f"RANLIB_{variable}"] = str(need(toolchain / "llvm-ranlib"))
    # Distinguish asset contents even when using a shared target across worktrees.
    env[UI_DIGEST_ENV] = ui_sha256
    if source_commit is None:
        env.pop(SOURCE_COMMIT_ENV, None)
    else:
        env[SOURCE_COMMIT_ENV] = source_commit
    packages = cargo_build_packages([
        "cargo", "build", "--locked", "--release", "--no-default-features",
        "--features", "android-app", "-p", "wbg-daemon", "--bin", "wobbegong-android",
        "--target", target, "--target-dir", target_dir, "--jobs", str(jobs),
    ], root=ROOT, env=env)
    return target_dir / target / "release/wobbegong-android", packages


def debug_key(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        candidate = Path(scratch) / "debug.keystore"
        run(
            "keytool", "-genkeypair", "-keystore", candidate, "-storetype", "PKCS12",
            "-storepass", "android", "-keypass", "android", "-alias", "androiddebugkey",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000",
            "-dname", "CN=Wobbegong Internal Debug,O=Wobbegong,C=US",
        )
        try:
            os.link(candidate, path)
        except FileExistsError:
            pass
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, default=os.getenv("ANDROID_SDK_ROOT") or os.getenv("ANDROID_HOME"))
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--abi", choices=ABIS, action="append", help="repeat to combine ABIs; default: both")
    default_jobs = max(1, min(8, int((os.cpu_count() or 1) * 0.8)))
    parser.add_argument("--jobs", type=int, default=default_jobs)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("the host SDK layout requires x86-64 Linux")
    if args.sdk is None or args.jobs < 1:
        parser.error("set --sdk or ANDROID_HOME and use at least one build job")

    os.umask(0o077)
    sdk = args.sdk.resolve()
    target_dir = args.target_dir.resolve()
    output = (args.output_dir or target_dir / "android").resolve()
    output.mkdir(parents=True, exist_ok=True)
    tools = sdk / "build-tools" / BUILD_TOOLS
    toolchain = sdk / "ndk" / NDK / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    reader = need(toolchain / "llvm-readelf")
    aapt, d8, zipalign, apksigner = (need(tools / name) for name in ("aapt2", "d8", "zipalign", "apksigner"))
    android_jar = need(sdk / "platforms" / f"android-{SDK_API}" / "android.jar")
    abis = list(dict.fromkeys(args.abi or ABIS))
    original_source = source_state()
    source_revision, tracked_changes = original_source
    revision = source_revision[:12]
    if tracked_changes is not None:
        revision += "-dirty"

    assets = read_ui_assets()
    ui_sha256 = ui_digest(assets)
    build_info = {
        "source_commit": source_revision,
        "tracked_source_modified": tracked_changes is not None,
        "embedded_ui_sha256": ui_sha256,
        "abis": abis,
        "engine_min_api": MIN_API,
        "compile_sdk": SDK_API,
        "build_tools": BUILD_TOOLS,
        "ndk": NDK,
    }
    source_commit = source_revision if tracked_changes is None else None
    engines = {
        abi: build_engine(abi, toolchain, target_dir, args.jobs, ui_sha256, source_commit) for abi in abis
    }
    builds = {ABIS[abi]: packages for abi, (_, packages) in engines.items()}
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        staging = Path(scratch)
        classes = staging / "classes"
        dex = staging / "dex"
        classes.mkdir()
        dex.mkdir()
        resources = staging / "resources.zip"
        base_apk = staging / "base.apk"
        aligned_apk = staging / "aligned.apk"
        signed_apk = staging / "signed.apk"

        run(aapt, "compile", "--dir", APP / "res", "-o", resources)
        run(aapt, "link", "-I", android_jar, "--manifest", APP / "AndroidManifest.xml",
            "-o", base_apk, resources)
        run("javac", "--release", "8", "-classpath", android_jar, "-d", classes,
            *sorted((APP / "src").rglob("*.java")))
        run(d8, "--lib", android_jar, "--min-api", str(MIN_API), "--output", dex,
            *sorted(classes.rglob("*.class")))
        with zipfile.ZipFile(base_apk, "a", compression=zipfile.ZIP_DEFLATED) as apk:
            apk.write(dex / "classes.dex", "classes.dex")
            apk.writestr("assets/wobbegong-build.json", json.dumps(build_info, sort_keys=True) + "\n")
            for abi, (engine, _) in engines.items():
                engine_data = engine.read_bytes()
                verify_embedded_ui(f"{abi} engine", engine_data, assets)
                if source_commit is not None:
                    verify_embedded_source_commit(f"{abi} engine", engine_data, source_commit)
                entry = zipfile.ZipInfo.from_file(engine, f"lib/{abi}/libwobbegong.so")
                apk.writestr(entry, engine_data, compress_type=zipfile.ZIP_DEFLATED)

        run(zipalign, "-P", "16", "-f", "4", base_apk, aligned_apk)
        run(apksigner, "sign", "--ks", debug_key(target_dir / "android-signing/debug.keystore"),
            "--ks-pass", "pass:android", "--key-pass", "pass:android",
            "--ks-key-alias", "androiddebugkey", "--out", signed_apk, aligned_apk)
        run(apksigner, "verify", "--verbose", signed_apk)
        suffix = "universal" if len(abis) == len(ABIS) else abis[0]
        destination = output / f"wobbegong-android-test-{revision}-{suffix}.apk"
        with zipfile.ZipFile(signed_apk) as apk:
            entries = [entry for entry in apk.infolist() if not entry.is_dir()]
            payload = {entry.filename: apk.read(entry) for entry in entries}
        if len(payload) != len(entries):
            raise SystemExit("Cannot inventory APK entries with duplicate names")
        native_imports = {}
        for abi in abis:
            name = f"lib/{abi}/libwobbegong.so"
            native_imports[name] = (ABIS[abi], read_native_imports(payload[name], reader))
        sbom = write_sbom(signed_apk, destination.name, source_revision, builds, root=ROOT,
                          ui_assets=assets, payload=payload, native_imports=native_imports,
                          modified=tracked_changes is not None)
        if source_state() != original_source or read_ui_assets() != assets:
            raise SystemExit("Source files or embedded UI changed during Android packaging")
        os.replace(signed_apk, destination)
        os.replace(sbom, sbom_path(destination))
    print(destination)


if __name__ == "__main__":
    main()
