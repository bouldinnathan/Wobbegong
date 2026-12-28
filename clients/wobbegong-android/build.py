#!/usr/bin/env python3
"""Build a debug APK or a versioned, publisher-signed Android trial APK."""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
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
ANDROID = "{http://schemas.android.com/apk/res/android}"
TRIAL_NAME = "wobbegong-android.apk"
TRIAL_PACKAGE = "org.wobbegong.android.trial"
LAB_PACKAGE = "org.wobbegong.android.lab"
BUILD_INVENTORY = "assets/wobbegong-build.json"
STORE_PASSWORD = "WBG_ANDROID_STORE_PASSWORD"
KEY_PASSWORD = "WBG_ANDROID_KEY_PASSWORD"
LAB_ROUTER_ENV = "WBG_ANDROID_INBOX_LAB_ROUTER"
QR_VERSION = "3.5.4"
QR_SHA256 = "71de5d89341b5fcf5dd89da7f44e84d825d0e084cdf3ec77c9abe26b0f0ceb13"
QR_SIZE = 610364


def qr_core(staging):
    """Stage only the pinned ZXing Core bytes. Never execute a mutable cache entry."""
    name = f"core-{QR_VERSION}.jar"
    cached = ROOT / "target/android-deps" / name
    if cached.is_file():
        with cached.open("rb") as stream:
            data = stream.read(QR_SIZE + 1)
    else:
        url = f"https://repo.maven.apache.org/maven2/com/google/zxing/core/{QR_VERSION}/{name}"
        with urllib.request.urlopen(url, timeout=30) as response:
            data = response.read(QR_SIZE + 1)
    if len(data) != QR_SIZE or hashlib.sha256(data).hexdigest() != QR_SHA256:
        raise ValueError("ZXing Core failed the pinned size or SHA-256 check")
    jar = staging / name
    with jar.open("xb") as dest:
        dest.write(data)
    return jar


def lab_router(path, abis, trial):
    if path is None:
        return None
    if (trial or not isinstance(abis, list) or not abis
            or not all(isinstance(abi, str) and abi in ABIS for abi in abis)
            or len(set(abis)) != len(abis)):
        raise ValueError("--lab-router requires a debug build with explicit, distinct --abi choices")
    try:
        with path.open("rb") as source:
            pin = source.read(129).removesuffix(b"\n").decode("ascii")
        match = re.fullmatch(r"([0-9.]+):([1-9][0-9]{0,4})#([A-Za-z0-9_-]{43})", pin)
        if match and int(match[2]) <= 65535:
            address = ipaddress.IPv4Address(match[1])
            key = base64.urlsafe_b64decode(match[3] + "=")
            if (any(address in ipaddress.IPv4Network(net) for net in
                    ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
                    and any(key) and base64.urlsafe_b64encode(key).decode().rstrip("=") == match[3]):
                return pin
    except (ValueError, OSError):
        pass
    raise ValueError("Expected one private IPv4:port#key router pin in the lab file")


def lab_router_digest(pin):
    return hashlib.sha256(pin.encode("ascii")).hexdigest() if pin else None


def validate_trial(args):
    values = (args.trial_version, args.version_code, args.keystore, args.key_alias, args.cert_sha256)
    if all(value is None for value in values):
        if args.previous_trial_apk is not None:
            raise ValueError("--previous-trial-apk requires a signed trial build")
        return False
    if any(value is None for value in values):
        raise ValueError("trial builds require --trial-version, --version-code, --keystore, "
                         "--key-alias and --cert-sha256 together")
    if not re.fullmatch(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}", args.trial_version):
        raise ValueError("use a numeric trial version such as 0.1.3")
    if not 2 <= args.version_code <= 2_100_000_000:
        raise ValueError("use a new, increasing version code from 2 to 2100000000")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", args.cert_sha256):
        raise ValueError("supply the expected signing certificate SHA-256 as 64 hex digits")
    if not args.key_alias.strip() or args.key_alias.lower() == "androiddebugkey":
        raise ValueError("trial builds require a dedicated signing alias")
    if args.abi and set(args.abi) != set(ABIS):
        raise ValueError("the trial update channel requires a universal APK")
    return True


def isolated_manifest(package, label):
    """Give this installation its own Android data directory and keep the Java class names."""
    ET.register_namespace("android", ANDROID[1:-1])
    manifest = ET.parse(APP / "AndroidManifest.xml")
    root = manifest.getroot()
    namespace = root.attrib["package"]
    root.set("package", package)
    app = root.find("application")
    app.set(ANDROID + "label", label)
    app.find("activity").set(ANDROID + "name", namespace + ".MainActivity")
    return manifest, namespace


def development_manifest(destination, revision, *, lab):
    """Show the APK channel and revision in App info without changing update order."""
    if lab:
        manifest, _ = isolated_manifest(LAB_PACKAGE, "Wobbegong Lab")
    else:
        ET.register_namespace("android", ANDROID[1:-1])
        manifest = ET.parse(APP / "AndroidManifest.xml")
    manifest.getroot().set(ANDROID + "versionName", ("lab-" if lab else "test-") + revision)
    manifest.write(destination, encoding="utf-8", xml_declaration=True)
    return destination


def trial_manifest(destination, version, code):
    manifest, namespace = isolated_manifest(TRIAL_PACKAGE, "Wobbegong Trial")
    root = manifest.getroot()
    root.set(ANDROID + "versionName", version)
    root.set(ANDROID + "versionCode", str(code))
    app = root.find("application")
    root.insert(1, ET.Element("uses-permission", {
        ANDROID + "name": "android.permission.REQUEST_INSTALL_PACKAGES",
    }))
    ET.SubElement(app, "activity", {
        ANDROID + "name": namespace + ".AppUpdates", ANDROID + "exported": "true",
        ANDROID + "launchMode": "singleTask",
        ANDROID + "configChanges": "keyboardHidden|orientation|screenSize",
        ANDROID + "label": "Wobbegong updates",
    })
    ET.SubElement(app, "receiver", {
        ANDROID + "name": namespace + ".AppUpdates$Result", ANDROID + "exported": "false",
    })
    manifest.write(destination, encoding="utf-8", xml_declaration=True)
    return destination


def verify_signer(report, expected):
    digests = re.findall(r"^Signer #\d+ certificate SHA-256 digest: ([\da-fA-F]{64})\s*$",
                         report, flags=re.MULTILINE)
    if [digest.lower() for digest in digests] != [expected.lower()]:
        raise SystemExit("Trial APK must have exactly the expected signing certificate")


def verify_trial_apk(apksigner, apk, expected):
    try:
        report = subprocess.check_output(
            [apksigner, "verify", "--verbose", "--print-certs", apk], text=True, cwd=ROOT)
    except subprocess.CalledProcessError:
        raise SystemExit("Trial APK signature verification failed") from None
    verify_signer(report, expected)


def check_trial_upgrade(output, apksigner, args):
    # Compare both the local candidate and the last published build when supplied.
    # The CycloneDX sidecar alone does not contain the Android version code.
    local = output / TRIAL_NAME
    previous = []
    if local.exists() or local.is_symlink():
        previous.append(local)
    elif sbom_path(local).exists() and args.previous_trial_apk is None:
        raise SystemExit("Previous trial inventory found without its APK. Supply --previous-trial-apk.")
    if args.previous_trial_apk is not None:
        previous.append(args.previous_trial_apk.resolve())
    for apk in dict.fromkeys(previous):
        if not apk.is_file():
            raise SystemExit("Previous trial APK is missing or unreadable")
        verify_trial_apk(apksigner, apk, args.cert_sha256)
        try:
            with zipfile.ZipFile(apk) as archive:
                entries = [e for e in archive.infolist() if e.filename == BUILD_INVENTORY]
                if len(entries) != 1 or entries[0].file_size > 16 * 1024:
                    raise ValueError
                info = json.loads(archive.read(entries[0]))
        except (OSError, ValueError, zipfile.BadZipFile):
            raise SystemExit("Previous trial APK has a missing or invalid build inventory") from None
        if not isinstance(info, dict) or info.get("package_name") != TRIAL_PACKAGE:
            raise SystemExit("Previous APK is not a Wobbegong trial package")
        signer = info.get("signer_sha256")
        if not isinstance(signer, str) or signer.lower() != args.cert_sha256.lower():
            raise SystemExit("Previous trial inventory does not match the signing certificate")
        code = info.get("version_code")
        if type(code) is not int or not 2 <= code <= 2_100_000_000:
            raise SystemExit("Previous trial inventory has an invalid version code")
        if args.version_code <= code:
            raise SystemExit(f"Choose a --version-code higher than the previous trial build ({code})")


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


def build_engine(abi, toolchain, target_dir, jobs, ui_sha256, source_commit, lab_pin=None):
    target = ABIS[abi]
    linker = need(toolchain / f"{target}{MIN_API}-clang")
    variable = target.replace("-", "_")
    env = dict(os.environ)
    env.pop(LAB_ROUTER_ENV, None)
    if lab_pin:
        env[LAB_ROUTER_ENV] = lab_pin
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
        "--features", "android-inbox-lab" if lab_pin else "android-app",
        "-p", "wbg-daemon", "--bin", "wobbegong-android",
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
    parser.add_argument("--lab-router", type=Path, help="pin one private router for explicit --abi targets in Wobbegong Lab")
    parser.add_argument("--trial-version", help="build a signed trial release, for example 0.1.3")
    parser.add_argument("--version-code", type=int, help="unique, increasing Android update number")
    parser.add_argument("--previous-trial-apk", type=Path, help="also check against the last published trial APK")
    parser.add_argument("--keystore", type=Path, help="existing external trial keystore")
    parser.add_argument("--key-alias", help="trial signing alias")
    parser.add_argument("--cert-sha256", help="expected signer certificate in hex")
    args = parser.parse_args()
    # No signing passwords in the Rust build, Java tools, logs or process arguments.
    passwords = {name: os.environ.pop(name, "") for name in (STORE_PASSWORD, KEY_PASSWORD)}
    try:
        trial = validate_trial(args)
        lab_pin = lab_router(args.lab_router, args.abi, trial)
    except ValueError as problem:
        parser.error(str(problem))
    if trial:
        args.keystore = args.keystore.resolve()
        if not args.keystore.is_file() or args.keystore.is_relative_to(ROOT):
            parser.error("use an existing trial keystore outside the checkout")
        if not passwords[STORE_PASSWORD]:
            parser.error(f"set {STORE_PASSWORD} for the trial signer")
        if not passwords[KEY_PASSWORD]:
            passwords[KEY_PASSWORD] = passwords[STORE_PASSWORD]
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
    if trial:
        check_trial_upgrade(output, apksigner, args)
    abis = list(dict.fromkeys(args.abi or ABIS))
    original_source = source_state()
    source_revision, tracked_changes = original_source
    if trial and tracked_changes is not None:
        parser.error("trial builds require a clean, committed checkout")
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
        "zxing_core": {"version": QR_VERSION, "sha256": QR_SHA256},
    }
    if trial:
        build_info.update(package_name=TRIAL_PACKAGE, version_name=args.trial_version, version_code=args.version_code,
                          signer_sha256=args.cert_sha256.lower())
    if lab_pin:
        build_info["lab_router_sha256"] = lab_router_digest(lab_pin)
        build_info["package_name"] = LAB_PACKAGE
    source_commit = source_revision if tracked_changes is None else None
    engines = {
        abi: build_engine(abi, toolchain, target_dir, args.jobs, ui_sha256, source_commit, lab_pin)
        for abi in abis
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
        channel = "lab" if lab_pin else "test"
        manifest = staging / "AndroidManifest.xml"
        if trial:
            trial_manifest(manifest, args.trial_version, args.version_code)
        else:
            development_manifest(manifest, revision, lab=lab_pin is not None)
        run(aapt, "link", "-I", android_jar, "--manifest", manifest,
            "-o", base_apk, resources)
        core = qr_core(staging)
        run("javac", "--release", "8", "-classpath", os.pathsep.join(map(str, [android_jar, core])), "-d", classes,
            *sorted((APP / "src").rglob("*.java")))
        run(d8, "--lib", android_jar, "--min-api", str(MIN_API), "--output", dex, core,
            *sorted(classes.rglob("*.class")))
        with zipfile.ZipFile(base_apk, "a", compression=zipfile.ZIP_DEFLATED) as apk:
            apk.write(dex / "classes.dex", "classes.dex")
            apk.write(ROOT / "licensing/rc-zip/LICENSE-APACHE", "assets/licenses/ZXing-Apache-2.0.txt")
            apk.writestr(BUILD_INVENTORY, json.dumps(build_info, sort_keys=True) + "\n")
            for abi, (engine, _) in engines.items():
                engine_data = engine.read_bytes()
                if lab_pin and lab_pin.encode("ascii") not in engine_data:
                    raise SystemExit("The Android lab engine does not contain the selected router pin")
                verify_embedded_ui(f"{abi} engine", engine_data, assets)
                if source_commit is not None:
                    verify_embedded_source_commit(f"{abi} engine", engine_data, source_commit)
                entry = zipfile.ZipInfo.from_file(engine, f"lib/{abi}/libwobbegong.so")
                apk.writestr(entry, engine_data, compress_type=zipfile.ZIP_DEFLATED)

        run(zipalign, "-P", "16", "-f", "4", base_apk, aligned_apk)
        if trial:
            run(apksigner, "sign", "--ks", args.keystore, "--ks-key-alias", args.key_alias,
                "--ks-pass", "env:" + STORE_PASSWORD, "--key-pass", "env:" + KEY_PASSWORD,
                "--out", signed_apk, aligned_apk, env={**os.environ, **passwords})
            verify_trial_apk(apksigner, signed_apk, args.cert_sha256)
        else:
            run(apksigner, "sign", "--ks", debug_key(target_dir / "android-signing/debug.keystore"),
                "--ks-pass", "pass:android", "--key-pass", "pass:android",
                "--ks-key-alias", "androiddebugkey", "--out", signed_apk, aligned_apk)
            run(apksigner, "verify", "--verbose", signed_apk)
        suffix = "universal" if len(abis) == len(ABIS) else abis[0]
        destination = output / (TRIAL_NAME if trial else f"wobbegong-android-{channel}-{revision}-{suffix}.apk")
        with zipfile.ZipFile(signed_apk) as apk:
            entries = [entry for entry in apk.infolist() if not entry.is_dir()]
            payload = {entry.filename: apk.read(entry) for entry in entries}
        if len(payload) != len(entries):
            raise SystemExit("Cannot inventory APK entries with duplicate names")
        native_imports = {}
        for abi in abis:
            name = f"lib/{abi}/libwobbegong.so"
            native_imports[name] = (ABIS[abi], read_native_imports(payload[name], reader))
        qr_ref = f"pkg:maven/com.google.zxing/core@{QR_VERSION}"
        qr = {"type": "library", "group": "com.google.zxing", "name": "core",
              "version": QR_VERSION, "bom-ref": qr_ref, "purl": qr_ref,
              "hashes": [{"alg": "SHA-256", "content": QR_SHA256}],
              "licenses": [{"license": {"id": "Apache-2.0"}}]}
        sbom = write_sbom(signed_apk, destination.name, source_revision, builds, root=ROOT,
                          dex_libraries=[qr],
                          ui_assets=assets, payload=payload, native_imports=native_imports,
                          modified=tracked_changes is not None)
        if source_state() != original_source or read_ui_assets() != assets:
            raise SystemExit("Source files or embedded UI changed during Android packaging")
        os.replace(signed_apk, destination)
        os.replace(sbom, sbom_path(destination))
    print(destination)


if __name__ == "__main__":
    main()
