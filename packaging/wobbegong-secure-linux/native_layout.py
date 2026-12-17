"""Files installed by the native Linux packages."""

from pathlib import Path


NAME = "wobbegong-secure-private"
DESKTOP_ENTRY = "org.wobbegong.WobbegongSecureTest.desktop"
PACKAGE_DIR = Path(__file__).resolve().parent


def installed_files(payload, manifest, license_text, license_path, guide, third_party_notices=None,
                    *, package_name=NAME):
    doc_dir = f"usr/share/doc/{package_name}"
    unit = "wobbegong-headless.service"
    user_program = b"%h/.local/wobbegong-secure-private/bin/wobbegong"
    unit_data = (PACKAGE_DIR / unit).read_bytes()
    if unit_data.count(user_program) != 1:
        raise SystemExit("The packaged systemd unit's portable program path has changed")

    files = {
        **{f"usr/{name}": (contents, 0o755) for name, contents in payload.items()},
        f"usr/share/applications/{DESKTOP_ENTRY}": ((PACKAGE_DIR / DESKTOP_ENTRY).read_bytes(), 0o644),
        f"usr/lib/systemd/user/{unit}": (unit_data.replace(user_program, b"/usr/bin/wobbegong"), 0o644),
        f"{doc_dir}/build.json": (manifest, 0o644),
        license_path: (license_text, 0o644),
        f"{doc_dir}/INSTALL.md": ((PACKAGE_DIR / guide).read_bytes(), 0o644),
    }
    if third_party_notices is not None:
        files[f"{doc_dir}/THIRD_PARTY_NOTICES.txt"] = (third_party_notices, 0o644)
    if package_name != NAME:
        # Public clients may inspect an explicitly selected host and
        # reconnect using saved pins. Private test profiles stay offline.
        network = b"--allow-pinned-remote-relays --no-relay-discovery"
        service = f"usr/lib/systemd/user/{unit}"
        files[service] = (files[service][0].replace(
            b"Environment=WBG_HEADLESS_OFFLINE_FLAG=--offline",
            b'Environment="WBG_HEADLESS_OFFLINE_FLAG=' + network + b'"',
        ), 0o644)
        files[f"{doc_dir}/INSTALL.md"] = ((PACKAGE_DIR / "PUBLIC_INSTALL.md").read_bytes(), 0o644)
        router_unit = "wobbegong-router.service"
        router_data = (PACKAGE_DIR / router_unit).read_bytes()
        files[f"usr/lib/systemd/user/{router_unit}"] = (
            router_data.replace(b"%h/.local/wobbegong-router/bin/wbgd", b"/usr/bin/wbgd"), 0o644,
        )
        desktop, mode = files.pop(f"usr/share/applications/{DESKTOP_ENTRY}")
        desktop = desktop.replace(b"Name=Wobbegong Secure Test", b"Name=Wobbegong")
        desktop = desktop.replace(b"--offline", network)
        desktop = desktop.replace(b"Actions=ChooseVault;", b"Actions=ChooseVault;Offline;")
        desktop += b"\n[Desktop Action Offline]\nName=Open offline\nExec=/usr/bin/wobbegong --offline\n"
        files["usr/share/applications/org.wobbegong.Wobbegong.desktop"] = (desktop, mode)
    return files
