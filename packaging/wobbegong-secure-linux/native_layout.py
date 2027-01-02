"""Native Linux package profiles. Portable user installs have separate launchers."""

from dataclasses import dataclass
from pathlib import Path


PACKAGE_DIR = Path(__file__).resolve().parent


@dataclass(frozen=True)
class PackageProfile:
    name: str
    desktop_source: str
    desktop_filename: str
    headless_flag: str
    router_source: str | None
    debian_guide: str
    arch_guide: str
    debian_description: str
    debian_maintainer: str
    arch_description: str
    arch_license: str
    arch_license_file: str
    arch_packager: str


PRIVATE = PackageProfile(
    name="wobbegong-secure-private",
    desktop_source="org.wobbegong.WobbegongSecureTest.desktop",
    desktop_filename="org.wobbegong.WobbegongSecureTest.desktop",
    headless_flag="--offline",
    router_source=None,
    debian_guide="DEBIAN.md",
    arch_guide="ARCH.md",
    debian_description="Wobbegong Secure private test client",
    debian_maintainer="Wobbegong internal development",
    arch_description="Wobbegong Secure private test client and headless daemon",
    arch_license="LicenseRef-Wobbegong-Private-Testing",
    arch_license_file="LICENSE_POLICY.md",
    arch_packager="Wobbegong internal development <packages@wobbegong.invalid>",
)

PUBLIC = PackageProfile(
    name="wobbegong",
    desktop_source="public.desktop.in",
    desktop_filename="org.wobbegong.Wobbegong.desktop",
    headless_flag="--allow-pinned-remote-relays",
    router_source="public-router.service.in",
    debian_guide="PUBLIC_INSTALL.md",
    arch_guide="PUBLIC_INSTALL.md",
    debian_description="Wobbegong encrypted chat, headless client and router",
    debian_maintainer="Wobbegong <packages@wobbegong.invalid>",
    arch_description="Wobbegong encrypted chat, headless client and router",
    arch_license="LicenseRef-Wobbegong",
    arch_license_file="LICENSE",
    arch_packager="Wobbegong <packages@wobbegong.invalid>",
)


def installed_files(payload, manifest, license_text, third_party_notices=None, *, profile, family):
    if profile is not PRIVATE and profile is not PUBLIC:
        raise ValueError("Select a defined native package profile")
    doc_dir = f"usr/share/doc/{profile.name}"
    if family == "debian":
        license_path = f"{doc_dir}/copyright"
        guide = profile.debian_guide
    elif family == "arch":
        license_path = f"usr/share/licenses/{profile.name}/{profile.arch_license_file}"
        guide = profile.arch_guide
    else:
        raise ValueError("Select the debian or arch native package family")

    headless = (PACKAGE_DIR / "native-headless.service.in").read_bytes()
    if headless.count(b"@NETWORK_FLAG@") != 1:
        raise ValueError("The native headless service needs one network flag parameter")
    headless = headless.replace(b"@NETWORK_FLAG@", profile.headless_flag.encode("ascii"))
    if headless.count(b"@ACTIVATION_CHECK@\n") != 1:
        raise ValueError("The native headless service needs one package check parameter")
    check = (
        b"Environment=WBG_AUTOMATIC_RESTART=headless\n"
        b"SuccessExitStatus=75\n"
        b"RestartForceExitStatus=75\n"
        b"ExecCondition=/usr/bin/wbg updates check-activation\n"
    ) if profile is PUBLIC else b""
    headless = headless.replace(b"@ACTIVATION_CHECK@\n", check)
    desktop = (PACKAGE_DIR / profile.desktop_source).read_bytes()
    files = {
        **{f"usr/{name}": (contents, 0o755) for name, contents in payload.items()},
        f"usr/share/applications/{profile.desktop_filename}": (desktop, 0o644),
        "usr/lib/systemd/user/wobbegong-headless.service": (headless, 0o644),
        f"{doc_dir}/build.json": (manifest, 0o644),
        license_path: (license_text, 0o644),
        f"{doc_dir}/INSTALL.md": ((PACKAGE_DIR / guide).read_bytes(), 0o644),
    }
    if third_party_notices is not None:
        files[f"{doc_dir}/THIRD_PARTY_NOTICES.txt"] = (third_party_notices, 0o644)
    if profile.router_source is not None:
        files["usr/share/applications/org.wobbegong.WobbegongRouterSettings.desktop"] = (
            (PACKAGE_DIR / "public-router-settings.desktop.in").read_bytes(), 0o644,
        )
        files["usr/bin/wobbegong-uninstall"] = (
            (PACKAGE_DIR / "uninstall-release.sh").read_bytes(), 0o755,
        )
        files["usr/lib/systemd/user/wobbegong-router.service"] = (
            (PACKAGE_DIR / profile.router_source).read_bytes(), 0o644,
        )
    return files
