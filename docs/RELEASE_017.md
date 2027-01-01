# Wobbegong v0.1.7 build results

On 1 January 2027, Linux x86-64 was staged for an **experimental release**.
The Linux assets were uploaded to an unpublished GitHub draft. At staging,
the published package and update feeds still offered `0.1.6-1`. Check
[GitHub Releases](https://github.com/bouldinnathan/Wobbegong/releases)
for current availability. An independent security review remains open.

The Linux and Android builds used
[`48c9cbbfa04f`](https://github.com/bouldinnathan/Wobbegong/commit/48c9cbbfa04fd84128fa88fcf244d8ad31f5ff3f).
The Windows build used the [platform fix](https://github.com/bouldinnathan/Wobbegong/commit/758e8e4596d093af0ade650f265f4ae05394fc48).
The [UI checklist](PROJECT_PLAN.md#v017-ui-update) tracks feature verification separately.

| Platform | What was built | What remains |
| --- | --- | --- |
| Ubuntu 24.04 and 26.04, Debian 13, x86-64 | `wobbegong_0.1.7-1_amd64.deb`, signed APT metadata and release record | Publish the release and promote the feed together. |
| Arch Linux and Manjaro, x86-64 | `wobbegong-0.1.7-1-x86_64.pkg.tar.zst`, detached signature and signed pacman databases | Same release and feed promotion. |
| Linux desktop, headless and router | Each native package contains the desktop, CLI and daemon. All three reported 0.1.7. | Select a role with the same Linux installer. Use a trusted LAN or VPN. |
| Portable Linux desktop, x86-64 | The installer uses the signed Linux package. A signed portable update notice was staged. | Publish with the native feeds. Portable updates remain manual. |
| Linux ARM64 | Cross-built archive with three AArch64 executables, inventory and unsigned manifest. Requires glibc 2.39 or newer. | Run on ARM64, check install and upgrade with preserved data, then sign and provide an ARM64 feed. |
| Windows x64 | The first build failed because it referenced a Linux and Android queue function. Restricting that call to those platforms fixed compilation. The ZIP, inventory and manifest were built. | The ZIP is for private testing. Confirm Windows distribution terms and publisher, sign, then verify native installation, update and recovery. |
| Android and GrapheneOS | A single internal APK contains both ARM64 and x86-64 engines. Packaging, alignment and local path checks passed. | The APK is unsigned and cannot be installed. Build the signed trial with the authorized identity and version history. Check install, update and recovery on physical devices. |
| Home Assistant OS, amd64 | The add-on bundle includes the real router and CLI for Supervisor to build locally. | Verify installation, restart and upgrade under Supervisor. |
| Linux container, amd64 | Built a Docker and OCI router archive. The non-root daemon started and returned its fingerprint in an isolated Linux environment. | Docker and Podman were unavailable. Check image import, networking and persistent identity across replacement on a container host. |
| NAS | The Linux VM and container paths are candidates. No vendor-specific package was built. | Test permissions, storage and upgrade on an actual NAS. |
| Linux device recovery tools | Eight optional native profile tools were built in a separate private archive. | Keep these outside the public installer pending hardware and recovery checks. |
| macOS | Deferred independently. No native release pipeline or Apple build and signing environment was available. | Build, sign and notarize on a Mac, then verify installation, update and recovery. |
| iOS | Deferred independently. No iOS release target or provisioning environment was available. | Prepare an iOS target, signing and provisioning, then verify on a device. |

**Neither Apple deferral blocks Linux.** Only the ten Linux release assets
belong in the GitHub draft. Private archives, unsigned manifests and the
Android test package must stay out of the public release.

## Release handoff

1. Keep the Linux release tag on the source recorded in `build.json`.
   The later Windows fix does not change the Linux or Android code path.
2. The packaging tool flagged missing Cargo license declarations in seven
   first-party crates. The Linux binary terms and third-party notices are
   included. The Linux terms do not grant Windows distribution rights.
3. Publish the release assets before promoting the signed feeds and updated
   installation instructions. Preserve earlier packages and APT by-hash files.
   If promotion is delayed, check the signed offer expiration dates first.
4. Follow the [Linux release instructions](../packaging/wobbegong-secure-linux/RELEASE.md)
   for publication and withdrawal. See [active blockers](PROJECT_PLAN.md#active-blockers)
   for specific machines and signing decisions still needed.
