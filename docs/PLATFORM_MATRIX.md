# Platform matrix

The canonical platform status and native exit gates are maintained in
[`PLATFORM_SUPPORT.md`](PLATFORM_SUPPORT.md). This compatibility entry exists so
the required artifact name has one unambiguous target; do not maintain a second
conflicting support table here.

The enforced order is Linux desktop, GrapheneOS/no-Google, broader Android,
then Apple (iOS and macOS); later Windows packaging remains outside those four
promotion gates.

## Current summary

| Promotion stage | Portable core evidence | Installable client | Native integration | Device-tested support |
| --- | --- | --- | --- | --- |
| 1. Linux desktop | Workspace core plus experimental synthetic `ClientCoreApi`/strict v1/v2/v3 standard-I/O-host and frozen-fixture evidence | None | Headless GTK4 control and offscreen native Qt/QML pre-probe source only; no displayed GUI or product integration | None |
| 2. GrapheneOS/no-Google | No cross-target job configured or run | None | None | None |
| 3. Broader Android | No cross-target job configured or run | None | None | None |
| 4. Apple: iOS/macOS | No cross-target job configured or run; no recorded macOS core evidence | None | None | None |
| Later Windows packaging | No recorded portable-core evidence | None | None | None |

An ABI compile check is not an app build, emulator run, signed package,
background-delivery result, native integration result, or support claim.
Likewise, the Linux synthetic core/child-host/v1-v3 fixtures, headless GTK4,
offscreen Qt/QML, and internal staging checks are not an installable/reference
client, displayed GUI, accessibility result, package-manager lifecycle, native
service integration, device result, or Linux support. The Qt path is not
CXX-Qt or a serious candidate; its asynchronous single-flight worker uses
nontransactional whole-session cancellation. The staging tree is not a
package, and no product framework has been selected.
GrapheneOS and broader Android share an ABI but have distinct promotion gates:
GrapheneOS requires a no-Google build and physical supported-Pixel tests before
general Android/Play/OEM work is promoted.

Feature, package, signing, update, background, secure-storage, permissions,
media, accessibility, and physical-device requirements are defined only in the
canonical [platform support matrix](PLATFORM_SUPPORT.md). Platform status must
be updated there in the same change that adds evidence; this file remains a
stable pointer and high-level snapshot.

The delivery order changes only through a superseding ADR with measured reasons.
The [early GrapheneOS trial](adrs/0019-early-grapheneos-trial.md) runs
alongside networking once private Linux text works. It leaves all promotion
gates in place. The other exception is a manually invoked, one-shot,
time-limited, disposable and nonblocking shared-core/binding compile probe or one
minimal lifecycle call answering a concrete boundary question. An unknown or
failed-to-run probe cannot block the current stage, consume its delivery focus,
become recurring CI or product code, or count as support.
