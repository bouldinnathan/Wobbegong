# Wobbegong Android test APK

This internal build uses the same Rust engine, SQLCipher vault, and local
client as Wobbegong Secure. It requires Android 8.0 or newer and bundles
native code for ARM64 and x86-64. The app keeps the vault in its private
storage and locks when it leaves the foreground. Its WebView and IPC stay on
loopback. Device recovery, public relays, external link previews, and
production distribution are outside this build.

## Build on x86-64 Linux

Use JDK 17, Rustup, Python 3.10 or newer, Git, Make, Perl, and the Android SDK
command-line tools. Set `ANDROID_HOME` to your SDK directory and accept the Android SDK
licenses on the build host. From the repository root, run:

```sh
sdkmanager --sdk_root="$ANDROID_HOME" \
  "platforms;android-35" "build-tools;35.0.1" "ndk;28.2.13676358" "platform-tools"
rustup target add --toolchain 1.91.0 aarch64-linux-android x86_64-linux-android
python3 clients/wobbegong-android/build.py --sdk "$ANDROID_HOME"
```

The script uses Cargo's lockfile, compiles the Android Activity, packages
and verifies a debug-signed APK, and prints its path under `target/android/`.
Every packaged engine must contain the UI assets from the current checkout.
The APK contains `assets/wobbegong-build.json` with the full source commit,
UI digest, target architectures, and build tool versions. Direct builds with
tracked changes are labeled `-dirty`. The build compares tracked source and
UI contents before publishing the package and discards it if they differ.
Track app source and resource files before building.
To build for the x86-64 VM only, append `--abi x86_64`. For ARM64 devices
only, append `--abi arm64-v8a`. The pipeline keeps its test signing key in
`target/android-signing`. Reuse that key to update an existing installation
while keeping its vault. Treat CI artifacts as independently signed test
builds unless the signing key is the same.

The universal test APK from `dc6a1cf` passed debug-signature verification,
16 KiB ZIP alignment, and checks of the embedded UI and both native engines.
Its APK and CycloneDX inventory checksums matched the generated manifest.
The installed APK on an Android 15 x86-64 emulator with KVM matched the
manifest checksum. The app created a local account through the Android UI.
After backgrounding, the UI showed **Vault files found** and required the
passphrase to reopen the same account. The disposable Android VM's ADB port
timed out from the workstation and the disposable Linux peer.

## Install on a disposable test device

With the intended test device connected to ADB, install the APK at the path
printed by the build, then start **Wobbegong Test**:

```sh
adb install -r /path/to/wobbegong-android-test.apk
adb shell am start -n org.wobbegong.android.test/.MainActivity
```

Use a test account and test content. Returning to the app after it has been
backgrounded should show **Vault files found** and require the passphrase
again. At phone widths, the locked screen uses the full width and identifies
the selected account action to Android accessibility services. After unlocking,
choose a contact from **Chats** to open the conversation. Tap **Chats** again
to go back to the list. Its count shows new messages in conversations you
aren't viewing. App uninstall removes its private data. A disposable VM reset
also removes the installed APK and its vault.

Android **Back** closes an open dialog, returns from conversation details
to the conversation, or returns from a conversation to **Chats**. From the
top-level screen, **Back** leaves the app and locks the vault.
[Android Back navigation](https://developer.android.com/guide/navigation/custom-back/predictive-back-gesture)

The Android 13 x86-64 VM check exercised install, local account creation,
engine exit on backgrounding, locked restart, and unlock with the same
passphrase. The universal APK from `13e54d8a5584` also passed on an Android 15
x86-64 emulator. The foreground WebView showed account creation and vault
discovery. The test drove account and chat requests through loopback IPC and
verified an invitation, encrypted DMs in both directions with read receipts,
and return to the same locked vault with message history intact. ARM64 was
build-verified. Device testing on physical Android and GrapheneOS is pending.

For that emulator check, a test-only proxy passed traffic from the emulator's
loopback to a Linux loopback relay through the emulator's virtual network.
The ADB reverse path in this environment dropped a one-way send when its
socket closed immediately. A plain TCP probe reproduced the loss before the
successful chat check. [Android emulator networking](https://developer.android.com/studio/run/emulator-networking-address)

The app uses Android's secure-window flag, so the app area can appear blank
in VNC and other screen captures.
[Android secure windows](https://developer.android.com/reference/android/view/WindowManager.LayoutParams#FLAG_SECURE)

To attach files or preview a Discord export, open the file picker in
Wobbegong and choose the files in Android. Wobbegong locks while the picker
is open. Unlock when you return, reopen the same file picker, and choose
**Use files**. **Choose other files** replaces the selection and **Discard**
clears it. The selection is held in memory until used or until you leave the
app again. The normal draft or archive preview opens after confirmation.

The x86-64 test APK built from `52ef99a` passed the document-picker flow on an
Android 15 emulator. Returning from DocumentsUI reopened the same vault locked.
After unlock, the app previewed a 52-message export, saved it after retention
consent, and opened both pages of the saved archive search.

To export a saved Discord archive, open it and choose **Export saved
channel → Save channel JSON in Android**. Choose a destination in Android.
After returning to Wobbegong, unlock the vault, reopen the same saved
channel, choose export again, and then choose **Save JSON**. The file has
the full saved channel and its retained versions as readable JSON outside
the vault. Android can leave an empty file when an export is discarded.
An interrupted write can leave an incomplete file with some providers.

The [test package workflow](../../.github/workflows/test-packages.yml) builds
this APK when package inputs change on `testing`. It uses the same packager
as the [rebuild command](../../README.md#rebuild-test-packages).
[Platform support](../../docs/PLATFORM_SUPPORT.md)
