# Install the private Windows test build

From a verified, extracted package in PowerShell, paste `.\install.ps1 -Desktop`
to install and enter the browser setup. Windows package verification can also
install and launch in one command when you add `--launch` to `--install-windows`
below. The Windows package requires its own native Windows release qualification.

## Install from a signed ZIP

Use x64 Windows with Python 3.11 or newer and the system OpenSSH Client with
`ssh-keygen -Y` support. Keep the ZIP, `wobbegong-packages.v1.json` and its
`.sig` in the same folder. Get the expected full Git commit and publisher
public key from your trusted contact. Save that key as
`$HOME\.config\wobbegong\test-package-publisher.pub`. [Windows OpenSSH Client](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse?pivots=windows-11&tabs=gui)
If your trusted contact supplies a local KRL without a signed policy, save it in the same
configuration folder as `test-package-revocations.krl`. The installer checks
it automatically when verifying the ZIP.

For first-time enrollment, obtain the initial revocation policy through
your trusted contact. Keep the downloaded KRL and its `.sig` together.
Paste this in PowerShell from your trusted checkout before installing.

```powershell
& {
    $wbgPolicy = (Read-Host 'Independently obtained initial policy path').Trim().Trim('"')
    $wbgKrl = (Read-Host 'Downloaded signed revocation list path').Trim().Trim('"')
    $wbgKey = Join-Path $HOME '.config\wobbegong\test-package-publisher.pub'
    & py -3 scripts/package_manifest.py --enroll-revocations --policy "$wbgPolicy" --public-key "$wbgKey" -- "$wbgKrl"
    if ($LASTEXITCODE -ne 0) { throw 'Wobbegong revocation enrollment failed.' }
}
```

For an existing enrollment, use this block to accept a fresh signed list.

```powershell
& {
    $wbgKrl = (Read-Host 'Downloaded signed revocation list path').Trim().Trim('"')
    $wbgKey = Join-Path $HOME '.config\wobbegong\test-package-publisher.pub'
    & py -3 scripts/package_manifest.py --update-revocations --public-key "$wbgKey" -- "$wbgKrl"
    if ($LASTEXITCODE -ne 0) { throw 'Wobbegong revocation update failed.' }
}
```

Keep the local policy file across updates so it retains the accepted version.

If your trusted contact supplied a GitHub release tag and ZIP filename, paste
this in PowerShell with the authenticated GitHub CLI available.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $wbgTag = (Read-Host 'Approved release tag').Trim()
    $wbgAsset = (Read-Host 'Exact ZIP filename').Trim()
    $wbgCommit = (Read-Host 'Approved full Git commit').Trim()
    $wbgKey = Join-Path $HOME '.config\wobbegong\test-package-publisher.pub'
    $wbgDownloads = Join-Path $HOME 'Downloads'
    New-Item -ItemType Directory -Force -Path $wbgDownloads | Out-Null
    $wbgOutput = Join-Path $wbgDownloads "Wobbegong-$wbgAsset"
    & py -3 scripts/fetch_test_package.py "$wbgTag" "$wbgAsset" --commit "$wbgCommit" --public-key "$wbgKey" --output-dir "$wbgOutput"
    if ($LASTEXITCODE -ne 0) { throw 'Wobbegong package download failed.' }
}
```

Use the verified ZIP path printed above in the installation command.

Stop any running Wobbegong client using this vault. In PowerShell at the root
of your trusted Wobbegong checkout, paste the whole block. It prompts for the
ZIP, expected commit, and launch mode.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $wbgZip = (Read-Host 'Downloaded Wobbegong ZIP path').Trim().Trim('"')
    $wbgCommit = (Read-Host 'Approved full Git commit').Trim()
    $wbgMode = (Read-Host 'Enter D for desktop or H for headless').Trim()
    if ($wbgMode -notin @('D', 'H')) { throw 'Enter D or H.' }
    $wbgKey = Join-Path $HOME '.config\wobbegong\test-package-publisher.pub'
    $wbgBin = & py -3 scripts/package_manifest.py --install-windows --public-key "$wbgKey" --commit "$wbgCommit" -- "$wbgZip"
    if ($LASTEXITCODE -ne 0 -or -not $wbgBin) { throw 'Wobbegong installation failed.' }
    $wbgLaunch = @('--offline')
    if ($wbgMode -eq 'H') { $wbgLaunch += @('--no-open', '--ui-port', '0') }
    & (Join-Path $wbgBin 'wobbegong.exe') @wbgLaunch
}
```

In desktop mode, keep the launcher running and open the printed URL if your
browser stays closed. Pair the browser using the command below, then create a
test account or unlock the existing vault. In headless mode, keep the terminal
open and use the [pairing steps](#install-and-run-headless).

In a second PowerShell window, use the selected install to issue a one-use
browser code. Pass the same vault options to `wbg.exe` if you selected a
nondefault vault.

```powershell
$wbgHome = Join-Path $env:LOCALAPPDATA 'WobbegongSecurePrivate'
$wbgBuild = [IO.File]::ReadAllText((Join-Path $wbgHome 'current-build.txt')).Trim()
if ($wbgBuild -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid Wobbegong build selection.' }
$wbgBin = Join-Path (Join-Path $wbgHome 'builds') $wbgBuild
& (Join-Path $wbgBin 'wbg.exe') ui access-code
```

## Install from a ZIP you built

Extract a ZIP built from the approved checkout to a folder you own. Open
PowerShell in that folder and paste this block to install and start.

```powershell
$ErrorActionPreference = 'Stop'
$wbgBin = & powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\install.ps1
if ($LASTEXITCODE -ne 0 -or -not $wbgBin) { throw 'Wobbegong installation failed.' }
& (Join-Path $wbgBin 'wobbegong.exe') --offline
```

Keep that launcher running. In a second PowerShell window, use the desktop
pairing command above, then paste the code into the browser.

The installer verifies all three executables and `libunwind.dll`, then runs
each program with `--version` before selecting the build under
`%LOCALAPPDATA%\WobbegongSecurePrivate`. Each build has its own directory.
An incomplete copy or failed startup check leaves the previous selection
available. The vault continues to use its separate data directory.
The script runs under a process-scoped `RemoteSigned` policy. If Windows
blocks it, follow your administrator's approved script handoff process.

To upgrade from a new local build, stop the app with Ctrl+C and paste the same
install block from the newly extracted ZIP.

## Install and run headless

For a signed download, choose **H** in the [install block](#install-from-a-signed-zip)
and continue to browser pairing below. For a local build, stop any Wobbegong
process using this vault and paste this from the extracted archive.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\install.ps1 -Headless
```

It prints the loopback URL and stays in the terminal until Ctrl+C. Open that
URL and use the browser pairing command below before unlocking or creating
an account. Append
`-Profile work` for a named vault or `-DataDir "C:\path\to\vault"` for a
vault stored in a custom folder.

### Start the headless client from an existing install

Stop the desktop launcher before switching modes. In a new PowerShell window,
paste this block to locate the selected build without the extracted ZIP:

```powershell
$ErrorActionPreference = 'Stop'
$wbgHome = Join-Path $env:LOCALAPPDATA 'WobbegongSecurePrivate'
$wbgBuild = [IO.File]::ReadAllText((Join-Path $wbgHome 'current-build.txt')).Trim()
if ($wbgBuild -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid Wobbegong build selection.' }
$wbgBin = Join-Path (Join-Path $wbgHome 'builds') $wbgBuild
```

Then start the headless client:

```powershell
& (Join-Path $wbgBin 'wobbegong.exe') --offline --no-open --ui-port 0
```

Open the printed URL. In a second PowerShell window, repeat the build-location
block and get a code. Paste it into the browser within five minutes.

```powershell
& (Join-Path $wbgBin 'wbg.exe') ui access-code
```

List paired browsers using the same vault options.

```powershell
& (Join-Path $wbgBin 'wbg.exe') ui sessions
```

Match **Browser session** on the client's screen to the listed ID, then pass
that ID to `ui revoke-session` to disconnect that browser.

To cancel the unused pairing code while keeping browser sessions connected,
run this with the same vault options.

```powershell
& (Join-Path $wbgBin 'wbg.exe') ui cancel-code
```

To disconnect all paired browsers and cancel unused codes for the same
running headless client, use the same vault options with this command.

```powershell
& (Join-Path $wbgBin 'wbg.exe') ui revoke-access
```

For terminal-only control, check and unlock with the CLI:

```powershell
& (Join-Path $wbgBin 'wbg.exe') status
& (Join-Path $wbgBin 'wbg.exe') account unlock
```

For a fresh vault, use `account create` instead and enter the new passphrase
twice. The prompts hide your input.

```powershell
& (Join-Path $wbgBin 'wbg.exe') account create --alias reef-operator
```

For a named profile, add the same `--profile work` to the launcher and the
CLI, before the CLI subcommand. For a custom vault directory, pass the same
`--data-dir` followed by the full path to the vault folder. For automation,
pipe the passphrase from your secret manager with `--passphrase-stdin`.

## Uninstall

Stop any running Wobbegong client or daemon. From the extracted package, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\install.ps1 -Uninstall
```

This removes the installed program builds and the selected build record.
Your vault stays in its data directory. If you placed a vault or other files
inside an installed build directory, the script stops so you can move them to
a separate folder before removing the program files.

Private builds are for internal testing with the exact build approved by
the owner. The ordinary build binds its UI and IPC to loopback.
