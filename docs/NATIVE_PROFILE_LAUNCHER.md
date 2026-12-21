# Opt-in native profile launcher

Status: local evidence implementation, not an installed or production client.
The launcher composes the dedicated encrypted GTK client and the existing
fixed-system login1/profile supervisor. It starts locked; profile selection is
not fresh-human authentication. Ordinary `--config` mode has no unlock authority.
A separately compiled and explicitly selected existing-profile authentication
mode is described below. Private views and production remote sending remain
disabled. The loopback plaintext prototype is unchanged.

## Authentication boundary

The pending-creation and configuration recovery APIs do not authenticate a person.
The user approved the narrow trusted-OS exception for the reviewed `pam_unix`
password pipe to its standard `unix_chkpwd` helper. It does not authorize policy
installation or relax Wobbegong's encrypted application/peer channels. There is
no plaintext flag or credential input on this launcher. The provider, encrypted
prompt, retained request/debit and selected-custody components now have isolated
evidence. The explicit mode below connects those components without installing
PAM policy or a privileged service. Actual human/desktop/private-output admission
and qualified review remain open; ordinary mode remains locked and neither mode
provides creation or private-view commands. See the
[approved boundary and acceptance requirements](SECURE_CLIENT_LAUNCHER_DESIGN.md#approved-os-local-pam-exception-2026-09-16).

## Build and explicit authority

Build on Linux with the repository's pinned Rust/dependency toolchain and GTK
development prerequisites. These commands build local artifacts; they do not
authorize downloaded code or install anything:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline -p wobbegong-secure-client-gtk-control --features linux-gtk-profile-client --bin wobbegong-encrypted-profile-client
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline -p wobbegong-secure-endpoint --features native-linux-client-launcher-evidence --bin wobbegong-native-profile-launcher
```

The child retains its existing 64 MiB executable staging bound. Debug information
can exceed that bound; the explicit debug-zero build profile avoids that issue
without changing the bound. Neither a hash computed from an arbitrary file nor
GitHub metadata, HTTPS or a same-service digest grants execution authority.
The operator must independently review/authorize the local build and supply its
exact SHA-256 digest separately on the command line. No automatic digest
generation, download, update execution or fallback exists in this launcher.

The desktop acknowledgement explicitly trusts the configured logged-in Wayland
desktop, same-user environment and graphics stack. It does not authenticate the
compositor, pin its socket, attest pixels or grant private-output permission.
The [selected display model](SECURE_CLIENT_LAUNCHER_DESIGN.md#selected-first-release-display-model-2026-09-12)
and all existing child limits remain unchanged.

## Private configuration

### Prepare a new slot

The explicit `--prepare-new-profile` mode removes the need to invent a custody
handle or hand-write a new-profile configuration. It prepares configuration
only: it does not create a database or keyring entry, launch the GTK client,
authenticate a person or permit private output. It is not full onboarding.

After independently authorizing the local client build and choosing a trusted
desktop, create private configuration/database parent directories owned by the
current nonroot user with exactly `0700` permissions. Both parent directories
must already exist. The new configuration, database and all reserved database
sidecars (`.lock`, `-wal`, `-shm`, `-journal`) must be absent. Then use the exact
ordered command below, replacing placeholders locally; do not share its actual
paths or resulting configuration:

```text
target/debug/wobbegong-native-profile-launcher --prepare-new-profile /absolute/private/new-config --client /absolute/authorized/wobbegong-encrypted-profile-client --wayland /absolute/trusted/wayland-socket --database /absolute/private/new-profile.db --authorize-client-sha256 INDEPENDENTLY_AUTHORIZED_64_LOWERCASE_HEX --trust-configured-wayland-desktop
```

Preparation checks and stages the independently authorized client bytes without
executing them. It generates a fresh nonzero 32-byte opaque custody handle using
OS randomness, configures slot 1 as `create-new` with schema/wire version `1:1`
and a 300-second idle interval, and leaves the other three slots unused. This
new handle must never replace the handle belonging to an existing profile.
Entropy failure refuses preparation; no fixed or caller-chosen handle fallback
exists in this command. Normal launch still requires its separate digest and
desktop acknowledgements below.

Parent directories and ancestors remain descriptor-held and are rechecked by
device/inode, ownership and mode. Ancestors must be owned by root or the user
and not group/other writable, except root-owned sticky directories. Symlinks
are never followed. The registry's target/topology checks and separate reserved-
sidecar absence checks run before and around publication. Unrelated sibling
directory creation is not an identity change; unlinked/substituted directories
are refused. These checks do not protect against root or malicious same-user
software and are not an atomic multi-path snapshot.

Only complete synced bytes are renamed from a fresh, randomly named `0600`
staging file using no-replace publication, followed by directory sync and final
readback/revalidation. Existing destinations are never replaced. Unsupported
no-replace rename, I/O errors and observed topology changes refuse completion;
there is no overwrite fallback. An interrupted or failed run can leave a private
staging file or a published configuration whose durability is uncertain. It
does not delete that output or retry automatically: inspect owned output before
deciding how to proceed. Filesystem operations are byte/path bounded, not a
hard real-time guarantee.

### Read or supply explicit configuration

The separate endpoint `NativeProfileConfigurationV1` implementation can retain
this document and its actual registry while performing explicit initialization
or reconciliation. It requires both existing initialization and launcher evidence
features; the ordinary launcher feature and CLI do not expose it. See the
[owned-promotion evidence and limitations](TESTING.md#owned-configuration-promotion-2026-09-16).

Its configuration parent must be owned `0700`, with trusted descriptor-held
ancestors. It retains a permanent empty, single-link `0600` sidecar named by
appending `.wobbegong-lock` to the configuration filename. Cooperating provisioning
writers acquire its nonblocking exclusive lock; they never unlink it on completion.
Configuration/lock/staging names cannot alias a configured database or its reserved
sidecars. Normal launch remains a reader, not an implicit provisioning writer.

New creation first publishes `resume-initialization`; successful identity
authentication/native cleanup then permits `open-existing`. Each successor is a
complete synced `0600` file installed by atomic rename and directory sync, with
exact metadata/byte and owner checks before and after. Other fields remain exact.
Failures can leave a staging file or a changed configuration and never automatically
retry or roll back. This is not hostile same-user/root protection or a physical
durability claim. Pending native custody creation now has the explicit
`ResumeCreation` operation. It retains the original pending root and wrapping
keys, resumes only pinned absence or an authenticated empty database, and then
performs fixed endpoint initialization before configuration publication.
Ready-empty `InitializeReady` and installed-identity `ReconcileIdentity` remain
distinct; neither a failure nor a missing root chooses another operation.
An uncertain sent promotion can leave ready custody even though recovery refused;
that does not publish endpoint success or authorize a fallback initialization.
See the [pending-creation recovery evidence](TESTING.md#owned-pending-creation-recovery-2026-09-16).
No configuration update authenticates a person or unlocks a private view.

Use an absolute configuration pathname. The file must be a single-link regular
file owned by the effective user, with exactly `0400` or `0600` permissions and
at most 24 KiB. Every configuration/executable path component is opened without
following symlinks; FIFOs/devices/directories are refused. The reader checks
metadata before and after a bounded read. This is not protection from root or
malicious same-user software, nor an atomic provenance claim.

The format is exactly eight printable-ASCII lines, in this order, with one final
LF and no blank lines, comments, CR, tabs, environment expansion or extra keys:

```text
wobbegong.native-profile-launcher.v1
client=/absolute/path/to/wobbegong-encrypted-profile-client
wayland=/absolute/path/to/your/wayland-socket
idle_seconds=300
slot1=open-existing:1:1:YOUR_64_LOWERCASE_HEX_CUSTODY_HANDLE:/absolute/path/to/profile.db
slot2=unused
slot3=unused
slot4=unused
```

This is a template, not a runnable configuration. Substitute an explicitly
authorized desktop, executable, repository profile versions and custody handle.
Do not paste actual configuration or handles into chat, discovery records or
logs. The opaque custody handle identifies an existing custody relationship;
it is not an account token, content key or freshly generated replacement for an
existing profile's handle.

Each configured slot has exactly
`INTENT:SCHEMA_VERSION:WIRE_VERSION:CUSTODY_HANDLE:DATABASE_PATH`.
The explicit modes are `create-new`, `resume-initialization`, `open-existing` and
`open-recovered`; a missing file never chooses one implicitly. The first three
retain first-device semantics. `open-recovered` opens an existing recovered-device
store with the restricted recovered owner; it cannot provision a new store or
retry with first-device authority. It uses the same five fields and existing
custody handle. Do not change a profile's role to work around an unlock refusal.
The launcher fixes all four roles in the supervisor before protocol progress;
unused slots cannot inherit a role. Selection, authentication, deadlines and
custody validation still apply. Mixed first-device/recovered slots are supported
by the implementation; combined native/GTK acceptance remains outstanding.
Versions are
canonical positive decimal `u16` values; handles are nonzero 32-byte lowercase
hex; idle timeout is a canonical integer from 1 through 86400 seconds. Paths
must be absolute, bounded and free of empty/dot components. The Wayland selector
has the existing stricter bounded syntax. At least one slot must be configured.
The existing registry independently checks pinned path/sidecar topology and
duplicate custody/path aliases. Parsing alone does not admit a repository.

Run only after making both authority decisions:

```text
target/debug/wobbegong-native-profile-launcher --config /absolute/private/config --authorize-client-sha256 INDEPENDENTLY_AUTHORIZED_64_LOWERCASE_HEX --trust-configured-wayland-desktop
```

Flags are mandatory and ordered exactly as shown. The executable refuses root
and set-ID contexts. `--help` opens no configuration, repository, bus or desktop.
Configuration and failures are not dumped into logs; each CLI mode uses a fixed
content-free refusal/completion-failure message.

## Create the first device in a new native profile

Use a dedicated local Wayland login for this Linux candidate. The build needs
GTK 4.14+, PAM development files, and the normal source build prerequisites.
Install the creation, unlock, and recovery programs from the trusted checkout.

```sh
python3 -B scripts/install_linux.py --native-profile-tools --recovery-menu
```

With the full tools, `--recovery-menu` adds **Wobbegong Native Profile Setup**
for a new account, **Wobbegong Native Profile** to open an existing account and
[Wobbegong Native Profile Recovery](NATIVE_DEVICE_RECOVERY.md#start-from-the-applications-menu)
for a replacement device. The recovery-only install adds just the recovery
shortcut. Uninstall removes matching shortcuts and leaves edited ones intact.

The installer upgrades a recovery-only installation in the same program
directory. Stop the launcher before updating. Repeat the command from an
updated checkout, or add `--uninstall` to remove the programs. Profiles and
keyring entries stay available for later reinstalls.

Use the separately reviewed PAM module, helper and policy, and have the
administrator provision your UID in the running protected attempt service.
The administrator must independently authorize a root-owned copy of the
attempt service executable before running it with root privileges.
See the [attempt service and PAM boundary](SECURE_CLIENT_LAUNCHER_DESIGN.md#standalone-attempt-service-ownership-2026-09-17).

### Guided first-device setup

Use this for a **new native account**. Browser vaults remain separate.
For another device on an existing account, use
[replacement enrollment](NATIVE_DEVICE_RECOVERY.md#start-from-the-applications-menu).
Keep at least one recovery-capable device and its keyring. Losing all such
devices means losing access. This candidate leaves production sending off.

Use the full installation above and the standard protected attempt service
at `/run/wobbegong-attempts-v1/attempt.sock`. In your Wayland login, open
**Wobbegong Native Profile Setup** from your applications or run this
command in a private terminal as your desktop user.

```sh
"${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin/wobbegong-native-profile-launcher" setup-first-device
```

1. Confirm that you trust this desktop to show private details, then confirm
   that you trust the configured authentication service and PAM policy.
2. Enter the seven independently authorized SHA-256 values in order for
   the renderer, credential host, prompt, worker, exec helper, `pam_unix`
   module and `unix_chkpwd` helper. Each needs 64 lowercase hexadecimal
   digits. If you lack an authorization, press Enter to cancel. Hashing
   the installed files yourself cannot establish trust.
3. Type `create` to start preparation. Until then, Enter at any question
   cancels without writing a profile. Enter your local login password only
   in the graphical prompt. Review slot 1 and choose **Create account**.
4. Success leaves slot 1 locked and unselected. Keep
   `~/.wobbegong-native-profile/profile.conf` and the adjacent database.
   Use that configuration for [unlock](#open-an-existing-native-profile)
   and recovery. Use the full path when a command asks for it.

Setup finds the helpers beside the running launcher. It refuses elevated
privileges, extra inherited descriptors and a pre-existing setup folder.
It clears inheritable Linux capabilities. If interrupted after `create`,
inspect the existing folder before retrying. Keep any files, even if you
did not see a success message. Setup never resumes or replaces them.

### Manual setup with a separate directory

The command below uses the same standard service and seven independent
authorizations. Run from the same type of Wayland login. Python 3 closes
inherited file descriptors at launch, and `setpriv` from util-linux drops
inheritable Linux capabilities.

```sh
(
  set -eu
  wbg_bins=$(readlink -e -- "${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin")
  case "${WAYLAND_DISPLAY:?Open a terminal in the Wayland login}" in
    /*) wbg_display=$WAYLAND_DISPLAY ;;
    *) wbg_display="${XDG_RUNTIME_DIR:?}/$WAYLAND_DISPLAY" ;;
  esac
  printf '%s' 'Authorized SHA-256 for the renderer: '; IFS= read -r wbg_renderer_sha
  printf '%s' 'Authorized SHA-256 for the credential host: '; IFS= read -r wbg_host_sha
  printf '%s' 'Authorized SHA-256 for the prompt: '; IFS= read -r wbg_prompt_sha
  printf '%s' 'Authorized SHA-256 for the worker: '; IFS= read -r wbg_worker_sha
  printf '%s' 'Authorized SHA-256 for the exec helper: '; IFS= read -r wbg_exec_sha
  printf '%s' 'Authorized SHA-256 for pam_unix: '; IFS= read -r wbg_pam_sha
  printf '%s' 'Authorized SHA-256 for unix_chkpwd: '; IFS= read -r wbg_chkpwd_sha
  wbg_profile_dir=$(mktemp -d "$HOME/.wobbegong-native-profile.XXXXXXXX")
  wbg_config="$wbg_profile_dir/profile.conf"
  printf 'Profile configuration %s\n' "$wbg_config"
  "$wbg_bins/wobbegong-native-profile-launcher" --prepare-new-profile "$wbg_config" \
    --client "$wbg_bins/wobbegong-encrypted-profile-client" --wayland "$wbg_display" \
    --database "$wbg_profile_dir/vault.db" --authorize-client-sha256 "$wbg_renderer_sha" \
    --trust-configured-wayland-desktop
  python3 -c 'import subprocess, sys
sys.exit(subprocess.call(["/usr/bin/setpriv", "--inh-caps=-all", *sys.argv[1:]], close_fds=True))' \
    "$wbg_bins/wobbegong-native-profile-launcher" --create-profile-config "$wbg_config" --slot 1 \
    --host "$wbg_bins/wobbegong-authentication-ceremony-host" \
    --prompt "$wbg_bins/wobbegong-authentication-prompt" \
    --worker "$wbg_bins/wobbegong-native-authentication-worker" \
    --exec-helper "$wbg_bins/wobbegong-client-exec-evidence" \
    --counter-directory /run/wobbegong-attempts-v1 --counter-socket attempt.sock \
    --authorize-client-sha256 "$wbg_renderer_sha" --authorize-host-sha256 "$wbg_host_sha" \
    --authorize-prompt-sha256 "$wbg_prompt_sha" --authorize-worker-sha256 "$wbg_worker_sha" \
    --authorize-exec-sha256 "$wbg_exec_sha" --authorize-pam-module-sha256 "$wbg_pam_sha" \
    --authorize-pam-helper-sha256 "$wbg_chkpwd_sha" \
    --trust-configured-wayland-desktop --trust-configured-authentication-service
)
```

Enter the local account password in the graphical prompt, then review the
slot and choose **Create account**. Success leaves the first device locked.
Keep the printed configuration path. If creation reports uncertain
completion, inspect that profile before rerunning setup. Use the existing
profile path for later unlock and recovery.

On a disposable Arch Wayland login, the creation prompt checked the test
account's PAM password and waited for separate consent before creating its
vault. The same account reopened through the recovery command and the desktop
launcher. The verified setup used the explicit attempt service and PAM policy.

## Open an existing native profile

Use the full native tools on the device holding the profile and its keyring.
Open **Wobbegong Native Profile** from the applications menu in the configured
Wayland login, or run this in a private terminal.

```sh
"${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin/wobbegong-native-profile-launcher" open-profile
```

1. Type `first` for the account made by guided setup, or `recovered` for a
   replacement restored using the recovery menu. Each choice requires its
   own device type in slot 1. For a different or multi-slot configuration,
   enter its full native `profile.conf` path. Press Enter to cancel.
2. Confirm your trust in this Wayland desktop and the local authentication
   service. Supply the six independently authorized SHA-256 values for the
   renderer, graphical prompt, worker, exec helper, `pam_unix` module and
   `unix_chkpwd` helper. Type `open` to start the locked client.
3. Choose **Refresh profiles**, select the slot, then choose **Unlock
   selected profile**. Enter your local password only in the graphical
   prompt. To enroll a replacement, select **Open account recovery** after
   unlocking. The client closes before the recovery window opens.

The guided command uses the installed programs and standard protected
attempt service. It creates no extra configuration and saves no approvals.
If the profile is unfinished, complete creation or recovery first. For a
custom authentication configuration or private revocation delivery, use
the explicit mode below. Browser accounts remain separate.

## Explicit authenticated existing-profile mode

Use the installed native profile tools for authenticated unlock. The operator
must independently authorize each executable and the fixed PAM module and
helper, and admit an already-running
[protected counter service](SECURE_CLIENT_LAUNCHER_DESIGN.md#standalone-attempt-service-ownership-2026-09-17).
Every nonempty profile slot must be `open-existing` or `open-recovered`, including
mixed first-device/recovered configurations. Creation, pending initialization and
empty configurations refuse before authentication setup. This opens an already
restored recovered store; it does not perform device recovery or grant account
signing authority.

The additional authentication file has the same owned, single-link `0400`/`0600`,
24 KiB, no-symlink and unchanged-read requirements as the profile file. Its format
is exactly six printable-ASCII lines, with one final LF and no extra fields:

```text
wobbegong.native-profile-authentication.v1
prompt=/absolute/authorized/wobbegong-authentication-prompt
worker=/absolute/authorized/wobbegong-native-authentication-worker
exec_helper=/absolute/authorized/wobbegong-client-exec-evidence
counter_directory=/absolute/admitted/root-directory
counter_socket=socket
```

The counter directory and every ancestor must be root-owned; group/other writable
ancestors require the sticky bit, while the final directory must not be writable
by other accounts. The exact final directory/socket identities remain pinned.
Root ownership is not service-code provenance or protection against a compromised
OS. Only a strict socket basename is accepted; no abstract socket or discovery.

After these separate admission decisions, launch from the same local desktop
using the process cleanup described for account creation. Supply the approved
paths and digests in this order.

```sh
python3 -c 'import subprocess, sys
sys.exit(subprocess.call(["/usr/bin/setpriv", "--inh-caps=-all", *sys.argv[1:]], close_fds=True))' \
  "${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}/bin/wobbegong-native-profile-launcher" \
  --authenticated-config /absolute/private/profile-config --authentication-config /absolute/private/auth-config \
  --authorize-client-sha256 REVIEWED_CLIENT_HEX --authorize-prompt-sha256 REVIEWED_PROMPT_HEX \
  --authorize-worker-sha256 REVIEWED_WORKER_HEX --authorize-exec-sha256 REVIEWED_EXEC_HEX \
  --authorize-pam-module-sha256 REVIEWED_MODULE_HEX --authorize-pam-helper-sha256 REVIEWED_HELPER_HEX \
  --trust-configured-wayland-desktop --trust-configured-authentication-service
```

Choose **Refresh profiles**, select a slot, and choose **Unlock selected
profile**. Enter the local account password in the prompt. Use **Lock selected
profile** to end the unlocked session, or **Detach and close** to exit.
For recovery on the selected account, choose **Open account recovery** after
unlocking. The launcher releases the profile and closes its regular window
before opening the recovery window. See the
[recovery steps](NATIVE_DEVICE_RECOVERY.md#recover-an-account-in-the-desktop-window).
On disposable Arch Wayland at `3046d7c`, recovery stayed unavailable before
authentication. After the user unlocked slot 2, the audited detach completed,
the renderer exited, and the original launcher opened recovery. The same
slot-2 vault reopened while the recovery window was present.

A launcher built with private QUIC can resume queued revocations through
the selected authenticated slot. Configure the sender explicitly when
starting the launcher. [Private delivery options](NATIVE_DEVICE_RECOVERY.md#deliver-queued-notices-from-the-signed-in-native-profile)

All six digests are independently supplied nonzero 64-character lowercase hex.
They are not read from the configuration file or derived from downloaded metadata.
Never put passwords, account tokens or authentication-success flags in either
configuration, command arguments or logs. This command is a template, not approval
to deploy the authentication service or select an unreviewed policy.

Programs are sealed and the service is pinned before active source/child deadlines.
The launcher then selects the existing Unlock-intent attachment and explicitly
configures repeatable authentication on the exact child's trusted desktop. Each
actual Unlock still requires a fresh source-bound request, counter debit, credential
ceremony and once-consumed result; manual Lock does not preserve a password or
receipt. Configuration failure retains supervisor cleanup and returns nonzero.
Merely launching performs no credential attempt or custody unlock. Even in this
build, ordinary `--config` selects the old locked attachment and does not read the
authentication file or configure the service. Neither mode protects against
keylogging, screen capture or an already compromised OS/compositor.

## Explicit credential host for fresh operations

The launcher can additionally configure the existing credential host for later
fresh-authentication operations. This is evidence integration, not production
admission. The ordinary GTK journal/abandonment controls and the composed native
acceptance campaign remain incomplete; configuring a host alone proves neither.
The GTK controls now have a compiling draft with synthetic state regressions,
paused at the user's requested checkpoint. Actual widgets, event interleaving,
cleanup/reopen and the full launcher/GTK/PAM sequence remain unverified; see the
[checkpoint evidence](TESTING.md#gtk-journal-draft-and-requested-checkpoint-2026-10-13).

Build the launcher with the existing host and ceremony features explicitly:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline -p wobbegong-secure-endpoint --features native-linux-client-launcher-evidence,native-linux-core-unlock-composition-evidence,native-linux-authentication-host-evidence,native-linux-contact-ceremony-prompt-evidence --bin wobbegong-native-profile-launcher --bin wobbegong-authentication-ceremony-host
```

Use the independently admitted prompt, worker, exec helper, PAM policy and
protected counter service from the authenticated mode above. Independently admit
the host executable too; neither its filename nor a digest computed from an
untrusted download provides that admission. The additional private configuration
has the same ownership, single-link, mode, size and unchanged-read restrictions
as the other configuration files. It contains exactly two ASCII lines:

```text
wobbegong.native-profile-credential-host.v1
host=/absolute/authorized/wobbegong-authentication-ceremony-host
```

Prepend these four arguments to the complete authenticated invocation above:

```text
--credential-host-config /absolute/private/host-config --authorize-host-sha256 REVIEWED_HOST_HEX
```

The additional digest is independently supplied nonzero 64-character lowercase
hex. The entire original authenticated argument sequence and both trust
acknowledgements remain mandatory; the prefix cannot be combined with ordinary
`--config`. Builds missing either required host/ceremony feature reject the prefix.
Existing invocations never infer host authority from configuration contents.

Before starting the source or child, preparation seals the host and duplicates
the already-sealed prompt/worker/exec descriptors and the counter service's
original directory/socket stamps. It does not reopen those programs or repin a
replacement endpoint. The launcher configures repeatable Unlock, then the host
and its fresh-authentication service, then enables the existing trusted-desktop
Unlock composition. Failure retains the supervisor's original cleanup ownership.
Each actual operation still requires its own original request, account checks,
protected debit and fresh typed consent; configuration supplies none of them.
No service, PAM policy or program is installed, and production sending stays off.

## Explicit contact comparison prompt

The authenticated launcher can explicitly admit a separate contact comparison
prompt. This connects the ordinary confirmation dispatcher; it does not replace
the initial account ceremony, compare a contact for the user or enable production
sending. GTK invite/history import and successful complete native workflow
acceptance remain unfinished. Existing invocations keep confirmation unavailable.

Build the selected launcher and dedicated prompt separately:

```sh
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline -p wobbegong-secure-endpoint --features native-linux-client-launcher-evidence,native-linux-core-unlock-composition-evidence,native-linux-contact-ceremony-prompt-evidence --bin wobbegong-native-profile-launcher
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --offline -p wobbegong-secure-client-gtk-control --features linux-gtk-contact-prompt-client --bin wobbegong-contact-comparison-prompt
```

The credential-host launcher build above also includes the needed features.
Independently admit the actual contact-prompt build and its runtime dependencies.
Its additional private configuration follows the existing owned, single-link,
`0400`/`0600`, bounded, unchanged-read rules and contains exactly these two ASCII
lines, including the final newline:

```text
wobbegong.native-profile-contact-prompt.v1
prompt=/absolute/authorized/wobbegong-contact-comparison-prompt
```

Prepend this exact ordered prefix to the complete authenticated invocation:

```text
--contact-prompt-config /absolute/private/contact-config --authorize-contact-prompt-sha256 REVIEWED_CONTACT_PROMPT_HEX
```

When the credential host is also selected, put the contact prefix first, the
credential-host prefix second, then the complete `--authenticated-config ...`
invocation. Every original digest and both trust acknowledgements remain
mandatory. The contact digest is independently supplied nonzero 64-character
lowercase hex; the document cannot contain a digest, approval or consent flag.
Ordinary `--config`, duplicated/reordered prefixes and builds missing the
contact-ceremony feature reject this selection.

The private-file rules apply to the configuration document. Executable staging
uses the existing regular-file, bounded ELF-shape and independently authorized
byte-digest checks; source file permissions do not supply that authorization.
Preparation stages sealed prompt bytes before source or child startup. After
configuring repeatable account authentication, the launcher passes the sealed
contact prompt and original desktop to `configure_contact_prompt`, then configures
any credential host and enables the existing unlock composition. It never reopens
the prompt path during a contact request. Each accepted confirmation consumes its
original preview, spawns a fresh prompt, retains the original clocks and requires
the fixed native pin/result/disposal path. Supervisor cleanup retains the actual
prompt on cancellation. No installed configuration, PAM policy, service or release
gate is changed. See the [current evidence](TESTING.md#explicit-launcher-contact-prompt-2026-10-15).

## Ownership and limits

Normal launch stages the authorized child and pins explicit profile configuration
before any active startup deadline. The synchronous `NativeLogindStartupV1`
owner retains the controller and fixed-system source handles before readiness
can await. Cancelling even an unpolled readiness future starts stopping without
discarding those handles. Readiness is one-shot, locked/live and bound to the
original twenty-second source deadline; successful readiness retains ownership
across child spawn. Only then is the child's shorter bootstrap deadline started.

Transfer enters the existing exact-attachment retained supervisor. A refused
transfer stops the attachment/core before source teardown. SIGINT/SIGTERM cancel
borrowed startup/run futures and lead to bounded cleanup observations. Both
worker joins are observed independently; repeated observation never renews the
original five-second stop bound. Late joins and failures remain distinct;
forced source abort is sticky failure even after its join. Drop is a fencing
fallback, not proof of cleanup. Cooperative scheduling is not a hard real-time
guarantee, and a blocked task can still prevent timely observation.

Normal-launch exit zero requires the existing checked orderly encrypted driver result
and timely supervisor `Joined`. Child exit zero alone means local retirement,
not that Detach/ACK/output drain or supervisor cleanup succeeded. Interrupts and
uncertain completion return nonzero. Child descendants, GUI Quiesced, physical
pixels and fresh-human/private-output admission are not established by joins.
Configuration-preparation exit zero means only that the configuration was
published and revalidated, not that a client started or a profile was created.

The implementation is not yet a packaged first-run/profile-management workflow.
Actual system-desktop launch, lock/suspend/resume acceptance, external review,
two independent encrypted endpoints and the wider multimedia/distributed product
remain open. Private-bus and parser tests do not establish those results.

## Isolated normal-parent test status

The separate [native-parent harness](../scripts/run_native_profile_launcher_tests.py)
uses a private Linux namespace and synthetic login1 service without modifying
the normal launcher's entry contract or adding child test selectors. After the
private GTK poll timer's scheduling correction, current execution observes the
exact child and its matching mapped compositor view with an attached buffer and
paint node. An owned `weston-simple-shm` positive control calibrates that external
observer first. GTK-local mapped state, compositor observations and physical
pixel presentation remain distinct.

The `inspect`, `parent-term` and synthetic `source-lock` cases pass their expected
nonzero parent completion, exact child reaping and inhibitor-release checks.
The separate `window-close` case now passes ordinary external compositor close
and the normal parent's checked orderly zero result. Its test-only compositor
module first refuses the wrong-title control, then selects exactly the pinned
application PID and fixed public title. The module reply alone is not success;
parent completion, exact child reaping and inhibitor EOF are checked separately.
See the [current dated evidence and build example](TESTING.md#normal-parent-external-window-close-2026-09-16).

The required `--weston-control` selects the independently authorized positive-
control executable. Both `window-close` and `authenticated-window-close` require
`--close-module` pointing to an independently authorized own-build module; all
other cases refuse that flag.
It is source-only fixture support, never an application or installed dependency.
The fixture now invokes the normal configuration-preparation mode as its mapped
nonroot user before normal launch, instead of writing a fixed synthetic handle.
Original native deadlines and output/process caps remain unchanged. Actual
desktop lock/suspend, complete first-run provisioning and human/private-output
admission remain open. This test is not an alternative operator launcher or a
production enable path.

The authenticated close case builds the actual nonscripted authentication-enabled
parent and stages its three own-build prompt programs. It supplies synthetic
existing-file metadata, unused synthetic PAM pins and an idle root-owned socket
inside the private namespace. It observes the exact GUI view and orderly close,
no counter connection, no remaining prompt child and unchanged unopened fixture
bytes. It supplies no valid vault, credential ceremony, installed policy or
custody-unlock acceptance. See the
[explicit authenticated-launcher evidence](TESTING.md#explicit-authenticated-launcher-2026-09-17).

The separate `keyboard-close` and `authenticated-keyboard-close` cases require
`--input-module`, never `--close-module`. Their independently authorized own-build
[keyboard fixture](../testing/native_profile_input/probe.c) creates one private
compositor seat and sends ordinary GTK navigation events. It accepts only Tab,
Backtab and Space in exact 16-byte packets, at most eight requests and 30 seconds.
There is no text, credential, arbitrary key-code or command payload. Selection
requires one mapped window with the exact public profile title/PID; a retained
pidfd prevents switching to a reused process. Wrong-title and wrong-PID controls
must be refused. The normal client/parent gain no test hooks or input overrides.

Synthetic input delivery is not fresh-human consent, credential verification,
private-output admission or proof against a compromised OS/compositor. A module
reply is not application success: both cases require the actual parent's checked
zero result, exact child reaping and inhibitor EOF. The configured case must also
leave its idle counter socket and unopened profile unchanged. Channel EOF must
retire the keyboard owner; subsequent compositor SIGTERM must exit normally.
This is a prerequisite for the still-unverified actual-parent authentication/
custody ceremony, not a replacement for it. See the
[keyboard fixture evidence](TESTING.md#normal-parent-keyboard-driver-2026-09-17).

The new `authenticated-unlock-lock` case assembles the full ordinary-input path
and passed **three fresh isolated runs**, one without optional screenshots.
It uses the actual parent, client,
prompt, worker and standalone counter. Only the PAM provider and memory-only
encrypted Secret Service are synthetic. A separately gated, `harness = false`
[test helper](../crates/secure-endpoint/tests/native_parent_profile_fixture.rs)
creates the encrypted repository through existing APIs; it is not an application
binary, runtime hook or production provisioning command.

This case alone opts the private input module into at most 24 fixed requests,
including one submission of a hard-coded public dummy password to a separately
pinned exact prompt process. Caller text and arbitrary keys remain forbidden;
the previous navigation cases retain their eight-request cap. Every mode keeps
the original 30-second input lifetime and application deadlines. The passing
cases require actual debit, rendered prompt, complete synthetic PAM events,
custody held by the exact parent, UI Lock/release, independent same-identity reopen
and normal reaping. Early failed input arrived during pending encrypted Unlock
completion; custody acquisition alone was not GUI readiness. Fixed test settling
cannot replace the subsequent custody/reopen/cleanup witnesses.

Private profile, custody and identity-witness data disappear with the namespace
tmpfs. The fresh repository-filesystem counter directory remains retained because
the real counter refuses tmpfs. An explicitly supplied `--screenshooter` may also
retain two bounded public-control PNGs after the pinned prompt is terminal,
with unchanged witnessed debit and exact-parent custody. Earlier diagnostic runs retained
three pre-prompt public frames. It cannot observe the real desktop. Those diagnostics
are not authentication or acceptance evidence. No actual account, installed PAM,
ambient keyring, service or application runtime is modified. See the
[ceremony evidence and limitations](TESTING.md#normal-parent-authentication-ceremony-2026-09-17).
