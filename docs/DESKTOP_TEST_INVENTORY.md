# Available desktop test environments

The read-only inventory on 2026-10-22 covered a local Linux sandbox and
two virtual Linux desktops. The Ubuntu guest used Wayland and the Manjaro
guest used X11. The sandbox exposed a Wayland environment variable, but
the probe could not verify a graphical session there.

## Display and input

Both guests exposed virtual graphics and input devices. The sandbox
exposed no usable device nodes for these tests. The probe left both
desktops untouched. Rendering, input permissions, screen capture,
display scaling and input methods still require functional checks.

## Accessibility and media

The probe found AT-SPI in all three environments and Orca on Ubuntu.
It did not establish whether the accessibility bus was active or whether
Wobbegong worked with screen readers, keyboard navigation or focus changes.

Both guests had PipeWire, WirePlumber and desktop portal packages.
The probe found no usable video or audio PCM device nodes. It did not
open a stream, capture a screen, or test a microphone or camera.

## Storage and remaining human acceptance

Neither guest nor sandbox exposes a TPM node. Filesystem type and installed
keyring packages do not establish encryption at rest, hardware-backed custody,
backup durability or recovery. Physical hardware behind the virtual environments
is unavailable to this inventory and remains unverified.

A2.7.2 must record the actual admitted human environment and demonstrate required
display/input/accessibility/storage workflows there. Physical microphone,
camera and screen-capture behavior require their own applicable feature tests.
VM observations cannot close those requirements. Account creation, encrypted
two-peer messaging and A2 admission remain separate unfinished tasks.

## Probe scope

The read-only probes completed successfully without changing guest files or
configuration. Detailed machine inventories remain private. Repeat the
probe after a guest reset or environment change.
