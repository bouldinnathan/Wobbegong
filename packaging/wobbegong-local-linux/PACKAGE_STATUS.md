# Private Wobbegong Local package status

This is an **internal-only, unsigned packaging fixture** for Wobbegong Local
0.1.0. It is not a public release, a supported deployment, or permission to
redistribute this repository. The project-wide license policy is unresolved;
`NOASSERTION` in package metadata is a nonclaim, not a selected license.

The installed program is the existing local plaintext prototype. It binds its
data API only to numeric IPv4 loopback and stores per-user messages as private
plaintext JSON. It does not provide end-to-end encryption, remote delivery, a
homeserver, Tor/I2P/radio transports, or shared compute. Do not enter secrets.

The package does not install a service, start a process, add a user, configure
the optional GitHub checker, or activate staged updates. Update activation
remains hard-disabled. User state lives outside the package payload and is not
removed by package uninstall.

Stop every running Wobbegong Local or Wobbegong Headless process before an
install, upgrade, reinstall, or removal. A running Python process can otherwise
hold old modules while reading newly replaced web assets.
