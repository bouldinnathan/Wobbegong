# wobbegong-linux-pidfd-ancillary

This repository-controlled, Linux-only crate is the narrow unsafe ABI boundary
for receiving kernel-attached `SCM_CREDENTIALS` and `SCM_PIDFD` on an already
connected Unix `SOCK_SEQPACKET` socket. It is excluded from the workspace and
is available to `wobbegong-secure-endpoint` only through an optional,
default-off evidence feature.

The public API is entirely safe, exposes no raw descriptor or send-side cmsg
operation, and owns every installed descriptor. Exactly one private `sys`
module contains locally allowed unsafe operations. Product crates keep the
workspace-wide `unsafe_code = "forbid"` policy.

This crate performs no authorization and grants no runtime, trusted-output,
security, private-alpha, production, or release acceptance. Callers must still
join the returned kernel identity material to the fixed graphical-launch
authorization contract.

Repository-original licensing for this private, `publish = false` module
remains unresolved under ADR 0017 and `LICENSE_POLICY.md`. No public license or
public/private distribution right is granted by this package metadata. The
separately pinned `libc` dependency retains its own upstream MIT/Apache-2.0
provenance; those upstream terms are not asserted for Wobbegong material.

The frozen design is
`target/step06-graphical-launch-safe-pidfd-ancillary-design-daybreak-20261112/safe-pidfd-ancillary-design-v1.json`
with SHA-256
`70bfd73a1d68c14e6a432508bcac0cfa3f3c69c7ac932dfb3df60bf250c0f5be`.
