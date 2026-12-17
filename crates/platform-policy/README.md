# wobbegong-platform-policy

Portable, fail-closed policy for future GrapheneOS, broader Android, and iOS
client wrappers. It is being developed early as shared-core portability work;
the product delivery order remains Linux desktop, GrapheneOS, broader Android,
then Apple.

This crate validates observed mobile delivery-mode dependencies and continuously
re-evaluated contribution consent/resource constraints. Firebase is unavailable
unless the native wrapper explicitly proves it is present in the current app
profile. New tasks must preflight conservative storage and session-egress maxima
through `evaluate_mobile_contribution_request`. That function does not reserve
OS resources; the native scheduler must serialize the decision, atomically
reserve accepted maxima in its own accounting, and cancel at the bound. The
policy unconditionally keeps mobile capacity opportunistic and
rejects durable storage, always-on relay, media-edge, and clearing-validator
roles.

It is not a mobile application and contains no native push, secure-storage,
media, UI, process-cancellation, or OS-observation implementation. See
[`docs/PLATFORM_SUPPORT.md`](../../docs/PLATFORM_SUPPORT.md) for the current
support matrix and remaining native gates.
