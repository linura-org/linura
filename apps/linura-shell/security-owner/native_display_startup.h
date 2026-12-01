#pragma once

namespace Linura::SecurityOwner {
class PeerGuard;
class NativeWaylandLock;
struct NativeSessionBinding;
struct NativePeerIdentity;
class NativeReplacementProtectionAttempts;

// Fixed startup transfer only: no policy, lock operation, display layout or
// restoration authority. The compositor remains independently opaque on loss.
enum class NativeDisplayStartupAdmission {
    Ready,
    NativeSample,
    Session,
    NativeImage,
    OriginalGuard,
    GuardReply,
    GuardChanged,
    SessionChanged,
    KernelPeer,
    NativeTransfer,
};
// Fixed closed stages only; no raw reply, path or private identity is logged.
[[nodiscard]] NativeDisplayStartupAdmission
admitNativeDisplayStartup(PeerGuard &, const NativeSessionBinding &, NativeWaylandLock &,
                          NativePeerIdentity *admittedRoot = nullptr);
// A distinct protective-only lifetime after actual Root admission. The old
// startup lease remains lost; this cannot admit any old operation or review.
[[nodiscard]] NativeDisplayStartupAdmission
admitNativeReplacementDisplayProtection(PeerGuard &, const NativeSessionBinding &,
                                        NativeWaylandLock &, NativeReplacementProtectionAttempts &,
                                        const NativePeerIdentity *originalRoot);
} // namespace Linura::SecurityOwner
