#pragma once

#include <QString>
#include <QtGlobal>

#include <optional>

namespace Linura::SecurityOwner {

// Adapter identity only. This is not an independently executable plan or a
// policy decision: Control still owns canonical planning, review and prepare.
struct NativeLockIdentity final
{
    QString resource;
    QString boot;
    quint32 uid = 0;
    QString session;
    quint64 createdMonotonicUs = 0;
    QString ownerInvocation;
    quint64 generation = 0;

    [[nodiscard]] static std::optional<NativeLockIdentity> parse(const QString &resource);
    // Within one invocation generations advance ONLY after durable release
    // acknowledgement. Historical acknowledgement is idempotent, not evidence
    // that the CURRENT generation is unlocked or permission to dispatch it.
    [[nodiscard]] bool wasRetiredBy(const NativeLockIdentity &current) const;
    bool operator==(const NativeLockIdentity &) const = default;
};

enum class ApprovalPurpose {
    ConfirmLock = 0,
    AuthenticateUnlock = 1,
    AuthenticateSuspend = 2,
    AuthenticateLogout = 3,
    AuthenticateReboot = 4,
    AuthenticatePowerOff = 5,
    EnableProtectiveLock = 6,
    RevokeProtectiveLock = 7,
    ApplyDisplay = 8,
    KeepDisplay = 9,
    RevertDisplay = 10,
    RestoreOriginalDisplay = 11,
    FinalizeOriginalDisplay = 12,
    ReleaseOrdinaryDisplay = 13,
    AdoptKeptDisplay = 14,
    RetireKeptPredecessor = 15,
    SetBacklight = 16,
    ReviewStorage = 17,
};

// Exact read-only projection of the native target and the original unlocked
// display generation. It cannot be decoded as a layout intent or a grant.
struct NativeDeviceReview final
{
    static constexpr int MaxBytes = 640;
    ApprovalPurpose purpose;
    QString seat, compositor;
    quint64 topology, securityEpoch;
    QString operation, drive, block, generation;
};

struct NativeBacklightReview final
{
    static constexpr int MaxBytes = 640;
    QString device, seat, compositor;
    quint64 topology, securityEpoch;
    quint32 original, desired, minimum, maximum;
    [[nodiscard]] static std::optional<NativeBacklightReview> parse(const QString &material,
                                                                    const NativeLockIdentity &lock);
};

// Exact native presentation material in addition to the ORIGINAL canonical
// plan/review binding below. A continuation digest is a separate purpose-bound
// challenge; it must never replace the original policy review digest.
struct NativeDisplayApprovalBinding final
{
    QString material;
    QString decisionDigest;
    quint64 deadlineUnixMs = 0;
    QString reason = {};
    quint64 deadlineBootMs = 0;
    bool operator==(const NativeDisplayApprovalBinding &) const = default;
};

enum class NativeSessionTransition { Suspend, Logout, Reboot, PowerOff };

// Exact read-only transition identity, not permission or an executable plan.
struct NativeTransitionIdentity final
{
    QString resource;
    NativeLockIdentity lock;
    NativeSessionTransition transition;
    quint64 successfulCyclesBefore = 0;
    [[nodiscard]] static std::optional<NativeTransitionIdentity> parse(const QString &resource);
    [[nodiscard]] const char *powerPermissionAction() const noexcept;
    bool operator==(const NativeTransitionIdentity &) const = default;
};

// Private bounded native mirror of the sealed Control challenge. Its transport
// handler MUST attest the Control sender before constructing it. Digests bind
// the conversation; none of these fields authorize privileged execution.
struct NativeApprovalScope final
{
    NativeLockIdentity lock;
    QString principal;
    QString request;
    QString plan;
    QString requestDigest;
    QString observationDigest;
    QString reviewDigest;
    ApprovalPurpose purpose = ApprovalPurpose::ConfirmLock;
    std::optional<NativeTransitionIdentity> transition = std::nullopt;
    std::optional<NativeDisplayApprovalBinding> display = std::nullopt;

    [[nodiscard]] bool valid() const;
    [[nodiscard]] bool isDisplay() const noexcept;
    [[nodiscard]] bool isDeviceReview() const noexcept
    {
        return purpose == ApprovalPurpose::SetBacklight ||
               purpose == ApprovalPurpose::ReviewStorage;
    }
    [[nodiscard]] std::optional<NativeDeviceReview> deviceReview() const;
    // Domain-separated comparison with the exact compositor interaction. This
    // is not a credential or a substitute for canonical plan-bound approval.
    [[nodiscard]] QString protectedDisplayDigest() const;
    [[nodiscard]] const char *authenticationAction() const noexcept;
    [[nodiscard]] bool requiresSessionOwnerAuthentication() const noexcept;
    bool operator==(const NativeApprovalScope &) const = default;
};

} // namespace Linura::SecurityOwner
