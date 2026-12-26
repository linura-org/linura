#pragma once

#include <QString>
#include <QtGlobal>

namespace Linura::SecurityOwner {
// Adapter-private comparison scope. This never selects a principal, supplies
// human approval or authorizes an effect. Control creates the canonical challenge.
struct NativeDisplayPromptScope final
{
    enum class Purpose : quint32 {
        Apply = 0,
        Keep = 1,
        Revert = 2,
        Recovery = 3,
        Finalization = 4,
        OrdinaryRelease = 5,
        KeptAdoption = 6,
        KeptPredecessorRetirement = 7,
        SetBacklight = 8,
        ReviewStorage = 10
    };
    QString digest;
    Purpose purpose = Purpose::Apply;
    // Both original Control deadlines; never remapped at owner/native admission.
    quint64 deadlineUnixMs = 0, deadlineBootMs = 0;
    QString keptRoot = {};
    QString keptMaterialDigest = {};
    [[nodiscard]] bool valid() const noexcept;
    bool operator==(const NativeDisplayPromptScope &) const = default;
};
struct NativeDisplayPromptStatus final
{
    enum class Phase : quint32 { Arming = 0, Ready = 1, Consumed = 2, Cancelled = 3 };
    quint64 topology = 0, epoch = 0;
    Phase phase = Phase::Cancelled;
};

// Focus recognition and input eligibility are separate. A retained wire
// interaction must never convey lock input to a display review or vice versa.
enum class NativeFocusRoute { Lock, Display, QuarantinedLock, Denied };
[[nodiscard]] inline NativeFocusRoute nativeFocusRoute(bool interaction, bool consumed,
                                                       bool currentHandoff, bool locked)
{
    if (currentHandoff)
        return interaction && consumed && locked ? NativeFocusRoute::QuarantinedLock
                                                 : NativeFocusRoute::Denied;
    return interaction ? NativeFocusRoute::Display : NativeFocusRoute::Lock;
}
} // namespace Linura::SecurityOwner
