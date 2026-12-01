#pragma once

#include "peer_guard.h"

#include <QUuid>
#include <algorithm>
#include <array>

namespace Linura::SecurityOwner {

// A bounded local retry exclusion, never an admission or authorization token.
// Entries are reserved BEFORE calling Root, so denial, a lost reply and partial
// native transfer cannot cause this owner to retry the same service invocation.
// Root and the compositor independently authenticate and retain the real lease.
class NativeReplacementProtectionAttempts final
{
  public:
    static constexpr std::size_t Maximum = 32;

    [[nodiscard]] static bool validRoot(const NativePeerIdentity &root)
    {
        if (root.uid != 0 || root.pid == 0 || root.uniqueOwner.size() < 2 ||
            root.uniqueOwner.size() > 128 || !root.uniqueOwner.startsWith(QLatin1Char(':')) ||
            root.serviceInvocation.size() != 36)
            return false;
        const QUuid invocation(root.serviceInvocation);
        return !invocation.isNull() &&
               invocation.toString(QUuid::WithoutBraces) == root.serviceInvocation;
    }

    [[nodiscard]] bool reserve(const NativePeerIdentity &root)
    {
        if (!validRoot(root) || count_ == Maximum ||
            std::find(invocations_.cbegin(), invocations_.cend(), root.serviceInvocation) !=
                invocations_.cend())
            return false;
        invocations_[count_++] = root.serviceInvocation;
        return true;
    }

    [[nodiscard]] std::size_t count() const noexcept
    {
        return count_;
    }

  private:
    std::array<QString, Maximum> invocations_{};
    std::size_t count_ = 0;
};

} // namespace Linura::SecurityOwner
