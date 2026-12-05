#pragma once

#include "protected_interaction.h"

#include <algorithm>
#include <map>

namespace Linura::HyprlandDisplay {

// Compositor-lifetime at-most-once scopes. Only expired entries are reclaimed;
// capacity pressure must never evict a live scope and permit proof reuse. Both
// clocks are retained across reclamation, so rollback cannot revive a retired
// Unix deadline. This is not authentication or managed transaction recovery.
class ProtectedScopeHistory final
{
  public:
    static constexpr std::size_t Capacity = 256;
    [[nodiscard]] bool reserve(const ProtectedInteraction::Scope &scope, ClockSample now)
    {
        if (failed_ || now.unixMs == 0 || now.bootMs == 0 || now.unixMs < last_.unixMs ||
            now.bootMs < last_.bootMs) {
            failed_ = true;
            return false;
        }
        last_ = now;
        std::erase_if(entries_, [&](const auto &entry) {
            // Retain each original absolute bound. Neither expiry nor a later
            // begin may reconstruct a fresh window from the other clock.
            return now.unixMs >= entry.second.unixMs && now.bootMs >= entry.second.bootMs;
        });
        if (!ProtectedInteraction::validScope(scope, now) || entries_.size() >= Capacity)
            return false;
        return entries_
            .emplace(scope.digest, ClockSample{scope.deadlineUnixMs, scope.deadlineBootMs})
            .second;
    }

  private:
    std::map<std::string, ClockSample> entries_;
    ClockSample last_;
    bool failed_ = false;
};

} // namespace Linura::HyprlandDisplay
