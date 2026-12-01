#pragma once

#include "startup_fence.h"
#include "protected_interaction.h"

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace Linura::HyprlandDisplay {

// Separate protective lifetimes for a SURVIVING compositor after Root loss.
// The original StartupFence stays terminal. This collection cannot restore an
// output, admit ordinary presentation, recreate a review or retire an old owner.
// The native adapter MUST authenticate each actual supervised Root, its current
// service invocation and the transferred socket's kernel peer before retain.
// Root's own startup admission must independently exclude another lease for the
// same live compositor/login. Historical bytes or a supplied UUID do not do so.
class ReplacementProtectionFences final
{
  public:
    static constexpr std::size_t Maximum = 32;

    ReplacementProtectionFences() = default;
    ReplacementProtectionFences(const ReplacementProtectionFences &) = delete;
    ReplacementProtectionFences &operator=(const ReplacementProtectionFences &) = delete;

    [[nodiscard]] static bool validInvocation(const std::string &value) noexcept
    {
        if (value.size() != 36)
            return false;
        bool nonzero = false;
        for (std::size_t index = 0; index < value.size(); ++index) {
            const char c = value[index];
            if (index == 8 || index == 13 || index == 18 || index == 23) {
                if (c != '-')
                    return false;
            } else {
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                    return false;
                nonzero = nonzero || c != '0';
            }
        }
        return nonzero;
    }

    // Ownership of descriptor transfers ONLY on success. Reserve an exact new
    // invocation before receiving its FD; a failed receive remains spent. The
    // caller closes unaccepted descriptors. No failed/lost slot is overwritten,
    // reconnected or evicted to make room for another operation.
    [[nodiscard]] bool retain(const StartupFence &original, int descriptor,
                              const std::string &rootInvocation)
    {
        if (original.descriptor() < 0 || original.guardAlive() || original.phase() != 3U ||
            available() || entries_.size() >= Maximum || !validInvocation(rootInvocation) ||
            std::any_of(entries_.begin(), entries_.end(),
                        [&](const auto &entry) { return entry->invocation == rootInvocation; }))
            return false;
        auto entry = std::make_unique<Entry>(rootInvocation);
        auto &next = *entry;
        entries_.push_back(std::move(entry));
        // A distinct type keeps this private StartupFence inaccessible to the
        // old original-restoration/ordinary grant constructors. Protective-only
        // admission cannot become their same-invocation authority.
        return next.protection.retain(descriptor, false);
    }

    [[nodiscard]] bool available() const noexcept
    {
        return !entries_.empty() && entries_.back()->protection.recoveryAvailable();
    }
    [[nodiscard]] unsigned phase() const noexcept
    {
        return entries_.empty() ? 0U : available() ? 1U : 3U;
    }
    [[nodiscard]] std::size_t retainedCount() const noexcept
    {
        return entries_.size();
    }
    // Adapter-only comparison data. Even a currently live value carries no
    // managed authorization or promise that any retained kept intent applies.
    [[nodiscard]] const std::string &invocation() const noexcept
    {
        static const std::string empty;
        return entries_.empty() ? empty : entries_.back()->invocation;
    }
    [[nodiscard]] int descriptor() const noexcept
    {
        return entries_.empty() ? -1 : entries_.back()->protection.descriptor();
    }
    [[nodiscard]] bool permitsReview(const StartupFence &startup, const std::string &startupRoot,
                                     std::uint64_t currentEpoch,
                                     const KeptAdoptionReviewProtection &expected) const
    {
        if (currentEpoch != expected.securityEpoch || !validInvocation(expected.rootInvocation))
            return false;
        switch (expected.basis) {
        case KeptAdoptionReviewProtection::Basis::StartupRecovery:
            return startup.recoveryAvailable() && startupRoot == expected.rootInvocation;
        case KeptAdoptionReviewProtection::Basis::ReplacementRecovery:
            return startup.phase() == 3U && available() && invocation() == expected.rootInvocation;
        }
        return false;
    }
    void invalidateCurrent() noexcept
    {
        if (!entries_.empty())
            entries_.back()->protection.invalidate();
    }
    // Socket identity comparison only. A future distinct kept-adoption grant
    // must also bind the new Root generation, full LNKA lineage, new canonical
    // prepared dispatch and actual protected interaction. No old grant may use
    // this method as a substitute for its continuously retained original peer.
    [[nodiscard]] bool authenticatesGrantPeer(int descriptor) const noexcept
    {
        return available() && entries_.back()->protection.authenticatesGrantPeer(descriptor);
    }

  private:
    struct Entry final
    {
        explicit Entry(std::string value) : invocation(std::move(value)) {}
        std::string invocation;
        StartupFence protection;
    };
    std::vector<std::unique_ptr<Entry>> entries_;
};

} // namespace Linura::HyprlandDisplay
