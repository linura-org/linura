#pragma once

#include "display_transaction.h"
#include <utility>
#include <functional>

namespace Linura::HyprlandDisplay::Test {
// Explicit component fixture. No native frame, input or human proof is inferred
// from this value; real presentation and admission have separate native gates.
class MutationFixture final : public MutationProtection
{
  public:
    bool live = true, allowApply = true, allowRestore = true;
    bool adoptedKept = false, freshApply = true;
    RestoreReadiness readiness = RestoreReadiness::Ready;
    unsigned restoreProbes = 0, abandoned = 0;
    std::optional<Correlation> terminalKept;
    bool applyPresented = true, restorePresented = true, keepDecision = true;
    bool completionArmed = false;
    unsigned completedAdoptions = 0;
    unsigned applies = 0, restores = 0, ends = 0, releases = 0;
    std::function<void()> onApply;
    bool healthy() override
    {
        return live;
    }
    bool keptAdoption() const noexcept override
    {
        return adoptedKept;
    }
    bool replacesTerminalKept(const Correlation &correlation) const noexcept override
    {
        return adoptedKept && terminalKept == correlation;
    }
    bool freshBeforeApply() override
    {
        return freshApply;
    }
    RestoreReadiness prepareRestore() override
    {
        ++restoreProbes;
        return readiness;
    }
    void abandonRestore() noexcept override
    {
        ++abandoned;
    }
    bool beginWrite(Write kind, const Snapshot &) override
    {
        if (kind == Write::Apply) {
            ++applies;
            if (onApply)
                onApply();
            return allowApply;
        }
        ++restores;
        return allowRestore;
    }
    void endWrite(Write) noexcept override
    {
        ++ends;
    }
    bool presented(Write kind) override
    {
        return kind == Write::Apply ? applyPresented : restorePresented;
    }
    bool consumeKeepDecision() override
    {
        return std::exchange(keepDecision, false);
    }
    bool finishKeptAdoption() override
    {
        return std::exchange(completionArmed, false);
    }
    void keptAdoptionConfirmed() noexcept override
    {
        ++completedAdoptions;
    }
    bool consumeRevertDecision() override
    {
        return std::exchange(revertDecision, false);
    }
    bool revertDecision = true;
    void release() noexcept override
    {
        ++releases;
    }
};
} // namespace Linura::HyprlandDisplay::Test
