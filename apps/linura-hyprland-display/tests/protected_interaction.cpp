// Native lifetime tests only. This does not simulate PAM, physical presentation,
// a trusted session, a protected compositor or executable authority into evidence.
#include "protected_interaction.h"
#include "protected_scope_history.h"

#include <array>
#include <cassert>
#include <limits>
#include <type_traits>
#include <utility>

using namespace Linura::HyprlandDisplay;
static_assert(!std::is_copy_constructible_v<ProtectedInteraction>);
static_assert(!std::is_copy_assignable_v<ProtectedInteraction>);
namespace {
constexpr OutputKey One{1, 2}, Two{2, 3};
Snapshot inventory()
{
    const Mode full{1920, 1080, 60'000};
    return {4,
            5,
            {{One, {full}, {One, true, full, 1000, 0, 0, 0, {}}, true, false},
             {Two, {full}, {Two, true, full, 1000, 0, 1920, 0, {}}, true, false}},
            Coverage::Unlocked};
}
ProtectedInteraction::Scope
scope(ProtectedInteraction::Purpose purpose = ProtectedInteraction::Purpose::Keep)
{
    return {std::string(64, 'a'), purpose, 25'000, 16'000};
}
ProtectedInteraction conversation()
{
    auto result = ProtectedInteraction::start(scope(), inventory(), {10'000, 1000}, 6);
    assert(result);
    return std::move(*result);
}
void ready(ProtectedInteraction &value)
{
    assert(value.configure(One, 1) && value.configure(Two, 2));
    assert(value.commit(One, 1, 20) && value.commit(Two, 2, 30));
    value.presented(One, 20, true);
    value.presented(Two, 30, true);
    value.focus(One);
    assert(value.eligible(value.epoch(), inventory(), {10'000, 1000}));
}
void everyOutputNeedsCorrelatedPresentation()
{
    auto value = conversation();
    value.focus(One);
    assert(!value.eligible(value.epoch(), inventory(), {10'000, 1000}));
    assert(value.configure(One, 1) && value.configure(Two, 2));
    assert(value.commit(One, 1, 20) && value.commit(Two, 2, 30));
    const auto epoch = value.epoch();
    value.presented(One, 0, true);
    value.presented(Two, 29, true);
    assert(!value.eligible(epoch, inventory(), {10'000, 1000}));
    value.presented(One, 20, true);
    assert(!value.eligible(epoch, inventory(), {10'000, 1000}));
    value.presented(Two, 30, true);
    assert(value.eligible(epoch, inventory(), {10'000, 1000}));
    // Ordinary trusted repaint preserves the safe presented configure and input
    // epoch. It cannot renew the scope/deadline or qualify a new configure.
    assert(value.commit(One, 1, 21));
    assert(value.eligible(epoch, inventory(), {10'000, 1000}));
    value.presented(One, 20, true);
    assert(value.eligible(epoch, inventory(), {10'000, 1000}));
    assert(value.configure(One, 3));
    assert(!value.eligible(epoch, inventory(), {10'000, 1000}) &&
           !value.eligible(value.epoch(), inventory(), {10'000, 1000}));
    value.presented(One, 21, true);
    assert(!value.eligible(value.epoch(), inventory(), {10'000, 1000}));
    assert(value.commit(One, 3, 22));
    value.presented(One, 22, true);
    assert(value.eligible(value.epoch(), inventory(), {10'000, 1000}));
}
void backendCommitIdsCannotBeReused()
{
    auto value = conversation();
    ready(value);
    assert(value.commit(One, 1, 21));
    assert(value.configure(One, 3));
    assert(!value.commit(One, 3, 20));
    assert(value.phase() == ProtectedInteraction::Phase::Cancelled);
}
void continuationPurposesCanEnterTheReplayLedgerExactlyOnce()
{
    using Purpose = ProtectedInteraction::Purpose;
    constexpr ClockSample now{10'000, 1000};
    const auto sample = inventory();
    for (const auto purpose :
         {Purpose::OrdinaryRelease, Purpose::KeptAdoption, Purpose::KeptPredecessorRetirement}) {
        auto bound = scope(purpose);
        bound.deadlineUnixMs = now.unixMs + ProtectedInteraction::MaximumWindowMs;
        bound.deadlineBootMs = now.bootMs + ProtectedInteraction::MaximumWindowMs;
        if (purpose != Purpose::OrdinaryRelease)
            bound.keptAdoption = KeptAdoptionReviewProtection{
                KeptAdoptionReviewProtection::Basis::ReplacementRecovery,
                "11111111-1111-4111-8111-111111111111", sample.securityEpoch, std::string(64, 'b')};
        auto scene = ProtectedInteraction::start(bound, sample, now, 6);
        ProtectedScopeHistory history;
        assert(scene && history.reserve(bound, now));
        assert(!history.reserve(bound, now));
        ready(*scene);
        assert(scene->consume(bound, scene->epoch(), sample, {10'001, 1001}));
        if (bound.keptAdoption) {
            const auto spent = scene->epoch();
            // Invalidate review frames and clear actual seat focus before
            // drawing the post-spend safety frame.
            assert(scene->retireKeptFocus(spent));
            assert(scene->routeFocus(true, false, std::nullopt));
            assert(scene->phase() == ProtectedInteraction::Phase::Consumed);
            assert(scene->epoch() == spent + 1);
            assert(!scene->eligible(spent, sample, {10'002, 1002}));
            assert(!scene->eligible(scene->epoch(), sample, {10'002, 1002}));
            scene->focus(Two);
            assert(scene->phase() == ProtectedInteraction::Phase::Cancelled);
            for (unsigned fault = 0; fault < 4; ++fault) {
                auto denied = ProtectedInteraction::start(bound, sample, now, 6);
                assert(denied);
                ready(*denied);
                const auto epoch = denied->epoch();
                if (fault != 0)
                    assert(denied->consume(bound, epoch, sample, {10'001, 1001}));
                if (fault == 1)
                    assert(denied->routeFocus(true, false, std::nullopt));
                if (fault == 2)
                    assert(denied->retireKeptFocus(epoch));
                assert(!denied->retireKeptFocus(fault == 3 ? epoch + 1 : denied->epoch()));
                assert(denied->phase() == ProtectedInteraction::Phase::Cancelled);
            }
        } else {
            assert(!scene->retireKeptFocus(scene->epoch()));
            assert(scene->phase() == ProtectedInteraction::Phase::Cancelled);
        }

        auto otherPurpose = scope(Purpose::Apply);
        assert(!history.reserve(otherPurpose, {10'001, 1001}));
        ProtectedScopeHistory invalid;
        assert(!invalid.reserve(bound, {bound.deadlineUnixMs, now.bootMs}));
        ProtectedScopeHistory overBudget;
        auto longer = bound;
        ++longer.deadlineBootMs;
        assert(!ProtectedInteraction::start(longer, sample, now, 6));
        assert(!overBudget.reserve(longer, now));
        auto wrongProtection = bound;
        if (bound.keptAdoption)
            wrongProtection.keptAdoption.reset();
        else
            wrongProtection.keptAdoption = KeptAdoptionReviewProtection{
                KeptAdoptionReviewProtection::Basis::ReplacementRecovery,
                "11111111-1111-4111-8111-111111111111", sample.securityEpoch, std::string(64, 'b')};
        assert(!ProtectedInteraction::start(wrongProtection, sample, now, 6));
        assert(!overBudget.reserve(wrongProtection, now));
    }
}
void refreshReportsTheFirstRejectedInvariant()
{
    using Failure = ProtectedInteraction::RefreshFailure;
    auto failure = Failure::Cancelled;
    auto native = inventory();
    auto changed = conversation();
    native.heads[1].powered = false;
    assert(!changed.refresh(native, {10'001, 1001}, &failure));
    assert(failure == Failure::InventoryChanged);
    assert(changed.phase() == ProtectedInteraction::Phase::Cancelled);
    assert(!changed.refresh(inventory(), {10'002, 1002}, &failure));
    assert(failure == Failure::Cancelled);
    auto regressed = conversation();
    assert(!regressed.refresh(inventory(), {10'001, 999}, &failure));
    assert(failure == Failure::ClockRegressed);
    auto expired = conversation();
    assert(!expired.refresh(inventory(), {24'999, 16'000}, &failure));
    assert(failure == Failure::DeadlineReached);
}
void opaqueSafetyCannotPreserveOrRearmInteractionProof()
{
    auto value = conversation();
    ready(value);
    const auto readyEpoch = value.epoch();
    assert(value.safetyFrame(One));
    assert(value.epoch() != readyEpoch);
    value.presented(One, 20, true); // Old content event, after the black replacement.
    assert(!value.eligible(readyEpoch, inventory(), {10'001, 1001}));
    assert(!value.eligible(value.epoch(), inventory(), {10'001, 1001}));
    assert(value.commit(One, 1, 21));
    value.presented(One, 21, true);
    const auto freshEpoch = value.epoch();
    assert(value.eligible(freshEpoch, inventory(), {10'002, 1002}));
    assert(value.consume(scope(), freshEpoch, inventory(), {10'002, 1002}));
    assert(value.safetyFrame(One));
    assert(value.phase() == ProtectedInteraction::Phase::Consumed);
    assert(value.commit(One, 1, 22));
    value.presented(One, 22, true);
    assert(!value.eligible(value.epoch(), inventory(), {10'003, 1003}));
    assert(!value.safetyFrame({99, 99}));
    assert(value.phase() == ProtectedInteraction::Phase::Cancelled);
}
void originalBootBoundCannotBeRenewedFromWallTime()
{
    for (const auto purpose :
         {ProtectedInteraction::Purpose::Apply, ProtectedInteraction::Purpose::Recovery,
          ProtectedInteraction::Purpose::Finalization,
          ProtectedInteraction::Purpose::OrdinaryRelease,
          ProtectedInteraction::Purpose::SetBacklight,
          ProtectedInteraction::Purpose::ReviewStorage}) {
        auto original = scope(purpose);
        original.deadlineBootMs = 1200; // Wall time has much more remaining budget.
        auto value = ProtectedInteraction::start(original, inventory(), {10'000, 1000}, 6);
        assert(value);
        ready(*value);
        assert(value->eligible(value->epoch(), inventory(), {10'001, 1199}));
        assert(!value->eligible(value->epoch(), inventory(), {10'002, 1200}));
        assert(value->phase() == ProtectedInteraction::Phase::Cancelled);
        assert(!ProtectedInteraction::start(original, inventory(), {10'002, 1200}, 6));
        auto extended = original;
        extended.deadlineBootMs = 61'001;
        assert(!ProtectedInteraction::start(extended, inventory(), {10'000, 1000}, 6));
        original.deadlineBootMs = 0;
        assert(!ProtectedInteraction::start(original, inventory(), {10'000, 1000}, 6));
    }
    auto consumed = conversation();
    ready(consumed);
    auto substituted = scope();
    --substituted.deadlineBootMs;
    assert(!consumed.consume(substituted, consumed.epoch(), inventory(), {10'001, 1001}));
}
void purposeAndProofCannotBeSubstitutedOrReused()
{
    auto locked = inventory();
    locked.coverage = Coverage::Secure;
    for (auto &head : locked.heads)
        head.covered = true;
    const auto backlight = scope(ProtectedInteraction::Purpose::SetBacklight);
    assert(ProtectedInteraction::start(scope(ProtectedInteraction::Purpose::Apply), locked,
                                       {10'000, 1000}, 6));
    const auto storage = scope(ProtectedInteraction::Purpose::ReviewStorage);
    assert(!ProtectedInteraction::start(storage, locked, {10'000, 1000}, 6));
    auto removable = ProtectedInteraction::start(storage, inventory(), {10'000, 1000}, 6);
    assert(removable);
    ready(*removable);
    assert(!removable->consume(backlight, removable->epoch(), inventory(), {10'001, 1001}));
    assert(!ProtectedInteraction::start(backlight, locked, {10'000, 1000}, 6));
    auto review = ProtectedInteraction::start(backlight, inventory(), {10'000, 1000}, 6);
    assert(review);
    ready(*review);
    assert(!review->consume(backlight, review->epoch(), locked, {10'001, 1001}));
    for (const auto purpose :
         {ProtectedInteraction::Purpose::Apply, ProtectedInteraction::Purpose::Keep,
          ProtectedInteraction::Purpose::Revert, ProtectedInteraction::Purpose::Recovery,
          ProtectedInteraction::Purpose::Finalization,
          ProtectedInteraction::Purpose::OrdinaryRelease,
          ProtectedInteraction::Purpose::SetBacklight,
          ProtectedInteraction::Purpose::ReviewStorage}) {
        auto expected = scope(purpose);
        auto value = ProtectedInteraction::start(expected, inventory(), {10'000, 1000}, 6);
        assert(value);
        ready(*value);
        const auto epoch = value->epoch();
        assert(value->consume(expected, epoch, inventory(), {10'001, 1001}));
        assert(value->phase() == ProtectedInteraction::Phase::Consumed);
        assert(!value->eligible(epoch, inventory(), {10'001, 1001}));
        assert(value->phase() == ProtectedInteraction::Phase::Consumed);
        assert(!value->consume(expected, epoch, inventory(), {10'001, 1001}));
    }
    for (const auto original :
         {ProtectedInteraction::Purpose::Apply, ProtectedInteraction::Purpose::Keep,
          ProtectedInteraction::Purpose::Revert, ProtectedInteraction::Purpose::Recovery,
          ProtectedInteraction::Purpose::Finalization,
          ProtectedInteraction::Purpose::OrdinaryRelease,
          ProtectedInteraction::Purpose::SetBacklight,
          ProtectedInteraction::Purpose::ReviewStorage}) {
        for (const auto other :
             {ProtectedInteraction::Purpose::Apply, ProtectedInteraction::Purpose::Keep,
              ProtectedInteraction::Purpose::Revert, ProtectedInteraction::Purpose::Recovery,
              ProtectedInteraction::Purpose::Finalization,
              ProtectedInteraction::Purpose::OrdinaryRelease,
              ProtectedInteraction::Purpose::SetBacklight,
              ProtectedInteraction::Purpose::ReviewStorage}) {
            if (original == other)
                continue;
            auto expected = scope(original);
            auto value = ProtectedInteraction::start(expected, inventory(), {10'000, 1000}, 6);
            assert(value);
            ready(*value);
            expected.purpose = other;
            assert(!value->consume(expected, value->epoch(), inventory(), {10'001, 1001}));
            assert(value->phase() == ProtectedInteraction::Phase::Cancelled);
        }
    }
    for (unsigned which = 0; which < 4; ++which) {
        auto value = conversation();
        ready(value);
        auto changed = scope();
        auto epoch = value.epoch();
        if (which == 0)
            changed.purpose = ProtectedInteraction::Purpose::Revert;
        if (which == 1)
            changed.digest[0] = 'b';
        if (which == 2)
            ++changed.deadlineUnixMs;
        if (which == 3)
            --epoch;
        assert(!value.consume(changed, epoch, inventory(), {10'001, 1001}));
        assert(value.phase() == ProtectedInteraction::Phase::Cancelled);
    }
}
void consumedPresentationCanRepaintWithoutRearmingProof()
{
    for (unsigned fault = 0; fault != 4; ++fault) {
        auto value = conversation();
        ready(value);
        const auto epoch = value.epoch();
        assert(value.consume(scope(), epoch, inventory(), {10'001, 1001}));
        assert(value.commit(One, 1, 21));
        value.presented(One, 21, true);
        assert(value.phase() == ProtectedInteraction::Phase::Consumed && value.epoch() == epoch);
        assert(!value.eligible(epoch, inventory(), {10'002, 1002}));
        if (fault == 0)
            value.presented(One, 21, false);
        if (fault == 1)
            assert(!value.configure(One, 3));
        if (fault == 2)
            assert(!value.commit(One, 1, 20));
        if (fault == 3)
            assert(!value.consume(scope(), epoch, inventory(), {10'002, 1002}));
        assert(value.phase() == ProtectedInteraction::Phase::Cancelled);
    }
}
void focusInputAndNativeLifetimeDriftInvalidateTheProof()
{
    for (unsigned which = 0; which < 13; ++which) {
        auto value = conversation();
        ready(value);
        auto sample = inventory();
        auto clock = ClockSample{10'001, 1001};
        const auto epoch = value.epoch();
        switch (which) {
        case 0:
            value.focus(std::nullopt);
            value.focus(One);
            break;
        case 1:
            value.focus(Two);
            break;
        case 2:
            value.inputReplaced();
            break;
        case 3:
            ++sample.generation;
            break;
        case 4:
            ++sample.securityEpoch;
            break;
        case 5:
            ++sample.heads[0].key.generation;
            break;
        case 6:
            ++sample.heads[0].current.x;
            break;
        case 7:
            sample.heads[0].baseRuleWitness = "changed";
            break;
        case 8:
            sample.heads[0].outputIdentityWitness = "changed";
            break;
        case 9:
            sample.coverage = Coverage::Unknown;
            break;
        case 10:
            sample.heads[0].powered = false;
            break;
        case 11:
            clock.unixMs = 25'000;
            break;
        default:
            clock.bootMs = 16'000;
            break;
        }
        assert(!value.consume(scope(), epoch, sample, clock));
    }
    auto value = conversation();
    ready(value);
    assert(value.refresh(inventory(), {11'000, 2000}));
    assert(!value.refresh(inventory(), {10'999, 2000}));
    value = conversation();
    ready(value);
    assert(value.refresh(inventory(), {11'000, 2000}));
    assert(!value.refresh(inventory(), {11'000, 1999}));
}
void onlyAdmittedKeyboardFocusAdvancesTheProof()
{
    auto value = conversation();
    ready(value);
    const auto original = value.epoch();
    assert(!value.routeFocus(false, true, std::nullopt)); // Ordinary pointer target.
    assert(!value.routeFocus(true, true, std::nullopt));  // Ordinary keyboard target.
    assert(!value.routeFocus(true, true, OutputKey{99, 99}));
    assert(value.routeFocus(false, true, Two));
    assert(value.routeFocus(false, false, std::nullopt));
    assert(value.eligible(original, inventory(), {10'000, 1000}));
    assert(value.routeFocus(true, true, Two));
    assert(!value.eligible(original, inventory(), {10'000, 1000}));
    const auto replacement = value.epoch();
    assert(value.eligible(replacement, inventory(), {10'000, 1000}));
    assert(value.routeFocus(true, false, std::nullopt));
    assert(!value.eligible(replacement, inventory(), {10'000, 1000}));
}
void malformedOrUnqualifiedStateIsNeverReady()
{
    for (unsigned which = 0; which < 10; ++which) {
        auto sample = inventory();
        auto expected = scope();
        auto clock = ClockSample{10'000, 1000};
        std::uint64_t epoch = 6;
        switch (which) {
        case 0:
            expected.digest = std::string(64, '0');
            break;
        case 1:
            expected.digest = std::string(64, 'A');
            break;
        case 2:
            expected.purpose = static_cast<ProtectedInteraction::Purpose>(99);
            break;
        case 3:
            expected.deadlineUnixMs++;
            break;
        case 4:
            clock.unixMs = 0;
            break;
        case 5:
            clock.bootMs = std::numeric_limits<std::uint64_t>::max();
            break;
        case 6:
            epoch = 0;
            break;
        case 7:
            epoch = std::numeric_limits<std::uint64_t>::max() - 1;
            break;
        case 8:
            sample.heads[0].current.mode.width = 1;
            break;
        default:
            sample.coverage = Coverage::Secure;
            break; // No native lock coverage.
        }
        assert(!ProtectedInteraction::start(expected, sample, clock, epoch));
    }
    for (unsigned which = 0; which < 4; ++which) {
        auto value = conversation();
        ready(value);
        if (which == 0)
            value.presented(One, 20, false);
        if (which == 1)
            value.presented({99, 99}, 20, true);
        if (which == 2)
            assert(!value.commit(One, 1, 0));
        if (which == 3)
            assert(!value.configure(One, 1));
        assert(value.phase() == ProtectedInteraction::Phase::Cancelled);
    }
}
} // namespace
int main()
{
    auto original = conversation();
    ready(original);
    const auto epoch = original.epoch();
    auto moved = std::move(original);
    assert(original.phase() == ProtectedInteraction::Phase::Cancelled && original.epoch() == 0);
    assert(moved.eligible(epoch, inventory(), {10'000, 1000}));
    everyOutputNeedsCorrelatedPresentation();
    backendCommitIdsCannotBeReused();
    continuationPurposesCanEnterTheReplayLedgerExactlyOnce();
    refreshReportsTheFirstRejectedInvariant();
    opaqueSafetyCannotPreserveOrRearmInteractionProof();
    originalBootBoundCannotBeRenewedFromWallTime();
    purposeAndProofCannotBeSubstitutedOrReused();
    consumedPresentationCanRepaintWithoutRearmingProof();
    focusInputAndNativeLifetimeDriftInvalidateTheProof();
    onlyAdmittedKeyboardFocusAdvancesTheProof();
    malformedOrUnqualifiedStateIsNeverReady();
}
