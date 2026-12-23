#include "display_transaction.h"
#include "native_write_fault.h"
#include "mutation_fixture.h"
#include "rule_overlay.h"
#include "native_scale.h"

#include <cassert>
#include <functional>
#include <limits>
#include <stdexcept>

using namespace Linura::HyprlandDisplay;

namespace {
const Mode Full{1920, 1080, 60'000}, Small{1280, 720, 60'000};
const ClockSample Start{100'000, 50'000};
const Correlation Bound{"transaction:display-fixture", std::string(64, 'a'), std::string(64, 'b'),
                        115'000};

class Fixture final : public Backend
{
  public:
    Snapshot facts{3,
                   1,
                   {{OutputKey{0, 1},
                     {Full, Small},
                     Target{OutputKey{0, 1}, true, Full, 1000, 0, 0, 0, {}},
                     true,
                     false},
                    {OutputKey{7, 2},
                     {Full, Small},
                     Target{OutputKey{7, 2}, true, Full, 1000, 0, 1920, 0, {}},
                     true,
                     false}},
                   Coverage::Unlocked};
    unsigned writes = 0;
    bool available = true, acknowledge = true, throwWrite = false, performWrite = true;
    ClockSample now = Start;
    bool expireAfterWrite = false;
    bool permitInhibitor = true, inhibited = false, changeDuringInhibition = false;
    unsigned inhibitorReleases = 0;
    unsigned restores = 0;
    std::function<void(unsigned, std::size_t)> afterHeadWrite;
    bool ownedStateRestored = true;
    [[nodiscard]] bool restoredOwnedState() override
    {
        return ownedStateRestored;
    }
    [[nodiscard]] bool restoreOwnedLayout(const Layout &layout, const Snapshot &expected) override
    {
        ++restores;
        return applyOwnedLayout(layout, expected);
    }
    [[nodiscard]] bool inhibitPowerTransitions() override
    {
        if (!permitInhibitor || inhibited)
            return false;
        inhibited = true;
        if (changeDuringInhibition)
            ++facts.generation;
        return true;
    }
    void releasePowerInhibitor() noexcept override
    {
        assert(inhibited);
        inhibited = false;
        ++inhibitorReleases;
    }
    [[nodiscard]] std::optional<ClockSample> clock() override
    {
        return now;
    }
    [[nodiscard]] std::optional<Snapshot> snapshot() override
    {
        return available ? std::optional(facts) : std::nullopt;
    }
    [[nodiscard]] bool applyOwnedLayout(const Layout &layout, const Snapshot &expected) override
    {
        assert(expected.generation == facts.generation);
        assert(inhibited); // Includes compensation, never just the initial apply.
        ++writes;
        if (expireAfterWrite)
            now.bootMs = 65'000;
        if (performWrite) {
            for (std::size_t i = 0; i < layout.size(); ++i) {
                facts.heads[i].current = layout[i];
                if (afterHeadWrite)
                    afterHeadWrite(writes, i);
            }
        }
        if (throwWrite)
            throw std::runtime_error("injected native reply loss");
        return acknowledge;
    }
    Layout baseline() const
    {
        return {facts.heads[0].current, facts.heads[1].current};
    }
    Layout desired() const
    {
        auto result = baseline();
        result[0].mode = Small;
        result[1].x = 1280;
        return result;
    }
};

void desiredVerificationAndCorrelation()
{
    Fixture native;
    auto attempt =
        DisplayTransaction::start(native, Bound, native.baseline(), native.desired(), native.facts,
                                  Start, std::make_shared<Test::MutationFixture>());
    assert(attempt && native.writes == 1 && attempt->fenced());
    for (int field = 0; field != 4; ++field) {
        auto substitute = Bound;
        if (field == 0)
            substitute.transaction += "-other";
        if (field == 1)
            substitute.effectDigest[0] = 'c';
        if (field == 2)
            substitute.dispatchDigest[0] = 'c';
        if (field == 3)
            ++substitute.deadlineUnixMs;
        assert(!attempt->confirm(substitute, {100'100, 50'100}));
    }
    native.facts.heads[0].current.scaleMilli = 1125;
    assert(!attempt->confirm(Bound, {100'100, 50'100}));
    native.facts.heads[0].current.scaleMilli = 1000;
    native.facts.heads[0].powered = false;
    native.facts.heads[1].powered = false;
    assert(!attempt->confirm(Bound, {100'100, 50'100}));
    native.facts.heads[1].powered = true;
    assert(attempt->confirm(Bound, {100'100, 50'100}));
    assert(attempt->fenced() && attempt->phase() == DisplayTransaction::Phase::Confirmed);
    attempt->restore();
    attempt->tick(std::nullopt);
    assert(!attempt->confirm(Bound, {100'100, 50'100}) && native.writes == 1);
}

void deadlinesAndOneCompensation()
{
    for (const auto clock :
         {std::optional<ClockSample>({115'000, 50'100}),
          std::optional<ClockSample>({100'100, 65'000}),
          std::optional<ClockSample>({99'999, 50'100}),
          std::optional<ClockSample>({100'100, 49'999}),
          std::optional<ClockSample>({115'000, 49'999}),
          std::optional<ClockSample>({99'999, 65'000}), std::optional<ClockSample>{}}) {
        Fixture native;
        const auto baseline = native.baseline();
        auto attempt =
            DisplayTransaction::start(native, Bound, baseline, native.desired(), native.facts,
                                      Start, std::make_shared<Test::MutationFixture>());
        assert(attempt && native.writes == 1);
        attempt->tick(clock);
        assert(native.writes == 2 && attempt->fenced());
        assert(attempt->phase() == DisplayTransaction::Phase::Restoring);
        using Cause = DisplayTransaction::RestorationCause;
        assert(!attempt->restoredBy(Cause::ConfirmationExpired));
        assert(native.baseline() == baseline);
        assert(!attempt->confirm(Bound, {100'100, 50'100}));
        attempt->tick(std::nullopt);
        assert(attempt->phase() == DisplayTransaction::Phase::Restored && attempt->fenced());
        const bool expiredNormally =
            clock && clock->unixMs >= Start.unixMs && clock->bootMs >= Start.bootMs;
        assert(attempt->restoredBy(expiredNormally ? Cause::ConfirmationExpired
                                                   : Cause::SafetyCompensation));
        assert(!attempt->restoredBy(expiredNormally ? Cause::SafetyCompensation
                                                    : Cause::ConfirmationExpired));
        assert(!attempt->restoredBy(Cause::ExplicitRevert));
        attempt->restore();
        attempt->tick(std::nullopt);
        assert(native.writes == 2);
        assert(attempt->restoredBy(expiredNormally ? Cause::ConfirmationExpired
                                                   : Cause::SafetyCompensation));
    }
}

void replyLossAndIndependentRestoration()
{
    for (bool exception : {false, true}) {
        Fixture native;
        const auto baseline = native.baseline();
        native.acknowledge = false;
        native.throwWrite = exception;
        auto attempt =
            DisplayTransaction::start(native, Bound, baseline, native.desired(), native.facts,
                                      Start, std::make_shared<Test::MutationFixture>());
        assert(attempt && native.writes == 2 && attempt->fenced());
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed);
        native.available = false;
        attempt->tick(Start);
        assert(attempt->fenced() && native.writes == 2);
        native.available = true;
        native.facts.heads[0].current.transform = 1;
        attempt->tick(Start);
        assert(attempt->fenced() && native.writes == 2);
        native.facts.heads[0].current = baseline[0];
        attempt->tick(Start);
        assert(attempt->fenced() && native.writes == 2);
    }
    Fixture native;
    native.performWrite = false;
    auto attempt =
        DisplayTransaction::start(native, Bound, native.baseline(), native.desired(), native.facts,
                                  Start, std::make_shared<Test::MutationFixture>());
    assert(attempt && !attempt->confirm(Bound, {100'100, 50'100}));
    attempt->restore();
    assert(attempt->fenced()); // ACK, including a no-op ACK, is never verification.
    attempt->tick(Start);
    assert(attempt->fenced());
    Fixture delayed;
    delayed.expireAfterWrite = true;
    auto expired =
        DisplayTransaction::start(delayed, Bound, delayed.baseline(), delayed.desired(),
                                  delayed.facts, Start, std::make_shared<Test::MutationFixture>());
    assert(expired && delayed.writes == 2 &&
           expired->phase() == DisplayTransaction::Phase::Restoring);
}

void identityAndCoverageFences()
{
    for (int fault = 0; fault != 10; ++fault) {
        Fixture native;
        native.facts.coverage = Coverage::Secure;
        for (auto &head : native.facts.heads)
            head.covered = true;
        auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                                 native.facts, Start,
                                                 std::make_shared<Test::MutationFixture>());
        assert(attempt && native.writes == 1);
        if (fault == 0)
            ++native.facts.generation;
        if (fault == 1)
            ++native.facts.heads[1].key.generation;
        if (fault == 2)
            native.facts.heads[1].modes.pop_back();
        if (fault == 3)
            native.facts.coverage = Coverage::Unlocked;
        if (fault == 4)
            native.facts.coverage = Coverage::Transitioning;
        if (fault == 5)
            native.facts.heads[1].covered = false;
        if (fault == 6)
            native.available = false;
        if (fault == 7)
            ++native.facts.securityEpoch;
        if (fault == 8)
            native.facts.heads[1].baseRuleWitness = "LNDR:1;1;";
        if (fault == 9)
            native.facts.heads[1].outputIdentityWitness = "LNDF:1;1;";
        assert(!attempt->confirm(Bound, {100'100, 50'100}));
        attempt->restore();
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed && native.writes == 1);
        attempt->tick(std::nullopt);
        assert(attempt->fenced() && native.writes == 1);
    }
    Fixture native;
    auto attempt =
        DisplayTransaction::start(native, Bound, native.baseline(), native.desired(), native.facts,
                                  Start, std::make_shared<Test::MutationFixture>());
    native.facts.coverage = Coverage::Secure;
    for (auto &head : native.facts.heads)
        head.covered = true;
    // A fresh protected topology with the wrong geometry records acquisition
    // of protection even though it cannot confirm the layout.
    native.facts.heads[0].current.mode = Full;
    assert(!attempt->confirm(Bound, {100'100, 50'100}));
    native.facts.heads[0].current.mode = Small;
    native.facts.coverage = Coverage::Unlocked;
    assert(!attempt->confirm(Bound, {100'100, 50'100}));
}

void rejectBeforeWrite()
{
    for (int fault = 0; fault != 16; ++fault) {
        Fixture native;
        auto baseline = native.baseline(), desired = native.desired();
        auto correlation = Bound;
        auto clock = Start;
        if (fault == 0)
            correlation.effectDigest = std::string(64, '0');
        if (fault == 1)
            correlation.dispatchDigest[0] = 'F';
        if (fault == 2)
            correlation.transaction = "transaction:../other";
        if (fault == 3)
            correlation.deadlineUnixMs++;
        if (fault == 4)
            clock.bootMs = std::numeric_limits<std::uint64_t>::max();
        if (fault == 5)
            baseline[0].mode = Small;
        if (fault == 6)
            desired.pop_back();
        if (fault == 7)
            desired[0].mode.refreshMilliHz = 59'999;
        if (fault == 8)
            desired[1].output = desired[0].output;
        if (fault == 9)
            desired[0].scaleMilli = 499;
        if (fault == 10)
            desired[0].transform = 8;
        if (fault == 11)
            desired[0].x = std::numeric_limits<std::int32_t>::min();
        if (fault == 12)
            desired[0].mirror = desired[0].output;
        if (fault == 13) {
            const auto one = desired[0].output, two = desired[1].output;
            desired[0] = Target{};
            desired[1] = Target{};
            desired[0].output = one;
            desired[1].output = two;
        }
        if (fault == 14)
            native.facts.heads[1].modes.push_back(Full);
        if (fault == 15)
            native.facts.securityEpoch = 0;
        assert(!DisplayTransaction::start(native, correlation, baseline, desired, native.facts,
                                          clock, std::make_shared<Test::MutationFixture>()));
        assert(native.writes == 0);
    }
    Fixture native;
    {
        auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                                 native.facts, Start,
                                                 std::make_shared<Test::MutationFixture>());
        assert(attempt && native.writes == 1);
    }
    assert(native.writes == 2); // Ordinary destruction cannot silently disarm.
}

// A deliberately non-native fixture with conspicuous unmanaged fields. Actual
// integration qualification must instantiate the template against the exact
// pinned upstream CMonitorRule and inspect native color/VRR/ICC/reservations.
struct FixtureRule final
{
    struct Point
    {
        int x = 0, y = 0;
        bool operator==(const Point &) const = default;
    };
    bool m_disabled = false;
    Point m_resolution, m_offset;
    float m_refreshRate = 75, m_scale = 2;
    int m_autoDir = 6, m_transform = 7;
    std::string m_mirrorOf = "other";
    int m_drmMode = 123;
    std::string m_name = "desc:original selector", m_iccFile = "/unmanaged/profile.icc";
    int m_vrr = 2, m_reservedArea = 73, futureUpstreamProperty = 12345;
};
void staleCapturedInventoryNeverDispatches()
{
    for (int changed = 0; changed != 7; ++changed) {
        Fixture native;
        const auto captured = native.facts;
        const auto baseline = native.baseline(), desired = native.desired();
        if (changed == 0)
            ++native.facts.generation;
        if (changed == 1)
            ++native.facts.securityEpoch;
        if (changed == 2)
            native.facts.coverage = Coverage::Secure;
        if (changed == 3)
            native.facts.heads[0].powered = false;
        if (changed == 4)
            native.facts.heads[0].modes.pop_back();
        if (changed == 5)
            native.facts.heads[0].baseRuleWitness = "LNDR:1;1;";
        if (changed == 6)
            native.facts.heads[0].outputIdentityWitness = "LNDF:1;1;";
        assert(!DisplayTransaction::start(native, Bound, baseline, desired, captured, Start,
                                          std::make_shared<Test::MutationFixture>()));
        assert(native.writes == 0);
    }
}

void exactNativeScaleRoundTrip()
{
    for (std::uint32_t milli = 500; milli <= 4000; ++milli) {
        const auto value = static_cast<float>(milli) / 1000.F;
        assert(nativeScaleMilli(value) == milli);
        assert(std::bit_cast<float>(nativeScaleBits(milli)) == value);
    }
    assert(!nativeScaleMilli(0.499F));
    assert(!nativeScaleMilli(4.001F));
    assert(!nativeScaleMilli(1.234567F));
    assert(!nativeScaleMilli(std::numeric_limits<float>::infinity()));
    assert(!nativeScaleMilli(std::numeric_limits<float>::quiet_NaN()));
    Fixture native;
    auto desired = native.desired();
    desired[0].scaleMilli = 1200;
    assert(DisplayTransaction::validLayout(desired, native.facts));
}

void preserveUnmanagedRuleFields()
{
    Fixture native;
    const FixtureRule original;
    auto target = native.desired()[0];
    target.transform = 1;
    target.scaleMilli = 1250;
    const auto patched = overlayDisplayFields(original, target, "");
    assert(patched.m_name == original.m_name && patched.m_iccFile == original.m_iccFile &&
           patched.m_vrr == original.m_vrr && patched.m_reservedArea == original.m_reservedArea &&
           patched.futureUpstreamProperty == original.futureUpstreamProperty);
    assert((patched.m_resolution == FixtureRule::Point{1280, 720}) && patched.m_transform == 1 &&
           patched.m_scale == 1.25F && patched.m_refreshRate == 60.F &&
           patched.m_mirrorOf.empty() && patched.m_drmMode == 0);
    target.enabled = false;
    const auto disabled = overlayDisplayFields(original, target, "");
    assert(disabled.m_disabled && disabled.m_resolution == original.m_resolution &&
           disabled.m_scale == original.m_scale && disabled.m_iccFile == original.m_iccFile);
}
void powerCoordinationBeforeWriteAndThroughRecovery()
{
    {
        Fixture native;
        native.permitInhibitor = false;
        assert(!DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                          native.facts, Start,
                                          std::make_shared<Test::MutationFixture>()));
        assert(native.writes == 0 && !native.inhibited && native.inhibitorReleases == 0);
    }
    {
        Fixture native;
        native.changeDuringInhibition = true;
        const auto captured = native.facts;
        assert(!DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                          captured, Start,
                                          std::make_shared<Test::MutationFixture>()));
        assert(native.writes == 0 && !native.inhibited && native.inhibitorReleases == 1);
    }
    {
        Fixture native;
        const auto baseline = native.baseline(), desired = native.desired();
        auto attempt = DisplayTransaction::start(native, Bound, baseline, desired, native.facts,
                                                 Start, std::make_shared<Test::MutationFixture>());
        assert(attempt && native.inhibited && native.inhibitorReleases == 0);
        attempt->restore();
        assert(native.writes == 2 && native.inhibited && attempt->fenced());
        // A transport acknowledgement does not retire the native inhibitor.
        native.available = false;
        attempt->tick(Start);
        assert(native.inhibited && attempt->fenced());
        native.available = true;
        attempt->tick(Start);
        assert(native.inhibited && native.inhibitorReleases == 0 && attempt->fenced());
        attempt->tick(Start);
        assert(native.inhibitorReleases == 0);
    }
    {
        Fixture native;
        auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                                 native.facts, Start,
                                                 std::make_shared<Test::MutationFixture>());
        assert(attempt && native.inhibited);
        native.available = false;
        attempt->restore();
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed && native.inhibited);
        attempt.reset();
        assert(native.inhibited && native.inhibitorReleases == 0 && native.writes == 1);
    }
}
void numericBaselineCannotSubstituteForRestoredOwnership()
{
    Fixture native;
    const auto baseline = native.baseline();
    auto attempt =
        DisplayTransaction::start(native, Bound, baseline, native.desired(), native.facts, Start,
                                  std::make_shared<Test::MutationFixture>());
    assert(attempt);
    native.ownedStateRestored = false;
    attempt->restore();
    assert(native.baseline() == baseline && native.restores == 1);
    attempt->tick(Start);
    assert(attempt->phase() == DisplayTransaction::Phase::Restoring && native.inhibited);
    attempt->restore();
    assert(native.restores == 1 && native.writes == 2);
    native.ownedStateRestored = true;
    attempt->tick(Start);
    assert(attempt->phase() == DisplayTransaction::Phase::Restored && native.inhibited);
    attempt->tick(ClockSample{115'000, 65'000});
    assert(attempt->restoredBy(DisplayTransaction::RestorationCause::SafetyCompensation));
    assert(!attempt->restoredBy(DisplayTransaction::RestorationCause::ConfirmationExpired));
    assert(native.restores == 1 && native.writes == 2);
}
void overlayCheckpointCannotBeReplacedOrRetargeted()
{
    Fixture native;
    using Checkpoint = RuleOverlayCheckpoint<int, int>;
    Checkpoint checkpoint;
    Checkpoint::Overlay previous{{10, native.baseline()[0]}};
    const Checkpoint::Rules rules{{10, 100}, {20, 200}};
    const Checkpoint::Identities identities{{10, native.baseline()[0].output},
                                            {20, native.baseline()[1].output}};
    const auto same = [](int a, int b) { return a == b; };
    auto swapped = identities;
    std::swap(swapped[10], swapped[20]);
    assert(!checkpoint.capture(previous, rules, native.baseline(), swapped));
    auto duplicate = identities;
    duplicate[20] = duplicate[10];
    assert(!checkpoint.capture(previous, rules, native.baseline(), duplicate));
    auto missing = identities;
    missing.erase(20);
    assert(!checkpoint.capture(previous, rules, native.baseline(), missing));
    auto foreign = identities;
    foreign.erase(20);
    foreign.emplace(30, native.baseline()[1].output);
    assert(!checkpoint.capture(previous, rules, native.baseline(), foreign));
    assert(checkpoint.capture(previous, rules, native.baseline(), identities));
    assert(!checkpoint.capture({}, rules, native.desired(), identities));
    assert(!checkpoint.owns(10, native.baseline()[1].output));
    assert(!checkpoint.owns(20, native.baseline()[0].output));
    assert(!checkpoint.restoration(native.desired(), rules, identities, same));
    assert(!checkpoint.restoration(native.baseline(), rules, swapped, same));
    assert(!checkpoint.restored(previous, rules, swapped, same));
    auto changed = rules;
    changed[10] = 101;
    assert(!checkpoint.restoration(native.baseline(), changed, identities, same));
    changed = rules;
    changed.erase(10);
    changed.emplace(30, 100);
    assert(!checkpoint.restoration(native.baseline(), changed, identities, same));
    assert(!checkpoint.restored({}, rules, identities, same));
    const auto restored = checkpoint.restoration(native.baseline(), rules, identities, same);
    assert(restored && *restored == previous &&
           checkpoint.restored(*restored, rules, identities, same));
    assert(checkpoint.retained() && checkpoint.owns(10, native.baseline()[0].output));
    assert(!checkpoint.owns(30, native.baseline()[0].output));
    auto replaced = native.baseline()[0].output;
    ++replaced.generation;
    assert(!checkpoint.owns(10, replaced));
    checkpoint.retire();
    assert(!checkpoint.retained() &&
           !checkpoint.restoration(native.baseline(), rules, identities, same));

    assert(checkpoint.capture(previous, rules, native.baseline(), identities));
    // Same-compositor Keep adoption needs its own rollback to the kept
    // geometry without evicting or overwriting the original checkpoint.
    Checkpoint predecessor;
    assert(!checkpoint.retainPredecessor(predecessor, native.desired(), rules, identities, same));
    assert(
        !checkpoint.retainPredecessor(predecessor, native.baseline(), changed, identities, same));
    assert(!checkpoint.retainPredecessor(predecessor, native.baseline(), rules, swapped, same));
    assert(!checkpoint.retainPredecessor(checkpoint, native.baseline(), rules, identities, same));
    assert(checkpoint.retained() && !predecessor.retained());
    assert(checkpoint.retainPredecessor(predecessor, native.baseline(), rules, identities, same));
    assert(!checkpoint.retained() && predecessor.owns(10, native.baseline()[0].output));
    const Checkpoint::Overlay kept{{10, native.desired()[0]}, {20, native.desired()[1]}};
    assert(checkpoint.capture(kept, rules, native.desired(), identities));
    assert(!checkpoint.retainPredecessor(predecessor, native.desired(), rules, identities, same));
    assert(checkpoint.restoration(native.desired(), rules, identities, same) == kept);
    assert(!checkpoint.restoration(native.baseline(), rules, identities, same));
    assert(predecessor.restoration(native.baseline(), rules, identities, same) == previous);
    assert(!predecessor.restoration(native.desired(), rules, identities, same));
    predecessor.retire();
    assert(!predecessor.retained() && checkpoint.restored(kept, rules, identities, same));
}
void nativeProtectionIsRequiredAndRetainedThroughRecovery()
{
    Fixture native;
    assert(!DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                      native.facts, Start, {}));
    assert(native.writes == 0 && !native.inhibited);
    auto protection = std::make_shared<Test::MutationFixture>();
    protection->allowApply = false;
    assert(!DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                      native.facts, Start, protection));
    assert(native.writes == 0 && !native.inhibited && protection->releases == 1);

    protection = std::make_shared<Test::MutationFixture>();
    protection->applyPresented = protection->restorePresented = false;
    protection->keepDecision = false;
    auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                             native.facts, Start, protection);
    assert(attempt && native.writes == 1 && protection->ends == 1);
    assert(!attempt->confirm(Bound, Start)); // Backend ACK is not presentation.
    protection->applyPresented = true;
    assert(!attempt->confirm(Bound, Start)); // Apply proof is not a Keep choice.
    protection->live = false;                // Owner/resources disappear before the deadline.
    attempt->tick(Start);
    assert(native.restores == 1 && protection->restores == 1 && protection->ends == 2);
    attempt->tick(Start);
    assert(attempt->phase() == DisplayTransaction::Phase::Restoring && native.inhibited);
    assert(protection->releases == 0); // Numeric baseline is insufficient.
    protection->restorePresented = true;
    attempt->tick(Start);
    assert(attempt->phase() == DisplayTransaction::Phase::Restored && native.inhibited);
    assert(protection->releases == 0 && native.restores == 1);
}
void ambiguousWriteAlwaysCompletesItsProtectionStack()
{
    Fixture native;
    native.throwWrite = true;
    auto protection = std::make_shared<Test::MutationFixture>();
    auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                             native.facts, Start, protection);
    assert(attempt && native.writes == 2 && protection->applies == 1 && protection->restores == 1);
    assert(protection->ends == 2 && protection->releases == 0 && native.inhibited);
    protection->restorePresented = false;
    attempt->tick(Start);
    assert(attempt->fenced() && protection->releases == 0);
    protection->restorePresented = true;
    attempt->tick(Start);
    assert(attempt->fenced() && protection->releases == 0 && native.inhibited);
}

void protectedMultiOutputChangesRequireIndependentRetirement()
{
    for (const bool keep : {false, true}) {
        Fixture native;
        // The compositor maintains its own opaque safety coverage for every
        // head while locked; owner/Control lock-surface evidence is separate.
        native.facts.coverage = Coverage::Secure;
        for (auto &head : native.facts.heads)
            head.covered = true;
        const auto baseline = native.baseline();
        auto desired = native.desired();
        desired[1] = Target{baseline[1].output, false, {}, 0, 0, 0, 0, {}};
        assert(DisplayTransaction::validLayout(desired, native.facts));

        auto protection = std::make_shared<Test::MutationFixture>();
        protection->applyPresented = false;
        auto attempt = DisplayTransaction::start(native, Bound, baseline, desired, native.facts,
                                                 Start, protection);
        assert(attempt && attempt->fenced() && native.writes == 1 && native.inhibited);
        assert(native.facts.heads[1].current == desired[1]);
        // Neither a successful modeset nor one covered remaining output is
        // permission to Keep: all enabled-head presentation belongs to the
        // independently consumed native protection.
        assert(!attempt->confirm(Bound, {100'100, 50'100}));
        protection->applyPresented = true;
        if (keep) {
            protection->keepDecision = false;
            assert(!attempt->confirm(Bound, {100'100, 50'100}));
            protection->keepDecision = true;
            assert(attempt->confirm(Bound, {100'100, 50'100}));
            assert(attempt->phase() == DisplayTransaction::Phase::Confirmed);
            assert(attempt->fenced() && native.writes == 1 && native.inhibited);
            assert(!attempt->requestRestore(Bound, {100'100, 50'100}));
        } else {
            protection->revertDecision = false;
            assert(!attempt->requestRestore(Bound, {100'100, 50'100}));
            assert(native.writes == 1 && native.inhibited);
            protection->revertDecision = true;
            protection->restorePresented = false;
            native.ownedStateRestored = false;
            assert(attempt->requestRestore(Bound, {100'100, 50'100}));
            assert(attempt->phase() == DisplayTransaction::Phase::Restoring);
            assert(native.baseline() == baseline && native.restores == 1);
            attempt->tick(ClockSample{100'200, 50'200});
            assert(attempt->fenced() && native.inhibited && protection->releases == 0);
            native.ownedStateRestored = true;
            attempt->tick(ClockSample{100'200, 50'200});
            assert(attempt->fenced() && native.inhibited); // No completed restore frame.
            protection->restorePresented = true;
            attempt->tick(ClockSample{100'200, 50'200});
            assert(attempt->phase() == DisplayTransaction::Phase::Restored);
            assert(attempt->restoredBy(DisplayTransaction::RestorationCause::ExplicitRevert));
            assert(!attempt->restoredBy(DisplayTransaction::RestorationCause::ConfirmationExpired));
            assert(attempt->fenced() && native.inhibited && protection->releases == 0);
            assert(native.writes == 2 && native.restores == 1);
            assert(!attempt->confirm(Bound, {100'200, 50'200}));
            assert(!attempt->requestRestore(Bound, {100'200, 50'200}));
        }
    }
}

void lockedRestoreWaitsForTheOutstandingFlipOnlyBeforeDispatch()
{
    using Cause = DisplayTransaction::RestorationCause;
    using Phase = DisplayTransaction::Phase;
    using Ready = MutationProtection::RestoreReadiness;
    for (const auto cause :
         {Cause::ConfirmationExpired, Cause::ExplicitRevert, Cause::SafetyCompensation}) {
        Fixture native;
        native.facts.coverage = Coverage::Secure;
        for (auto &head : native.facts.heads)
            head.covered = true;
        const auto baseline = native.baseline();
        const auto protection = std::make_shared<Test::MutationFixture>();
        auto attempt = DisplayTransaction::start(native, Bound, baseline, native.desired(),
                                                 native.facts, Start, protection);
        assert(attempt && native.writes == 1);
        protection->readiness = Ready::FlipPending;
        protection->restorePresented = false;
        if (cause == Cause::ConfirmationExpired)
            native.now = ClockSample{115'000, 65'000};
        if (cause == Cause::ExplicitRevert)
            assert(attempt->requestRestore(Bound, Start));
        else if (cause == Cause::SafetyCompensation) {
            protection->live = false;
            attempt->tick(Start);
        } else
            attempt->tick(ClockSample{115'000, 65'000});
        assert(attempt->phase() == Phase::Restoring && attempt->fenced() && native.inhibited);
        assert(native.writes == 1 && protection->restores == 0 && protection->restoreProbes == 1);
        assert(!attempt->confirm(Bound, Start) && !attempt->requestRestore(Bound, Start));
        attempt->restore();
        // The periodic watchdog can fire before either connector completes.
        ++native.now.unixMs;
        ++native.now.bootMs;
        attempt->tick(native.now);
        assert(protection->restoreProbes == 1);
        // The first connector completed while the second one was still busy.
        attempt->presentationChanged();
        assert(attempt->phase() == Phase::Restoring && native.writes == 1);
        assert(protection->restoreProbes == 2);
        protection->readiness = Ready::Ready;
        attempt->presentationChanged();
        assert(native.baseline() == baseline && native.restores == 1 && protection->restores == 1);
        assert(protection->ends == 2 && protection->restoreProbes == 3);
        attempt->presentationChanged();
        assert(attempt->phase() == Phase::Restoring && !attempt->restoredBy(cause));
        protection->restorePresented = true;
        attempt->presentationChanged();
        assert(attempt->restoredBy(cause) && native.inhibited && attempt->fenced());
        assert(native.restores == 1 && protection->abandoned == 0 && protection->releases == 0);
    }
}

void stalledFlipOrChangedInventoryCannotWriteOrClaimRestoration()
{
    using Ready = MutationProtection::RestoreReadiness;
    for (int fault = 0; fault != 11; ++fault) {
        Fixture native;
        const auto before = native.facts;
        const auto protection = std::make_shared<Test::MutationFixture>();
        auto attempt = DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                                 before, Start, protection);
        assert(attempt);
        protection->readiness = Ready::FlipPending;
        native.now = ClockSample{115'000, 65'000};
        attempt->tick(native.now);
        assert(attempt->phase() == DisplayTransaction::Phase::Restoring && !native.restores);
        if (fault == 1)
            protection->readiness = Ready::Unavailable;
        if (fault >= 2 && fault != 7)
            protection->readiness = Ready::Ready;
        if (fault == 2)
            ++native.facts.securityEpoch;
        if (fault == 3)
            ++native.facts.heads.back().current.x;
        if (fault == 4)
            native.facts.heads.front().outputIdentityWitness = "replacement";
        if (fault == 5)
            native.available = false;
        if (fault == 6)
            ++native.facts.generation;
        if (fault == 7) {
            attempt->timerStopped();
            assert(protection->abandoned == 1);
            protection->readiness = Ready::Ready;
        }
        if (fault == 0)
            attempt->tick(ClockSample{115'050, 65'050});
        else {
            if (fault == 8)
                native.now.unixMs += DisplayTransaction::PresentationDrainMs;
            if (fault == 9)
                native.now.bootMs += DisplayTransaction::PresentationDrainMs;
            if (fault == 10)
                --native.now.bootMs;
            attempt->presentationChanged();
        }
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed);
        assert(protection->abandoned == 1 && !protection->restores);
        native.available = true;
        native.facts = before; // A later matching observation cannot replace the skipped write.
        protection->readiness = Ready::Ready;
        attempt->restore();
        attempt->presentationChanged();
        attempt->tick(Start);
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed && attempt->fenced());
        attempt.reset();
        assert(!native.restores && native.inhibited && !protection->releases);
    }
}

void failedProtectedRestorationNeverReplaysOrReleasesItsFence()
{
    Fixture native;
    const auto baseline = native.baseline();
    auto protection = std::make_shared<Test::MutationFixture>();
    protection->allowRestore = false;
    auto attempt = DisplayTransaction::start(native, Bound, baseline, native.desired(),
                                             native.facts, Start, protection);
    assert(attempt && native.inhibited && native.writes == 1);
    attempt->restore();
    assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed);
    assert(attempt->fenced() && native.inhibited && native.restores == 0);
    assert(protection->restores == 1 && protection->releases == 0);
    for (int i = 0; i < 3; ++i) {
        attempt->restore();
        attempt->tick(ClockSample{100'500, 50'500});
        assert(attempt->phase() == DisplayTransaction::Phase::RecoveryFailed);
        assert(native.writes == 1 && native.inhibited && protection->restores == 1);
    }
    attempt.reset();
    // Compositor-local loss is not a verified recovery or permission to start
    // a new transaction. A replacement requires independent durable recovery.
    assert(native.inhibited && native.inhibitorReleases == 0 && protection->releases == 0);
}

void partialApplyAndCompensationKeepTheirOriginalProtection()
{
    using Phase = DisplayTransaction::Phase;
    for (const unsigned interruptedWrite : {1U, 2U}) {
        Fixture native;
        const auto baseline = native.baseline();
        const auto desired = native.desired();
        auto protection = std::make_shared<Test::MutationFixture>();
        protection->restorePresented = false;
        native.afterHeadWrite = [&](unsigned write, std::size_t index) {
            if (write != interruptedWrite || index != 0)
                return;
            assert(native.inhibited && protection->releases == 0);
            assert(protection->ends == write - 1);
            const Layout partial =
                write == 1 ? Layout{desired[0], baseline[1]} : Layout{baseline[0], desired[1]};
            assert(native.baseline() == partial);
            throw std::runtime_error("injected inter-output reply loss");
        };
        auto attempt = DisplayTransaction::start(native, Bound, baseline, desired, native.facts,
                                                 Start, protection);
        assert(attempt && native.inhibited);
        if (interruptedWrite == 2) {
            assert(attempt->phase() == Phase::Pending);
            attempt->restore();
            assert(attempt->phase() == Phase::RecoveryFailed);
        } else {
            assert(attempt->phase() == Phase::Restoring);
            assert(native.baseline() == baseline);
        }
        assert(!attempt->confirm(Bound, Start));
        attempt->restore();
        attempt->tick(Start);
        assert(attempt->phase() != Phase::Restored && attempt->fenced());
        assert(native.writes == 2 && native.restores == 1 && protection->ends == 2);
        attempt.reset();
        assert(native.inhibited && native.inhibitorReleases == 0 && protection->releases == 0);
    }
}

void scenePreparationCannotRenewTheDispatchBudget()
{
    Fixture native;
    auto protection = std::make_shared<Test::MutationFixture>();
    protection->onApply = [&] { native.now.bootMs = 65'000; };
    assert(!DisplayTransaction::start(native, Bound, native.baseline(), native.desired(),
                                      native.facts, Start, protection));
    assert(native.writes == 0 && !native.inhibited && protection->ends == 1 &&
           protection->releases == 1);
}

void identicalGeometryRequiresFreshKeptAdoptionProtection()
{
    Fixture native;
    const auto layout = native.baseline();
    auto protection = std::make_shared<Test::MutationFixture>();
    assert(
        !DisplayTransaction::start(native, Bound, layout, layout, native.facts, Start, protection));
    assert(native.writes == 0 && protection->applies == 0);
    protection->adoptedKept = true;
    protection->onApply = [&] { protection->freshApply = false; };
    assert(
        !DisplayTransaction::start(native, Bound, layout, layout, native.facts, Start, protection));
    assert(native.writes == 0 && protection->applies == 1 && protection->ends == 1);
    protection->onApply = {};
    protection->freshApply = true;
    const auto releasesBeforeDispatch = protection->releases;
    auto attempt =
        DisplayTransaction::start(native, Bound, layout, layout, native.facts, Start, protection);
    assert(attempt && attempt->phase() == DisplayTransaction::Phase::Pending && native.writes == 1);
    const ClockSample justAfter{100'100, 50'100};
    assert(!attempt->confirm(Bound, justAfter) && protection->keepDecision);
    assert(!attempt->confirmKeptAdoption(Bound, justAfter));
    protection->completionArmed = true;
    protection->applyPresented = false;
    assert(!attempt->confirmKeptAdoption(Bound, justAfter) && protection->completionArmed);
    protection->applyPresented = true;
    auto other = Bound;
    other.dispatchDigest[0] = 'a';
    assert(!attempt->confirmKeptAdoption(other, justAfter) && protection->completionArmed);
    assert(!attempt->confirmKeptAdoption(Bound, {100'100, 65'000}) && protection->completionArmed);
    assert(attempt->confirmKeptAdoption(Bound, justAfter));
    assert(!protection->completionArmed && protection->completedAdoptions == 1);
    assert(!attempt->confirmKeptAdoption(Bound, justAfter));
    attempt->tick(std::nullopt);
    assert(attempt->phase() == DisplayTransaction::Phase::Confirmed && attempt->fenced());
    assert(native.inhibited && native.writes == 1 &&
           protection->releases == releasesBeforeDispatch);
}
void onlyTheExactOriginalScanoutCanBeStagedForADependentTarget()
{
    const OutputKey root{1, 1};
    const OutputKey secondary{2, 1};
    const Target original{secondary, true, {1024, 768, 60000}, 1000, 0, 1024, 0, {}};
    const Target mirror{secondary, true, {1280, 720, 60000}, 1000, 0, 0, 0, root};
    const Target disabled{secondary, false, {}, 0, 0, 0, 0, {}};
    assert(retainsStagedScanout(mirror, original, original));
    assert(retainsStagedScanout(disabled, original, original));
    assert(!retainsStagedScanout(mirror, original, std::nullopt));
    assert(!retainsStagedScanout(mirror, original, mirror));

    auto otherMode = original;
    otherMode.mode.width = 800;
    assert(!retainsStagedScanout(mirror, original, otherMode));
    auto otherGeneration = original;
    ++otherGeneration.output.generation;
    assert(!retainsStagedScanout(mirror, otherGeneration, otherGeneration));
    auto independent = mirror;
    independent.mirror.reset();
    assert(!retainsStagedScanout(independent, original, original));
}
void qualificationFaultRequiresTheExactBootProcessAndWritePhase()
{
    using Qualification::armedNativeWrite;
    using Qualification::NativeWritePhase;
    constexpr std::string_view boot = "12345678-9abc-4def-8123-456789abcdef";
    constexpr auto marker = "LNS21W:1\n12345678-9abc-4def-8123-456789abcdef\n42\napply\n";
    assert(armedNativeWrite(marker, boot, 42, NativeWritePhase::Apply));
    assert(!armedNativeWrite(marker, boot, 42, NativeWritePhase::Restore));
    assert(!armedNativeWrite(marker, boot, 42, NativeWritePhase::OriginalRestore));
    assert(!armedNativeWrite(marker, boot, 43, NativeWritePhase::Apply));
    assert(!armedNativeWrite(marker, "12345678-9abc-4def-8123-456789abcdee", 42,
                             NativeWritePhase::Apply));
    assert(!armedNativeWrite(std::string(marker) + "extra", boot, 42, NativeWritePhase::Apply));
}
} // namespace

int main()
{
    desiredVerificationAndCorrelation();
    deadlinesAndOneCompensation();
    replyLossAndIndependentRestoration();
    identityAndCoverageFences();
    rejectBeforeWrite();
    staleCapturedInventoryNeverDispatches();
    exactNativeScaleRoundTrip();
    preserveUnmanagedRuleFields();
    powerCoordinationBeforeWriteAndThroughRecovery();
    numericBaselineCannotSubstituteForRestoredOwnership();
    overlayCheckpointCannotBeReplacedOrRetargeted();
    nativeProtectionIsRequiredAndRetainedThroughRecovery();
    ambiguousWriteAlwaysCompletesItsProtectionStack();
    scenePreparationCannotRenewTheDispatchBudget();
    identicalGeometryRequiresFreshKeptAdoptionProtection();
    protectedMultiOutputChangesRequireIndependentRetirement();
    onlyTheExactOriginalScanoutCanBeStagedForADependentTarget();
    lockedRestoreWaitsForTheOutstandingFlipOnlyBeforeDispatch();
    stalledFlipOrChangedInventoryCannotWriteOrClaimRestoration();
    failedProtectedRestorationNeverReplaysOrReleasesItsFence();
    partialApplyAndCompensationKeepTheirOriginalProtection();
    qualificationFaultRequiresTheExactBootProcessAndWritePhase();
}
