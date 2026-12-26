#include "native_display_flow.h"
#include "native_display_restoration.h"
#include "native_display_finalization.h"
#include "native_display_ordinary_release.h"
#include "native_display_kept_adoption.h"
#include "native_wayland_lock.h"
#include "native_presentation.h"
#include "authentication_agent.h"

#include <QCryptographicHash>
#include <QThread>
#include <QtEndian>
#include <algorithm>
#include <cstdio>

namespace Linura::SecurityOwner {
namespace {
void displayStage(const char *stage)
{
    std::fprintf(stderr, "linura-s21-display: %s\n", stage);
}

QString transaction(const NativeApprovalScope &scope)
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const auto &value :
         {QStringLiteral("linura.transaction.id.v1"), scope.principal, scope.request}) {
        const auto bytes = value.toUtf8();
        const auto size = qToBigEndian(static_cast<quint64>(bytes.size()));
        hash.addData(QByteArrayView(reinterpret_cast<const char *>(&size), sizeof(size)));
        hash.addData(bytes);
    }
    return QStringLiteral("transaction:v1:") + QString::fromLatin1(hash.result().toHex());
}
} // namespace

std::unique_ptr<NativeDisplayFlow>
NativeDisplayFlow::create(NativeApprovalScope scope, NativeWaylandLock &backend,
                          NativePresentation &presentation, AuthenticationAgent &authentication,
                          NativePeerIdentity control, Revalidate revalidate)
{
    if (backend.thread() != QThread::currentThread() ||
        presentation.thread() != QThread::currentThread() ||
        authentication.thread() != QThread::currentThread() ||
        (scope.purpose != ApprovalPurpose::ApplyDisplay &&
         scope.purpose != ApprovalPurpose::SetBacklight &&
         scope.purpose != ApprovalPurpose::RestoreOriginalDisplay &&
         scope.purpose != ApprovalPurpose::AdoptKeptDisplay) ||
        !scope.valid() || !revalidate || revalidate() != NativeDisplayOrigin::Status::Current ||
        !backend.available() || !presentation.ready() || !authentication.registered())
        return {};
    const bool backlight = scope.purpose == ApprovalPurpose::SetBacklight;
    const auto review = backlight
                            ? NativeBacklightReview::parse(scope.display->material, scope.lock)
                            : std::nullopt;
    const auto intent = backlight ? std::nullopt : nativeDisplayApprovalIntent(scope);
    const auto snapshot = backend.observeDisplayTopology();
    const auto clock = NativeDisplayClock::sample();
    if ((!intent && !review) || !snapshot || !clock ||
        scope.display->deadlineUnixMs <= clock->unixMs ||
        scope.display->deadlineBootMs <= clock->bootMs ||
        scope.display->deadlineUnixMs - clock->unixMs > 60'000 ||
        scope.display->deadlineBootMs - clock->bootMs > 60'000)
        return {};
    if (scope.purpose == ApprovalPurpose::RestoreOriginalDisplay) {
        const auto recovery = NativeDisplayRestorationIntent::parse(scope.display->material);
        if (!recovery || !backend.displayRecoveryApprovalAvailable() ||
            !recovery->nativeOptions(*snapshot, intent->baseline.topology, scope.lock))
            return {};
    }
    QString keptRoot;
    if (scope.purpose == ApprovalPurpose::AdoptKeptDisplay) {
        const auto kept = NativeDisplayKeptAdoptionIntent::parse(scope.display->material);
        if (!kept || !kept->matchesCurrent(*snapshot, intent->baseline.topology, scope.lock,
                                           kept->protectionInvocation()))
            return {};
        keptRoot = kept->protectionInvocation();
    }
    const auto pages = nativeDisplayReviewPages(scope, *snapshot);
    if (!pages || pages->empty())
        return {};
    auto flow = std::unique_ptr<NativeDisplayFlow>(
        new NativeDisplayFlow(std::move(scope), intent, *snapshot, backend, presentation,
                              authentication, std::move(control), std::move(revalidate)));
    flow->last_ = *clock;
    flow->prompt_.keptRoot = std::move(keptRoot);
    if (!flow->prompt_.keptRoot.isEmpty())
        flow->prompt_.keptMaterialDigest =
            QString::fromLatin1(QCryptographicHash::hash(flow->scope_.display->material.toUtf8(),
                                                         QCryptographicHash::Sha256)
                                    .toHex());
    flow->deadlineBoot_ = flow->scope_.display->deadlineBootMs;
    flow->pageCount_ = pages->size();
    if (!flow->refreshPresentation() ||
        !(review ? backend.showProtectedBacklight(flow->prompt_, *review)
                 : backend.showProtectedDisplay(flow->prompt_, *intent))) {
        flow->cancel();
        return {};
    }
    flow->ownsPresentation_ = true;
    flow->timer_.start();
    return flow;
}

NativeDisplayFlow::NativeDisplayFlow(NativeApprovalScope scope,
                                     std::optional<NativeDisplayIntent> intent,
                                     NativeDisplaySnapshot snapshot, NativeWaylandLock &backend,
                                     NativePresentation &presentation,
                                     AuthenticationAgent &authentication,
                                     NativePeerIdentity control, Revalidate revalidate)
    : scope_(std::move(scope)), intent_(std::move(intent)), snapshot_(std::move(snapshot)),
      prompt_{scope_.protectedDisplayDigest(),
              scope_.purpose == ApprovalPurpose::SetBacklight
                  ? NativeDisplayPromptScope::Purpose::SetBacklight
              : scope_.purpose == ApprovalPurpose::RestoreOriginalDisplay
                  ? NativeDisplayPromptScope::Purpose::Recovery
              : scope_.purpose == ApprovalPurpose::AdoptKeptDisplay
                  ? NativeDisplayPromptScope::Purpose::KeptAdoption
                  : NativeDisplayPromptScope::Purpose::Apply,
              scope_.display->deadlineUnixMs, scope_.display->deadlineBootMs},
      backend_(backend), presentation_(presentation), authentication_(authentication),
      origin_(std::move(revalidate)), control_(std::move(control))
{
    timer_.setInterval(50);
    connect(&timer_, &QTimer::timeout, this, &NativeDisplayFlow::pulse);
    connect(&authentication_, &AuthenticationAgent::scopeRetired, this,
            [this](const NativeApprovalScope &retired) {
                if (matches(retired))
                    cancel();
            });
    connect(&authentication_, &AuthenticationAgent::confirmationAvailable, this, [this] {
        if (!failed_ && authenticationArmed_ && !consumed_ && !pending_)
            proofGeneration_ = backend_.protectedInteractionGeneration();
    });
}
NativeDisplayFlow::~NativeDisplayFlow()
{
    cancel();
}
bool NativeDisplayFlow::matches(const NativeApprovalScope &scope) const
{
    return scope_ == scope;
}
bool NativeDisplayFlow::fenced() const noexcept
{
    return !failed_;
}
bool NativeDisplayFlow::reviewAcceptsInput() const noexcept
{
    return reviewArmed_ && !failed_ && !consumed_ && !awaitingRevision_;
}
void NativeDisplayFlow::revalidateOrigin()
{
    if (failed_)
        return;
    // window() must first verify both clocks and the exact held phase-3
    // correlation. The independent pulse still checks consumption and epoch.
    const bool restoration = scope_.purpose == ApprovalPurpose::RestoreOriginalDisplay &&
                             ownsPresentation_ && consumed_ && spent_ && dispatched_ &&
                             !decisionMode_;
    const bool retired = origin_.retired();
    if (!window() || !origin_.maintain(restoration))
        cancel();
    else if (!retired && origin_.retired())
        displayStage("owner-original-frame-control-retired");
}
bool NativeDisplayFlow::window(NativeDisplayWait *wait)
{
    const auto now = NativeDisplayClock::sample();
    if (!failed_ && consumed_ && spent_ && dispatched_ &&
        (scope_.purpose == ApprovalPurpose::ApplyDisplay ||
         scope_.purpose == ApprovalPurpose::KeepDisplay ||
         scope_.purpose == ApprovalPurpose::RevertDisplay)) {
        const auto phase = backend_.observeDisplayAttempt(*dispatched_);
        if (phase && NativeDisplayOrdinaryReleaseIntent::retainedAttemptPhase(*phase)) {
            if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs) {
                cancel();
                return false;
            }
            last_ = *now;
            return true; // Protection/recovery continuity only, never old approval or effect time.
        }
    }
    if (!failed_ && spent_ && dispatched_ && !decisionMode_) {
        if (scope_.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay) {
            if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
                !backend_.heldOrdinaryDisplayRelease(*dispatched_, wait)) {
                cancel();
                return false;
            }
            last_ = *now;
            return true;
        }
        if (scope_.purpose == ApprovalPurpose::FinalizeOriginalDisplay) {
            if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
                !backend_.heldOriginalDisplayFinalization(*dispatched_, wait)) {
                cancel();
                return false;
            }
            last_ = *now;
            return true; // Continuity only; the terminal receipt remains spent.
        }
        if (scope_.purpose == ApprovalPurpose::RestoreOriginalDisplay) {
            // Continuity of a consumed original Recovery scene is not renewed
            // execution authority. No effect can redeem this spent receipt.
            if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
                !backend_.heldOriginalDisplayRestoration(*dispatched_)) {
                cancel(); // Observed loss/rollback cannot revive this held flow.
                return false;
            }
            last_ = *now;
            return true;
        }
        if (scope_.purpose == ApprovalPurpose::AdoptKeptDisplay) {
            if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
                !scope_.display ||
                !backend_.heldKeptDisplayAdoption(*dispatched_, scope_.display->material))
                return false;
            // The one-use approval remains spent. Keep the actual owner
            // scene alive while the independent replacement proof is read.
            last_ = *now;
            return true;
        }
        if (scope_.purpose == ApprovalPurpose::RetireKeptPredecessor && now &&
            now->unixMs >= last_.unixMs && now->bootMs >= last_.bootMs &&
            backend_.heldKeptDisplayAdoption(*dispatched_)) {
            last_ = *now;
            return true;
        }
        const auto boot = backend_.displayDecisionBootDeadline(*dispatched_);
        if (!now || !boot || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
            now->unixMs >= dispatched_->deadlineUnixMs || now->bootMs >= *boot)
            return false;
        last_ = *now;
        return true;
    }
    // Do not start a nested native query from a physical-input callback.
    // Fresh private status/consume callbacks independently recheck the original
    // Root lease in the compositor; the absolute clocks remain local here.
    if (failed_ || !now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
        now->unixMs >= scope_.display->deadlineUnixMs || now->bootMs >= deadlineBoot_)
        return false;
    last_ = *now;
    return true;
}
bool NativeDisplayFlow::refreshPresentation()
{
    return presentation_.presentDisplayReview(scope_, snapshot_, page_, authenticateSelected_);
}

void NativeDisplayFlow::pulse()
{
    if (!window()) {
        displayStage("owner-window");
        cancel();
        return;
    }
    const auto status = backend_.protectedDisplayStatus();
    if (!status) {
        displayStage("owner-wire-status");
        cancel();
        return;
    }
    if (consumed_) {
        if (status->phase != NativeDisplayPromptStatus::Phase::Consumed || status->epoch != epoch_)
            cancel();
        return;
    }
    if (status->phase != NativeDisplayPromptStatus::Phase::Ready) {
        if (firstReadyEpoch_ != 0) {
            displayStage("owner-ready-regressed");
            cancel();
        }
        return;
    }
    const bool focused = backend_.protectedInputFocused();
    if (awaitingRevision_) {
        // The compositor's frame status and the physical keyboard enter can
        // be delivered in different batches. Hold the exact first ready epoch
        // briefly while waiting for focus. No review callback is armed until
        // both are current. Losing already-established focus still cancels.
        if (firstReadyEpoch_ == 0) {
            firstReadyEpoch_ = status->epoch;
            firstReadyBootMs_ = last_.bootMs;
        }
        if (status->epoch != firstReadyEpoch_ || last_.bootMs < firstReadyBootMs_ ||
            last_.bootMs - firstReadyBootMs_ >= 250) {
            displayStage("owner-focus-epoch");
            cancel();
            return;
        }
        if (!focused)
            return;
        epoch_ = status->epoch;
        awaitingRevision_ = false;
        firstReadyEpoch_ = firstReadyBootMs_ = 0;
    } else if (epoch_ != status->epoch || !focused) {
        displayStage("owner-armed-focus");
        cancel();
        return;
    }
    if (pending_) {
        auto pending = std::move(*pending_);
        pending_.reset();
        const bool valid = origin_.current() && window();
        const auto fresh = valid ? backend_.protectedDisplayStatus() : std::nullopt;
        const bool current =
            fresh && fresh->phase == NativeDisplayPromptStatus::Phase::Ready &&
            fresh->epoch == epoch_ && backend_.protectedInputFocused() && window() &&
            presentation_.protectedEntry().preparedNativePromptMatches(pending.token);
        pending.completed(current);
        if (!current)
            cancel();
        return;
    }
    if (!authenticateSelected_ && !reviewArmed_ && !decisionReviewed_) {
        const auto page = page_;
        const auto epoch = epoch_;
        QPointer<NativeDisplayFlow> live(this);
        if (!backend_.armProtectedDisplayReview(prompt_, epoch, [live, page, epoch](bool accepted) {
                if (live)
                    live->reviewed(page, epoch, accepted);
            })) {
            displayStage("owner-review-arm");
            cancel();
        } else {
            reviewArmed_ = true;
            std::fputs("linura-s21-display: owner-review-armed\n", stderr);
            Q_EMIT reviewInputAvailabilityChanged();
        }
    } else if (authenticateSelected_ && !authenticationArmed_) {
        if (!origin_.current() || !window()) {
            displayStage("owner-auth-origin-refused");
            cancel();
            return;
        }
        const auto current = backend_.protectedDisplayStatus();
        if (!current || current->phase != NativeDisplayPromptStatus::Phase::Ready ||
            current->epoch != status->epoch || !backend_.protectedInputFocused() || !window()) {
            displayStage("owner-auth-frame-refused");
            cancel();
            return;
        }
        const auto remaining =
            std::min(scope_.display->deadlineUnixMs - last_.unixMs, deadlineBoot_ - last_.bootMs);
        if (!authentication_.armDisplay(scope_, *current, remaining, control_)) {
            displayStage("owner-authentication-arm");
            cancel();
        } else if (!failed_) {
            authenticationArmed_ = true;
            std::fputs("linura-s21-display: owner-authentication-ready\n", stderr);
        }
    }
}

void NativeDisplayFlow::reviewed(std::size_t page, quint64 epoch, bool accepted)
{
    if (failed_ || consumed_ || !reviewArmed_ || page != page_ || epoch != epoch_)
        return;
    reviewArmed_ = false;
    Q_EMIT reviewInputAvailabilityChanged();
    if (!accepted || !origin_.current() || !window()) {
        cancel();
        return;
    }
    if (decisionMode_) {
        const auto status = backend_.protectedDisplayStatus();
        if (!status || status->phase != NativeDisplayPromptStatus::Phase::Ready ||
            status->epoch != epoch || !backend_.protectedInputFocused()) {
            cancel();
            return;
        }
        decisionReviewed_ = true;
        proofGeneration_ = backend_.protectedInteractionGeneration();
        inputGeneration_ = backend_.protectedInputGeneration();
        return;
    }
    if (page_ + 1 == pageCount_) {
        authenticateSelected_ = true;
        std::fputs("linura-s21-display: owner-review-complete\n", stderr);
    } else
        ++page_;
    awaitingRevision_ = true;
    if (!refreshPresentation() || !backend_.refreshProtectedDisplay(prompt_, epoch)) {
        displayStage("owner-review-revision-refused");
        cancel();
    }
}

bool NativeDisplayFlow::readyForPolkit(const NativeApprovalScope &scope)
{
    if (!matches(scope) || !origin_.current() || !window())
        return false;
    pulse();
    return !failed_ && authenticateSelected_ && authenticationArmed_ && !consumed_;
}
void NativeDisplayFlow::presentPrompt(const NativeApprovalScope &scope, quint64 token,
                                      Presented completed)
{
    QTimer::singleShot(0, this, [this, scope, token, completed = std::move(completed)] {
        if (!completed) {
            cancel();
            return;
        }
        const auto status = backend_.protectedDisplayStatus();
        if (!matches(scope) || !authenticationArmed_ || consumed_ || pending_ || !window() ||
            !origin_.current() || !status ||
            status->phase != NativeDisplayPromptStatus::Phase::Ready ||
            !presentation_.protectedEntry().preparedNativePromptMatches(token)) {
            displayStage("owner-prompt-scope-refused");
            completed(false);
            cancel();
            return;
        }
        pending_ = Pending{token, completed};
        awaitingRevision_ = true;
        if (!refreshPresentation() || !backend_.refreshProtectedDisplay(prompt_, status->epoch)) {
            displayStage("owner-pam-revision-refused");
            cancel();
        }
    });
}
bool NativeDisplayFlow::consume(const NativeApprovalScope &scope)
{
    if (!matches(scope) || consumed_ || pending_ || proofGeneration_ == 0 || !origin_.current() ||
        !window())
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Ready ||
        status->epoch != epoch_ || proofGeneration_ != backend_.protectedInteractionGeneration() ||
        !authentication_.consume(scope_) ||
        !backend_.consumeProtectedDisplay(prompt_, status->epoch)) {
        cancel();
        return false;
    }
    consumed_ = true;
    if (scope_.purpose == ApprovalPurpose::SetBacklight) {
        // This review has no display dispatch or successor. Retire the scene
        // immediately so Control can independently reobserve the idle owner.
        cancel();
        return true;
    }
    epoch_ = status->epoch;
    inputGeneration_ = backend_.protectedInputGeneration();
    // The consumed scene can repaint, but cannot rearm proof or route input.
    // Do not leave an obsolete PAM prompt visible while Control prepares.
    presentation_.present(NativePresentation::State::PreparingDisplay);
    if (scope_.purpose == ApprovalPurpose::FinalizeOriginalDisplay ||
        scope_.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay ||
        scope_.purpose == ApprovalPurpose::RetireKeptPredecessor) {
        // Terminal consumption intentionally retires owner focus and proof.
        // Bind dispatch to that exact resulting generation, never the old PAM
        // generation or a later regenerated interaction.
        consumedTerminalGeneration_ = backend_.protectedInteractionGeneration();
        inputGeneration_ = backend_.protectedInputGeneration();
    }
    return true;
}
bool NativeDisplayFlow::redeemFinalization(const NativeDisplayFinalizationIntent &intent,
                                           const NativeDisplayCorrelation &correlation)
{
    if (scope_.purpose != ApprovalPurpose::FinalizeOriginalDisplay || !consumed_ || spent_ ||
        consumedTerminalGeneration_ == 0 || !window() || !origin_.current() ||
        !correlation.valid() || !NativeDisplayFinalizationIntent::parse(intent.encode()) ||
        intent.encode() != scope_.display->material ||
        correlation.transaction != transaction(scope_) ||
        correlation.deadlineUnixMs > scope_.display->deadlineUnixMs)
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Consumed ||
        status->epoch != epoch_ || !window() || !origin_.current() ||
        consumedTerminalGeneration_ != backend_.protectedInteractionGeneration() ||
        inputGeneration_ != backend_.protectedInputGeneration())
        return false;
    spent_ = true;
    dispatched_ = correlation;
    return true;
}
bool NativeDisplayFlow::continuesFinalization(const NativeDisplayFinalizationIntent &intent,
                                              const NativeDisplayCorrelation &bound,
                                              const NativePeerIdentity &peer,
                                              NativeDisplayWait &wait)
{
    return !failed_ && scope_.purpose == ApprovalPurpose::FinalizeOriginalDisplay && consumed_ &&
           spent_ && dispatched_ && control_ == peer && scope_.display &&
           scope_.display->material == intent.encode() && bound.continues(*dispatched_) &&
           window(&wait) && origin_.current() && wait.current();
}
bool NativeDisplayFlow::continuesOrdinaryRelease(const NativeDisplayOrdinaryReleaseIntent &intent,
                                                 const NativeDisplayCorrelation &bound,
                                                 const NativePeerIdentity &peer,
                                                 NativeDisplayWait &wait)
{
    return !failed_ && scope_.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay && consumed_ &&
           spent_ && dispatched_ && control_ == peer && scope_.display &&
           scope_.display->material == intent.encode() &&
           NativeDisplayOrdinaryReleaseIntent::parse(intent.encode()) &&
           bound.continues(*dispatched_) &&
           consumedTerminalGeneration_ == backend_.protectedInteractionGeneration() &&
           inputGeneration_ == backend_.protectedInputGeneration() && window(&wait) &&
           origin_.current() && wait.current();
}
bool NativeDisplayFlow::retireAfterCurrentHandoff(const NativeDisplayCorrelation &bound,
                                                  NativeDisplayWait &wait)
{
    if (failed_ ||
        (scope_.purpose != ApprovalPurpose::FinalizeOriginalDisplay &&
         scope_.purpose != ApprovalPurpose::ReleaseOrdinaryDisplay) ||
        !consumed_ || !spent_ || !dispatched_ || !bound.continues(*dispatched_) ||
        (scope_.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay
             ? !backend_.currentOrdinaryDisplayHandoff(bound, &wait)
             : !backend_.currentOriginalDisplayHandoff(bound, &wait)))
        return false;
    // No further receipt/continuation survives. cancel() retires authentication
    // and the UI timer but must not destroy the native endpoint now owned by
    // the live transferred Root lifetime. Owner-process loss still closes it.
    ownsPresentation_ = false;
    cancel();
    return true;
}
bool NativeDisplayFlow::redeem(const NativeDisplayIntent &intent,
                               const NativeDisplayCorrelation &correlation)
{
    return scope_.purpose == ApprovalPurpose::ApplyDisplay &&
           redeemReceipt(intent.encode(), correlation);
}
bool NativeDisplayFlow::redeemOriginal(const NativeDisplayRestorationIntent &intent,
                                       const NativeDisplayCorrelation &correlation)
{
    return scope_.purpose == ApprovalPurpose::RestoreOriginalDisplay &&
           NativeDisplayRestorationIntent::parse(intent.encode()) &&
           redeemReceipt(intent.encode(), correlation);
}
bool NativeDisplayFlow::redeemKeptAdoption(const QString &material,
                                           const NativeDisplayCorrelation &correlation)
{
    return scope_.purpose == ApprovalPurpose::AdoptKeptDisplay &&
           NativeDisplayKeptAdoptionIntent::parse(material) && redeemReceipt(material, correlation);
}
bool NativeDisplayFlow::redeemReceipt(const QString &material,
                                      const NativeDisplayCorrelation &correlation)
{
    if (!consumed_ || spent_ || !window() || !origin_.current() || !correlation.valid() ||
        material != scope_.display->material || correlation.transaction != transaction(scope_))
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Consumed || !window() ||
        status->epoch != epoch_ || inputGeneration_ != backend_.protectedInputGeneration() ||
        proofGeneration_ != backend_.protectedInteractionGeneration())
        return false;
    spent_ = true;
    dispatched_ = correlation;
    presentation_.present(NativePresentation::State::ApplyingDisplay);
    return true;
}
bool NativeDisplayFlow::beginFinalization(const NativeApprovalScope &scope,
                                          const NativePeerIdentity &control)
{
    if (scope_.purpose != ApprovalPurpose::RestoreOriginalDisplay || failed_ || decisionMode_ ||
        !consumed_ || !spent_ || !dispatched_ || control != control_ || !scope.valid() ||
        scope.purpose != ApprovalPurpose::FinalizeOriginalDisplay || scope.lock != scope_.lock ||
        scope.principal != scope_.principal || !origin_.mayFinalize() || !window())
        return false;
    const auto terminal = NativeDisplayFinalizationIntent::parse(scope.display->material);
    const auto intent = nativeDisplayApprovalIntent(scope);
    const auto sample = backend_.observeDisplayTopology();
    const auto now = NativeDisplayClock::sample();
    if (!terminal || !intent || !sample || !now ||
        terminal->restoration.encode() != scope_.display->material ||
        terminal->restorationRequest != scope_.request ||
        terminal->restorationDispatch != dispatched_->dispatchDigest ||
        scope.display->deadlineUnixMs <= now->unixMs ||
        scope.display->deadlineBootMs <= now->bootMs ||
        scope.display->deadlineUnixMs - now->unixMs > 60'000 ||
        scope.display->deadlineBootMs - now->bootMs > 60'000)
        return false;
    const auto pages = nativeDisplayReviewPages(scope, *sample);
    if (!pages || pages->empty())
        return false;
    const NativeDisplayPromptScope prompt{
        scope.protectedDisplayDigest(), NativeDisplayPromptScope::Purpose::Finalization,
        scope.display->deadlineUnixMs, scope.display->deadlineBootMs};
    if (!presentation_.presentDisplayReview(scope, *sample, 0) ||
        !backend_.beginProtectedDisplayFinalization(prompt, scope.display->material,
                                                    *dispatched_)) {
        cancel();
        return false;
    }
    scope_ = scope;
    intent_ = *intent;
    snapshot_ = *sample;
    prompt_ = prompt;
    deadlineBoot_ = scope.display->deadlineBootMs;
    last_ = *now;
    dispatched_.reset();
    epoch_ = proofGeneration_ = inputGeneration_ = 0;
    consumed_ = spent_ = reviewArmed_ = authenticateSelected_ = authenticationArmed_ = false;
    consumedTerminalGeneration_ = 0;
    awaitingRevision_ = true;
    page_ = 0;
    pageCount_ = pages->size();
    return origin_.current() && window();
}
bool NativeDisplayFlow::beginOrdinaryRelease(const NativeApprovalScope &scope,
                                             const NativePeerIdentity &control)
{
    if (failed_ || !consumed_ || !spent_ || !dispatched_ || control != control_ ||
        (scope_.purpose != ApprovalPurpose::ApplyDisplay &&
         scope_.purpose != ApprovalPurpose::KeepDisplay &&
         scope_.purpose != ApprovalPurpose::RevertDisplay) ||
        !scope.valid() || scope.purpose != ApprovalPurpose::ReleaseOrdinaryDisplay ||
        scope.lock != scope_.lock || scope.principal != scope_.principal || !origin_.current())
        return false;
    const auto release = NativeDisplayOrdinaryReleaseIntent::parse(scope.display->material);
    const auto sample = backend_.observeDisplayTopology();
    const auto now = NativeDisplayClock::sample();
    const auto phase = backend_.observeDisplayAttempt(*dispatched_);
    if (!release || !sample || !now || phase != std::optional{release->expectedAttemptPhase()} ||
        release->originalRequest != scope_.request ||
        release->originalDispatch != dispatched_->dispatchDigest || !intent_ ||
        release->original.encode() != intent_->encode() ||
        !release->matchesCurrent(*sample, intent_->baseline.topology, scope.lock) ||
        scope.display->deadlineUnixMs <= now->unixMs ||
        scope.display->deadlineBootMs <= now->bootMs ||
        scope.display->deadlineUnixMs - now->unixMs > 60'000 ||
        scope.display->deadlineBootMs - now->bootMs > 60'000)
        return false;
    const auto pages = nativeDisplayReviewPages(scope, *sample);
    if (!pages || pages->empty())
        return false;
    const NativeDisplayPromptScope prompt{
        scope.protectedDisplayDigest(), NativeDisplayPromptScope::Purpose::OrdinaryRelease,
        scope.display->deadlineUnixMs, scope.display->deadlineBootMs};
    if (!presentation_.presentDisplayReview(scope, *sample, 0) ||
        !backend_.beginProtectedOrdinaryDisplayRelease(prompt, release->encode(), *dispatched_)) {
        cancel();
        return false;
    }
    scope_ = scope;
    intent_ = release->presentation();
    snapshot_ = *sample;
    prompt_ = prompt;
    deadlineBoot_ = scope.display->deadlineBootMs;
    last_ = *now;
    dispatched_.reset();
    choice_.reset();
    decisionMode_ = decisionReviewed_ = false;
    epoch_ = proofGeneration_ = inputGeneration_ = consumedTerminalGeneration_ = 0;
    consumed_ = spent_ = reviewArmed_ = authenticateSelected_ = authenticationArmed_ = false;
    awaitingRevision_ = true;
    page_ = 0;
    pageCount_ = pages->size();
    return origin_.current() && window();
}

bool NativeDisplayFlow::beginKeptPredecessorRetirement(const NativeApprovalScope &scope,
                                                       const NativePeerIdentity &control)
{
    if (failed_ || decisionMode_ || !consumed_ || !spent_ || !dispatched_ || control != control_ ||
        scope_.purpose != ApprovalPurpose::AdoptKeptDisplay || !scope.valid() ||
        scope.purpose != ApprovalPurpose::RetireKeptPredecessor || scope.lock != scope_.lock ||
        scope.principal != scope_.principal || !origin_.current() || !window())
        return false;
    const auto review = NativeKeptPredecessorReview::parse(scope.display->material);
    const auto intent = nativeDisplayApprovalIntent(scope);
    const auto sample = backend_.observeDisplayTopology();
    const auto now = NativeDisplayClock::sample();
    if (!review || !intent || !sample || !now ||
        review->adoption.canonicalText() != scope_.display->material ||
        review->adoptionDispatch != dispatched_->dispatchDigest ||
        !intent->desired.matchesGeometry(*sample) || scope.display->deadlineUnixMs <= now->unixMs ||
        scope.display->deadlineBootMs <= now->bootMs ||
        scope.display->deadlineUnixMs - now->unixMs > 60'000 ||
        scope.display->deadlineBootMs - now->bootMs > 60'000)
        return false;
    const auto pages = nativeDisplayReviewPages(scope, *sample);
    if (!pages || pages->empty())
        return false;
    const NativeDisplayPromptScope prompt{
        scope.protectedDisplayDigest(),
        NativeDisplayPromptScope::Purpose::KeptPredecessorRetirement, scope.display->deadlineUnixMs,
        scope.display->deadlineBootMs};
    if (!presentation_.presentDisplayReview(scope, *sample, 0) ||
        !backend_.beginProtectedKeptPredecessorRetirement(prompt, *review, *dispatched_)) {
        cancel();
        return false;
    }
    scope_ = scope;
    intent_ = *intent;
    snapshot_ = *sample;
    prompt_ = prompt;
    deadlineBoot_ = scope.display->deadlineBootMs;
    last_ = *now;
    epoch_ = proofGeneration_ = inputGeneration_ = consumedTerminalGeneration_ = 0;
    consumed_ = spent_ = reviewArmed_ = authenticateSelected_ = authenticationArmed_ = false;
    awaitingRevision_ = true;
    page_ = 0;
    pageCount_ = pages->size();
    return origin_.current() && window();
}

bool NativeDisplayFlow::redeemKeptPredecessorRetirement(const QString &material,
                                                        const NativeDisplayCorrelation &bound,
                                                        const QString &comparison)
{
    if (scope_.purpose != ApprovalPurpose::RetireKeptPredecessor || !consumed_ || spent_ ||
        !consumedTerminalGeneration_ || dispatched_ != std::optional(bound) || !window() ||
        !origin_.current())
        return false;
    const auto review = NativeKeptPredecessorReview::parse(scope_.display->material);
    if (!review || review->adoption.canonicalText() != material ||
        review->comparison != comparison || review->adoptionDispatch != bound.dispatchDigest)
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Consumed ||
        status->epoch != epoch_ ||
        consumedTerminalGeneration_ != backend_.protectedInteractionGeneration() ||
        inputGeneration_ != backend_.protectedInputGeneration() || !window())
        return false;
    spent_ = true;
    return true;
}

bool NativeDisplayFlow::redeemOrdinaryRelease(const NativeDisplayOrdinaryReleaseIntent &intent,
                                              const NativeDisplayCorrelation &correlation)
{
    if (scope_.purpose != ApprovalPurpose::ReleaseOrdinaryDisplay || !consumed_ || spent_ ||
        !consumedTerminalGeneration_ || !window() || !origin_.current() || !correlation.valid() ||
        !NativeDisplayOrdinaryReleaseIntent::parse(intent.encode()) ||
        intent.encode() != scope_.display->material ||
        correlation.transaction != transaction(scope_) ||
        correlation.deadlineUnixMs > scope_.display->deadlineUnixMs)
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Consumed ||
        status->epoch != epoch_ ||
        consumedTerminalGeneration_ != backend_.protectedInteractionGeneration() ||
        inputGeneration_ != backend_.protectedInputGeneration() || !window())
        return false;
    spent_ = true;
    dispatched_ = correlation;
    return true;
}
bool NativeDisplayFlow::beginDecision(const NativeDisplayChoiceChallenge &challenge)
{
    if (scope_.purpose != ApprovalPurpose::ApplyDisplay || failed_ || decisionMode_ || !consumed_ ||
        !spent_ || !dispatched_ || challenge.correlation != *dispatched_ ||
        challenge.principal != scope_.principal || challenge.request != scope_.request ||
        !intent_ || challenge.material != intent_->encode() || challenge.digest.size() != 64 ||
        !window() || !origin_.current())
        return false;
    const auto boot = backend_.displayDecisionBootDeadline(*dispatched_);
    const auto snapshot = backend_.observeDisplayTopology();
    if (!boot || !snapshot || snapshot->generation != snapshot_.generation)
        return false;
    auto scope = scope_;
    scope.purpose =
        challenge.confirm ? ApprovalPurpose::KeepDisplay : ApprovalPurpose::RevertDisplay;
    scope.display->decisionDigest = QStringLiteral("sha256:") + challenge.digest;
    scope.display->deadlineUnixMs = dispatched_->deadlineUnixMs;
    scope.display->deadlineBootMs = *boot;
    const auto pages = nativeDisplayReviewPages(scope, *snapshot);
    if (!scope.valid() || !pages || pages->size() != 1)
        return false;
    const NativeDisplayPromptScope prompt{
        scope.protectedDisplayDigest(),
        challenge.confirm ? NativeDisplayPromptScope::Purpose::Keep
                          : NativeDisplayPromptScope::Purpose::Revert,
        scope.display->deadlineUnixMs, scope.display->deadlineBootMs};
    // Retain the original canonical plan/review/material. Only this separate
    // protected decision digest, purpose and original attempt deadlines change.
    if (!presentation_.presentDisplayReview(scope, *snapshot, 0) ||
        !backend_.beginProtectedDisplayDecision(prompt, *intent_, *dispatched_)) {
        cancel();
        return false;
    }
    scope_ = std::move(scope);
    snapshot_ = *snapshot;
    prompt_ = prompt;
    choice_ = challenge;
    decisionMode_ = true;
    consumed_ = spent_ = reviewArmed_ = authenticateSelected_ = authenticationArmed_ = false;
    awaitingRevision_ = true;
    epoch_ = proofGeneration_ = inputGeneration_ = 0;
    deadlineBoot_ = *boot;
    page_ = 0;
    pageCount_ = 1;
    return origin_.current() && window();
}
bool NativeDisplayFlow::matchesDecision(const NativeDisplayChoiceChallenge &challenge) const
{
    return choice_ && *choice_ == challenge;
}
bool NativeDisplayFlow::decisionReady(const NativeDisplayChoiceChallenge &challenge)
{
    if (!matchesDecision(challenge) || !decisionMode_ || consumed_ || !origin_.current() ||
        !window())
        return false;
    pulse();
    return !failed_ && decisionReviewed_ && proofGeneration_ != 0 &&
           proofGeneration_ == backend_.protectedInteractionGeneration() &&
           inputGeneration_ == backend_.protectedInputGeneration();
}
bool NativeDisplayFlow::consumeDecision(const NativeDisplayChoiceChallenge &challenge)
{
    if (!decisionReady(challenge))
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Ready ||
        status->epoch != epoch_ || !backend_.protectedInputFocused() ||
        proofGeneration_ != backend_.protectedInteractionGeneration() ||
        !backend_.consumeProtectedDisplay(prompt_, epoch_) || !window() || !origin_.current()) {
        cancel();
        return false;
    }
    consumed_ = true;
    inputGeneration_ = backend_.protectedInputGeneration();
    return true;
}
bool NativeDisplayFlow::redeemDecision(const NativeDisplayIntent &intent,
                                       const NativeDisplayDecision &decision)
{
    if (!decisionMode_ || !choice_ || !consumed_ || spent_ || !decision.valid() ||
        decision.correlation != choice_->correlation || decision.confirm != choice_->confirm ||
        decision.protectedDecisionDigest != choice_->digest ||
        intent.encode() != choice_->material || !window() || !origin_.current())
        return false;
    const auto status = backend_.protectedDisplayStatus();
    if (!status || status->phase != NativeDisplayPromptStatus::Phase::Consumed ||
        status->epoch != epoch_ || inputGeneration_ != backend_.protectedInputGeneration() ||
        proofGeneration_ != backend_.protectedInteractionGeneration() || !window())
        return false;
    spent_ = true;
    return true;
}
void NativeDisplayFlow::cancel()
{
    if (failed_)
        return;
    failed_ = true;
    timer_.stop();
    auto pending = std::move(pending_);
    pending_.reset();
    if (ownsPresentation_)
        backend_.cancelProtectedDisplay();
    authentication_.cancelScopedInteraction(scope_);
    if (pending && pending->completed)
        pending->completed(false);
    Q_EMIT closed();
}
} // namespace Linura::SecurityOwner
