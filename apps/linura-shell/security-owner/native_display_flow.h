#pragma once

#include "native_display_connection.h"
#include "native_display_prompt.h"
#include "native_display_watchdog.h"
#include "peer_guard.h"
#include <QObject>
#include <QTimer>
#include <functional>
#include <utility>

namespace Linura::SecurityOwner {
struct NativeDisplayFinalizationIntent;
struct NativeDisplayOrdinaryReleaseIntent;
class NativeWaylandLock;
class NativePresentation;
class AuthenticationAgent;
struct NativeDisplayChoiceChallenge final
{
    NativeDisplayCorrelation correlation;
    QString principal, request, material, digest;
    bool confirm = false;
    bool operator==(const NativeDisplayChoiceChallenge &) const = default;
};

// The Control invocation authorizes continuation. It does not own the
// compositor's already consumed original-restoration scene.
class NativeDisplayOrigin final
{
  public:
    enum class Status { Current, ControlUnavailable, Invalid };
    using Probe = std::function<Status()>;
    explicit NativeDisplayOrigin(Probe probe) : probe_(std::move(probe)) {}
    [[nodiscard]] bool current()
    {
        return refresh(false) == Status::Current;
    }
    [[nodiscard]] bool mayFinalize()
    {
        // A finalization request can arrive before the next maintenance tick.
        return refresh(true) == Status::Current;
    }
    [[nodiscard]] bool maintain(bool heldRestoration)
    {
        const auto status = refresh(heldRestoration);
        return status == Status::Current ||
               (heldRestoration && status == Status::ControlUnavailable);
    }
    [[nodiscard]] bool retired() const noexcept
    {
        return status_ == Status::ControlUnavailable;
    }

  private:
    [[nodiscard]] Status refresh(bool restoration)
    {
        // Continue checking the live session and fences even after losing
        // Control. A later successful probe can never revive the old review.
        const auto live = probe_ ? probe_() : Status::Invalid;
        if (!restoration && status_ == Status::Current)
            return live;
        if (status_ == Status::Current || live == Status::Invalid)
            status_ = live;
        return status_;
    }
    Probe probe_;
    Status status_ = Status::Current;
};

// Trusted native presentation/PAM composition only. It owns no planner, policy,
// durable signer, executor or public client API. Runtime supplies fresh transport
// principal/session revalidation; root dispatch remains a separate boundary.
class NativeDisplayFlow final : public QObject
{
    Q_OBJECT
  public:
    using Revalidate = NativeDisplayOrigin::Probe;
    using Presented = std::function<void(bool)>;
    [[nodiscard]] static std::unique_ptr<NativeDisplayFlow>
    create(NativeApprovalScope, NativeWaylandLock &, NativePresentation &, AuthenticationAgent &,
           NativePeerIdentity control, Revalidate);
    ~NativeDisplayFlow() override;
    [[nodiscard]] bool matches(const NativeApprovalScope &) const;
    [[nodiscard]] bool fenced() const noexcept;
    [[nodiscard]] bool reviewAcceptsInput() const noexcept;
    [[nodiscard]] bool readyForPolkit(const NativeApprovalScope &);
    [[nodiscard]] bool consume(const NativeApprovalScope &);
    // The trusted runtime calls only after independently admitting the prepared
    // root executor. This reserves the exact live human receipt before effect.
    [[nodiscard]] bool redeem(const NativeDisplayIntent &, const NativeDisplayCorrelation &);
    [[nodiscard]] bool redeemOriginal(const NativeDisplayRestorationIntent &,
                                      const NativeDisplayCorrelation &);
    [[nodiscard]] bool redeemKeptAdoption(const QString &, const NativeDisplayCorrelation &);
    [[nodiscard]] bool beginFinalization(const NativeApprovalScope &, const NativePeerIdentity &);
    [[nodiscard]] bool beginOrdinaryRelease(const NativeApprovalScope &,
                                            const NativePeerIdentity &);
    [[nodiscard]] bool beginKeptPredecessorRetirement(const NativeApprovalScope &,
                                                      const NativePeerIdentity &);
    [[nodiscard]] bool redeemKeptPredecessorRetirement(const QString &material,
                                                       const NativeDisplayCorrelation &,
                                                       const QString &comparison);
    [[nodiscard]] bool redeemOrdinaryRelease(const NativeDisplayOrdinaryReleaseIntent &,
                                             const NativeDisplayCorrelation &);
    [[nodiscard]] bool redeemFinalization(const NativeDisplayFinalizationIntent &,
                                          const NativeDisplayCorrelation &);
    [[nodiscard]] bool continuesOrdinaryRelease(const NativeDisplayOrdinaryReleaseIntent &,
                                                const NativeDisplayCorrelation &,
                                                const NativePeerIdentity &, NativeDisplayWait &);
    [[nodiscard]] bool continuesFinalization(const NativeDisplayFinalizationIntent &,
                                             const NativeDisplayCorrelation &,
                                             const NativePeerIdentity &, NativeDisplayWait &);
    // Relinquish only this already-spent UI flow after observing the real
    // current native lifetime. Native resources remain owned by the backend;
    // retiring old Control/UI approval must not destroy that Root lifetime.
    [[nodiscard]] bool retireAfterCurrentHandoff(const NativeDisplayCorrelation &,
                                                 NativeDisplayWait &);
    [[nodiscard]] bool beginDecision(const NativeDisplayChoiceChallenge &);
    [[nodiscard]] bool matchesDecision(const NativeDisplayChoiceChallenge &) const;
    [[nodiscard]] bool decisionReady(const NativeDisplayChoiceChallenge &);
    [[nodiscard]] bool consumeDecision(const NativeDisplayChoiceChallenge &);
    [[nodiscard]] bool redeemDecision(const NativeDisplayIntent &, const NativeDisplayDecision &);
    void presentPrompt(const NativeApprovalScope &, quint64 token, Presented);
    void cancel();
    void revalidateOrigin();

  Q_SIGNALS:
    void closed();
    void reviewInputAvailabilityChanged();

  private:
    NativeDisplayFlow(NativeApprovalScope, std::optional<NativeDisplayIntent>,
                      NativeDisplaySnapshot, NativeWaylandLock &, NativePresentation &,
                      AuthenticationAgent &, NativePeerIdentity, Revalidate);
    [[nodiscard]] bool redeemReceipt(const QString &material, const NativeDisplayCorrelation &);
    [[nodiscard]] bool window(NativeDisplayWait *wait = nullptr);
    [[nodiscard]] bool refreshPresentation();
    void pulse();
    void reviewed(std::size_t page, quint64 epoch, bool accepted);
    NativeApprovalScope scope_;
    std::optional<NativeDisplayIntent> intent_;
    NativeDisplaySnapshot snapshot_;
    NativeDisplayPromptScope prompt_;
    NativeWaylandLock &backend_;
    NativePresentation &presentation_;
    AuthenticationAgent &authentication_;
    NativeDisplayOrigin origin_;
    NativePeerIdentity control_;
    QTimer timer_;
    NativeDisplayClock last_{};
    quint64 deadlineBoot_ = 0, epoch_ = 0, proofGeneration_ = 0, inputGeneration_ = 0;
    quint64 firstReadyEpoch_ = 0, firstReadyBootMs_ = 0;
    quint64 consumedTerminalGeneration_ = 0;
    std::size_t page_ = 0, pageCount_ = 0;
    bool failed_ = false, reviewArmed_ = false, authenticateSelected_ = false;
    bool authenticationArmed_ = false, consumed_ = false, spent_ = false;
    bool ownsPresentation_ = false;
    bool awaitingRevision_ = true;
    bool decisionMode_ = false, decisionReviewed_ = false;
    std::optional<NativeDisplayCorrelation> dispatched_;
    std::optional<NativeDisplayChoiceChallenge> choice_;
    struct Pending final
    {
        quint64 token;
        Presented completed;
    };
    std::optional<Pending> pending_;
};
} // namespace Linura::SecurityOwner
