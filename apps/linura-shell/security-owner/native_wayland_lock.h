#pragma once

#include "native_managed_lock_backend.h"
#include "native_keyboard.h"
#include "native_display_topology.h"
#include "native_display_prompt.h"
#include <QImage>
#include <QSize>
#include <cstddef>
#include <memory>

struct wl_display;

namespace Linura::SecurityOwner {
struct NativeBacklightReview;
struct NativeDisplayRestorationIntent;
class NativeDisplayKeptAdoptionIntent;
struct NativeKeptPredecessorReview;
struct NativeDisplayFinalizationIntent;
struct NativeDisplayOrdinaryReleaseIntent;

class SecretEntry;
struct NativeDisplayCorrelation;
class NativeDisplayWait;
struct NativeDisplayDecision;
struct NativeDisplayIntent;
struct NativePinnedDisplaySample;
struct NativeReplacementProtectionSample;

// Owns its exclusive actual Wayland connection. The private runtime factory must
// attest this SAME connection/session and secure-exec protection before binding
// managed dispatch or accepting input. No externally supplied transport DTO.
// Rendering is presentation only; its failure cannot issue an unlock.
class NativeWaylandLock final : public NativeManagedLockBackend
{
  public:
    using Painter = std::function<bool(quint32 output, QImage &opaqueFrame)>;
    static constexpr std::size_t MaximumOutputs = 16;
    static constexpr std::size_t MaximumFrameBytes = 32U * 1024U * 1024U;
    static constexpr std::size_t MaximumRetainedBytes = 256U * 1024U * 1024U;

    NativeWaylandLock(wl_display *ownedDisplay, Painter painter);
    ~NativeWaylandLock() override;
    [[nodiscard]] bool initialize();
    [[nodiscard]] int actualDisplayFd() const noexcept;
    [[nodiscard]] bool available() const noexcept;
    // Native runtime only, before initialization. Entry must outlive the backend;
    // process/session protection must already hold. No QML input route is added.
    using UnlockRequest = std::function<void()>;
    using PrimaryRequestAvailable = std::function<bool()>;
    using PointerHitTest = std::function<NativePointerTarget(QSize, const QPointF &)>;
    [[nodiscard]] bool bindProtectedInput(SecretEntry &entry, UnlockRequest request,
                                          PrimaryRequestAvailable primaryAvailable,
                                          PointerHitTest hitTest = {});
    [[nodiscard]] bool protectedInputAvailable() const noexcept;
    [[nodiscard]] bool protectedInputFocused() const;
    // Local native lifetime, never approval. Every output add/remove/configure
    // invalidates proofs captured against an earlier generation.
    [[nodiscard]] quint64 protectedInputGeneration() const noexcept;
    [[nodiscard]] quint64 protectedInteractionGeneration() const noexcept;
    // Bounded observation of already available native events; no effect dispatch.
    void refreshNativeState();
    // Progress native replies and the normal protected-status poll between
    // bounded metadata reads.
    // Skip nested native callbacks/rendering; never process Qt/D-Bus/timer events.
    void progressNativeState();
    // Read-only sync-fenced native inventory and per-output lock-surface facts.
    // Absence means unsupported/incomplete; it never weakens S17 lock coverage.
    [[nodiscard]] std::optional<NativeDisplaySnapshot> observeDisplayTopology();
    [[nodiscard]] bool displayAllowsSecurityTransition();
    [[nodiscard]] bool displaySuccessorReviewAvailable();
    // Read-only phase check. It grants neither restoration nor lock release.
    [[nodiscard]] bool displayRecoveryApprovalAvailable();
    [[nodiscard]] bool hasLostDisplayStartup();
    [[nodiscard]] std::optional<NativePinnedDisplaySample> displayStartupSample();
    [[nodiscard]] bool displayStartupRequired() const noexcept;
    [[nodiscard]] bool admitDisplayStartup(int lease, bool ordinaryAllowed, quint32 guardPid,
                                           const QString &root, const QString &compositorInstance);
    [[nodiscard]] std::optional<NativeReplacementProtectionSample> replacementDisplayProtection();
    [[nodiscard]] bool admitReplacementDisplayProtection(int lease, quint32 guardPid,
                                                         const QString &rootInvocation,
                                                         const QString &compositorInstance);
    // Original owned/attested connection; this sends get_status only. It never
    // configures, confirms, restores or acquires continuation rights.
    [[nodiscard]] std::optional<quint32> observeDisplayAttempt(const NativeDisplayCorrelation &);
    // Private prepared runtime only. One fresh snapshot and one apply on the
    // original owned connection; no reconnection, retry or continuation.
    [[nodiscard]] std::optional<quint32>
    dispatchPreparedDisplay(const NativeDisplayIntent &, const NativeDisplayCorrelation &,
                            quint64 validatedSampledBootMs, const QString &nativeBaselineGuard);
    [[nodiscard]] std::optional<quint32>
    dispatchPreparedSuccessorDisplay(const NativeDisplayIntent &, const NativeDisplayCorrelation &,
                                     quint64 validatedSampledBootMs,
                                     const QString &nativeBaselineGuard,
                                     const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    restoreOriginalDisplay(const NativeDisplayRestorationIntent &, const NativeDisplayCorrelation &,
                           quint64 validatedSampledBootMs, int originalGrant);
    [[nodiscard]] std::optional<quint32> adoptKeptDisplay(const NativeDisplayKeptAdoptionIntent &,
                                                          const NativeDisplayCorrelation &,
                                                          quint64 sampledBootMs, int grant);
    [[nodiscard]] std::optional<QString> keptAdoptionPresentation();
    [[nodiscard]] std::optional<quint32>
    retireKeptPredecessor(const NativeDisplayKeptAdoptionIntent &, const NativeDisplayCorrelation &,
                          const QString &retirement, const QString &comparison);
    [[nodiscard]] bool beginProtectedKeptPredecessorRetirement(const NativeDisplayPromptScope &,
                                                               const NativeKeptPredecessorReview &,
                                                               const NativeDisplayCorrelation &);
    [[nodiscard]] std::optional<quint32> finishKeptAdoption(const NativeDisplayKeptAdoptionIntent &,
                                                            const NativeDisplayCorrelation &);
    [[nodiscard]] std::optional<quint32>
    quiesceOriginalDisplayFinalization(const NativeDisplayFinalizationIntent &,
                                       const NativeDisplayCorrelation &,
                                       quint64 validatedSampledBootMs, int terminalGrant);
    [[nodiscard]] std::optional<quint32> spendOriginalDisplayNativeRelease(
        const NativeDisplayFinalizationIntent &, const NativeDisplayCorrelation &,
        quint64 sampledBootMs, quint64 controlVersion, const QString &controlBinding,
        const QString &controlObservation, int nativeGrant, NativeDisplayWait &wait);
    [[nodiscard]] std::optional<quint32> transferDisplayCompletion(const NativeDisplayCorrelation &,
                                                                   const QString &digest,
                                                                   int completionGrant,
                                                                   NativeDisplayWait &admission);
    [[nodiscard]] std::optional<quint32> continuePreparedDisplay(const NativeDisplayIntent &,
                                                                 const NativeDisplayDecision &,
                                                                 quint64 originalSampledBootMs);
    [[nodiscard]] const QString &displayInvocation() const noexcept;
    // Separate native display conversation. The caller must arm the exact
    // canonical/purpose-bound authentication first. S17 state is independent.
    [[nodiscard]] bool showProtectedDisplay(const NativeDisplayPromptScope &,
                                            const NativeDisplayIntent &);
    [[nodiscard]] bool showProtectedBacklight(const NativeDisplayPromptScope &,
                                              const NativeBacklightReview &);
    [[nodiscard]] std::optional<NativeDisplayPromptStatus>
    protectedDisplayStatus(NativeDisplayWait *wait = nullptr);
    [[nodiscard]] std::optional<quint64>
    displayDecisionBootDeadline(const NativeDisplayCorrelation &);
    [[nodiscard]] std::optional<quint64>
    displayRestorationBootDeadline(const NativeDisplayCorrelation &);
    // Holding consumed Recovery is not a renewal of approval/dispatch. This
    // probes the actual retained native attempt and its original Root witness.
    [[nodiscard]] bool heldOriginalDisplayRestoration(const NativeDisplayCorrelation &);
    [[nodiscard]] bool heldKeptDisplayAdoption(const NativeDisplayCorrelation &,
                                               const QString &pendingMaterial = {});
    [[nodiscard]] bool heldOriginalDisplayFinalization(const NativeDisplayCorrelation &,
                                                       NativeDisplayWait *wait = nullptr);
    // Read-only exact native phase after the spent completion attempt. It
    // cannot admit another invocation or prove post-effect durable completion.
    [[nodiscard]] std::optional<quint32>
    retireOriginalDisplayCurrent(const NativeDisplayFinalizationIntent &intent,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOrdinaryDisplayCurrent(const NativeDisplayOrdinaryReleaseIntent &intent,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    commitOriginalDisplayCurrent(const NativeDisplayFinalizationIntent &intent,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    commitOrdinaryDisplayCurrent(const NativeDisplayOrdinaryReleaseIntent &intent,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOriginalDisplayPower(const NativeDisplayFinalizationIntent &intent,
                               const NativeDisplayCorrelation &, const QString &digest,
                               const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOrdinaryDisplayPower(const NativeDisplayOrdinaryReleaseIntent &,
                               const NativeDisplayCorrelation &, const QString &,
                               const QByteArray &);
    [[nodiscard]] bool currentOrdinaryDisplayHandoff(const NativeDisplayCorrelation &,
                                                     NativeDisplayWait *wait = nullptr);
    [[nodiscard]] bool currentOriginalDisplayHandoff(const NativeDisplayCorrelation &,
                                                     NativeDisplayWait *wait = nullptr);
    [[nodiscard]] bool beginProtectedDisplayFinalization(const NativeDisplayPromptScope &,
                                                         const QString &material,
                                                         const NativeDisplayCorrelation &);
    [[nodiscard]] bool beginProtectedOrdinaryDisplayRelease(const NativeDisplayPromptScope &,
                                                            const QString &material,
                                                            const NativeDisplayCorrelation &);
    [[nodiscard]] bool spendOrdinaryDisplayRelease(const NativeDisplayOrdinaryReleaseIntent &,
                                                   const NativeDisplayCorrelation &,
                                                   quint64 sampledBootMs, int grant);
    [[nodiscard]] bool heldOrdinaryDisplayRelease(const NativeDisplayCorrelation &,
                                                  NativeDisplayWait *wait = nullptr);
    [[nodiscard]] bool beginProtectedDisplayDecision(const NativeDisplayPromptScope &,
                                                     const NativeDisplayIntent &,
                                                     const NativeDisplayCorrelation &);
    [[nodiscard]] bool refreshProtectedDisplay(const NativeDisplayPromptScope &,
                                               quint64 originalEpoch);
    [[nodiscard]] bool consumeProtectedDisplay(const NativeDisplayPromptScope &,
                                               quint64 originalEpoch);
    void cancelProtectedDisplay();
    // Private native interaction, not an effect/approval credential. The runtime
    // arms the exact reviewed NativeApprovalScope first and consumes its fresh
    // confirmation through Control separately. Closing/expiry means denial.
    using LockConfirmation = std::function<void(bool)>;
    [[nodiscard]] bool armProtectedDisplayReview(const NativeDisplayPromptScope &,
                                                 quint64 originalEpoch, LockConfirmation);
    [[nodiscard]] bool showLockConfirmation(LockConfirmation completion);
    void cancelLockConfirmation();
    [[nodiscard]] bool lockConfirmationVisible() const noexcept;
    // Native presentation repaint only. No acquisition/release or authority.
    void repaint();
    [[nodiscard]] static bool boundedFrame(quint32 width, quint32 height) noexcept;

  protected:
    [[nodiscard]] bool applyNative(bool secure) override;

  private:
    [[nodiscard]] bool showProtectedReview(const NativeDisplayPromptScope &,
                                           const NativeDisplayIntent *,
                                           const NativeBacklightReview *);
    [[nodiscard]] bool holdsConsumedFinalization(const NativeDisplayCorrelation &bound,
                                                 NativeDisplayWait *wait);
    [[nodiscard]] bool recoverLockSurfaces() override;
    void startSurfaces();
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Linura::SecurityOwner
