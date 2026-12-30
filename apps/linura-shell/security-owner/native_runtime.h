#pragma once

#include "native_scope.h"
#include "native_network_credentials.h"
#include "native_sleep_fence.h"
#include "native_startup.h"
#include "compositor_probe.h"
#include "lock_mechanism.h"
#include "native_display_connection.h"

#include <QDBusMessage>
#include <QObject>
#include <memory>
#include <optional>

namespace Linura::SecurityOwner {
class NativeDisplayKeptAdoptionIntent;
class NativeDisplayFlow;
struct NativeDisplayRestorationIntent;
struct NativeDisplayFinalizationIntent;
struct NativeDisplayOrdinaryReleaseIntent;

enum class NativePeerPurpose;
struct NativeDisplayChoiceChallenge;

enum class NativeObservedLockState { Unlocked, Secure, Acquiring, Releasing };
struct NativeBacklightOwnerSample final
{
    QString resource, compositor, seat;
    quint64 topologyGeneration, securityEpoch;
    bool secure;
    [[nodiscard]] static bool displayIdle(const NativeDisplayFlow *flow, bool retiring,
                                          bool recoveryNotice) noexcept;
};
struct NativeDisplaySample final
{
    QString resource, compositor, seat, topology, monitors;
    bool secure = false;
    QString recoveryPreimage{};
    [[nodiscard]] QString correlationDigest() const;
};
struct NativeDisplayAttemptSample final
{
    QString lock, topology, transaction;
    quint64 deadlineUnixMs = 0;
    quint32 phase = 7;
    bool secure = false;
};
[[nodiscard]] std::optional<NativeObservedLockState>
nativeObservedLockState(NativeCompositorLockState compositor, LockMechanism::State mechanism,
                        bool requested, bool coverage);

// Private security-owning composition, never registered with QML. The sole
// constructor consumes real secure-exec startup, attests the actual connection,
// then creates and retains all effect/authentication handles outside the scene.
// Transport adapters must pass the received message, not caller-authored identity.
class NativeRuntime final : public QObject
{
    Q_OBJECT
  public:
    [[nodiscard]] static std::unique_ptr<NativeRuntime> create(NativeStartup startup);
    ~NativeRuntime() override;
    [[nodiscard]] const NativeLockIdentity &identity() const noexcept;
    [[nodiscard]] bool armApproval(const QDBusMessage &received, const NativeApprovalScope &scope);
    [[nodiscard]] bool consumeApproval(const QDBusMessage &received,
                                       const NativeApprovalScope &scope);
    [[nodiscard]] bool armDisplayApproval(const QDBusMessage &, const NativeApprovalScope &);
    [[nodiscard]] std::optional<bool> displayApprovalReady(const QDBusMessage &,
                                                           const NativeApprovalScope &);
    [[nodiscard]] bool consumeDisplayApproval(const QDBusMessage &, const NativeApprovalScope &);
    [[nodiscard]] bool cancelDisplayApproval(const QDBusMessage &, const NativeApprovalScope &);
    [[nodiscard]] bool armDisplayDecision(const QDBusMessage &,
                                          const NativeDisplayChoiceChallenge &);
    [[nodiscard]] std::optional<bool> displayDecisionReady(const QDBusMessage &,
                                                           const NativeDisplayChoiceChallenge &);
    [[nodiscard]] bool consumeDisplayDecision(const QDBusMessage &,
                                              const NativeDisplayChoiceChallenge &);
    [[nodiscard]] bool cancelDisplayDecision(const QDBusMessage &,
                                             const NativeDisplayChoiceChallenge &);
    // Cancels only display continuation and awaits the original compensation.
    // True is safety readiness, never lock, power or display authority.
    [[nodiscard]] bool retireDisplayForSecurity(const QDBusMessage &, const NativeLockIdentity &);
    [[nodiscard]] bool armNetworkCredential(const QDBusMessage &received,
                                            const NativeNetworkCredentialScope &scope);
    void cancelNetworkCredential(const QDBusMessage &received,
                                 const NativeNetworkCredentialScope &scope);
    [[nodiscard]] bool dispatchPrepared(const QDBusMessage &received,
                                        const NativeLockIdentity &identity, bool secure);
    [[nodiscard]] std::optional<NativeObservedLockState> observe(const QDBusMessage &received);
    [[nodiscard]] std::optional<NativeDisplaySample> observeDisplay(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString> observeKeptDisplayProtection(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString> observeKeptAdoptionPresentation(const QDBusMessage &);
    [[nodiscard]] std::optional<NativeDisplaySample>
    observePreparedDisplay(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString>
    observeOriginalDisplayPresentation(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString> observeNativeDisplayHandoff(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString>
    observeOrdinaryDisplayHandoff(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString>
    observeOrdinaryDisplayCurrent(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString> observeNativeDisplayCurrent(const QDBusMessage &received);
    [[nodiscard]] std::optional<quint32>
    dispatchPreparedDisplay(const QDBusMessage &, const NativeDisplayIntent &,
                            const NativeDisplayCorrelation &, const QString &sampleDigest,
                            quint64 sampledBootMs, const QString &nativeBaselineGuard);
    [[nodiscard]] std::optional<quint32>
    dispatchPreparedSuccessorDisplay(const QDBusMessage &, const NativeDisplayIntent &,
                                     const NativeDisplayCorrelation &, const QString &sampleDigest,
                                     quint64 sampledBootMs, const QString &nativeBaselineGuard,
                                     const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    restoreOriginalDisplay(const QDBusMessage &, const NativeDisplayRestorationIntent &,
                           const NativeDisplayCorrelation &, const QString &sampleDigest,
                           quint64 sampledBootMs, int originalGrant);
    [[nodiscard]] std::optional<quint32> adoptKeptDisplay(const QDBusMessage &,
                                                          const NativeDisplayKeptAdoptionIntent &,
                                                          const NativeDisplayCorrelation &,
                                                          const QString &sampleDigest,
                                                          quint64 sampledBootMs, int grant);
    [[nodiscard]] std::optional<quint32>
    retireKeptPredecessor(const QDBusMessage &, const NativeDisplayKeptAdoptionIntent &,
                          const NativeDisplayCorrelation &, const QString &retirement,
                          const QString &comparison);
    [[nodiscard]] std::optional<quint32> finishKeptAdoption(const QDBusMessage &,
                                                            const NativeDisplayKeptAdoptionIntent &,
                                                            const NativeDisplayCorrelation &);
    [[nodiscard]] std::optional<quint32> quiesceOriginalDisplayFinalization(
        const QDBusMessage &, const NativeDisplayFinalizationIntent &,
        const NativeDisplayCorrelation &, const QString &sampleDigest, quint64 sampledBootMs,
        int terminalGrant);
    // One actual Control-owned original Root spend attempt. This only reports
    // LNRX (phase 6); never physical completion or lock/input/power release.
    [[nodiscard]] bool spendOrdinaryDisplayRelease(const QDBusMessage &,
                                                   const NativeDisplayOrdinaryReleaseIntent &,
                                                   const NativeDisplayCorrelation &,
                                                   const QString &sampleDigest,
                                                   quint64 sampledBootMs, int grant);
    [[nodiscard]] std::optional<quint32>
    spendOriginalDisplayNativeRelease(const QDBusMessage &, const NativeDisplayFinalizationIntent &,
                                      const NativeDisplayCorrelation &, const QString &sampleDigest,
                                      quint64 sampledBootMs, quint64 controlVersion,
                                      const QString &controlBinding,
                                      const QString &controlObservation, int nativeGrant);
    [[nodiscard]] std::optional<quint32> transferOrdinaryDisplayCompletion(
        const QDBusMessage &, const NativeDisplayOrdinaryReleaseIntent &,
        const NativeDisplayCorrelation &, const QString &digest, int grant);
    [[nodiscard]] std::optional<quint32>
    transferOriginalDisplayCompletion(const QDBusMessage &, const NativeDisplayFinalizationIntent &,
                                      const NativeDisplayCorrelation &, const QString &digest,
                                      int completionGrant);
    [[nodiscard]] std::optional<quint32>
    retireOriginalDisplayCurrent(const QDBusMessage &, const NativeDisplayFinalizationIntent &,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOrdinaryDisplayCurrent(const QDBusMessage &, const NativeDisplayOrdinaryReleaseIntent &,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    commitOriginalDisplayCurrent(const QDBusMessage &, const NativeDisplayFinalizationIntent &,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    commitOrdinaryDisplayCurrent(const QDBusMessage &, const NativeDisplayOrdinaryReleaseIntent &,
                                 const NativeDisplayCorrelation &, const QString &digest,
                                 const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOriginalDisplayPower(const QDBusMessage &, const NativeDisplayFinalizationIntent &,
                               const NativeDisplayCorrelation &, const QString &digest,
                               const QByteArray &preparation);
    [[nodiscard]] std::optional<quint32>
    retireOrdinaryDisplayPower(const QDBusMessage &, const NativeDisplayOrdinaryReleaseIntent &,
                               const NativeDisplayCorrelation &, const QString &,
                               const QByteArray &);
    [[nodiscard]] std::optional<quint32> continuePreparedDisplay(const QDBusMessage &,
                                                                 const NativeDisplayIntent &,
                                                                 const NativeDisplayDecision &);
    [[nodiscard]] std::optional<NativeDisplayAttemptSample>
    observeDisplayAttempt(const QDBusMessage &, const NativeDisplayIntent &,
                          const NativeDisplayCorrelation &);
    [[nodiscard]] bool fencePreparedTransition(const QDBusMessage &received,
                                               const NativeTransitionIdentity &target);
    [[nodiscard]] bool cancelUndispatchedTransition(const QDBusMessage &received,
                                                    const NativeTransitionIdentity &target);
    [[nodiscard]] bool commitVerifiedTransition(const QDBusMessage &received,
                                                const NativeTransitionIdentity &target);
    [[nodiscard]] bool fenceSleepEntry(const QDBusMessage &received,
                                       const NativeSleepEntryIdentity &event,
                                       const NativeLockIdentity &lock);
    // Read-only evidence from the supervisor, never a worker grant.
    [[nodiscard]] std::optional<NativeBacklightOwnerSample>
    observeBacklightOwner(const QDBusMessage &received);
    [[nodiscard]] std::optional<QString>
    observePowerPermission(const QDBusMessage &received, const NativeTransitionIdentity &identity);
    [[nodiscard]] bool verifyReleased(const QDBusMessage &received,
                                      const NativeLockIdentity &identity);
    [[nodiscard]] bool retainedVerifiedRelease(const QDBusMessage &received,
                                               const NativeLockIdentity &identity);
    [[nodiscard]] bool commitVerifiedRelease(const QDBusMessage &received,
                                             const NativeLockIdentity &identity);
    void cancelApproval(const QDBusMessage &received);
    // Export only the private adapter on this same canonical system-bus
    // connection. No well-known per-user name that another user can preclaim.
    [[nodiscard]] bool exportNativeEndpoint();

  Q_SIGNALS:
    // Notification only. No signal payload or UI event becomes approval or a
    // prepared dispatch. Control must consume/revalidate the exact challenge.
    void approvalInteractionCompleted();

  private:
    enum class DisplayPresentation { Restoration, First, Current, Ordinary, OrdinaryCurrent };
    [[nodiscard]] std::optional<QString> observeDisplayPresentation(const QDBusMessage &received,
                                                                    DisplayPresentation);
    NativeRuntime();
    [[nodiscard]] bool initialize(NativeStartup startup);
    void requestNativeUnlock();
    void recoverNativeUnlock();
    void recoverNativeTransition();
    void recoverNativeSleepEntry();
    [[nodiscard]] std::optional<NativeDisplaySample> displaySample(const QDBusMessage &received,
                                                                   NativePeerPurpose purpose);
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Linura::SecurityOwner
