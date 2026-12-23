#pragma once

#include "native_display_layout.h"
#include "native_display_watchdog.h"
#include <chrono>
#include <memory>

struct wl_display;
struct ext_session_lock_v1;
struct wl_registry;
struct linura_protected_display_interaction_v1;

namespace Linura::SecurityOwner {
struct NativeDisplayRestorationIntent;

// One synchronous native decision. A nested wait cannot renew either clock.
class NativeDisplayWait final
{
  public:
    NativeDisplayWait(quint64 deadlineUnixMs, NativeDisplayClock started, quint64 bootBudgetMs);
    [[nodiscard]] std::chrono::milliseconds
    remaining(std::chrono::milliseconds ceiling,
              std::optional<NativeDisplayClock> now = NativeDisplayClock::sample());
    [[nodiscard]] bool current(std::optional<NativeDisplayClock> now = NativeDisplayClock::sample())
    {
        return remaining(std::chrono::milliseconds::max(), now).count() != 0;
    }

  private:
    NativeDisplayClock last_;
    quint64 wallEnd_, bootEnd_ = 0;
};

// Adapter-only current protection comparison. This cannot authorize a display
// operation, reconstruct approval or stand in for actual native/DRM evidence.
struct NativeReplacementProtectionSample final
{
    QString rootInvocation;
    quint32 phase = 3;
    quint64 sampledUnixMs = 0, sampledBootMs = 0;
};

struct NativePinnedDisplaySample final
{
    NativeDisplaySnapshot topology;
    NativeDisplayLayout current;
    QString compositor;
    quint64 securityEpoch = 0, sampledUnixMs = 0, sampledBootMs = 0;
    // Protocol enum: unlocked, secure, transitioning, unknown.
    quint32 coverage = 3;
    bool fenced = true;
    quint32 startupPhase = 3;
    // Private native comparison facts. Never serialized into public topology,
    // interpreted as an effect acknowledgement or treated as release authority.
    QByteArray originalRestorationPresentation;
    QByteArray nativeHandoffPresentation;
    QByteArray nativeCurrentPresentation;
    QByteArray ordinaryHandoffPresentation;
    QByteArray ordinaryCurrentPresentation;
};
struct NativeDisplayCorrelation final
{
    QString transaction, effectDigest, dispatchDigest;
    quint64 deadlineUnixMs = 0;
    [[nodiscard]] bool valid() const;
    // Comparison only: a continuation keeps the original dispatch and may
    // shorten its deadline. Original execution equality remains unchanged.
    [[nodiscard]] bool continues(const NativeDisplayCorrelation &original) const;
    [[nodiscard]] bool dispatchWindow(quint64 sampledBootMs, quint64 nowBootMs,
                                      quint64 nowUnixMs) const;
    [[nodiscard]] bool decisionWindow(quint64 startedUnixMs, quint64 startedBootMs,
                                      quint64 nowUnixMs, quint64 nowBootMs) const;
    bool operator==(const NativeDisplayCorrelation &) const = default;
};
// Local comparison state only. The original wire capability stays private to
// the connection, including after a lost reply.
struct NativeDisplayAttemptState
{
    NativeDisplayCorrelation bound;
    std::optional<quint32> phase;
    bool original = false, restoration = false, decisionUsed = false;
    QString keptMaterial;
    bool keptRetirementUsed = false;
    quint64 startedUnixMs = 0, startedBootMs = 0;
    quint64 deadlineBootMs = 0;
    [[nodiscard]] bool pendingKeptAdoption(const NativeDisplayCorrelation &,
                                           const QString &material, NativeDisplayClock now) const;
};
// Immutable comparison data from the attested Control continuation. Neither
// digest authenticates a caller, supplies human input or grants a new effect.
struct NativeDisplayDecision final
{
    NativeDisplayCorrelation correlation;
    QString decisionDigest, protectedDecisionDigest;
    bool confirm = false;
    [[nodiscard]] bool valid() const;
};

// Adapter-private client on the security owner's SAME exclusive, attested
// connection. Live build identity is mandatory. No pathname reconnect, policy,
// principal selection, approval or retry lives here. The runtime alone admits
// an already prepared executor and retains its immutable correlation.
class NativeDisplayConnection final
{
  public:
    explicit NativeDisplayConnection(wl_display *ownedConnection);
    ~NativeDisplayConnection();
    NativeDisplayConnection(const NativeDisplayConnection &) = delete;
    NativeDisplayConnection &operator=(const NativeDisplayConnection &) = delete;
    void announce(wl_registry *, quint32 name, quint32 version);
    void removed(quint32 name);
    [[nodiscard]] bool advertised() const noexcept;
    [[nodiscard]] ext_session_lock_v1 *recoverLockSurfaces();
    [[nodiscard]] std::optional<NativePinnedDisplaySample> sample();
    [[nodiscard]] std::optional<NativePinnedDisplaySample> sample(std::chrono::milliseconds budget);
    // Independent topology and coverage only. Invalidates any previous
    // configuration snapshot and cannot provide presentation evidence.
    [[nodiscard]] std::optional<NativePinnedDisplaySample>
    topologySample(NativeDisplayWait *wait = nullptr);
    // Maintenance trigger only. Admission still requires a fresh full snapshot.
    [[nodiscard]] bool hasLostStartupPhase();
    // Same-invocation lifetime readback only. No current frame proof.
    [[nodiscard]] bool hasCurrentHandoffPhase(const QString &compositor,
                                              NativeDisplayWait *wait = nullptr);
    [[nodiscard]] bool hasCurrentOriginalHandoff(const NativeDisplayCorrelation &restoration,
                                                 const QString &compositor,
                                                 NativeDisplayWait *wait);
    [[nodiscard]] bool admitStartup(int lease, bool ordinaryAllowed, quint32 guardPid,
                                    const QString &root, const QString &compositorInstance);
    [[nodiscard]] std::optional<NativeReplacementProtectionSample> replacementProtection();
    [[nodiscard]] bool admitReplacementProtection(int lease, quint32 guardPid,
                                                  const QString &rootInvocation,
                                                  const QString &compositorInstance);
    // Fresh read only. S17 may keep its established behavior if this compositor
    // never advertised S21. Once advertised, unknown/replaced/busy state denies
    // release/power admission; a replacement owner cannot ignore a live attempt.
    [[nodiscard]] bool securityTransitionAllowed(bool currentlySecure);
    // Must immediately follow a fresh sample from this object. Its immutable
    // native snapshot and all heads stay alive through the one-use wire apply.
    [[nodiscard]] std::optional<quint32> apply(const NativeDisplayCorrelation &,
                                               const NativeDisplayLayout &baseline,
                                               const NativeDisplayLayout &desired,
                                               linura_protected_display_interaction_v1 *protection);
    [[nodiscard]] std::optional<quint32>
    applySuccessor(const NativeDisplayCorrelation &, const NativeDisplayLayout &baseline,
                   const NativeDisplayLayout &desired, int preparation,
                   linura_protected_display_interaction_v1 *protection);
    [[nodiscard]] std::optional<quint32>
    adoptKept(const NativeDisplayCorrelation &, const NativeDisplayLayout &baseline,
              const NativeDisplayLayout &desired, const QString &material, int grant,
              quint64 sampledBoot, linura_protected_display_interaction_v1 *protection);
    [[nodiscard]] std::optional<quint32>
    restoreOriginal(const NativeDisplayCorrelation &, const NativeDisplayRestorationIntent &,
                    int originalGrant, linura_protected_display_interaction_v1 *protection);
    // Reconnection can observe a reservation, never acquire its continuation.
    [[nodiscard]] std::optional<quint32> status(const NativeDisplayCorrelation &,
                                                NativeDisplayWait *wait = nullptr);
    [[nodiscard]] std::optional<quint32> retireKeptPredecessor(const NativeDisplayCorrelation &,
                                                               const QString &material,
                                                               const QString &retirement,
                                                               const QString &comparison);
    [[nodiscard]] std::optional<quint32> finishKeptAdoption(const NativeDisplayCorrelation &,
                                                            const QString &material);
    [[nodiscard]] bool pendingKeptAdoption(const NativeDisplayCorrelation &,
                                           const QString &material) const;
    [[nodiscard]] std::optional<QString> keptAdoptionPresentation();
    [[nodiscard]] std::optional<quint64>
    decisionBootDeadline(const NativeDisplayCorrelation &) const;
    [[nodiscard]] std::optional<quint64>
    restorationBootDeadline(const NativeDisplayCorrelation &) const;
    [[nodiscard]] std::optional<quint32> decide(const NativeDisplayCorrelation &, bool confirm);

  private:
    struct KeptAdoptionDispatch final
    {
        int grant;
        QString material;
        quint64 sampledBoot;
    };
    [[nodiscard]] std::optional<quint32>
    submit(const NativeDisplayCorrelation &, const NativeDisplayLayout &baseline,
           const NativeDisplayLayout &desired, linura_protected_display_interaction_v1 *protection,
           std::optional<int> originalGrant, std::optional<int> successorPreparation = {},
           std::optional<KeptAdoptionDispatch> kept = {});
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace Linura::SecurityOwner
