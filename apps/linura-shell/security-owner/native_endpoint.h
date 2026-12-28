#pragma once

#include "native_scope.h"
#include "native_network_credentials.h"
#include <QDBusArgument>
#include <QDBusContext>
#include <QDBusUnixFileDescriptor>
#include <QObject>
#include <optional>

namespace Linura::SecurityOwner {
class NativeRuntime;

struct NativeApprovalWire final
{
    QString resource, principal, request, plan, requestDigest, observationDigest, reviewDigest;
    quint32 purpose = 0;
    [[nodiscard]] std::optional<NativeApprovalScope> scope() const;
    [[nodiscard]] std::optional<NativeApprovalScope> displayScope(const QString &material,
                                                                  const QString &reason,
                                                                  quint64 deadlineUnixMs,
                                                                  quint64 deadlineBootMs) const;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativeApprovalWire &scope);
const QDBusArgument &operator>>(const QDBusArgument &wire, NativeApprovalWire &scope);

// Exact nested D-Bus scope: 12 original-request fields and 7 native target
// strings plus kernel generation, settings generation and persistence refusal.
// The received transport sender remains independent of these encoded fields.
struct NativeNetworkCredentialWire final
{
    QString resource, principal, operation, request, controlSender, systemBusId;
    QString networkManagerOwner, seat;
    QString loginSender, logindOwner;
    quint32 loginPid = 0;
    QString accessPoint;
    QString deviceObject, deviceInterface, profileObject, profileUuid, profileFingerprint;
    QString requestDigest, reviewDigest;
    quint32 deviceIfindex = 0;
    quint64 networkNamespace = 0;
    quint64 deviceGeneration = 0;
    quint64 settingsVersion = 0;
    quint64 observationGeneration = 0;
    bool persistRequested = false;
    [[nodiscard]] std::optional<NativeNetworkCredentialScope> scope() const;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativeNetworkCredentialWire &scope);
const QDBusArgument &operator>>(const QDBusArgument &wire, NativeNetworkCredentialWire &scope);

struct NativeLockObservationWire final
{
    QString resource;
    bool secure = false;
    quint64 sampledBootMs = 0;
    // The native sample is conservative (probe start), suspend-inclusive and
    // exclusive at two seconds. Transport clients must preserve this deadline.
    [[nodiscard]] bool freshAtBootMs(quint64 now) const;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativeLockObservationWire &observation);
const QDBusArgument &operator>>(const QDBusArgument &wire, NativeLockObservationWire &observation);

// Read-only proof of the protected per-UID security supervisor and its
// independently attested active login. This system unit is NOT itself proven
// to be a member of the graphical login's logind Session. No write authority.
struct NativeBacklightOwnerWire final
{
    QString sessionLock;
    quint64 sampledBootMs = 0;
    QString compositor, seat;
    quint64 topologyGeneration = 0, securityEpoch = 0;
    bool secure = false;
    [[nodiscard]] bool freshAtBootMs(quint64 now) const;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativeBacklightOwnerWire &observation);
const QDBusArgument &operator>>(const QDBusArgument &wire, NativeBacklightOwnerWire &observation);

struct NativePowerPermissionWire final
{
    QString resource, availability;
    quint64 sampledBootMs = 0;
    [[nodiscard]] bool freshAtBootMs(quint64 now) const;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativePowerPermissionWire &observation);
const QDBusArgument &operator>>(const QDBusArgument &wire, NativePowerPermissionWire &observation);

struct NativeDisplayObservationWire final
{
    QString resource, compositor, seat;
    quint64 sampledBootMs = 0;
    QString topology, monitors;
    bool secure = false;
};
QDBusArgument &operator<<(QDBusArgument &wire, const NativeDisplayObservationWire &observation);
const QDBusArgument &operator>>(const QDBusArgument &wire,
                                NativeDisplayObservationWire &observation);

struct NativePreparedDisplayObservationWire final
{
    NativeDisplayObservationWire sample;
    QString sampleDigest;
    QString recoveryPreimage;
};
QDBusArgument &operator<<(QDBusArgument &wire,
                          const NativePreparedDisplayObservationWire &observation);
const QDBusArgument &operator>>(const QDBusArgument &wire,
                                NativePreparedDisplayObservationWire &observation);

struct NativeDisplayAttemptQueryWire final
{
    QString intent, transaction, effectDigest, dispatchDigest;
    quint64 deadlineUnixMs = 0;
};
QDBusArgument &operator<<(QDBusArgument &, const NativeDisplayAttemptQueryWire &);
const QDBusArgument &operator>>(const QDBusArgument &, NativeDisplayAttemptQueryWire &);
struct NativeDisplayAttemptObservationWire final
{
    QString lock, topology, transaction;
    quint64 deadlineUnixMs = 0, sampledBootMs = 0;
    quint32 phase = 7;
    bool secure = false;
};
QDBusArgument &operator<<(QDBusArgument &, const NativeDisplayAttemptObservationWire &);
const QDBusArgument &operator>>(const QDBusArgument &, NativeDisplayAttemptObservationWire &);

// Adapter only, on the owner's authenticated canonical system-bus connection.
// It owns no planner/policy/prepare logic. The runtime checks the actual message
// sender against the independently supervised Control or session executor.
class NativeEndpoint final : public QObject, protected QDBusContext
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.linura.SecurityOwner1")
    Q_CLASSINFO(
        "D-Bus Introspection",
        ""
        "<interface name=\"org.linura.SecurityOwner1\">"
        "<annotation name=\"org.linura.ContractId\" value=\"dbus.org.linura.SecurityOwner1\"/>"
        "<annotation name=\"org.linura.ContractVersion\" value=\"1\"/>"
        "<annotation name=\"org.linura.Stability\" value=\"experimental\"/>"
        "<method name=\"ArmApproval\"><arg name=\"scope\" type=\"(sssssssu)\" direction=\"in\"/>"
        "<arg name=\"armed\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ConsumeApproval\"><arg name=\"scope\" type=\"(sssssssu)\" "
        "direction=\"in\"/>"
        "<arg name=\"consumed\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CancelApproval\"/>"
        "<method name=\"RetireDisplayForSecurity\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/><arg name=\"ready\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ArmDisplayApproval\"><arg name=\"scope\" type=\"(sssssssu)\" "
        "direction=\"in\"/>"
        "<arg name=\"material\" type=\"s\" direction=\"in\"/><arg name=\"reason\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"deadline_unix_ms\" type=\"t\" direction=\"in\"/><arg "
        "name=\"deadline_boot_ms\" type=\"t\" direction=\"in\"/><arg name=\"armed\" "
        "type=\"b\" direction=\"out\"/></method>"
        "<method name=\"DisplayApprovalReady\"><arg name=\"scope\" type=\"(sssssssu)\" "
        "direction=\"in\"/>"
        "<arg name=\"material\" type=\"s\" direction=\"in\"/><arg name=\"reason\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"deadline_unix_ms\" type=\"t\" direction=\"in\"/><arg "
        "name=\"deadline_boot_ms\" type=\"t\" direction=\"in\"/><arg name=\"ready\" "
        "type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ConsumeDisplayApproval\"><arg name=\"scope\" type=\"(sssssssu)\" "
        "direction=\"in\"/>"
        "<arg name=\"material\" type=\"s\" direction=\"in\"/><arg name=\"reason\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"deadline_unix_ms\" type=\"t\" direction=\"in\"/><arg "
        "name=\"deadline_boot_ms\" type=\"t\" direction=\"in\"/><arg name=\"consumed\" "
        "type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CancelDisplayApproval\"><arg name=\"scope\" type=\"(sssssssu)\" "
        "direction=\"in\"/><arg name=\"material\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"reason\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"deadline_unix_ms\" type=\"t\" direction=\"in\"/><arg "
        "name=\"deadline_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"cancelled\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ArmDisplayDecision\"><arg name=\"principal\" type=\"s\" "
        "direction=\"in\"/><arg name=\"request\" type=\"s\" direction=\"in\"/><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"decision_digest\" type=\"s\" "
        "direction=\"in\"/><arg name=\"confirm\" type=\"b\" direction=\"in\"/><arg "
        "name=\"accepted\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"DisplayDecisionReady\"><arg name=\"principal\" type=\"s\" "
        "direction=\"in\"/><arg name=\"request\" type=\"s\" direction=\"in\"/><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"decision_digest\" type=\"s\" "
        "direction=\"in\"/><arg name=\"confirm\" type=\"b\" direction=\"in\"/><arg "
        "name=\"accepted\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ConsumeDisplayDecision\"><arg name=\"principal\" type=\"s\" "
        "direction=\"in\"/><arg name=\"request\" type=\"s\" direction=\"in\"/><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"decision_digest\" type=\"s\" "
        "direction=\"in\"/><arg name=\"confirm\" type=\"b\" direction=\"in\"/><arg "
        "name=\"accepted\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CancelDisplayDecision\"><arg name=\"principal\" type=\"s\" "
        "direction=\"in\"/><arg name=\"request\" type=\"s\" direction=\"in\"/><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"decision_digest\" type=\"s\" "
        "direction=\"in\"/><arg name=\"confirm\" type=\"b\" direction=\"in\"/><arg "
        "name=\"accepted\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"ArmNetworkCredential\">"
        "<arg name=\"scope\" type=\"((ssssssssssus)(sssssssuttttb))\" direction=\"in\"/>"
        "<arg name=\"armed\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CancelNetworkCredential\">"
        "<arg name=\"scope\" type=\"((ssssssssssus)(sssssssuttttb))\" direction=\"in\"/>"
        "</method>"
        "<method name=\"ObserveLock\"><arg name=\"observation\" type=\"(sbt)\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveDisplay\"><arg name=\"observation\" type=\"(ssstssb)\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObservePreparedDisplay\"><arg name=\"observation\" type=\"((ssstssb)ss)\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveKeptDisplayProtection\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveKeptAdoptionPresentation\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveOriginalDisplayPresentation\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveNativeDisplayHandoff\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveNativeDisplayCurrent\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveOrdinaryDisplayHandoff\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveOrdinaryDisplayCurrent\"><arg name=\"facts\" type=\"s\" "
        "direction=\"out\"/></method>"
        "<method name=\"ObserveDisplayAttempt\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"observation\" type=\"(sssttub)\" "
        "direction=\"out\"/></method>"
        "<method name=\"DispatchPreparedDisplay\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"native_baseline_guard\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"DispatchPreparedSuccessorDisplay\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"native_baseline_guard\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"preparation\" type=\"ay\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"AdoptKeptDisplay\"><arg name=\"query\" type=\"(sssst)\" direction=\"in\"/>"
        "<arg name=\"sample_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"FinishKeptAdoption\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RetireKeptPredecessor\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"retirement_dispatch\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"comparison\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RestoreOriginalDisplay\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"original_grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"QuiesceOriginalDisplayFinalization\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"terminal_grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"SpendOrdinaryDisplayRelease\"><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"accepted\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"SpendOriginalDisplayNativeRelease\"><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"sample_digest\" type=\"s\" "
        "direction=\"in\"/><arg name=\"sampled_boot_ms\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"control_version\" type=\"t\" direction=\"in\"/>"
        "<arg name=\"control_binding\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"control_observation\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"native_grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RetireOriginalDisplayCurrent\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RetireOrdinaryDisplayCurrent\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"CommitOriginalDisplayCurrent\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"CommitOrdinaryDisplayCurrent\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RetireOriginalDisplayPower\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"RetireOrdinaryDisplayPower\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/>"
        "<arg name=\"preparation_digest\" type=\"s\" direction=\"in\"/><arg name=\"preparation\" "
        "type=\"ay\" direction=\"in\"/><arg name=\"phase\" "
        "type=\"u\" direction=\"out\"/></method>"
        "<method name=\"TransferOriginalDisplayCompletion\"><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"preparation_digest\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"completion_grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"TransferOrdinaryDisplayCompletion\"><arg name=\"query\" "
        "type=\"(sssst)\" direction=\"in\"/><arg name=\"preparation_digest\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"completion_grant\" type=\"h\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"ContinuePreparedDisplay\"><arg name=\"query\" type=\"(sssst)\" "
        "direction=\"in\"/><arg name=\"decision_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"protected_decision_digest\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"confirm\" type=\"b\" direction=\"in\"/>"
        "<arg name=\"phase\" type=\"u\" direction=\"out\"/></method>"
        "<method name=\"ObserveBacklightOwner\">"
        "<arg name=\"observation\" type=\"(stssttb)\" direction=\"out\"/></method>"
        "<method name=\"ObservePowerPermission\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"observation\" type=\"(sst)\" direction=\"out\"/></method>"
        "<method name=\"FencePreparedTransition\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"fenced\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CancelUndispatchedTransition\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"cancelled\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CommitVerifiedTransition\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"committed\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"FenceSleepEntry\"><arg name=\"event\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"lock\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"fenced\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"DispatchPreparedLock\"><arg name=\"resource\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"secure\" type=\"b\" direction=\"in\"/><arg name=\"dispatched\" type=\"b\" "
        "direction=\"out\"/></method>"
        "<method name=\"VerifyReleased\"><arg name=\"resource\" type=\"s\" direction=\"in\"/>"
        "<arg name=\"verified\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"RetainedVerifiedRelease\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"retained\" type=\"b\" direction=\"out\"/></method>"
        "<method name=\"CommitVerifiedRelease\"><arg name=\"resource\" type=\"s\" "
        "direction=\"in\"/>"
        "<arg name=\"committed\" type=\"b\" direction=\"out\"/></method>"
        "<signal name=\"ApprovalInteractionCompleted\"/>"
        "</interface>")
  public:
    explicit NativeEndpoint(NativeRuntime &runtime);
    [[nodiscard]] static QString objectPath();
    static void registerWireTypes();

  public Q_SLOTS:
    bool ArmApproval(const NativeApprovalWire &scope);
    bool ConsumeApproval(const NativeApprovalWire &scope);
    void CancelApproval();
    bool RetireDisplayForSecurity(const QString &resource);
    bool ArmDisplayApproval(const NativeApprovalWire &, const QString &material,
                            const QString &reason, quint64 deadline_unix_ms,
                            quint64 deadline_boot_ms);
    bool DisplayApprovalReady(const NativeApprovalWire &, const QString &material,
                              const QString &reason, quint64 deadline_unix_ms,
                              quint64 deadline_boot_ms);
    bool ConsumeDisplayApproval(const NativeApprovalWire &, const QString &material,
                                const QString &reason, quint64 deadline_unix_ms,
                                quint64 deadline_boot_ms);
    bool CancelDisplayApproval(const NativeApprovalWire &, const QString &material,
                               const QString &reason, quint64 deadline_unix_ms,
                               quint64 deadline_boot_ms);
    bool ArmNetworkCredential(const NativeNetworkCredentialWire &scope);
    void CancelNetworkCredential(const NativeNetworkCredentialWire &scope);
    NativeLockObservationWire ObserveLock();
    bool ArmDisplayDecision(const QString &principal, const QString &request,
                            const NativeDisplayAttemptQueryWire &, const QString &decisionDigest,
                            bool confirm);
    bool DisplayDecisionReady(const QString &principal, const QString &request,
                              const NativeDisplayAttemptQueryWire &, const QString &decisionDigest,
                              bool confirm);
    bool ConsumeDisplayDecision(const QString &principal, const QString &request,
                                const NativeDisplayAttemptQueryWire &,
                                const QString &decisionDigest, bool confirm);
    bool CancelDisplayDecision(const QString &principal, const QString &request,
                               const NativeDisplayAttemptQueryWire &, const QString &decisionDigest,
                               bool confirm);
    NativeDisplayObservationWire ObserveDisplay();
    QString ObserveKeptDisplayProtection();
    QString ObserveKeptAdoptionPresentation();
    NativePreparedDisplayObservationWire ObservePreparedDisplay();
    QString ObserveOriginalDisplayPresentation();
    QString ObserveNativeDisplayHandoff();
    QString ObserveOrdinaryDisplayHandoff();
    QString ObserveOrdinaryDisplayCurrent();
    QString ObserveNativeDisplayCurrent();
    NativeDisplayAttemptObservationWire
    ObserveDisplayAttempt(const NativeDisplayAttemptQueryWire &);
    quint32 DispatchPreparedDisplay(const NativeDisplayAttemptQueryWire &,
                                    const QString &sample_digest, quint64 sampled_boot_ms,
                                    const QString &native_baseline_guard);
    quint32 DispatchPreparedSuccessorDisplay(const NativeDisplayAttemptQueryWire &,
                                             const QString &sample_digest, quint64 sampled_boot_ms,
                                             const QString &native_baseline_guard,
                                             const QByteArray &preparation);
    quint32 AdoptKeptDisplay(const NativeDisplayAttemptQueryWire &, const QString &sample_digest,
                             quint64 sampled_boot_ms, const QDBusUnixFileDescriptor &grant);
    quint32 RetireKeptPredecessor(const NativeDisplayAttemptQueryWire &query,
                                  const QString &retirement_dispatch, const QString &comparison);
    quint32 FinishKeptAdoption(const NativeDisplayAttemptQueryWire &);
    quint32 RestoreOriginalDisplay(const NativeDisplayAttemptQueryWire &,
                                   const QString &sample_digest, quint64 sampled_boot_ms,
                                   const QDBusUnixFileDescriptor &original_grant);
    quint32 QuiesceOriginalDisplayFinalization(const NativeDisplayAttemptQueryWire &,
                                               const QString &sample_digest,
                                               quint64 sampled_boot_ms,
                                               const QDBusUnixFileDescriptor &terminal_grant);
    bool SpendOrdinaryDisplayRelease(const NativeDisplayAttemptQueryWire &,
                                     const QString &sample_digest, quint64 sampled_boot_ms,
                                     const QDBusUnixFileDescriptor &grant);
    quint32 SpendOriginalDisplayNativeRelease(const NativeDisplayAttemptQueryWire &,
                                              const QString &sample_digest, quint64 sampled_boot_ms,
                                              quint64 control_version,
                                              const QString &control_binding,
                                              const QString &control_observation,
                                              const QDBusUnixFileDescriptor &native_grant);
    quint32 RetireOriginalDisplayCurrent(const NativeDisplayAttemptQueryWire &,
                                         const QString &preparationDigest,
                                         const QByteArray &preparation);
    quint32 RetireOrdinaryDisplayCurrent(const NativeDisplayAttemptQueryWire &,
                                         const QString &preparationDigest,
                                         const QByteArray &preparation);
    quint32 CommitOriginalDisplayCurrent(const NativeDisplayAttemptQueryWire &,
                                         const QString &preparationDigest,
                                         const QByteArray &preparation);
    quint32 CommitOrdinaryDisplayCurrent(const NativeDisplayAttemptQueryWire &,
                                         const QString &preparationDigest,
                                         const QByteArray &preparation);
    quint32 RetireOriginalDisplayPower(const NativeDisplayAttemptQueryWire &,
                                       const QString &preparationDigest,
                                       const QByteArray &preparation);
    quint32 RetireOrdinaryDisplayPower(const NativeDisplayAttemptQueryWire &,
                                       const QString &preparationDigest,
                                       const QByteArray &preparation);
    quint32 TransferOrdinaryDisplayCompletion(const NativeDisplayAttemptQueryWire &,
                                              const QString &, const QDBusUnixFileDescriptor &);
    quint32 TransferOriginalDisplayCompletion(const NativeDisplayAttemptQueryWire &,
                                              const QString &preparationDigest,
                                              const QDBusUnixFileDescriptor &completionGrant);
    quint32 ContinuePreparedDisplay(const NativeDisplayAttemptQueryWire &,
                                    const QString &decision_digest,
                                    const QString &protected_decision_digest, bool confirm);
    NativeBacklightOwnerWire ObserveBacklightOwner();
    NativePowerPermissionWire ObservePowerPermission(const QString &resource);
    bool FencePreparedTransition(const QString &resource);
    bool CancelUndispatchedTransition(const QString &resource);
    bool CommitVerifiedTransition(const QString &resource);
    bool FenceSleepEntry(const QString &event, const QString &lock);
    bool DispatchPreparedLock(const QString &resource, bool secure);
    bool VerifyReleased(const QString &resource);
    bool RetainedVerifiedRelease(const QString &resource);
    bool CommitVerifiedRelease(const QString &resource);

  Q_SIGNALS:
    void ApprovalInteractionCompleted();

  private:
    NativeRuntime &runtime_;
};

} // namespace Linura::SecurityOwner

Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeApprovalWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeNetworkCredentialWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeLockObservationWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativePowerPermissionWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeDisplayObservationWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativePreparedDisplayObservationWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeDisplayAttemptQueryWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeDisplayAttemptObservationWire)
Q_DECLARE_METATYPE(Linura::SecurityOwner::NativeBacklightOwnerWire)
