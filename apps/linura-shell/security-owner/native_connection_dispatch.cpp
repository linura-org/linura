#include "native_connection_dispatch.h"

#include "native_network_credentials.h"

#include <QDBusArgument>
#include <QDBusObjectPath>
#include <QElapsedTimer>
#include <QMap>
#include <QMetaType>
#include <QVariant>

#include <unistd.h>

#include <utility>

namespace Linura::SecurityOwner {
namespace {
constexpr int ConnectionReplyDeadlineMs = 500;
constexpr qint64 ConnectionTotalDeadlineMs = 2500;

// Never deserialize an a{ss} through a QMap conversion which might silently
// collapse duplicate permission keys. A conflicting "no" must not become "yes".
std::optional<QMap<QString, QString>> readPermissions(const QDBusMessage &reply)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QLatin1String("a{ss}") ||
        reply.arguments().size() != 1)
        return std::nullopt;
    const QVariant value = reply.arguments().first();
    if (value.metaType() != QMetaType::fromType<QDBusArgument>())
        return std::nullopt;
    const QDBusArgument argument = value.value<QDBusArgument>();
    QMap<QString, QString> permissions;
    argument.beginMap();
    while (!argument.atEnd()) {
        if (permissions.size() >= 128)
            return std::nullopt;
        QString action;
        QString decision;
        argument.beginMapEntry();
        argument >> action >> decision;
        argument.endMapEntry();
        if (action.isEmpty() || action.size() > 160 || decision.isEmpty() || decision.size() > 32 ||
            permissions.contains(action))
            return std::nullopt;
        permissions.insert(action, decision);
    }
    argument.endMap();
    return permissions.isEmpty() ? std::nullopt : std::optional{permissions};
}
} // namespace

bool NativeConnectionDispatchAttempt::permits(const NativeConnectionMethod &method,
                                              const QDBusMessage &reply)
{
    // Only the synchronous reply to the pinned unique destination is
    // eligible. Qt can omit service() here. An explicit mismatch still
    // fails, and dispatch reattests the supervised peer after each call.
    if (!nativeNetworkReplySource(method.message().service(), reply.service()))
        return false;
    const auto permissions = readPermissions(reply);
    return permissions && nativeConnectionPermissionGranted(*permissions);
}

NativeConnectionDispatchResult
NativeConnectionDispatchAttempt::classify(const NativeConnectionMethod &method,
                                          const QDBusMessage &reply)
{
    using Status = NativeConnectionDispatchDisposition;
    const NativeConnectionDispatchResult unknown{Status::Indeterminate, std::nullopt};
    const auto owner = method.message().service();
    if (reply.type() != QDBusMessage::ReplyMessage ||
        !nativeNetworkReplySource(owner, reply.service()))
        return unknown;
    if (method.mutation() == NativeConnectionMutation::Deactivate) {
        if (!reply.signature().isEmpty() || !reply.arguments().isEmpty())
            return unknown;
        return {Status::Dispatched, std::nullopt};
    }
    if (reply.signature() != QLatin1String("o") || reply.arguments().size() != 1)
        return unknown;
    const QVariant argument = reply.arguments().first();
    if (argument.metaType() != QMetaType::fromType<QDBusObjectPath>())
        return unknown;
    const QString active = argument.value<QDBusObjectPath>().path();
    if (!NativeConnectionMethod::deactivate(owner, active))
        return unknown;
    return {Status::Dispatched, active};
}

NativeConnectionDispatchAttempt::NativeConnectionDispatchAttempt(NativeLockIdentity lock,
                                                                 NativePeerIdentity manager,
                                                                 NativeConnectionMethod method)
    : lock_(std::move(lock)), manager_(std::move(manager)), method_(std::move(method))
{}

NativeConnectionDispatchAttempt::NativeConnectionDispatchAttempt(
    NativeConnectionDispatchAttempt &&other) noexcept
    : lock_(std::move(other.lock_)), manager_(std::move(other.manager_)),
      method_(std::move(other.method_)), spent_(std::exchange(other.spent_, true))
{}

std::optional<NativeConnectionMethod>
NativeConnectionDispatchAttempt::spend(const NativeLockIdentity &lock,
                                       const NativePeerIdentity &manager)
{
    const bool alreadySpent = std::exchange(spent_, true);
    if (alreadySpent || lock != lock_ || manager != manager_)
        return std::nullopt;
    if (lock.uid == 0 || lock.generation == 0 || lock.createdMonotonicUs == 0)
        return std::nullopt;
    if (lock.boot.isEmpty() || lock.session.isEmpty() || lock.resource.isEmpty() ||
        lock.ownerInvocation.isEmpty())
        return std::nullopt;
    if (manager.uid != 0 || manager.pid <= 1 || manager.serviceInvocation.isEmpty() ||
        manager.uniqueOwner.isEmpty())
        return std::nullopt;
    if (method_.message().service() != manager.uniqueOwner)
        return std::nullopt;
    return method_;
}

NativeConnectionDispatchResult
NativeConnectionDispatchAttempt::dispatch(const PeerGuard &peers,
                                          const NativeLockIdentity &liveLock,
                                          const NativePeerIdentity &liveNetworkManager)
{
    QElapsedTimer elapsed;
    elapsed.start();
    const auto method = spend(liveLock, liveNetworkManager);
    if (!method || getuid() == 0 || geteuid() == 0 ||
        static_cast<quint32>(getuid()) != liveLock.uid ||
        static_cast<quint32>(geteuid()) != liveLock.uid ||
        !peers.nativeConnection().isConnected() ||
        !peers.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, liveNetworkManager))
        return {NativeConnectionDispatchDisposition::RejectedBeforeDispatch, std::nullopt};

    // NetworkManager evaluates GetPermissions for THIS original-user sender,
    // not a privileged Control process or a claimed user in an RPC payload.
    QDBusMessage permissionsQuery = QDBusMessage::createMethodCall(
        liveNetworkManager.uniqueOwner, QStringLiteral("/org/freedesktop/NetworkManager"),
        QStringLiteral("org.freedesktop.NetworkManager"), QStringLiteral("GetPermissions"));
    permissionsQuery.setAutoStartService(false);
    QElapsedTimer roundTrip;
    roundTrip.start();
    const auto permissionReply =
        peers.nativeConnection().call(permissionsQuery, QDBus::Block, ConnectionReplyDeadlineMs);
    if (roundTrip.elapsed() >= ConnectionReplyDeadlineMs || !permits(*method, permissionReply) ||
        !peers.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, liveNetworkManager) ||
        elapsed.elapsed() >= ConnectionTotalDeadlineMs - ConnectionReplyDeadlineMs)
        return {NativeConnectionDispatchDisposition::RejectedBeforeDispatch, std::nullopt};

    // One fixed typed NetworkManager call. A timeout, malformed acknowledgement
    // or daemon replacement means an indeterminate attempted effect: NEVER retry.
    roundTrip.restart();
    const auto reply =
        peers.nativeConnection().call(method->message(), QDBus::Block, ConnectionReplyDeadlineMs);
    if (roundTrip.elapsed() >= ConnectionReplyDeadlineMs ||
        !peers.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, liveNetworkManager) ||
        elapsed.elapsed() >= ConnectionTotalDeadlineMs)
        return {NativeConnectionDispatchDisposition::Indeterminate, std::nullopt};
    return classify(*method, reply);
}

} // namespace Linura::SecurityOwner
