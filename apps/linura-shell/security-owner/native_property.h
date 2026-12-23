#pragma once

#include "native_probe_progress.h"

#include <QDBusReply>
#include <QDBusConnection>
#include <QDBusObjectPath>
#include <QDBusPendingCall>
#include <QDBusVariant>
#include <QElapsedTimer>
#include <QSet>
#include <QStringList>
#include <QVariantMap>
#include <algorithm>
#include <array>
#include <limits>
#include <optional>
#include <type_traits>
#include <utility>
#include <vector>

namespace Linura::SecurityOwner {

// Shared private wire mechanism. The caller supplies its already-bounded call
// and independently attested owner/path. Each consumer still validates exact
// field types/values and obtains fresh replies for revalidation.
template <class Call>
[[nodiscard]] std::optional<QVariant>
readNativeDBusProperty(const Call &call, const QString &owner, const QString &object,
                       const QString &interface, const QString &name)
{
    const QDBusReply<QDBusVariant> reply(
        call(owner, object, QStringLiteral("org.freedesktop.DBus.Properties"),
             QStringLiteral("Get"), QList<QVariant>{interface, name}));
    if (!reply.isValid())
        return std::nullopt;
    return reply.value().variant();
}

struct NativeBusOwners
{
    std::array<QString, 2> names;
    std::array<quint32, 2> users;
    bool operator==(const NativeBusOwners &) const = default;
};

// Resolve both well-known names before asking the bus for the two kernel
// UIDs. Never mix a well-known name with a later connection's credentials.
[[nodiscard]] inline std::optional<NativeBusOwners>
readNativeBusOwners(const QDBusConnection &connection, QElapsedTimer &budget,
                    const std::array<QString, 2> &services, qint64 probeBudgetMs, int callBudgetMs,
                    const NativeProbeProgress &progress = {})
{
    if (!budget.isValid() || probeBudgetMs <= 0 || callBudgetMs <= 0)
        return std::nullopt;
    const auto read = [&]<class T>(const QString &method, const std::array<QString, 2> &arguments,
                                   std::array<T, 2> &result) {
        std::vector<QDBusPendingCall> pending;
        const QString bus = QStringLiteral("org.freedesktop.DBus");
        for (const auto &argument : arguments) {
            if (progress)
                progress();
            const auto remaining = probeBudgetMs - budget.elapsed();
            if (remaining <= 0 || argument.isEmpty() || argument.size() > 255)
                return false;
            auto request = QDBusMessage::createMethodCall(
                bus, QStringLiteral("/org/freedesktop/DBus"), bus, method);
            request.setArguments({argument});
            const auto timeout = static_cast<int>(std::min<qint64>(remaining, callBudgetMs));
            pending.push_back(connection.asyncCall(request, timeout));
        }
        for (std::size_t i = 0; i < pending.size(); ++i) {
            if (progress)
                progress();
            if (budget.elapsed() >= probeBudgetMs)
                return false;
            pending[i].waitForFinished();
            const auto message = pending[i].reply();
            const QDBusReply<T> reply(message);
            if (!reply.isValid() || budget.elapsed() >= probeBudgetMs ||
                (!message.service().isEmpty() && message.service() != bus))
                return false;
            result[i] = reply.value();
        }
        return true;
    };
    NativeBusOwners owners;
    if (!read(QStringLiteral("GetNameOwner"), services, owners.names))
        return std::nullopt;
    for (const auto &name : owners.names) {
        if (name.size() > 128 || !name.startsWith(QLatin1Char(':')))
            return std::nullopt;
    }
    if (!read(QStringLiteral("GetConnectionUnixUser"), owners.names, owners.users))
        return std::nullopt;
    return owners;
}

// Only the initial session/PID lookup and GetUnit are independent. Both use
// already authenticated destinations. Never start the property rounds until
// both replies pass, or pipeline the later identity revalidation with them.
template <class Identity>
[[nodiscard]] std::optional<std::pair<Identity, QString>>
readNativeIdentityAndUnit(const QDBusConnection &connection, QElapsedTimer &budget,
                          const QDBusMessage &identity, const QString &systemdOwner,
                          const QString &unit, qint64 probeBudgetMs, int callBudgetMs,
                          const NativeProbeProgress &progress = {})
{
    static_assert(std::is_same_v<Identity, QDBusObjectPath> || std::is_same_v<Identity, quint32>);
    if (!budget.isValid() || probeBudgetMs <= 0 || callBudgetMs <= 0 ||
        !systemdOwner.startsWith(QLatin1Char(':')) || systemdOwner.size() > 128 || unit.isEmpty() ||
        unit.size() > 255)
        return std::nullopt;
    if constexpr (std::is_same_v<Identity, QDBusObjectPath>) {
        if (!identity.service().startsWith(QLatin1Char(':')) || identity.service().size() > 128 ||
            identity.member() != QLatin1String("GetSessionByPID"))
            return std::nullopt;
    } else if (identity.service() != QLatin1String("org.freedesktop.DBus") ||
               identity.member() != QLatin1String("GetConnectionUnixProcessID")) {
        return std::nullopt;
    }
    auto lookup = QDBusMessage::createMethodCall(
        systemdOwner, QStringLiteral("/org/freedesktop/systemd1"),
        QStringLiteral("org.freedesktop.systemd1.Manager"), QStringLiteral("GetUnit"));
    lookup.setArguments({unit});
    const auto queue = [&](const QDBusMessage &request) -> std::optional<QDBusPendingCall> {
        if (progress)
            progress();
        const auto remaining = probeBudgetMs - budget.elapsed();
        if (remaining <= 0)
            return std::nullopt;
        const auto timeout = static_cast<int>(std::min<qint64>(remaining, callBudgetMs));
        return connection.asyncCall(request, timeout);
    };
    auto first = queue(identity);
    if (!first)
        return std::nullopt;
    auto second = queue(lookup);
    if (!second)
        return std::nullopt;
    const auto read = [&]<class T>(QDBusPendingCall &call, const QString &owner, T &value) {
        if (progress)
            progress();
        if (budget.elapsed() >= probeBudgetMs)
            return false;
        call.waitForFinished();
        const auto message = call.reply();
        const QDBusReply<T> reply(message);
        if (!reply.isValid() || budget.elapsed() >= probeBudgetMs ||
            (!message.service().isEmpty() && message.service() != owner))
            return false;
        value = reply.value();
        return true;
    };
    Identity result{};
    QDBusObjectPath path;
    if (!read(*first, identity.service(), result) || !read(*second, systemdOwner, path) ||
        path.path().size() > 256 ||
        !path.path().startsWith(QLatin1String("/org/freedesktop/systemd1/unit/")))
        return std::nullopt;
    return std::pair{result, path.path()};
}

struct NativePropertyGroup
{
    QString owner;
    QString object;
    QString interface;
    QStringList names;
};

// One bounded read-only batch on already attested unique connections. Queue
// every fixed Properties.Get before waiting: serial round trips must not consume
// the owner's event loop while Control is waiting for this compound probe.
// Each pending call starts its own unchanged timeout at admission; neither a
// wait nor a later reply resets that timeout or the caller's aggregate clock.
template <std::size_t N>
[[nodiscard]] std::optional<std::array<QVariantMap, N>>
readNativePropertyGroups(const QDBusConnection &connection, QElapsedTimer &budget,
                         const std::array<NativePropertyGroup, N> &groups, qint64 probeBudgetMs,
                         qint64 callBudgetMs, const NativeProbeProgress &progress = {})
{
    static_assert(N > 0 && N <= 3);
    if (!budget.isValid() || probeBudgetMs <= 0 || callBudgetMs <= 0 ||
        callBudgetMs > std::numeric_limits<int>::max() || budget.elapsed() >= probeBudgetMs)
        return std::nullopt;
    qsizetype count = 0;
    for (const auto &[owner, object, interface, names] : groups) {
        if (!owner.startsWith(QLatin1Char(':')) || owner.size() > 128 || object.isEmpty() ||
            interface.isEmpty() || names.isEmpty() || names.size() > 32 - count)
            return std::nullopt;
        count += names.size();
        QSet<QString> unique;
        for (const auto &name : names) {
            if (name.isEmpty() || name.size() > 128 || unique.contains(name))
                return std::nullopt;
            unique.insert(name);
        }
    }
    if (progress)
        progress();
    struct Pending
    {
        std::size_t group;
        QString name;
        QDBusPendingCall call;
    };
    std::vector<Pending> pending;
    pending.reserve(static_cast<std::size_t>(count));
    for (std::size_t index = 0; index < N; ++index) {
        const auto &[owner, object, interface, names] = groups[index];
        for (const auto &name : names) {
            const auto remaining = probeBudgetMs - budget.elapsed();
            if (remaining <= 0)
                return std::nullopt;
            auto request = QDBusMessage::createMethodCall(
                owner, object, QStringLiteral("org.freedesktop.DBus.Properties"),
                QStringLiteral("Get"));
            request.setArguments({interface, name});
            const auto timeout = static_cast<int>(std::min(remaining, callBudgetMs));
            pending.push_back({index, name, connection.asyncCall(request, timeout)});
        }
    }
    std::array<QVariantMap, N> values;
    for (auto &[index, name, call] : pending) {
        if (progress)
            progress();
        if (budget.elapsed() >= probeBudgetMs)
            return std::nullopt;
        call.waitForFinished();
        const auto message = call.reply();
        const QDBusReply<QDBusVariant> reply(message);
        if (budget.elapsed() >= probeBudgetMs || !reply.isValid() ||
            (!message.service().isEmpty() && message.service() != groups[index].owner))
            return std::nullopt;
        values[index].insert(name, reply.value().variant());
    }
    return values; // Never return a partial batch or retain it across probes.
}

[[nodiscard]] inline std::optional<QVariantMap>
readNativeDBusProperties(const QDBusConnection &connection, QElapsedTimer &budget,
                         const QString &owner, const QString &object, const QString &interface,
                         const QStringList &names, qint64 probeBudgetMs, qint64 callBudgetMs,
                         const NativeProbeProgress &progress = {})
{
    const std::array groups{NativePropertyGroup{owner, object, interface, names}};
    auto values =
        readNativePropertyGroups(connection, budget, groups, probeBudgetMs, callBudgetMs, progress);
    if (!values)
        return std::nullopt;
    return std::move(values->front());
}

} // namespace Linura::SecurityOwner
