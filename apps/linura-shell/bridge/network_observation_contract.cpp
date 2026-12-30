#include "network_observation_contract.h"

#include <QRegularExpression>

namespace Linura::ShellClient {
std::optional<NetworkInventoryCounts> networkInventory(const QMap<QString, QString> &fields)
{
    if (fields.size() != 5)
        return std::nullopt;
    const auto decimal = [](const QString &text) -> std::optional<quint64> {
        bool ok = false;
        const quint64 value = text.toULongLong(&ok);
        if (!ok || QString::number(value) != text)
            return std::nullopt;
        return value;
    };
    const auto active = decimal(fields.value(QStringLiteral("active_count")));
    const auto profiles = decimal(fields.value(QStringLiteral("saved_or_unsaved_profile_count")));
    const auto boot = fields.value(QStringLiteral("boot_id"));
    const auto bus = fields.value(QStringLiteral("system_bus_id"));
    const auto owner = fields.value(QStringLiteral("service_owner"));
    static const QRegularExpression uuid(
        QStringLiteral(R"(\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z)"));
    static const QRegularExpression hex(QStringLiteral(R"(\A[0-9a-f]{32}\z)"));
    if (!active || *active > 128 || !profiles || *profiles > 128 || !uuid.match(boot).hasMatch() ||
        boot == QLatin1String("00000000-0000-0000-0000-000000000000") ||
        !hex.match(bus).hasMatch() || bus == QString(32, QLatin1Char('0')) ||
        !owner.startsWith(QLatin1Char(':')) || owner.size() > 96)
        return std::nullopt;
    const auto parts = owner.mid(1).split(QLatin1Char('.'));
    if (parts.size() != 2 || decimal(parts[0]).value_or(0) == 0 || !decimal(parts[1]))
        return std::nullopt;
    return NetworkInventoryCounts{static_cast<uint>(*active), static_cast<uint>(*profiles)};
}

NetworkObservationState classifyNetworkObservation(const NetworkObservationFields &source) noexcept
{
    const auto &provider = source.provider;
    const auto &resource = source.resource;
    const auto &capability = source.capability;
    const auto &authority = source.authority;
    const auto &freshness = source.freshness;
    const quint64 observedAtMs = source.observedAtMs;
    const quint64 validForMs = source.validForMs;
    const quint64 sequence = source.sequence;
    const qint64 currentUnixMs = source.currentUnixMs;
    if (provider != QLatin1String("networkmanager") ||
        resource != QLatin1String("networkmanager:connections") ||
        capability != QLatin1String("networkmanager.connections.observe"))
        return NetworkObservationState::Untrusted;
    if (authority != QLatin1String("native-api"))
        return NetworkObservationState::Untrusted;
    if (freshness != QLatin1String("current")) {
        if (freshness == QLatin1String("stale") || freshness == QLatin1String("future"))
            return NetworkObservationState::Stale;
        return NetworkObservationState::Untrusted;
    }
    if (currentUnixMs <= 0 || observedAtMs == 0 || validForMs == 0 || validForMs > 60000 ||
        sequence == 0 || observedAtMs > static_cast<quint64>(currentUnixMs))
        return NetworkObservationState::Stale;
    const quint64 age = static_cast<quint64>(currentUnixMs) - observedAtMs;
    if (age > validForMs)
        return NetworkObservationState::Stale;
    return NetworkObservationState::ObservedOnly;
}
} // namespace Linura::ShellClient
