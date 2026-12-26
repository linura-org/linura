#include "network_observation_contract.h"

#include <QCoreApplication>

#include <cassert>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    using namespace Linura::ShellClient;
    using State = NetworkObservationState;

    const QString provider = QStringLiteral("networkmanager");
    const QString resource = QStringLiteral("networkmanager:connections");
    const QString capability = QStringLiteral("networkmanager.connections.observe");
    const QString native = QStringLiteral("native-api");
    const QString current = QStringLiteral("current");

    auto result = [&](const QString &p, const QString &r, const QString &c, const QString &a,
                      const QString &f, quint64 at, quint64 valid, quint64 sequence, qint64 now) {
        return classifyNetworkObservation({p, r, c, a, f, at, valid, sequence, now});
    };
    assert(result(provider, resource, capability, native, current, 900, 200, 1, 1000) ==
           State::ObservedOnly);
    assert(result(provider, resource, capability, native, current, 0, 1000, 1, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, QStringLiteral("synthetic-test"),
                  QStringLiteral("stale"), 900, 200, 1, 1000) == State::Untrusted);
    assert(result(provider, resource, capability, native, current, 700, 200, 1, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, native, current, 1001, 200, 1, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, native, current, 900, 0, 1, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, native, current, 900, 200, 0, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, native, current, 900, 60001, 1, 1000) ==
           State::Stale);
    assert(result(provider, resource, capability, QStringLiteral("synthetic-test"), current, 900,
                  200, 1, 1000) == State::Untrusted);
    assert(result(provider, resource, capability, native, QStringLiteral("future"), 900, 200, 1,
                  1000) == State::Stale);
    assert(result(QStringLiteral("other"), resource, capability, native, current, 900, 200, 1,
                  1000) == State::Untrusted);
    assert(result(provider, QStringLiteral("networkmanager:profile:9"), capability, native, current,
                  900, 200, 1, 1000) == State::Untrusted);
    assert(result(provider, resource, QStringLiteral("networkmanager.profile.update"), native,
                  current, 900, 200, 1, 1000) == State::Untrusted);
    const QMap<QString, QString> fields{{"active_count", "0"},
                                        {"saved_or_unsaved_profile_count", "128"},
                                        {"boot_id", "abcd1234-1234-4567-89ab-0123456789ab"},
                                        {"system_bus_id", "fedcba9876543210abcdef0123456789"},
                                        {"service_owner", ":1.19"}};
    const auto counts = networkInventory(fields);
    assert(counts && counts->active == 0 && counts->profiles == 128);
    for (const auto *bad : {"00", "129", "-1", "+1", " 1", "1.0", "unknown"}) {
        auto malformed = fields;
        malformed["active_count"] = bad;
        assert(!networkInventory(malformed));
    }
    for (const auto *bad : {":1.1.1", ":01.1", ":0.0", ":1.-1", "other"}) {
        auto malformed = fields;
        malformed["service_owner"] = bad;
        assert(!networkInventory(malformed));
    }
    for (const auto &key : fields.keys()) {
        auto malformed = fields;
        malformed.remove(key);
        assert(!networkInventory(malformed));
        malformed["foreign"] = "0";
        assert(!networkInventory(malformed));
    }
    return 0;
}
