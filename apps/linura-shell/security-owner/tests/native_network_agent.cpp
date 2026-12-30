#include "native_endpoint.h"
#include "native_network_agent.h"
#include "native_network_login.h"
#include "peer_guard.h"

#include <QCoreApplication>
#include <QDBusMetaType>
#include <QGuiApplication>
#include <QMetaMethod>

#include <sys/syscall.h>
#include <unistd.h>
#include <iostream>
#include <stdexcept>

using namespace Linura::SecurityOwner;

namespace {

void check(bool condition)
{
    if (!condition)
        throw std::runtime_error("native S18-4 authenticated agent contract assertion failed");
}

NativeNmSettings profile()
{
    NativeNmSettings values;
    values.insert(QStringLiteral("connection"),
                  QVariantMap{{QStringLiteral("uuid"),
                               QStringLiteral("10203040-5060-7080-90ab-cdef12345678")},
                              {QStringLiteral("type"), QStringLiteral("802-11-wireless")},
                              {QStringLiteral("autoconnect"), false}});
    values.insert(QStringLiteral("802-11-wireless"),
                  QVariantMap{{QStringLiteral("mode"), QStringLiteral("infrastructure")},
                              {QStringLiteral("ssid"), QByteArrayLiteral("TestAP")}});
    values.insert(QStringLiteral("ipv4"),
                  QVariantMap{{QStringLiteral("method"), QStringLiteral("auto")}});
    values.insert(QStringLiteral("ipv6"),
                  QVariantMap{{QStringLiteral("method"), QStringLiteral("auto")}});
    values.insert(QStringLiteral("802-11-wireless-security"),
                  QVariantMap{{QStringLiteral("key-mgmt"), QStringLiteral("wpa-psk")},
                              {QStringLiteral("psk-flags"), quint32(2)},
                              {QStringLiteral("wps-method"), quint32(1)},
                              {QStringLiteral("proto"), QStringList{QStringLiteral("rsn")}},
                              {QStringLiteral("pairwise"), QStringList{QStringLiteral("ccmp")}},
                              {QStringLiteral("group"), QStringList{QStringLiteral("ccmp")}}});
    return values;
}

void nativeProfileRevisionAndOneTimeSecretFlags()
{
    const auto sample = profile();
    const auto uuid = QStringLiteral("10203040-5060-7080-90ab-cdef12345678");
    const auto fingerprint = QString::fromLatin1("2acb9af3277371c52d00b43f5385ced7"
                                                 "4d5f4f5ee906ae7abc08be4c72666981");
    check(nativeProfileFingerprint(sample, uuid) == fingerprint);
    check(nativeOneTimeWpaProfile(sample, uuid, fingerprint));
    check(!nativeOneTimeWpaProfile(sample, uuid, QString(64, QLatin1Char('a'))));
    // Security parameters are deliberately outside the S18-2 observation
    // fingerprint. Recheck them even when the reviewed digest still matches.
    const auto security = QStringLiteral("802-11-wireless-security");
    const auto reject = [&](const NativeNmSettings &candidate) {
        const auto projection = nativeProfileFingerprint(candidate, uuid);
        check(projection.has_value());
        check(!nativeOneTimeWpaProfile(candidate, uuid, *projection));
    };
    for (const auto *key : {"wps-method", "proto", "group", "pairwise"}) {
        auto missing = sample;
        missing[security].remove(QString::fromLatin1(key));
        check(nativeProfileFingerprint(missing, uuid) == fingerprint);
        reject(missing);
    }
    const auto substitute = [&](const QString &key, const QVariant &value) {
        auto other = sample;
        other[security][key] = value;
        check(nativeProfileFingerprint(other, uuid) == fingerprint);
        reject(other);
    };
    substitute(QStringLiteral("wps-method"), quint32(0));
    substitute(QStringLiteral("wps-method"), qint32(1));
    substitute(QStringLiteral("proto"), QStringLiteral("rsn"));
    substitute(QStringLiteral("proto"), QStringList{QStringLiteral("wpa"), QStringLiteral("rsn")});
    substitute(QStringLiteral("pairwise"), QStringList{QStringLiteral("tkip")});
    substitute(QStringLiteral("group"),
               QStringList{QStringLiteral("ccmp"), QStringLiteral("ccmp")});
    substitute(QStringLiteral("auth-alg"), QStringLiteral("shared"));
    substitute(QStringLiteral("pmf"), true);
    substitute(QStringLiteral("fils"), qint32(4));
    substitute(QStringLiteral("other-mode"), false);
    auto automatic = sample;
    automatic[QStringLiteral("connection")][QStringLiteral("autoconnect")] = true;
    reject(automatic);
    automatic[QStringLiteral("connection")].remove(QStringLiteral("autoconnect"));
    reject(automatic);
    auto mixed = sample;
    mixed.insert(QStringLiteral("802-3-ethernet"), QVariantMap{});
    reject(mixed);
    auto explicitMode = sample;
    explicitMode[security][QStringLiteral("auth-alg")] = QStringLiteral("open");
    explicitMode[security][QStringLiteral("pmf")] = qint32(3);
    explicitMode[security][QStringLiteral("fils")] = qint32(0);
    check(nativeOneTimeWpaProfile(explicitMode, uuid, fingerprint));

    const auto foreignUuid = QStringLiteral("10203040-5060-7080-90ab-cdef12345679");
    check(!nativeOneTimeWpaProfile(sample, foreignUuid, fingerprint));

    auto changed = sample;
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("psk-flags")] =
        quint32(0); // NM-owned and persistent
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("psk-flags")] =
        quint32(1); // Agent-owned and persistent
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("psk-flags")] =
        quint32(3); // Ambiguous ownership
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed = sample;
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("psk")] =
        QStringLiteral("must-not-appear");
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed = sample;
    changed[QStringLiteral("802-11-wireless-security")][QStringLiteral("key-mgmt")] =
        QStringLiteral("wpa-eap");
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed = sample;
    changed[QStringLiteral("802-11-wireless")][QStringLiteral("ssid")] =
        QByteArrayLiteral("SubstitutedAP");
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed = sample;
    changed[QStringLiteral("connection")][QStringLiteral("autoconnect")] = true;
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
    changed = sample;
    changed[QStringLiteral("connection")][QStringLiteral("type")] = QStringLiteral("vpn");
    check(!nativeOneTimeWpaProfile(changed, uuid, fingerprint));
}

void accessPointSecurity()
{
    const QByteArray ssid = QByteArray::fromHex("4100ff");
    const auto matches = [&](const QVariant &name, const QVariant &mode, const QVariant &flags,
                             const QVariant &rsn) {
        return nativeCredentialAccessPointMatches(ssid, name, mode, flags, rsn);
    };
    check(matches(ssid, 2U, 1U, 0x188U));
    check(!matches(ssid.first(1), 2U, 1U, 0x188U));
    check(!matches(QString::fromLatin1(ssid), 2U, 1U, 0x188U));
    check(!matches(ssid, 1U, 1U, 0x188U));
    check(!matches(ssid, 2, 1U, 0x188U));
    check(!matches(ssid, 2U, 0U, 0x188U));
    check(!matches(ssid, 2U, true, 0x188U));
    check(!matches(ssid, 2U, 1U, QVariant{}));
    check(!matches(ssid, 2U, 1U, 0x188));
    for (const auto missing : {0x100U, 0x08U, 0x80U})
        check(!matches(ssid, 2U, 1U, 0x188U & ~missing));
    for (const auto &invalid : {QByteArray{}, QByteArray(33, 'a')})
        check(!nativeCredentialAccessPointMatches(invalid, invalid, 2U, 1U, 0x188U));
}

void loginContinuity()
{
    const QString iface = QStringLiteral("org.freedesktop.login1.Session");
    for (const auto *name : {"Active", "State", "Seat", "Leader", "TimestampMonotonic", "User",
                             "Class", "Id", "Type", "Remote", "LockedHint"}) {
        const auto key = QString::fromLatin1(name);
        check(NativeNetworkLoginWatch::affectsLogin(iface, {{key, true}}, {}));
        check(NativeNetworkLoginWatch::affectsLogin(iface, {}, {key}));
        check(!NativeNetworkLoginWatch::affectsLogin(QString(), {}, {key}));
    }
    check(!NativeNetworkLoginWatch::affectsLogin(iface, {{QStringLiteral("IdleHint"), false}}, {}));
    NativeNetworkLoginWatch watch;
    check(!watch.current() && !watch.matches(QString()));
    QDBusConnection absent(QStringLiteral("absent-network-login-bus"));
    check(!watch.bind(absent, QString{}));
    check(!watch.bind(absent, QStringLiteral("2")));
    check(!watch.current());
}

void exactPrivateNetworkWire()
{
    // ExportAllSlots must never expose the daemon replacement callback.
    const auto &meta = NativeNetworkSecretAgent::staticMetaObject;
    const int slot = meta.indexOfSlot("nativeNameOwnerChanged(QString,QString,QString)");
    check(slot >= 0 && meta.method(slot).access() == QMetaMethod::Private);
    int exported = 0;
    for (int i = meta.methodOffset(); i < meta.methodCount(); ++i) {
        const auto method = meta.method(i);
        if (method.methodType() == QMetaMethod::Slot && method.access() == QMetaMethod::Public)
            ++exported;
    }
    check(exported == 4);
    NativeEndpoint::registerWireTypes();
    NativeNetworkSecretAgent::registerWireTypes();
    const auto signature =
        QDBusMetaType::typeToSignature(QMetaType::fromType<NativeNetworkCredentialWire>());
    check(signature == QByteArrayLiteral("((ssssssssssus)(sssssssuttttb))"));
    const auto settingsSignature =
        QDBusMetaType::typeToSignature(QMetaType::fromType<NativeNmSettings>());
    check(settingsSignature == QByteArrayLiteral("a{sa{sv}}"));

    NativeNetworkCredentialWire wire;
    wire.resource = QStringLiteral("session:lock:abcd1234-1234-4567-89ab-0123456789ab:1000:2:42:"
                                   "98765432-1234-4567-89ab-0123456789ab:1");
    wire.principal = QStringLiteral("unix:uid:1000");
    wire.operation = QStringLiteral("operation:network.wifi.join");
    wire.request = QStringLiteral("request:v010:network-credential:fixture");
    wire.controlSender = QStringLiteral(":1.42");
    wire.loginSender = QStringLiteral(":1.17");
    wire.logindOwner = QStringLiteral(":1.3");
    wire.loginPid = 4242;
    wire.accessPoint = QStringLiteral("/org/freedesktop/NetworkManager/AccessPoint/6");
    wire.systemBusId = QStringLiteral("fedcba9876543210abcdef0123456789");
    wire.networkManagerOwner = QStringLiteral(":1.48");
    wire.seat = QStringLiteral("seat0");
    wire.deviceObject = QStringLiteral("/org/freedesktop/NetworkManager/Devices/3");
    wire.deviceInterface = QStringLiteral("wlan0");
    wire.deviceIfindex = 3;
    wire.networkNamespace = 1024;
    wire.deviceGeneration = 913;
    wire.profileObject = QStringLiteral("/org/freedesktop/NetworkManager/Settings/9");
    wire.profileUuid = QStringLiteral("10203040-5060-7080-90ab-cdef12345678");
    wire.profileFingerprint = QString(64, QLatin1Char('a'));
    wire.requestDigest = QStringLiteral("sha256:") + QString(64, QLatin1Char('1'));
    wire.reviewDigest = QStringLiteral("sha256:") + QString(64, QLatin1Char('2'));
    wire.settingsVersion = 17;
    wire.observationGeneration = 4;
    const auto scope = wire.scope();
    check(scope && scope->valid());
    NativeNetworkActivation sample{
        QStringLiteral("/org/freedesktop/NetworkManager/ActiveConnection/3"),
        scope->profileObject,
        scope->profileUuid,
        scope->accessPoint,
        {QDBusObjectPath(scope->deviceObject)},
        1,
        60};
    check(sample.matches(*scope));
    auto other = sample;
    other.devices.append(other.devices.front());
    check(!other.matches(*scope));
    other = sample;
    other.devices = {QDBusObjectPath(QStringLiteral("/org/freedesktop/NetworkManager/Devices/4"))};
    check(!other.matches(*scope));
    other = sample;
    other.profile = other.path;
    check(!other.matches(*scope));
    other = sample;
    other.uuid.clear();
    check(!other.matches(*scope));
    other = sample;
    other.path.append(QStringLiteral("/1"));
    check(!other.matches(*scope));
    other = sample;
    other.accessPoint = QStringLiteral("/org/freedesktop/NetworkManager/AccessPoint/7");
    check(!other.matches(*scope));
    other = sample;
    other.state = 2;
    check(!other.matches(*scope));
    other = sample;
    other.deviceState = 100;
    check(!other.matches(*scope));
    auto changed = wire;
    changed.loginSender = wire.controlSender;
    check(!changed.scope());
    changed = wire;
    changed.loginSender = wire.networkManagerOwner;
    check(!changed.scope());
    changed = wire;
    changed.loginPid = 1;
    check(!changed.scope());
    changed = wire;
    changed.logindOwner = wire.loginSender;
    check(!changed.scope());
    changed = wire;
    changed.accessPoint = wire.deviceObject;
    check(!changed.scope());
    const auto pid = static_cast<quint32>(getpid());
    const int fd = static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0));
    check(fd >= 0 && nativeNetworkProcessLive(fd, pid));
    check(!nativeNetworkProcessLive(fd, pid + 1));
    check(!nativeNetworkProcessLive(-1, pid));
    check(close(fd) == 0);
    check(!nativeNetworkProcessLive(fd, pid));
    wire.deviceGeneration = 0;
    check(!wire.scope());
    wire.deviceGeneration = 913;
    wire.persistRequested = true;
    check(!wire.scope());
    wire.persistRequested = false;
    wire.request = QStringLiteral("request:v010:network-credential:other--request");
    check(!wire.scope());
    wire.request = QStringLiteral("request:v010:network-credential:fixture");
    wire.deviceIfindex = 0;
    check(!wire.scope());
}

void supervisedNetworkManagerMustBeRootOwned()
{
    const auto owner = QStringLiteral(":1.48");
    check(nativeNetworkReplySource(owner, owner));
    check(nativeNetworkReplySource(owner, QString{}));
    check(!nativeNetworkReplySource(owner, QStringLiteral(":1.49")));
    check(!nativeNetworkReplySource(QString{}, QString{}));
    check(!nativeNetworkReplySource(QStringLiteral("org.freedesktop.NetworkManager"), QString{}));
    check(!nativeNetworkReplySource(QStringLiteral(":1.048"), QString{}));
    NativeServiceFacts facts;
    facts.sender = QStringLiteral(":1.48");
    facts.namedOwner = facts.sender;
    facts.nativeUid = 0;
    facts.nativePid = 233;
    facts.mainPid = 233;
    facts.invocation = QStringLiteral("98765432-1234-4567-89ab-0123456789ab");
    facts.activeState = QStringLiteral("active");
    facts.subState = QStringLiteral("running");
    facts.fragment = QStringLiteral("/usr/lib/systemd/system/NetworkManager.service");
    facts.dropInsPresent = false;
    facts.rootImmutableFragment = true;
    facts.rootImmutableImage = true;
    facts.exactNativeExecStart = true;
    check(bindNativeService(NativePeerPurpose::NetworkManagerDaemon, 0, facts).has_value());
    facts.nativeUid = 1000;
    check(!bindNativeService(NativePeerPurpose::NetworkManagerDaemon, 0, facts));
    facts.nativeUid = 0;
    facts.dropInsPresent = true;
    check(!bindNativeService(NativePeerPurpose::NetworkManagerDaemon, 0, facts));
    facts.dropInsPresent = false;
    facts.exactNativeExecStart = false;
    check(!bindNativeService(NativePeerPurpose::NetworkManagerDaemon, 0, facts));
}

} // namespace

int main(int argc, char **argv)
{
    QGuiApplication app(argc, argv);
    try {
        nativeProfileRevisionAndOneTimeSecretFlags();
        accessPointSecurity();
        loginContinuity();
        exactPrivateNetworkWire();
        supervisedNetworkManagerMustBeRootOwned();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
