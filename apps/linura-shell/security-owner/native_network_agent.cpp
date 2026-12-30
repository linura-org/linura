#include "native_network_agent.h"
#include "native_network_login.h"

#include "native_approval.h"
#include "secret_entry.h"
#include "session_bootstrap.h"

#include <QCryptographicHash>
#include <QDBusArgument>
#include <QDeadlineTimer>
#include <poll.h>
#include <QDBusMetaType>
#include <QDBusReply>
#include <QDBusVariant>
#include <QFile>
#include <QScopedValueRollback>
#include <QThread>

#include <sys/stat.h>
#include <sys/vfs.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <unistd.h>
#include <limits>

#include <utility>

namespace Linura::SecurityOwner {
namespace {

constexpr int BusDeadlineMs = 500;
const QString AgentError = QStringLiteral("org.freedesktop.NetworkManager.SecretAgent.Error.");
const QString Setting = QStringLiteral("802-11-wireless-security");

QDBusMessage nativeCall(const QDBusConnection &bus, const QString &owner, const QString &path,
                        const QString &interface, const QString &method,
                        const QList<QVariant> &arguments = {}, int deadlineMs = BusDeadlineMs)
{
    auto request = QDBusMessage::createMethodCall(owner, path, interface, method);
    request.setAutoStartService(false);
    request.setArguments(arguments);
    if (deadlineMs <= 0)
        return {};
    QDeadlineTimer deadline(deadlineMs, Qt::PreciseTimer);
    const auto reply = bus.call(request, QDBus::Block, deadlineMs);
    if (deadline.hasExpired())
        return {};
    if (owner != QLatin1String("org.freedesktop.DBus") &&
        !nativeNetworkReplySource(owner, reply.service()))
        return {};
    return reply;
}

QVariant unwrapped(const QVariant &value)
{
    if (value.metaType() == QMetaType::fromType<QDBusVariant>())
        return value.value<QDBusVariant>().variant();
    return value;
}

std::optional<QString> stringSetting(const QVariantMap &fields, const QString &key)
{
    if (!fields.contains(key))
        return std::nullopt;
    const auto value = unwrapped(fields.value(key));
    if (value.metaType() != QMetaType::fromType<QString>() ||
        value.toString().toUtf8().size() > 512)
        return std::nullopt;
    return value.toString();
}

std::optional<quint32> flagSetting(const QVariantMap &fields, const QString &key)
{
    if (!fields.contains(key))
        return std::nullopt;
    const auto value = unwrapped(fields.value(key));
    if (value.metaType() != QMetaType::fromType<quint32>())
        return std::nullopt;
    return value.toUInt();
}

std::optional<QByteArray> bytesSetting(const QVariantMap &fields, const QString &key)
{
    if (!fields.contains(key))
        return std::nullopt;
    const auto value = unwrapped(fields.value(key));
    if (value.metaType() != QMetaType::fromType<QByteArray>())
        return std::nullopt;
    return value.toByteArray();
}

bool bounded(const NativeNmSettings &settings)
{
    if (settings.isEmpty() || settings.size() > 48)
        return false;
    for (auto section = settings.cbegin(); section != settings.cend(); ++section) {
        if (section.key().isEmpty() || section.key().size() > 96)
            return false;
        if (section.value().size() > 64)
            return false;
        const auto sectionName = section.key().toLatin1();
        if (sectionName.size() != section.key().size())
            return false;
        for (const char ch : sectionName)
            if (!(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') &&
                !(ch >= '0' && ch <= '9') && ch != '-')
                return false;
        for (auto field = section.value().cbegin(); field != section.value().cend(); ++field) {
            if (field.key().isEmpty() || field.key().size() > 96)
                return false;
            const auto name = field.key().toLatin1();
            if (name.size() != field.key().size())
                return false;
            for (const char ch : name)
                if (!(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') &&
                    !(ch >= '0' && ch <= '9') && ch != '-')
                    return false;
        }
    }
    return true;
}

void addSize(QCryptographicHash &hash, quint32 count)
{
    char bytes[4];
    for (int shift = 0; shift < 4; ++shift)
        bytes[shift] = static_cast<char>((count >> (shift * 8)) & 0xff);
    hash.addData(QByteArrayView(bytes, 4));
}

// Identical normalization and domain separation to S18-2's read-only Rust
// profile_fingerprint. Only nonsecret allowlisted fields enter this digest.
std::optional<QString> fingerprint(const NativeNmSettings &settings, const QString &expectedUuid)
{
    if (!bounded(settings) || !settings.contains(QStringLiteral("connection")))
        return std::nullopt;
    const auto &connection = settings.value(QStringLiteral("connection"));
    const auto uuid = stringSetting(connection, QStringLiteral("uuid"));
    const auto type = stringSetting(connection, QStringLiteral("type"));
    if (!uuid || !type)
        return std::nullopt;
    if (*uuid != expectedUuid || *type != QStringLiteral("802-11-wireless"))
        return std::nullopt;
    QMap<QString, QByteArray> projection;
    projection.insert(QStringLiteral("connection.uuid"), uuid->toUtf8());
    projection.insert(QStringLiteral("connection.type"), type->toUtf8());
    const auto includeText = [&](const QString &sectionName, const QString &fieldName) {
        const auto section = settings.constFind(sectionName);
        if (section == settings.cend() || !section.value().contains(fieldName))
            return true;
        const auto value = stringSetting(section.value(), fieldName);
        if (!value)
            return false;
        if (sectionName == QLatin1String("connection") &&
            fieldName == QLatin1String("interface-name")) {
            if (value->isEmpty() || value->size() > 15)
                return false;
            if (*value == QLatin1String(".") || *value == QLatin1String(".."))
                return false;
            for (const QChar letter : *value) {
                const ushort ch = letter.unicode();
                const bool lower = ch >= 'a' && ch <= 'z';
                const bool upper = ch >= 'A' && ch <= 'Z';
                const bool digit = ch >= '0' && ch <= '9';
                if (!lower && !upper && !digit && ch != '_' && ch != '-' && ch != '.')
                    return false;
            }
        }
        projection.insert(sectionName + QLatin1Char('.') + fieldName, value->toUtf8());
        return true;
    };
    if (!includeText(QStringLiteral("connection"), QStringLiteral("interface-name")))
        return std::nullopt;
    if (!includeText(QStringLiteral("ipv4"), QStringLiteral("method")))
        return std::nullopt;
    if (!includeText(QStringLiteral("ipv6"), QStringLiteral("method")))
        return std::nullopt;
    if (!includeText(QStringLiteral("802-11-wireless"), QStringLiteral("mode")))
        return std::nullopt;
    if (connection.contains(QStringLiteral("autoconnect"))) {
        const auto value = unwrapped(connection.value(QStringLiteral("autoconnect")));
        if (value.metaType() != QMetaType::fromType<bool>())
            return std::nullopt;
        projection.insert(QStringLiteral("connection.autoconnect"),
                          QByteArray(1, value.toBool() ? '\x01' : '\x00'));
    }
    const auto wifi = settings.constFind(QStringLiteral("802-11-wireless"));
    if (wifi != settings.cend() && wifi.value().contains(QStringLiteral("ssid"))) {
        const auto ssid = bytesSetting(wifi.value(), QStringLiteral("ssid"));
        if (!ssid || ssid->isEmpty() || ssid->size() > 32)
            return std::nullopt;
        projection.insert(QStringLiteral("802-11-wireless.ssid"), *ssid);
    }
    QCryptographicHash hash(QCryptographicHash::Sha256);
    constexpr char domain[] = "linura-s18-profile-projection-v1";
    hash.addData(QByteArrayView(domain, sizeof(domain))); // NUL-terminated.
    for (auto it = projection.cbegin(); it != projection.cend(); ++it) {
        const auto name = it.key().toUtf8();
        addSize(hash, static_cast<quint32>(name.size()));
        hash.addData(name);
        addSize(hash, static_cast<quint32>(it.value().size()));
        hash.addData(it.value());
    }
    return QString::fromLatin1(hash.result().toHex());
}

bool exactAlgorithm(const QVariantMap &security, const QString &key, const QString &expected)
{
    const auto value = unwrapped(security.value(key));
    if (value.metaType() != QMetaType::fromType<QStringList>())
        return false;
    const auto list = value.toStringList();
    return list.size() == 1 && list.front() == expected;
}

bool isNotSavedWpa(const NativeNmSettings &settings)
{
    // The shared profile projection intentionally omits security parameters.
    // A matching digest alone cannot admit a one-use credential challenge.
    const auto connection = settings.constFind(QStringLiteral("connection"));
    if (connection == settings.cend() || settings.contains(QStringLiteral("802-3-ethernet")))
        return false;
    const auto automatic = unwrapped(connection->value(QStringLiteral("autoconnect")));
    if (automatic.metaType() != QMetaType::fromType<bool>() || automatic.toBool())
        return false;
    const auto wireless = settings.constFind(QStringLiteral("802-11-wireless"));
    if (wireless == settings.cend() || settings.contains(QStringLiteral("802-1x")) ||
        settings.contains(QStringLiteral("vpn")) || settings.contains(QStringLiteral("wireguard")))
        return false;
    const auto ssid = bytesSetting(wireless.value(), QStringLiteral("ssid"));
    if (!ssid || ssid->isEmpty() || ssid->size() > 32 ||
        (wireless->contains(QStringLiteral("mode")) &&
         stringSetting(*wireless, QStringLiteral("mode")) != QStringLiteral("infrastructure")))
        return false;
    const auto security = settings.constFind(Setting);
    if (security == settings.cend() || security.value().contains(QStringLiteral("psk")))
        return false;
    const auto management = stringSetting(security.value(), QStringLiteral("key-mgmt"));
    const auto flags = flagSetting(security.value(), QStringLiteral("psk-flags"));
    if (management != QStringLiteral("wpa-psk") || flags != 2U ||
        flagSetting(*security, QStringLiteral("wps-method")) != 1U ||
        !exactAlgorithm(*security, QStringLiteral("proto"), QStringLiteral("rsn")) ||
        !exactAlgorithm(*security, QStringLiteral("pairwise"), QStringLiteral("ccmp")) ||
        !exactAlgorithm(*security, QStringLiteral("group"), QStringLiteral("ccmp")))
        return false;
    for (auto it = security->cbegin(); it != security->cend(); ++it) {
        const auto &key = it.key();
        if (key == QLatin1String("key-mgmt") || key == QLatin1String("psk-flags") ||
            key == QLatin1String("wps-method") || key == QLatin1String("proto") ||
            key == QLatin1String("pairwise") || key == QLatin1String("group"))
            continue;
        if (key == QLatin1String("auth-alg")) {
            if (stringSetting(*security, key) != QStringLiteral("open"))
                return false;
        } else if (key == QLatin1String("pmf") || key == QLatin1String("fils")) {
            const auto mode = unwrapped(it.value());
            if (mode.metaType() != QMetaType::fromType<qint32>() || mode.toInt() < 0 ||
                mode.toInt() > 3)
                return false;
        } else {
            return false;
        }
    }
    return true;
}

QVariant networkProperty(const QDBusConnection &bus, const QString &owner, const QString &path,
                         const QString &interface, const QString &property,
                         const QDeadlineTimer &budget)
{
    const auto reply = nativeCall(
        bus, owner, path, QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"),
        {interface, property}, static_cast<int>(budget.remainingTime()));
    const QDBusReply<QDBusVariant> result(reply);
    if (!result.isValid() || reply.type() != QDBusMessage::ReplyMessage ||
        reply.signature() != QLatin1String("v") || reply.arguments().size() != 1 ||
        budget.hasExpired())
        return {};
    return result.value().variant();
}

bool persistentRevision(const QDBusConnection &bus, const NativeNetworkCredentialScope &scope)
{
    // An unsaved or externally managed profile may change flags independently
    // of its settings version. Fence the profile read on both dimensions.
    QDeadlineTimer budget(BusDeadlineMs, Qt::PreciseTimer);
    const auto read = [&](const QString &property) {
        return networkProperty(bus, scope.networkManagerOwner, scope.profileObject,
                               QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection"),
                               property, budget);
    };
    const auto unsaved = read(QStringLiteral("Unsaved"));
    const auto flags = read(QStringLiteral("Flags"));
    const auto version = read(QStringLiteral("VersionId"));
    return unsaved.metaType() == QMetaType::fromType<bool>() && !unsaved.toBool() &&
           flags.metaType() == QMetaType::fromType<quint32>() && flags.toUInt() == 0 &&
           version.metaType() == QMetaType::fromType<quint64>() &&
           version.toULongLong() == scope.settingsVersion && !budget.hasExpired();
}

bool openLink(QFile &file, const NativeNetworkCredentialScope &scope)
{
    const auto path =
        QStringLiteral("/sys/class/net/%1/ifindex").arg(scope.deviceInterface).toLatin1();
    const int fd = ::open(path.constData(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return false;
    if (file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle))
        return true;
    ::close(fd);
    return false;
}

bool sameLink(const QFile &pinned, const NativeNetworkCredentialScope &scope)
{
    QFile current;
    if (!pinned.isOpen() || !openLink(current, scope))
        return false;
    struct stat ns
    {};
    if (stat("/proc/thread-self/ns/net", &ns) || ns.st_ino != scope.networkNamespace)
        return false;
    const auto expected = QByteArray::number(scope.deviceIfindex) + '\n';
    struct stat original
    {};
    if (fstat(pinned.handle(), &original))
        return false;
    for (const int fd : {pinned.handle(), current.handle()}) {
        struct stat st
        {};
        struct statfs fs
        {};
        char bytes[16];
        if (fstatfs(fd, &fs) || fs.f_type != SYSFS_MAGIC || fstat(fd, &st) ||
            !S_ISREG(st.st_mode) || (st.st_mode & 0222) || st.st_dev != original.st_dev ||
            st.st_ino != scope.deviceGeneration)
            return false;
        const auto count = pread(fd, bytes, sizeof(bytes), 0);
        if (count != expected.size() || QByteArrayView(bytes, count) != expected)
            return false;
    }
    return true;
}

bool containsNativePath(const QDBusMessage &reply, const QString &wanted)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QLatin1String("ao") ||
        reply.arguments().size() != 1)
        return false;
    const auto paths = qdbus_cast<QList<QDBusObjectPath>>(reply.arguments().front());
    if (paths.size() > 128)
        return false;
    int matches = 0;
    for (const auto &path : paths)
        matches += path.path() == wanted;
    return matches == 1;
}

} // namespace

bool NativeNetworkLoginWatch::affectsLogin(const QString &interface, const QVariantMap &changed,
                                           const QStringList &invalidated)
{
    if (interface != QLatin1String("org.freedesktop.login1.Session"))
        return false;
    for (const auto *key : {"Id", "User", "Type", "Class", "TimestampMonotonic", "Leader", "Seat",
                            "State", "Active", "Remote", "LockedHint"}) {
        if (changed.contains(QLatin1String(key)) || invalidated.contains(QLatin1String(key)))
            return true;
    }
    return false;
}

void NativeNetworkLoginWatch::revoke()
{
    if (std::exchange(valid_, false))
        Q_EMIT revoked();
}

void NativeNetworkLoginWatch::sessionChanged(const QString &interface, const QVariantMap &changed,
                                             const QStringList &invalidated,
                                             const QDBusMessage &message)
{
    if (message.service() == owner_ && message.path() == path_ &&
        affectsLogin(interface, changed, invalidated))
        revoke();
}

void NativeNetworkLoginWatch::ownerChanged(const QString &name, const QString &, const QString &)
{
    if (name == QLatin1String("org.freedesktop.login1"))
        revoke();
}

bool NativeNetworkLoginWatch::bind(const QDBusConnection &connection, const QString &session)
{
    if (std::exchange(started_, true) || session.isEmpty() || session.size() > 128)
        return false;
    auto bus = connection;
    const auto broker = QStringLiteral("org.freedesktop.DBus");
    const auto root = QStringLiteral("/org/freedesktop/DBus");
    const auto logind = QStringLiteral("org.freedesktop.login1");
    const auto resolve = [&] {
        return QDBusReply<QString>(
            nativeCall(bus, broker, root, broker, QStringLiteral("GetNameOwner"), {logind}));
    };
    const auto owner = resolve();
    if (!owner.isValid() || !nativeNetworkReplySource(owner.value(), owner.value()))
        return false;
    owner_ = owner.value();
    const QDBusReply<quint32> uid(
        nativeCall(bus, broker, root, broker, QStringLiteral("GetConnectionUnixUser"), {owner_}));
    if (!uid.isValid() || uid.value() != 0)
        return false;
    const QDBusReply<QDBusObjectPath> path(nativeCall(
        bus, owner_, QStringLiteral("/org/freedesktop/login1"),
        QStringLiteral("org.freedesktop.login1.Manager"), QStringLiteral("GetSession"), {session}));
    if (!path.isValid() || path.value().path().size() > 256 ||
        !path.value().path().startsWith(QLatin1String("/org/freedesktop/login1/session/")))
        return false;
    path_ = path.value().path();
    const auto properties = QStringLiteral("org.freedesktop.DBus.Properties");
    if (!bus.connect(owner_, path_, properties, QStringLiteral("PropertiesChanged"), this,
                     SLOT(sessionChanged(QString, QVariantMap, QStringList, QDBusMessage))) ||
        !bus.connect(broker, root, broker, QStringLiteral("NameOwnerChanged"), this,
                     SLOT(ownerChanged(QString, QString, QString))))
        return false;
    // Subscribe before sampling. Losing and regaining focus between samples
    // must not revive the same account challenge or spent input proof.
    const auto read = [&](const QString &key) {
        const QDBusReply<QDBusVariant> reply(
            nativeCall(bus, owner_, path_, properties, QStringLiteral("Get"),
                       {QStringLiteral("org.freedesktop.login1.Session"), key}));
        return reply.isValid() ? reply.value().variant() : QVariant{};
    };
    const auto active = read(QStringLiteral("Active"));
    const auto remote = read(QStringLiteral("Remote"));
    const auto state = read(QStringLiteral("State"));
    const auto fresh = resolve();
    valid_ = active.metaType() == QMetaType::fromType<bool>() && active.toBool() &&
             remote.metaType() == QMetaType::fromType<bool>() && !remote.toBool() &&
             state.metaType() == QMetaType::fromType<QString>() &&
             state.toString() == QLatin1String("active") && fresh.isValid() &&
             fresh.value() == owner_;
    return valid_;
}

bool nativeNetworkProcessLive(int descriptor, quint32 pid)
{
    if (descriptor < 0 || pid < 2 || pid > std::numeric_limits<qint32>::max())
        return false;
    pollfd watch{descriptor, POLLIN, 0};
    if (::poll(&watch, 1, 0) != 0)
        return false;
    QFile info(QStringLiteral("/proc/self/fdinfo/%1").arg(descriptor));
    struct statfs fs
    {};
    if (!info.open(QIODevice::ReadOnly) || fstatfs(info.handle(), &fs) ||
        fs.f_type != PROC_SUPER_MAGIC)
        return false;
    const auto bytes = info.read(4097);
    if (bytes.size() > 4096 || !bytes.endsWith('\n') || info.error() != QFile::NoError)
        return false;
    int seen = 0;
    for (const auto &line : bytes.split('\n')) {
        if (line.startsWith("Pid:")) {
            if (++seen != 1 || line.mid(4).trimmed() != QByteArray::number(pid))
                return false;
        }
    }
    return seen == 1 && ::poll(&watch, 1, 0) == 0;
}

QDBusUnixFileDescriptor pinNetworkLogin(const QDBusConnection &bus,
                                        const NativeNetworkCredentialScope &scope)
{
    if (!scope.valid() || bus.baseService() == scope.loginSender)
        return {};
    const auto reply =
        nativeCall(bus, QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("GetConnectionCredentials"), {scope.loginSender});
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QLatin1String("a{sv}") ||
        reply.arguments().size() != 1)
        return {};
    const QDBusReply<QVariantMap> fields(reply);
    if (!fields.isValid() || fields.value().size() > 32 ||
        flagSetting(fields.value(), QStringLiteral("UnixUserID")) != scope.lock.uid ||
        flagSetting(fields.value(), QStringLiteral("ProcessID")) != scope.loginPid)
        return {};
    const auto process = unwrapped(fields.value().value(QStringLiteral("ProcessFD")));
    if (process.metaType() != QMetaType::fromType<QDBusUnixFileDescriptor>())
        return {};
    const auto pin = process.value<QDBusUnixFileDescriptor>();
    if (!nativeNetworkProcessLive(pin.fileDescriptor(), scope.loginPid))
        return {};
    return pin;
}

bool NativeNetworkActivation::matches(const NativeNetworkCredentialScope &scope) const
{
    const auto prefix = QStringLiteral("/org/freedesktop/NetworkManager/ActiveConnection/");
    if (!path.startsWith(prefix) || path.size() > 128)
        return false;
    bool ok = false;
    const auto id = path.mid(prefix.size()).toULongLong(&ok);
    // NEED_AUTH on this device and ACTIVATING on the selected connection.
    return scope.valid() && ok && id > 0 && path == prefix + QString::number(id) &&
           profile == scope.profileObject && uuid == scope.profileUuid &&
           accessPoint == scope.accessPoint && devices.size() == 1 &&
           devices.front().path() == scope.deviceObject && state == 1 && deviceState == 60;
}

std::optional<NativeNetworkActivation>
observeNetworkActivation(const QDBusConnection &bus, const NativeNetworkCredentialScope &scope)
{
    // GetSecrets carries only the saved profile. Independently resolve both
    // directions of the live device/activation relation before accepting it.
    if (!scope.valid())
        return std::nullopt;
    QDeadlineTimer budget(BusDeadlineMs, Qt::PreciseTimer);
    const auto device = QStringLiteral("org.freedesktop.NetworkManager.Device");
    const auto active = QStringLiteral("org.freedesktop.NetworkManager.Connection.Active");
    auto read = [&](const QString &path, const QString &interface, const QString &property) {
        return networkProperty(bus, scope.networkManagerOwner, path, interface, property, budget);
    };
    auto object = [](const QVariant &value) {
        return value.metaType() == QMetaType::fromType<QDBusObjectPath>()
                   ? value.value<QDBusObjectPath>().path()
                   : QString();
    };
    const auto connection = [&] {
        return object(read(scope.deviceObject, device, QStringLiteral("ActiveConnection")));
    };
    NativeNetworkActivation sample;
    sample.path = connection();
    if (!sample.path.startsWith(
            QLatin1String("/org/freedesktop/NetworkManager/ActiveConnection/")) ||
        sample.path.size() > 128)
        return std::nullopt;
    sample.profile = object(read(sample.path, active, QStringLiteral("Connection")));
    sample.accessPoint = object(read(sample.path, active, QStringLiteral("SpecificObject")));
    const auto uuid = read(sample.path, active, QStringLiteral("Uuid"));
    const auto members = read(sample.path, active, QStringLiteral("Devices"));
    const auto state = read(sample.path, active, QStringLiteral("State"));
    const auto deviceState = read(scope.deviceObject, device, QStringLiteral("State"));
    if (uuid.metaType() != QMetaType::fromType<QString>() ||
        members.metaType() != QMetaType::fromType<QDBusArgument>() ||
        members.value<QDBusArgument>().currentSignature() != QLatin1String("ao") ||
        state.metaType() != QMetaType::fromType<quint32>() ||
        deviceState.metaType() != QMetaType::fromType<quint32>())
        return std::nullopt;
    sample.uuid = uuid.toString();
    sample.devices = qdbus_cast<QList<QDBusObjectPath>>(members);
    sample.state = state.toUInt();
    sample.deviceState = deviceState.toUInt();
    if (!sample.matches(scope) || connection() != sample.path || budget.hasExpired())
        return std::nullopt;
    return sample;
}

std::optional<QString> nativeProfileFingerprint(const NativeNmSettings &settings,
                                                const QString &profileUuid)
{
    return fingerprint(settings, profileUuid);
}

bool nativeOneTimeWpaProfile(const NativeNmSettings &settings, const QString &profileUuid,
                             const QString &expectedFingerprint)
{
    return fingerprint(settings, profileUuid) == expectedFingerprint && isNotSavedWpa(settings);
}

bool nativeCredentialTargetMatches(const QDBusConnection &bus,
                                   const NativeNetworkCredentialScope &scope)
{
    if (!scope.valid() || !persistentRevision(bus, scope))
        return false;
    const auto reply =
        nativeCall(bus, scope.networkManagerOwner, scope.profileObject,
                   QStringLiteral("org.freedesktop.NetworkManager.Settings.Connection"),
                   QStringLiteral("GetSettings"));
    const QDBusReply<NativeNmSettings> settings(reply);
    if (!settings.isValid() || reply.signature() != QLatin1String("a{sa{sv}}") ||
        reply.arguments().size() != 1 ||
        !nativeOneTimeWpaProfile(settings.value(), scope.profileUuid, scope.profileFingerprint))
        return false;
    const auto connection = settings.value().value(QStringLiteral("connection"));
    if (connection.contains(QStringLiteral("interface-name")) &&
        stringSetting(connection, QStringLiteral("interface-name")) != scope.deviceInterface)
        return false;

    // Resolve only the pinned AP. Membership in GetAllAccessPoints cannot
    // establish its SSID or whether it still offers the reviewed RSN suite.
    QDeadlineTimer budget(BusDeadlineMs, Qt::PreciseTimer);
    const auto read = [&](const QString &property) {
        return networkProperty(bus, scope.networkManagerOwner, scope.accessPoint,
                               QStringLiteral("org.freedesktop.NetworkManager.AccessPoint"),
                               property, budget);
    };
    const auto wireless = settings.value().value(QStringLiteral("802-11-wireless"));
    const auto expected = bytesSetting(wireless, QStringLiteral("ssid"));
    if (!expected)
        return false;
    const auto ssid = read(QStringLiteral("Ssid"));
    const auto mode = read(QStringLiteral("Mode"));
    const auto flags = read(QStringLiteral("Flags"));
    const auto rsn = read(QStringLiteral("RsnFlags"));
    return !budget.hasExpired() &&
           nativeCredentialAccessPointMatches(*expected, ssid, mode, flags, rsn) &&
           persistentRevision(bus, scope);
}

bool nativeCredentialAccessPointMatches(const QByteArray &expected, const QVariant &ssid,
                                        const QVariant &mode, const QVariant &flags,
                                        const QVariant &rsn)
{
    constexpr quint32 requiredRsn = 0x100U | 0x08U | 0x80U; // PSK, pairwise and group CCMP
    return !expected.isEmpty() && expected.size() <= 32 &&
           ssid.metaType() == QMetaType::fromType<QByteArray>() && ssid.toByteArray() == expected &&
           mode.metaType() == QMetaType::fromType<quint32>() && mode.toUInt() == 2U &&
           flags.metaType() == QMetaType::fromType<quint32>() && (flags.toUInt() & 1U) != 0 &&
           rsn.metaType() == QMetaType::fromType<quint32>() &&
           (rsn.toUInt() & requiredRsn) == requiredRsn;
}

void NativeNetworkSecretAgent::registerWireTypes()
{
    qDBusRegisterMetaType<NativeNmSettings>();
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
}

QString NativeNetworkSecretAgent::objectPath()
{
    return QStringLiteral("/org/freedesktop/NetworkManager/SecretAgent");
}

NativeNetworkSecretAgent::NativeNetworkSecretAgent(PeerGuard &peers, SecretEntry &entry,
                                                   Witness witness, Presentation presentation,
                                                   QObject *parent)
    : QObject(parent), peers_(peers), entry_(entry), witness_(std::move(witness)),
      presentation_(std::move(presentation))
{
    // Listen on the actual root-controlled system bus, not an ambient user
    // session bus. A daemon name replacement invalidates every armed prompt.
    // Slot connection is required; an unobserved replacement must not pass.
    expiry_.setSingleShot(true);
    expiry_.setInterval(30'000);
    connect(&expiry_, &QTimer::timeout, this, [this] { retire(QStringLiteral("AgentCanceled")); });
    connect(&entry_, &SecretEntry::submissionRequested, this, &NativeNetworkSecretAgent::deliver);
    connect(&entry_, &SecretEntry::cancellationRequested, this, [this] {
        if (pending_)
            retire(QStringLiteral("UserCanceled"));
    });
}

NativeNetworkSecretAgent::~NativeNetworkSecretAgent()
{
    cancel();
}

bool NativeNetworkSecretAgent::active() const noexcept
{
    return registered_ && scope_.has_value() && manager_.has_value();
}

void NativeNetworkSecretAgent::nativeNameOwnerChanged(const QString &name, const QString &oldOwner,
                                                      const QString &newOwner)
{
    if (!scope_ || retiring_)
        return;
    if (name == QLatin1String("org.freedesktop.NetworkManager") &&
        (oldOwner != scope_->networkManagerOwner || newOwner != oldOwner))
        retire(QStringLiteral("AgentCanceled"));
    else if (name == QLatin1String("org.freedesktop.login1") || name == scope_->controlSender ||
             name == scope_->loginSender || name == scope_->logindOwner)
        retire(QStringLiteral("AgentCanceled"));
}

bool NativeNetworkSecretAgent::arm(const NativeNetworkCredentialScope &scope,
                                   const NativePeerIdentity &manager)
{
    if (QThread::currentThread() != thread() || processing_ || scope_ || retiring_ || exported_ ||
        registrationPending_ || registered_ || pending_ || !scope.valid() || !witness_ ||
        !presentation_ || manager.uid != 0 || manager.uniqueOwner != scope.networkManagerOwner ||
        !peers_.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, manager))
        return false;
    const QScopedValueRollback guard(processing_, true);
    armedAt_ = NativeApproval::nativeBootTimeClock()();
    if (!insideWindow() || !openLink(link_, scope))
        return false;
    scope_ = scope;
    manager_ = manager;
    login_ = pinNetworkLogin(peers_.nativeConnection(), scope);
    if (!login_.isValid()) {
        cancel();
        return false;
    }
    loginExit_ =
        std::make_unique<QSocketNotifier>(login_.fileDescriptor(), QSocketNotifier::Read, this);
    connect(loginExit_.get(), &QSocketNotifier::activated, this, [this] { cancel(); });
    auto bus = peers_.nativeConnection(); // Mutable shared connection handle.
    const bool watching =
        bus.connect(QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
                    QStringLiteral("org.freedesktop.DBus"), QStringLiteral("NameOwnerChanged"),
                    this, SLOT(nativeNameOwnerChanged(QString, QString, QString)));
    if (!watching) {
        cancel();
        return false;
    }
    session_ =
        std::make_shared<NativeNetworkCredentialSession>(NativeApproval::nativeBootTimeClock());
    if (!live() || !bus.registerObject(objectPath(), this, QDBusConnection::ExportAllSlots)) {
        cancel();
        return false;
    }
    exported_ = true;
    // RegisterWithCapabilities may succeed even if its reply is lost. Keep
    // callbacks closed until confirmed and retire this exact owner on ambiguity.
    registrationPending_ = true;
    const QDBusMessage result =
        nativeCall(peers_.nativeConnection(), manager.uniqueOwner,
                   QStringLiteral("/org/freedesktop/NetworkManager/AgentManager"),
                   QStringLiteral("org.freedesktop.NetworkManager.AgentManager"),
                   QStringLiteral("RegisterWithCapabilities"),
                   {QStringLiteral("org.linura.protected-network"), quint32(0)});
    if (result.type() != QDBusMessage::ReplyMessage || !result.signature().isEmpty() ||
        !result.arguments().isEmpty()) {
        cancel();
        return false;
    }
    registrationPending_ = false;
    registered_ = true;
    if (!live()) {
        cancel();
        return false;
    }
    const auto now = NativeApproval::nativeBootTimeClock()();
    if (now < armedAt_ || now - armedAt_ >= NativeNetworkCredentialSession::InputDeadlineMs) {
        cancel();
        return false;
    }
    expiry_.start(
        static_cast<int>(NativeNetworkCredentialSession::InputDeadlineMs - (now - armedAt_)));
    return true;
}

bool NativeNetworkSecretAgent::originalSessionSeat() const
{
    if (!scope_)
        return false;
    const auto &bus = peers_.nativeConnection();
    const QDBusReply<QString> owner(
        nativeCall(bus, QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("GetNameOwner"), {QStringLiteral("org.freedesktop.login1")}));
    if (!owner.isValid() || owner.value() != scope_->logindOwner ||
        !nativeNetworkProcessLive(login_.fileDescriptor(), scope_->loginPid))
        return false;
    const QDBusReply<quint32> uid(
        nativeCall(bus, QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("GetConnectionUnixUser"), {owner.value()}));
    if (!uid.isValid() || uid.value() != 0)
        return false;
    const QDBusReply<QDBusObjectPath> session(
        nativeCall(bus, owner.value(), QStringLiteral("/org/freedesktop/login1"),
                   QStringLiteral("org.freedesktop.login1.Manager"), QStringLiteral("GetSession"),
                   {scope_->lock.session}));
    if (!session.isValid() ||
        !session.value().path().startsWith(QLatin1String("/org/freedesktop/login1/session/")))
        return false;
    const QDBusReply<QDBusObjectPath> byPid(
        nativeCall(bus, owner.value(), QStringLiteral("/org/freedesktop/login1"),
                   QStringLiteral("org.freedesktop.login1.Manager"),
                   QStringLiteral("GetSessionByPID"), {scope_->loginPid}));
    if (!byPid.isValid() || byPid.value() != session.value() ||
        !pinNetworkLogin(bus, *scope_).isValid())
        return false;
    const QDBusReply<QDBusVariant> seat(
        nativeCall(bus, owner.value(), session.value().path(),
                   QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"),
                   {QStringLiteral("org.freedesktop.login1.Session"), QStringLiteral("Seat")}));
    const auto identity =
        seat.isValid() ? decodeNativeLogindSeat(seat.value().variant()) : std::nullopt;
    const QDBusReply<QString> fresh(
        nativeCall(bus, QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
                   QStringLiteral("GetNameOwner"), {QStringLiteral("org.freedesktop.login1")}));
    return identity && identity->name == scope_->seat && fresh.isValid() &&
           fresh.value() == owner.value();
}

bool NativeNetworkSecretAgent::profileMatches() const
{
    if (!scope_ || !manager_)
        return false;
    const auto &bus = peers_.nativeConnection();
    const auto &owner = manager_->uniqueOwner;
    const QDBusReply<QString> busId(nativeCall(
        bus, QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"), QStringLiteral("GetId")));
    if (!busId.isValid() || busId.value() != scope_->systemBusId ||
        !persistentRevision(bus, *scope_))
        return false;
    if (!containsNativePath(nativeCall(bus, owner,
                                       QStringLiteral("/org/freedesktop/NetworkManager"),
                                       QStringLiteral("org.freedesktop.NetworkManager"),
                                       QStringLiteral("GetDevices")),
                            scope_->deviceObject) ||
        !containsNativePath(nativeCall(bus, owner,
                                       QStringLiteral("/org/freedesktop/NetworkManager/Settings"),
                                       QStringLiteral("org.freedesktop.NetworkManager.Settings"),
                                       QStringLiteral("ListConnections")),
                            scope_->profileObject))
        return false;
    const QDBusReply<QDBusVariant> device(nativeCall(
        bus, owner, scope_->deviceObject, QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("Get"),
        {QStringLiteral("org.freedesktop.NetworkManager.Device"), QStringLiteral("Interface")}));
    if (!device.isValid() ||
        device.value().variant().metaType() != QMetaType::fromType<QString>() ||
        device.value().variant().toString() != scope_->deviceInterface)
        return false;
    const QDBusReply<QDBusVariant> deviceType(nativeCall(
        bus, owner, scope_->deviceObject, QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("Get"),
        {QStringLiteral("org.freedesktop.NetworkManager.Device"), QStringLiteral("DeviceType")}));
    if (!deviceType.isValid() ||
        deviceType.value().variant().metaType() != QMetaType::fromType<quint32>() ||
        deviceType.value().variant().toUInt() != 2U) // NM_DEVICE_TYPE_WIFI
        return false;
    const QDBusReply<QDBusVariant> managed(nativeCall(
        bus, owner, scope_->deviceObject, QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("Get"),
        {QStringLiteral("org.freedesktop.NetworkManager.Device"), QStringLiteral("Managed")}));
    if (!managed.isValid() || managed.value().variant().metaType() != QMetaType::fromType<bool>() ||
        !managed.value().variant().toBool() || !sameLink(link_, *scope_))
        return false;
    if (!containsNativePath(
            nativeCall(bus, owner, scope_->deviceObject,
                       QStringLiteral("org.freedesktop.NetworkManager.Device.Wireless"),
                       QStringLiteral("GetAllAccessPoints")),
            scope_->accessPoint))
        return false;
    if (!nativeCredentialTargetMatches(bus, *scope_))
        return false;
    return peers_.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, *manager_) &&
           sameLink(link_, *scope_);
}

bool NativeNetworkSecretAgent::insideWindow() const
{
    const auto now = NativeApproval::nativeBootTimeClock()();
    return armedAt_ != 0 && now != std::numeric_limits<quint64>::max() && now >= armedAt_ &&
           now - armedAt_ < NativeNetworkCredentialSession::InputDeadlineMs;
}

bool NativeNetworkSecretAgent::live() const
{
    if (!scope_ || !manager_ || !witness_ || !insideWindow() ||
        !peers_.stillCurrent(NativePeerPurpose::NetworkManagerDaemon, *manager_))
        return false;
    // A witness can drain native events and retire this arm synchronously.
    // Keep an independent input and refuse a replacement until we unwind.
    const auto scope = *scope_;
    const auto checked = witness_(scope);
    if (!scope_ || !checked || !checked->matches(scope) || !originalSessionSeat() ||
        !profileMatches())
        return false;
    // Probes may drain compositor events. Check the original focus lifetime
    // again after the last blocking round trip, before accepting any input.
    const auto final = witness_(scope);
    return scope_ && final && final->matches(scope) && insideWindow() &&
           nativeNetworkProcessLive(login_.fileDescriptor(), scope_->loginPid);
}

bool NativeNetworkSecretAgent::requestSettingsSafe(const NativeNmSettings &connection) const
{
    if (!scope_ ||
        !nativeOneTimeWpaProfile(connection, scope_->profileUuid, scope_->profileFingerprint))
        return false;
    // The incoming GetSecrets settings map may include unrelated nonsecret
    // profile properties, but no inline PSK or EAP credential is ever admitted.
    for (auto section = connection.cbegin(); section != connection.cend(); ++section)
        for (auto field = section.value().cbegin(); field != section.value().cend(); ++field)
            if (field.key().contains(QLatin1String("password"), Qt::CaseInsensitive) ||
                field.key().contains(QLatin1String("secret"), Qt::CaseInsensitive) ||
                field.key() == QStringLiteral("psk"))
                return false;
    return true;
}

void NativeNetworkSecretAgent::GetSecrets(const NativeNmSettings &connection,
                                          const QDBusObjectPath &connectionPath,
                                          const QString &settingName, const QStringList &hints,
                                          quint32 flags)
{
    if (!calledFromDBus() || !registered_ || retiring_ || !scope_ || !manager_ || !session_ ||
        message().service() != manager_->uniqueOwner) {
        if (calledFromDBus())
            sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
        return;
    }
    if (pending_ || processing_) {
        // Two requests from the pinned daemon are ambiguous even when
        // their metadata is identical. A foreign peer never reaches here.
        sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
        cancel();
        return;
    }
    const QScopedValueRollback guard(processing_, true);
    const auto session = session_;
    const auto scope = *scope_;
    const NativeNetworkSecretAgentCall call{message().service(), connectionPath.path(), settingName,
                                            hints, flags};
    const auto current = witness_(scope);
    if (!scope_ || !current || !call.admissible(scope, *current) ||
        !requestSettingsSafe(connection) || !live()) {
        sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
        retire(QStringLiteral("AgentCanceled"));
        return;
    }
    const auto activation = observeNetworkActivation(peers_.nativeConnection(), *scope_);
    if (!activation || !insideWindow() ||
        !nativeNetworkProcessLive(login_.fileDescriptor(), scope_->loginPid)) {
        sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
        retire(QStringLiteral("AgentCanceled"));
        return;
    }
    activation_ = activation->path;
    presentation_(true);
    if (!scope_ || !session->begin(scope, *current, call, entry_) || !scope_) {
        sendErrorReply(AgentError + QStringLiteral("AgentCanceled"));
        retire(QStringLiteral("AgentCanceled"));
        return;
    }
    call_ = call;
    pending_ = message();
    setDelayedReply(true);
}

void NativeNetworkSecretAgent::deliver()
{
    if (!pending_ || !scope_ || !call_ || !session_)
        return;
    if (processing_) {
        cancel();
        return;
    }
    const QScopedValueRollback guard(processing_, true);
    const auto session = session_;
    const auto scope = *scope_;
    const auto call = *call_;
    if (!live()) {
        retire(QStringLiteral("AgentCanceled"));
        return;
    }
    const auto activation = observeNetworkActivation(peers_.nativeConnection(), *scope_);
    const auto final = witness_(scope);
    if (!scope_ || !activation || activation->path != activation_ || !final ||
        !final->matches(scope) || !insideWindow() ||
        !nativeNetworkProcessLive(login_.fileDescriptor(), scope_->loginPid)) {
        retire(QStringLiteral("AgentCanceled"));
        return;
    }
    bool sent = false;
    const bool consumed = session->submit(scope, *final, call, [&](const char *password) {
        if (!pending_ || !scope_ || session_ != session)
            return;
        // The actual D-Bus wire necessarily holds an ephemeral serialized
        // secret. It is never placed in QML, Control, persistent storage,
        // messages, diagnostics or a native reusable credential holder.
        NativeNmSettings response;
        QVariantMap security;
        security.insert(QStringLiteral("psk"), QString::fromLatin1(password));
        response.insert(Setting, security);
        sent = peers_.nativeConnection().send(pending_->createReply(QVariant::fromValue(response)));
    });
    if (consumed && sent)
        pending_.reset();
    retire(QStringLiteral("AgentCanceled"));
}

void NativeNetworkSecretAgent::CancelGetSecrets(const QDBusObjectPath &connectionPath,
                                                const QString &settingName)
{
    if (!calledFromDBus() || !scope_ || !manager_ || message().service() != manager_->uniqueOwner) {
        if (calledFromDBus())
            sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
        return;
    }
    if (pending_ && call_ && call_->profileObject == connectionPath.path() &&
        call_->settingName == settingName)
        retire(QStringLiteral("AgentCanceled"));
}

void NativeNetworkSecretAgent::SaveSecrets(const NativeNmSettings &, const QDBusObjectPath &)
{
    if (calledFromDBus())
        sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
}

void NativeNetworkSecretAgent::DeleteSecrets(const NativeNmSettings &, const QDBusObjectPath &)
{
    if (calledFromDBus())
        sendErrorReply(AgentError + QStringLiteral("NotAuthorized"));
}

void NativeNetworkSecretAgent::retire(const QString &error)
{
    if (retiring_ || !scope_)
        return;
    retiring_ = true;
    expiry_.stop();
    activation_.clear();
    if (loginExit_) {
        loginExit_->disconnect(this);
        loginExit_->setEnabled(false);
        loginExit_->deleteLater();
        (void)loginExit_.release();
    }
    login_ = QDBusUnixFileDescriptor{};
    link_.close();
    armedAt_ = 0;
    if (session_)
        session_->cancel();
    if (pending_) {
        (void)peers_.nativeConnection().send(
            pending_->createErrorReply(AgentError + error, QString()));
        pending_.reset();
    }
    call_.reset();
    if ((registered_ || registrationPending_) && manager_) {
        auto request = QDBusMessage::createMethodCall(
            manager_->uniqueOwner, QStringLiteral("/org/freedesktop/NetworkManager/AgentManager"),
            QStringLiteral("org.freedesktop.NetworkManager.AgentManager"),
            QStringLiteral("Unregister"));
        request.setAutoStartService(false);
        (void)peers_.nativeConnection().asyncCall(request, BusDeadlineMs);
    }
    registrationPending_ = false;
    registered_ = false;
    auto bus = peers_.nativeConnection();
    bus.disconnect(QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
                   QStringLiteral("org.freedesktop.DBus"), QStringLiteral("NameOwnerChanged"), this,
                   SLOT(nativeNameOwnerChanged(QString, QString, QString)));
    if (exported_) {
        bus.unregisterObject(objectPath());
        exported_ = false;
    }
    session_.reset();
    manager_.reset();
    scope_.reset();
    presentation_(false);
    retiring_ = false;
}

bool NativeNetworkSecretAgent::cancelIfCurrent(const NativeNetworkCredentialScope &scope)
{
    if (!scope_ || *scope_ != scope)
        return false;
    cancel();
    return true;
}

void NativeNetworkSecretAgent::cancel()
{
    retire(QStringLiteral("AgentCanceled"));
}

} // namespace Linura::SecurityOwner
