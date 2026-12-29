#include "native_connection_dispatch.h"

#include "native_network_credentials.h"

#include <QCoreApplication>
#include <QDBusArgument>
#include <QDBusObjectPath>
#include <QDBusVirtualObject>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>

#include <unistd.h>

#include <cassert>
#include <utility>

using namespace Linura::SecurityOwner;

namespace Linura::SecurityOwner {
struct NativeConnectionDispatchTestAccess
{
    static bool permits(const NativeConnectionMethod &method, const QDBusMessage &reply)
    {
        return NativeConnectionDispatchAttempt::permits(method, reply);
    }

    static NativeConnectionDispatchResult classify(const NativeConnectionMethod &method,
                                                   const QDBusMessage &reply)
    {
        return NativeConnectionDispatchAttempt::classify(method, reply);
    }

    static NativeConnectionDispatchAttempt make(const NativeLockIdentity &lock,
                                                const NativePeerIdentity &manager,
                                                const NativeConnectionMethod &method)
    {
        return NativeConnectionDispatchAttempt(lock, manager, method);
    }

    static std::optional<NativeConnectionMethod> spend(NativeConnectionDispatchAttempt &attempt,
                                                       const NativeLockIdentity &lock,
                                                       const NativePeerIdentity &manager)
    {
        return attempt.spend(lock, manager);
    }
};
} // namespace Linura::SecurityOwner

namespace {
const QString ProbePath = QStringLiteral("/local/test/Connection");
const QString Active = QStringLiteral("/org/freedesktop/NetworkManager/ActiveConnection/12");

class Child final
{
  public:
    QProcess process;
    ~Child()
    {
        if (process.state() != QProcess::NotRunning) {
            process.kill();
            (void)process.waitForFinished(2000);
        }
    }
    QString start(const QString &image, const QStringList &arguments)
    {
        process.start(image, arguments);
        assert(process.waitForStarted(2000));
        assert(process.waitForReadyRead(2000));
        const auto output = process.readAllStandardOutput();
        assert(output.size() <= 4096 && output.endsWith('\n') && output.count('\n') == 1);
        return QString::fromUtf8(output).trimmed();
    }
};

// A separate process on a disposable bus. No NetworkManager method is invoked.
class Replies final : public QDBusVirtualObject
{
  public:
    QString introspect(const QString &) const override
    {
        return {};
    }

    bool handleMessage(const QDBusMessage &request, const QDBusConnection &bus) override
    {
        const auto member = request.member();
        if (member == QLatin1String("Empty"))
            return bus.send(request.createReply());
        if (member == QLatin1String("Failure"))
            return bus.send(request.createErrorReply(QDBusError::AccessDenied, QString()));
        if (member == QLatin1String("Text"))
            return bus.send(request.createReply(QVariant{Active}));
        if (member == QLatin1String("Active") || member == QLatin1String("Foreign")) {
            const QDBusObjectPath object(
                member == QLatin1String("Active")
                    ? Active
                    : QStringLiteral("/org/freedesktop/NetworkManager/Devices/12"));
            return bus.send(request.createReply(QVariant::fromValue(object)));
        }

        if (member != QLatin1String("Allow") && member != QLatin1String("Duplicate") &&
            member != QLatin1String("Auth"))
            return false;
        QDBusArgument map;
        map.beginMap(QMetaType::fromType<QString>(), QMetaType::fromType<QString>());
        const auto add = [&](const QString &decision) {
            map.beginMapEntry();
            map << QStringLiteral("org.freedesktop.NetworkManager.network-control") << decision;
            map.endMapEntry();
        };
        if (member == QLatin1String("Duplicate"))
            add(QStringLiteral("no"));
        add(member == QLatin1String("Auth") ? QStringLiteral("auth") : QStringLiteral("yes"));
        map.endMap();
        return bus.send(request.createReply(QVariant::fromValue(map)));
    }
};

int serve(QCoreApplication &app, const QString &address)
{
    auto bus = QDBusConnection::connectToBus(address, QStringLiteral("reply-service"));
    Replies replies;
    assert(bus.isConnected() && bus.registerVirtualObject(ProbePath, &replies));
    const auto ready = bus.baseService().toUtf8() + '\n';
    assert(::write(STDOUT_FILENO, ready.constData(), size_t(ready.size())) == ready.size());
    return app.exec();
}

void requestedReplies(NativeConnectionActivationTarget target)
{
    QTemporaryDir directory;
    assert(directory.isValid());
    QFile config(directory.path() + QStringLiteral("/bus.conf"));
    assert(config.open(QIODevice::WriteOnly));
    // Match the system bus's requested-reply restriction. Do not include the
    // permissive session policy or host configuration, even when run as root.
    const auto policy =
        (QStringLiteral("<busconfig><type>session</type><auth>EXTERNAL</auth>"
                        "<listen>unix:path=") +
         directory.path().toHtmlEscaped() +
         QStringLiteral("/bus</listen><policy context=\"default\">"
                        "<allow user=\"*\"/><allow own=\"*\"/>"
                        "<allow send_type=\"method_call\"/>"
                        "<allow send_type=\"signal\"/>"
                        "<allow send_requested_reply=\"true\" send_type=\"method_return\"/>"
                        "<allow send_requested_reply=\"true\" send_type=\"error\"/>"
                        "<allow receive_type=\"method_call\"/>"
                        "<allow receive_type=\"method_return\"/>"
                        "<allow receive_type=\"error\"/><allow receive_type=\"signal\"/>"
                        "</policy></busconfig>"))
            .toUtf8();
    assert(config.write(policy) == policy.size());
    config.close();
    Child bus;
    const auto address =
        bus.start(QStringLiteral(LINURA_TEST_DBUS_DAEMON),
                  {QStringLiteral("--nofork"), QStringLiteral("--nopidfile"),
                   QStringLiteral("--nosyslog"), QStringLiteral("--print-address=1"),
                   QStringLiteral("--config-file=") + config.fileName()});
    assert(address.startsWith(QLatin1String("unix:path=")));

    Child service;
    target.owner = service.start(QCoreApplication::applicationFilePath(),
                                 {QStringLiteral("--component-service"), address});
    const auto client = QDBusConnection::connectToBus(address, QStringLiteral("reply-client"));
    assert(client.isConnected() && client.baseService() != target.owner);
    const auto activate = NativeConnectionMethod::activate(target);
    const auto stop = NativeConnectionMethod::deactivate(target.owner, Active);
    assert(activate && stop);
    auto call = [&](const QString &member) {
        auto request = QDBusMessage::createMethodCall(
            target.owner, ProbePath, QStringLiteral("local.test.Connection"), member);
        request.setAutoStartService(false);
        return client.call(request, QDBus::Block, 1000);
    };
    using Access = NativeConnectionDispatchTestAccess;
    using Status = NativeConnectionDispatchDisposition;
    const auto permissions = call(QStringLiteral("Allow"));
    assert(permissions.signature() == QLatin1String("a{ss}"));
    assert(!nativeNetworkReplySource(target.owner, client.baseService()));
    assert(Access::permits(*activate, permissions));
    assert(!Access::permits(*activate, call(QStringLiteral("Auth"))));
    const auto duplicate = call(QStringLiteral("Duplicate"));
    assert(duplicate.signature() == QLatin1String("a{ss}"));
    assert(!Access::permits(*activate, duplicate));
    const auto active = call(QStringLiteral("Active"));
    assert(!Access::permits(*activate, active));
    const auto started = Access::classify(*activate, active);
    assert(started.disposition == Status::Dispatched && started.activation == Active);
    const auto empty = call(QStringLiteral("Empty"));
    const auto stopped = Access::classify(*stop, empty);
    assert(stopped.disposition == Status::Dispatched && !stopped.activation);
    const auto failure = call(QStringLiteral("Failure"));
    assert(!Access::permits(*activate, failure));
    for (const auto &result :
         {Access::classify(*activate, failure), Access::classify(*activate, empty),
          Access::classify(*activate, call(QStringLiteral("Text"))),
          Access::classify(*activate, call(QStringLiteral("Foreign"))),
          Access::classify(*stop, active), Access::classify(*stop, failure)})
        assert(result.disposition == Status::Indeterminate && !result.activation);
}
} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() == 3 && args[1] == QLatin1String("--component-service"))
        return serve(app, args[2]);
    assert(args.size() == 1);
    const QString owner = QStringLiteral(":1.48");
    NativeConnectionActivationTarget target;
    target.owner = owner;
    target.profile = QStringLiteral("/org/freedesktop/NetworkManager/Settings/9");
    target.device = QStringLiteral("/org/freedesktop/NetworkManager/Devices/8");
    target.media = NativeConnectionMedia::Ethernet;
    target.accessPoint = QStringLiteral("/");
    const auto method = NativeConnectionMethod::activate(target);
    assert(method.has_value());
    const auto deactivate = NativeConnectionMethod::deactivate(
        owner, QStringLiteral("/org/freedesktop/NetworkManager/ActiveConnection/12"));
    assert(deactivate.has_value());

    NativeLockIdentity lock;
    lock.resource = QStringLiteral("original-control-resource");
    lock.boot = QStringLiteral("test-boot");
    lock.uid = 1000;
    lock.session = QStringLiteral("3");
    lock.createdMonotonicUs = 42;
    lock.ownerInvocation = QStringLiteral("test-session-invocation");
    lock.generation = 1;
    const NativePeerIdentity manager{owner, 0, 412, QStringLiteral("test-manager-invocation")};
    using Access = NativeConnectionDispatchTestAccess;

    auto once = Access::make(lock, manager, *method);
    assert(!once.spent());
    auto first = Access::spend(once, lock, manager);
    assert(first.has_value() && first->message().member() == QLatin1String("ActivateConnection"));
    assert(once.spent());
    assert(!Access::spend(once, lock, manager));

    auto movedFrom = Access::make(lock, manager, *deactivate);
    auto movedTo = std::move(movedFrom);
    assert(movedFrom.spent() && !movedTo.spent());
    assert(Access::spend(movedTo, lock, manager).has_value());
    assert(!Access::spend(movedFrom, lock, manager));
    assert(!Access::spend(movedTo, lock, manager));

    auto wrongUser = lock;
    wrongUser.uid++;
    auto userAttempt = Access::make(lock, manager, *method);
    assert(!Access::spend(userAttempt, wrongUser, manager) && userAttempt.spent());
    assert(!Access::spend(userAttempt, lock, manager));

    auto wrongOwner = manager;
    wrongOwner.uniqueOwner = QStringLiteral(":1.49");
    auto daemonAttempt = Access::make(lock, manager, *method);
    assert(!Access::spend(daemonAttempt, lock, wrongOwner) && daemonAttempt.spent());

    auto forgedOwner = Access::make(lock, wrongOwner, *method);
    assert(!Access::spend(forgedOwner, lock, wrongOwner) && forgedOwner.spent());

    auto missingInvocation = manager;
    missingInvocation.serviceInvocation.clear();
    auto unsupervised = Access::make(lock, missingInvocation, *method);
    assert(!Access::spend(unsupervised, lock, missingInvocation));
    assert(unsupervised.spent());

    auto root = lock;
    root.uid = 0;
    auto rootAttempt = Access::make(root, manager, *method);
    assert(!Access::spend(rootAttempt, root, manager));

    requestedReplies(target);
    // Component evidence only. Real original-user / Polkit, lost
    // replies, recovery, independent routing/DNS and Q11 need native evidence.
    return 0;
}
