// CPU/QML component fixture only. No native input, PAM, policy, executor,
// compositor, pixel baseline or real assistive-technology claim.
#include <QAccessible>
#include <QGuiApplication>
#include <QKeyEvent>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QQuickItem>
#include <QQuickWindow>
#include <QSet>
#include <iostream>
#include <memory>

class ClientFixture : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool displayBusy MEMBER displayBusy NOTIFY changed)
    Q_PROPERTY(QString displayStatus MEMBER displayStatus NOTIFY changed)
    Q_PROPERTY(QVariantList displayOutputs MEMBER displayOutputs NOTIFY changed)
    Q_PROPERTY(bool busy MEMBER busy NOTIFY changed)
    Q_PROPERTY(bool hasPending MEMBER pending NOTIFY changed)
    Q_PROPERTY(QString statusText MEMBER status NOTIFY changed)
    Q_PROPERTY(QString requestId MEMBER requestId NOTIFY changed)
    Q_PROPERTY(QString nativeSleepStatusText MEMBER sleepStatus NOTIFY changed)
    Q_PROPERTY(QString nativeIdleStatusText MEMBER idleStatus NOTIFY changed)
    Q_PROPERTY(QString idlePreferenceStatus MEMBER preferenceStatus NOTIFY changed)
    Q_PROPERTY(bool idlePreferenceReady MEMBER preferenceReady NOTIFY changed)
    Q_PROPERTY(bool idlePreferenceBusy MEMBER preferenceBusy NOTIFY changed)
    Q_PROPERTY(int idleAdvisorySeconds MEMBER preferredSeconds NOTIFY changed)
  public:
    bool displayBusy = false;
    QString displayStatus = QStringLiteral("Display status unavailable.");
    QVariantList displayOutputs;
    int refreshes = 0;
    QString inspected;
    Q_INVOKABLE void resetPresentation()
    {
        emit contextInvalidated();
        dismissDisplayReport();
    }
    Q_INVOKABLE void refreshDisplays()
    {
        ++refreshes;
    }
    Q_INVOKABLE void inspectDisplayRequest(const QString &id)
    {
        inspected = id;
    }
    Q_INVOKABLE void dismissDisplayReport()
    {
        displayOutputs.clear();
        emit changed();
    }
    bool busy = false;
    bool pending = false;
    QString status = QStringLiteral("Component fixture; not authoritative native evidence.");
    QString requestId;
    bool preferenceReady = true;
    bool preferenceBusy = false;
    int preferredSeconds = 300;
    QString preferenceStatus = QStringLiteral("Five-minute advisory only.");
    QSet<int> preferredRequests;
    int preferenceRefreshes = 0;
    Q_INVOKABLE void refreshIdleAdvisoryPreference()
    {
        ++preferenceRefreshes;
    }
    Q_INVOKABLE void setIdleAdvisorySeconds(int seconds)
    {
        preferredRequests.insert(seconds);
    }
    QString idleStatus =
        QStringLiteral("Native logind idle hint unavailable. No activity is inferred.");
    QString sleepStatus = QStringLiteral(
        "Sleep protection failed; this computer may still be running. Keep it ventilated.");
    QSet<int> actions;
    Q_INVOKABLE void request(int action)
    {
        actions.insert(action);
    }
    Q_INVOKABLE void recover() {}
    Q_INVOKABLE void forgetTracking() {}
  signals:
    void changed();
    void contextInvalidated();
};

int failure(int code, const char *detail)
{
    std::cerr << "session surface component failed: " << detail << " (" << code << ")\n";
    return code;
}

QList<QQuickItem *> visualDescendants(QQuickItem *root)
{
    QList<QQuickItem *> result;
    // Repeater delegates belong to a QQml context, not necessarily the parent's
    // QObject ownership tree. Inspect the actual visual tree, without weakening
    // the requirement that all five visible controls exist and are accessible.
    for (auto *child : root->childItems()) {
        result.append(child);
        result.append(visualDescendants(child));
    }
    return result;
}

int main(int argc, char **argv)
{
    QQuickWindow::setSceneGraphBackend(QStringLiteral("software"));
    QGuiApplication app(argc, argv);
    if (argc != 2)
        return 1;
    QQmlEngine engine;
    QQmlComponent component(&engine, QUrl::fromLocalFile(QString::fromLocal8Bit(argv[1])));
    if (component.status() != QQmlComponent::Ready) {
        std::cerr << component.errorString().toStdString();
        return failure(2, "the real QML component or its required imports are unavailable");
    }
    ClientFixture controller;
    std::unique_ptr<QObject> root(component.createWithInitialProperties({
        {QStringLiteral("controller"), QVariant::fromValue(&controller)},
    }));
    if (!root || component.isError()) {
        std::cerr << component.errorString().toStdString();
        return 2;
    }
    auto *item = qobject_cast<QQuickItem *>(root.get());
    if (!item || !controller.actions.empty())
        return failure(3, "creation started an action or omitted its item");
    QQuickWindow window;
    item->setParentItem(window.contentItem());
    item->setWidth(320);
    window.resize(320, 900);
    window.show();
    window.requestActivate();
    QCoreApplication::processEvents();
    auto *diagnostic = root->findChild<QObject *>(QStringLiteral("nativeSleepDiagnostic"));
    auto *diagnosticAccessible =
        diagnostic ? QAccessible::queryAccessibleInterface(diagnostic) : nullptr;
    if (!diagnostic || diagnostic->property("text").toString() != controller.sleepStatus ||
        !diagnosticAccessible ||
        diagnosticAccessible->text(QAccessible::Name) != controller.sleepStatus)
        return failure(11, "sleep-failure warning or accessible label is missing");
    auto *idleDiagnostic = root->findChild<QObject *>(QStringLiteral("nativeIdleDiagnostic"));
    if (!idleDiagnostic || idleDiagnostic->property("text").toString() != controller.idleStatus)
        return failure(16, "native idle diagnostic not bound");
    controller.idleStatus = QStringLiteral("Logind idle is advisory only; no authorization.");
    controller.sleepStatus = QStringLiteral("Diagnostics unavailable; protection not verified.");
    emit controller.changed();
    QCoreApplication::processEvents();
    if (diagnostic->property("text").toString() != controller.sleepStatus ||
        idleDiagnostic->property("text").toString() != controller.idleStatus ||
        !controller.actions.empty())
        return failure(12, "diagnostic refresh started an effect or retained a stale warning");
    // A read-only compositor hint must update accessible presentation without
    // requesting any managed lock/power or local consent operation.
    auto *idleAdvisory = root->findChild<QObject *>(QStringLiteral("idleInputAdvisory"));
    if (!idleAdvisory || idleAdvisory->property("text").toString().isEmpty())
        return failure(13, "read-only input idle advisory missing");
    const QString advisory = QStringLiteral("Compositor idle hint; no authority or effect.");
    if (!root->setProperty("idleAdvisory", advisory))
        return failure(14, "idle advisory receiver property is missing");
    QCoreApplication::processEvents();
    auto *idleAccessible = QAccessible::queryAccessibleInterface(idleAdvisory);
    if (idleAdvisory->property("text").toString() != advisory || !idleAccessible ||
        idleAccessible->text(QAccessible::Name) != advisory || !controller.actions.empty())
        return failure(15, "idle hint altered authority or accessible text did not update");
    QList<QObject *> actions;
    for (auto *object : visualDescendants(item)) {
        if (!object->inherits("QQuickAbstractButton") || !object->property("visible").toBool())
            continue;
        auto *accessible = QAccessible::queryAccessibleInterface(object);
        if (!accessible || accessible->text(QAccessible::Name).isEmpty())
            return failure(4, "visible button has no accessible name");
        if (!object->property("activeFocusOnTab").toBool())
            return failure(5, "visible button is not keyboard eligible");
        actions.append(object);
    }
    const auto find = [&](const QString &name) -> QQuickItem * {
        for (auto *child : visualDescendants(item))
            if (child->objectName() == name)
                return child;
        return nullptr;
    };
    const auto click = [](QObject *button) {
        return button && QMetaObject::invokeMethod(button, "clicked");
    };
    const auto shortcut = [&](int key, const QString &name) {
        QKeyEvent press(QEvent::KeyPress, key, Qt::ControlModifier);
        QKeyEvent release(QEvent::KeyRelease, key, Qt::ControlModifier);
        QCoreApplication::sendEvent(&window, &press);
        QCoreApplication::sendEvent(&window, &release);
        QCoreApplication::processEvents();
        return window.activeFocusItem() && window.activeFocusItem()->objectName() == name;
    };
    if (!shortcut(Qt::Key_D, "displayDisclosure") || !shortcut(Qt::Key_P, "powerPreview1") ||
        !controller.actions.empty() || controller.refreshes)
        return failure(26, "shortcuts must only move focus");
    for (auto *button : actions) {
        const auto name = button->objectName();
        if (name == "displayDisclosure")
            continue;
        if (!name.startsWith("powerPreview")) {
            if (!click(button))
                return failure(6, "component click signal failed");
            continue;
        }
        const auto suffix = name.right(1);
        auto *cancel = find("cancelPower" + suffix);
        auto *proceed = find("continuePower" + suffix);
        const auto before = controller.actions;
        if (!cancel || !proceed || !click(button) || !cancel->hasActiveFocus() ||
            !proceed->isVisible() || !click(cancel) || proceed->isVisible() || !click(proceed) ||
            before != controller.actions)
            return failure(17, "preview or cancellation started an effect");
        if (!click(button))
            return 18;
        emit controller.contextInvalidated();
        if (proceed->isVisible() || !click(proceed) || controller.actions != before)
            return failure(19, "session change retained a power draft");
        if (!click(button) || !click(proceed) || !controller.actions.contains(suffix.toInt()) ||
            proceed->isVisible())
            return failure(20, "explicit continuation lost its typed action");
    }
    const auto before = controller.actions;
    auto *disclosure = find("displayDisclosure");
    if (!click(disclosure) || controller.refreshes != 1)
        return failure(21, "missing display discovery");
    controller.displayOutputs = {QVariantMap{{"summary", "Historical output"},
                                             {"canDisable", true},
                                             {"modes", QStringList{"First mode", "Second mode"}},
                                             {"current", "First mode"}}};
    emit controller.changed();
    QCoreApplication::processEvents();
    auto *mode = find("modePreview");
    auto *id = find("displayRequest");
    const auto retained = QStringLiteral("request:v010:display-layout:fixture");
    auto *inspect = find("inspectDisplay");
    if (!mode || !mode->property("text").toString().contains("First mode") || !id || !inspect ||
        inspect->isEnabled() || !id->setProperty("text", retained) || !inspect->isEnabled() ||
        !click(inspect) || controller.inspected != retained)
        return failure(22, "display history identity or mode missing");
    for (auto *child : visualDescendants(item)) {
        if (child->inherits("QQuickAbstractButton") &&
            child->property("text").toString() == "Next" && !click(child))
            return 23;
    }
    if (!mode->property("text").toString().contains("Second mode") || controller.refreshes != 1 ||
        before != controller.actions)
        return failure(24, "mode preview changed authority");
    auto *osd = window.contentItem()->findChild<QQuickItem *>("displayPreviewOsd");
    if (!osd)
        osd = root->findChild<QQuickItem *>("displayPreviewOsd");
    if (!osd || !osd->isVisible() || osd->isEnabled() || osd->hasActiveFocus())
        return failure(27, "preview feedback absent or capturing input");
    emit controller.contextInvalidated();
    if (osd->isVisible() || inspect->isVisible() || !id->property("text").toString().isEmpty())
        return failure(25, "history input survived invalidation");
    if (actions.size() != 13 || controller.actions != QSet<int>{0, 1, 2, 3, 4, 5, 6} ||
        controller.preferenceRefreshes != 1 ||
        controller.preferredRequests != QSet<int>{300, 600, 900, 1800}) {
        std::cerr << "visible actions=" << actions.size()
                  << " typed actions=" << controller.actions.size() << '\n';
        return failure(
            7, "the seven managed/consent controls and four advisory presets were not presented");
    }
    controller.busy = true;
    emit controller.changed();
    QCoreApplication::processEvents();
    for (const auto *button : actions) {
        if (button->property("enabled").toBool())
            return 8;
    }
    controller.busy = false;
    controller.pending = true;
    controller.requestId = QStringLiteral("request:v010:session-lock:fixture");
    emit controller.changed();
    QCoreApplication::processEvents();
    for (const auto *button : actions) {
        if (button->property("enabled").toBool())
            return 9;
    }
    if (!shortcut(Qt::Key_R, "sessionRecovery"))
        return failure(28, "recovery shortcut must only focus the retained request");
    // Destroy/recreate presentation without starting a request.
    controller.actions.clear();
    root.reset();
    root.reset(component.createWithInitialProperties({
        {QStringLiteral("controller"), QVariant::fromValue(&controller)},
    }));
    if (!root || !controller.actions.empty())
        return 10;
    std::cout << "session surface component actions, labels, keyboard eligibility and "
                 "pending-state checks passed\n";
}

#include "session_surface.moc"
