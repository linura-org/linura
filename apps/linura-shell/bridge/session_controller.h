#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QObject>
#include <QString>
#include <QVariantList>
#include <QtQml/qqmlregistration.h>

#include <functional>

// Ordinary client only. No native provider, Polkit, password input, policy,
// executable plan, executor or operation-class selection is exposed to QML.
class SessionController : public QObject
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QVariantList displayOutputs READ displayOutputs NOTIFY displayChanged)
    Q_PROPERTY(QString displayStatus READ displayStatus NOTIFY displayChanged)
    Q_PROPERTY(bool displayBusy READ displayBusy NOTIFY displayChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool hasPending READ hasPending NOTIFY changed)
    Q_PROPERTY(QString statusText READ statusText NOTIFY changed)
    Q_PROPERTY(QString requestId READ requestId NOTIFY changed)
    Q_PROPERTY(
        QString nativeSleepStatusText READ nativeSleepStatusText NOTIFY nativeSleepStatusChanged)
    Q_PROPERTY(
        QString nativeIdleStatusText READ nativeIdleStatusText NOTIFY nativeIdleStatusChanged)
    Q_PROPERTY(int idleAdvisorySeconds READ idleAdvisorySeconds NOTIFY idlePreferenceChanged)
    Q_PROPERTY(bool idlePreferenceReady READ idlePreferenceReady NOTIFY idlePreferenceChanged)
    Q_PROPERTY(bool idlePreferenceBusy READ idlePreferenceBusy NOTIFY idlePreferenceChanged)
    Q_PROPERTY(QString idlePreferenceStatus READ idlePreferenceStatus NOTIFY idlePreferenceChanged)

  public:
    enum Action {
        Lock,
        Suspend,
        Logout,
        Reboot,
        PowerOff,
        EnableProtectiveLock,
        RevokeProtectiveLock
    };
    Q_ENUM(Action)
    explicit SessionController(QObject *parent = nullptr);
    [[nodiscard]] bool busy() const
    {
        return busy_;
    }
    [[nodiscard]] bool hasPending() const
    {
        return !operation_.isEmpty() || invalidRecord_;
    }
    [[nodiscard]] QString statusText() const
    {
        return status_;
    }
    [[nodiscard]] QString requestId() const;
    [[nodiscard]] QString nativeSleepStatusText() const
    {
        return nativeSleepStatus_;
    }
    [[nodiscard]] QString nativeIdleStatusText() const
    {
        return nativeIdleStatus_;
    }
    [[nodiscard]] int idleAdvisorySeconds() const
    {
        return idleAdvisorySeconds_;
    }
    [[nodiscard]] bool idlePreferenceReady() const
    {
        return idlePreferenceReady_;
    }
    [[nodiscard]] bool idlePreferenceBusy() const
    {
        return idlePreferenceBusy_;
    }
    [[nodiscard]] QString idlePreferenceStatus() const
    {
        return idlePreferenceStatus_;
    }
    [[nodiscard]] QVariantList displayOutputs() const
    {
        return displayOutputs_;
    }
    [[nodiscard]] QString displayStatus() const
    {
        return displayStatus_;
    }
    [[nodiscard]] bool displayBusy() const
    {
        return displayBusy_;
    }
    Q_INVOKABLE void resetPresentation();
    Q_INVOKABLE void refreshDisplays();
    Q_INVOKABLE void inspectDisplayRequest(const QString &request);
    Q_INVOKABLE void dismissDisplayReport();
    Q_INVOKABLE void refreshIdleAdvisoryPreference();
    Q_INVOKABLE void setIdleAdvisorySeconds(int seconds);
    // Read-only, bounded and coalesced. Never locks, enrolls, retries or sleeps.
    Q_INVOKABLE void refreshNativeSleepStatus();
    Q_INVOKABLE void refreshNativeIdleStatus();
    Q_INVOKABLE void request(Action action);
    Q_INVOKABLE void recover();
    // Explicitly forget CLIENT tracking, never cancel a transaction or lift a
    // native fence. Loading/recovering this file can never dispatch an effect.
    Q_INVOKABLE void forgetTracking();

  signals:
    void changed();
    void displayChanged();
    void contextInvalidated();
    void nativeSleepStatusChanged();
    void nativeIdleStatusChanged();
    void idlePreferenceChanged();

  private:
#ifdef LINURA_SESSION_TRACKING_TESTS
    friend struct SessionTrackingTestAccess;
#endif
    enum RequestKind { LockRequest, TransitionRequest, ProtectiveSettingRequest };
    void call(const QString &method, const QVariantList &arguments,
              std::function<void(const QDBusMessage &)> finished, int timeoutMs = 100'000);
    void queryDisplay(const QString &request);
    void convergeLock(Action action);
    void convergeTransition(Action action, const QString &lock);
    void invalidateIdle();
    void configureProtectiveLock(bool enabled, const QString &resource);
    void consumeProtectiveReceipt(const QDBusMessage &message, bool recovering);
    bool retain(const QString &operation, RequestKind kind, const QString &resource = {},
                bool enabled = false);
    void finish(const QString &message, bool clear);
    void consumeReceipt(const QDBusMessage &message, const QString &expectedResource,
                        std::function<void()> success);
    void loadTracking();
    [[nodiscard]] static QString actionName(Action action);

    QDBusConnection bus_;
    QString trackingPath_;
    QString operation_;
    QString status_;
    QString nativeSleepStatus_;
    QString nativeIdleStatus_;
    QString idleEpoch_;
    QString idleSeat_;
    quint64 authorityGeneration_ = 0;
    quint64 displayGeneration_ = 0;
    bool displayBusy_ = false;
    bool sleepRefreshDeferred_ = false;
    QString displayStatus_;
    QVariantList displayOutputs_;
    bool lastSleepDenied_ = false;
    bool nativeSleepQueryPending_ = false;
    bool nativeIdleQueryPending_ = false;
    int idleAdvisorySeconds_ = 0;
    quint64 idlePreferenceRevision_ = 0;
    bool idlePreferenceReady_ = false;
    bool idlePreferenceBusy_ = false;
    bool idlePreferenceQueryPending_ = false;
    // Initial own-user read follows sleep and idle diagnostics; explicit
    // overlapping refreshes coalesce to one read, never to a queued write.
    bool idlePreferenceRefreshRequested_ = true;
    QString idlePreferenceStatus_;
    RequestKind kind_ = LockRequest;
    QString protectiveResource_;
    bool protectiveEnabled_ = false;
    bool invalidRecord_ = false;
    bool busy_ = false;
};
