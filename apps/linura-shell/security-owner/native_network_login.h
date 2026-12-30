#pragma once

#include <QDBusConnection>
#include <QDBusMessage>
#include <QObject>
#include <QVariantMap>

namespace Linura::SecurityOwner {

// One login observation lifetime, from before Polkit through input retirement.
// Positive authority still requires the full native Wayland/session attestation.
class NativeNetworkLoginWatch final : public QObject
{
    Q_OBJECT
  public:
    [[nodiscard]] bool bind(const QDBusConnection &bus, const QString &session);
    [[nodiscard]] bool current() const noexcept
    {
        return valid_;
    }
    [[nodiscard]] bool matches(const QString &owner) const noexcept
    {
        return valid_ && owner_ == owner;
    }
    [[nodiscard]] static bool affectsLogin(const QString &interface, const QVariantMap &changed,
                                           const QStringList &invalidated);
  Q_SIGNALS:
    void revoked();
  private Q_SLOTS:
    void sessionChanged(const QString &interface, const QVariantMap &changed,
                        const QStringList &invalidated, const QDBusMessage &message);
    void ownerChanged(const QString &name, const QString &previous, const QString &next);

  private:
    void revoke();
    QString owner_;
    QString path_;
    bool started_ = false;
    bool valid_ = false;
};

} // namespace Linura::SecurityOwner
