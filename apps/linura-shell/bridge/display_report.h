#pragma once
#include <QDBusMessage>
#include <QVariantList>
#include <array>

namespace Linura::ShellClient {
// Presentation-only projections of the existing Authority1 reports. Do not
// expose identities, native handles or executable intent to the component.
using Mode = std::array<quint32, 3>;
struct DisplayOutput
{
    quint64 handle = 0;
    quint64 generation = 0;
    bool canDisable = false;
    QList<Mode> modes;
    bool powered = false;
};
struct DisplayReport
{
    QString lock;
    QString layout;
    quint64 observed = 0;
    quint64 validFor = 0;
    QList<DisplayOutput> outputs;
};

[[nodiscard]] DisplayReport decodeDisplay(const QDBusMessage &message);
[[nodiscard]] QVariantList displayRows(const DisplayReport &report, quint64 now, quint32 uid);
[[nodiscard]] bool validDisplayRequest(const QString &id);
[[nodiscard]] QString displayHistory(const QString &expected, const QString &request,
                                     const QString &transaction, const QString &topology,
                                     const QString &state, quint64 deadline, quint32 uid);
} // namespace Linura::ShellClient
