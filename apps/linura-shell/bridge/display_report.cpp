#include "display_report.h"
#include "session_receipt.h"

#include <QCoreApplication>
#include <QDBusArgument>
#include <QDateTime>
#include <QTimeZone>
#include <QRegularExpression>
#include <limits>

namespace Linura::ShellClient {
namespace {
QString tr(const char *text)
{
    return QCoreApplication::translate("DisplayReport", text);
}

QString loginForTopology(const QString &resource, quint32 uid)
{
    if (!uid || resource.size() > 256 || !resource.startsWith("display:topology:"))
        return {};
    const auto parts = resource.split(':');
    static const QRegularExpression seat(QStringLiteral("\\A[A-Za-z0-9_-]{1,32}\\z"));
    if (parts.size() != 9 || parts[3] != QString::number(uid) || !seat.match(parts[6]).hasMatch() ||
        parts[6] == "auto" || parts[6] == "self" || parts[6] == "current" ||
        parts[8].toULongLong() == std::numeric_limits<quint64>::max())
        return {};
    const auto login = parts.mid(2, 4).join(':');
    // Both resource shapes carry the same epoch and nonzero invocation/generation pair.
    if (!validSessionLockResource("session:lock:" + login + ":" + parts[7] + ":" + parts[8]))
        return {};
    return login;
}

QString modeLabel(const Mode &mode)
{
    return tr("%1 × %2 at %3 Hz").arg(mode[0]).arg(mode[1]).arg(mode[2] / 1000.0, 0, 'f', 3);
}
bool canonicalPosition(const QString &value)
{
    bool ok = false;
    const auto n = value.toInt(&ok);
    return ok && n >= -65536 && n <= 65536 && QString::number(n) == value;
}
} // namespace

DisplayReport decodeDisplay(const QDBusMessage &reply)
{
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != "(sstta(ttba(uuu)b))" ||
        reply.arguments().size() != 1 || !reply.arguments().first().canConvert<QDBusArgument>())
        return {};
    DisplayReport report;
    const auto wire = reply.arguments().first().value<QDBusArgument>();
    wire.beginStructure();
    wire >> report.lock >> report.layout >> report.observed >> report.validFor;
    if (report.lock.size() > 256 || report.layout.size() > 4096)
        return {};
    wire.beginArray();
    while (!wire.atEnd()) {
        if (report.outputs.size() >= 16)
            return {};
        DisplayOutput out;
        wire.beginStructure();
        wire >> out.handle >> out.generation >> out.canDisable;
        wire.beginArray();
        while (!wire.atEnd()) {
            if (out.modes.size() >= 128)
                return {};
            Mode mode{};
            wire.beginStructure();
            wire >> mode[0] >> mode[1] >> mode[2];
            wire.endStructure();
            out.modes.append(mode);
        }
        wire.endArray();
        wire >> out.powered;
        wire.endStructure();
        report.outputs.append(out);
    }
    wire.endArray();
    const auto end = wire.atEnd();
    wire.endStructure();
    return end ? report : DisplayReport{};
}

QVariantList displayRows(const DisplayReport &report, quint64 now, quint32 uid)
{
    if (!report.observed || !report.validFor || report.validFor > 2000 ||
        report.observed > quint64(std::numeric_limits<qint64>::max()) - report.validFor ||
        now < report.observed || now - report.observed >= report.validFor ||
        report.layout.size() > 4096 || report.outputs.isEmpty() || report.outputs.size() > 16 ||
        !validSessionLockResource(report.lock))
        return {};
    const auto parts = report.layout.split(';');
    if (parts.size() != report.outputs.size() + 3 || parts.first() != "LNDL:1" ||
        !parts.last().isEmpty() ||
        loginForTopology(parts[1], uid) != report.lock.section(':', 2, 5))
        return {};

    QVariantList result;
    QStringList identities;
    for (const auto &out : report.outputs)
        identities.append(QString::number(out.handle) + "," + QString::number(out.generation));
    bool enabled = false;
    for (qsizetype i = 0; i < report.outputs.size(); ++i) {
        const auto &out = report.outputs[i];
        const auto fields = parts[i + 2].split(':');
        if ((fields.size() != 3 && fields.size() != 11) ||
            fields[0] != QString::number(out.handle) ||
            fields[1] != QString::number(out.generation) || !out.generation ||
            out.generation == std::numeric_limits<quint64>::max() ||
            (i && report.outputs[i - 1].handle >= out.handle) || out.modes.isEmpty() ||
            out.modes.size() > 128)
            return {};
        QStringList modes;
        Mode last{};
        QString current;
        for (const auto &mode : out.modes) {
            if (!mode[0] || !mode[1] || !mode[2] || mode[0] > 32768 || mode[1] > 32768 ||
                mode[2] > 1000000 || mode <= last)
                return {};
            last = mode;
            modes.append(modeLabel(mode));
            if (fields.size() == 11 && fields[3] == QString::number(mode[0]) &&
                fields[4] == QString::number(mode[1]) && fields[5] == QString::number(mode[2]))
                current = modes.last();
        }
        QString summary;
        if (fields.size() == 3) {
            if (fields[2] != "disabled" || out.powered || !out.canDisable)
                return {};
            summary = tr("Disabled");
        } else {
            const int scale = fields[6].toInt();
            const int transform = fields[7].toInt();
            if (fields[2] != "enabled" || current.isEmpty() || scale < 500 || scale > 4000 ||
                QString::number(scale) != fields[6] || transform < 0 || transform > 7 ||
                QString::number(transform) != fields[7] || !canonicalPosition(fields[8]) ||
                !canonicalPosition(fields[9]))
                return {};
            enabled = true;
            summary = tr("%1 · %2% · %3° · position %4, %5")
                          .arg(current)
                          .arg(scale / 10.0, 0, 'f', 1)
                          .arg((transform % 4) * 90)
                          .arg(fields[8], fields[9]);
            if (transform >= 4)
                summary += tr(" · flipped");
            if (fields[10] != "-") {
                const auto target = identities.indexOf(fields[10]);
                if (target < 0 || target == i)
                    return {};
                const auto source = parts[target + 2].split(':');
                if (source.size() != 11 || source[10] != "-" || source[8] != fields[8] ||
                    source[9] != fields[9])
                    return {};
                summary += tr(" · mirrors output %1").arg(target + 1);
            }
            summary += out.powered ? tr(" · powered") : tr(" · power off");
        }
        result.append(QVariantMap{{"summary", summary},
                                  {"powered", out.powered},
                                  {"modes", modes},
                                  {"current", current},
                                  {"canDisable", out.canDisable}});
    }
    return enabled ? result : QVariantList{};
}

bool validDisplayRequest(const QString &id)
{
    static const QRegularExpression pattern(
        QStringLiteral("\\Arequest:v010:display-layout:[a-z0-9]+(?:-[a-z0-9]+)*\\z"));
    return id.size() <= QStringLiteral("request:v010:display-layout:").size() + 64 &&
           pattern.match(id).hasMatch();
}

QString displayHistory(const QString &expected, const QString &request, const QString &transaction,
                       const QString &topology, const QString &state, quint64 deadline, quint32 uid)
{
    static const QRegularExpression digest(
        QStringLiteral("\\Atransaction:v1:(?!0{64})[0-9a-f]{64}\\z"));
    if (!validDisplayRequest(expected) || request != expected || transaction.size() != 79 ||
        !digest.match(transaction).hasMatch() || loginForTopology(topology, uid).isEmpty() ||
        !deadline || deadline > quint64(std::numeric_limits<qint64>::max()))
        return {};
    if (state == "confirmed")
        return tr("Confirmation recorded. Refresh displays to inspect the layout.");
    if (state == "restored")
        return tr("Restoration recorded. Refresh displays to inspect the layout.");
    if (state == "not-dispatched")
        return tr("Control recorded no dispatch for this request.");
    if (state == "indeterminate")
        return tr("Outcome uncertain. Keep this request ID and check again without repeating the "
                  "action.");
    if (state == "awaiting-confirmation")
        return tr("Confirmation was pending at the last check. Original deadline %1. Check again "
                  "for recovery.")
            .arg(QDateTime::fromMSecsSinceEpoch(qint64(deadline), QTimeZone::utc())
                     .toString(Qt::ISODateWithMs));
    return {};
}
} // namespace Linura::ShellClient
