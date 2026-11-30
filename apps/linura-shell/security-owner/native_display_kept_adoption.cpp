#include "native_display_kept_adoption.h"

#include <QStringList>
#include <QUuid>
#include <algorithm>
#include <limits>
#include <set>

namespace Linura::SecurityOwner {
namespace {
std::optional<quint64> number(const QByteArray &text)
{
    if (text.isEmpty() || text.size() > 20)
        return {};
    bool okay = false;
    const auto value = text.toULongLong(&okay, 10);
    return okay && text == QByteArray::number(value) ? std::optional(value) : std::nullopt;
}
bool digest(const QString &text)
{
    return text.size() == 64 && text != QString(64, QLatin1Char('0')) &&
           std::all_of(text.begin(), text.end(), [](QChar c) {
               return (c >= QLatin1Char('0') && c <= QLatin1Char('9')) ||
                      (c >= QLatin1Char('a') && c <= QLatin1Char('f'));
           });
}
bool invocation(const QString &text)
{
    const QUuid value(text);
    return text.size() == 36 && !value.isNull() && value.toString(QUuid::WithoutBraces) == text;
}
std::optional<QString> field(QByteArrayView &rest, qsizetype maximum)
{
    const auto colon = rest.indexOf(':');
    if (colon <= 0 || colon > 20)
        return {};
    const auto length = number(QByteArray(rest.data(), colon));
    if (!length || *length > static_cast<quint64>(maximum))
        return {};
    const auto size = static_cast<qsizetype>(*length);
    rest = rest.sliced(colon + 1);
    if (rest.size() <= size || rest[size] != ';')
        return {};
    const QByteArray bytes(rest.data(), size);
    const auto text = QString::fromUtf8(bytes);
    if (text.toUtf8() != bytes)
        return {};
    rest = rest.sliced(size + 1);
    return text;
}
NativeDisplayKeptAdoptionIntent::Output output(const NativeDisplayTarget &row)
{
    return {row.handle, row.generation};
}
} // namespace

std::optional<NativeDisplayKeptAdoptionIntent>
NativeDisplayKeptAdoptionIntent::parse(const QString &text)
{
    if (text.isEmpty() || text.size() > MaxBytes ||
        std::any_of(text.begin(), text.end(),
                    [](QChar c) { return c.category() == QChar::Other_Control; }))
        return {};
    const auto bytes = text.toUtf8();
    if (bytes.size() > MaxBytes || QString::fromUtf8(bytes) != text || !bytes.startsWith("LNKA:1;"))
        return {};
    QByteArrayView rest(bytes);
    rest = rest.sliced(7);
    constexpr std::array<qsizetype, 19> bounds{256, 64, 64, 20, 20, 64, 64,       64,   64,     64,
                                               64,  64, 64, 64, 36, 64, 6 * 1024, 4096, 16 * 84};
    std::array<QString, 19> fields{};
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto part = field(rest, bounds[i]);
        if (!part)
            return {};
        fields[i] = *part;
    }
    if (!rest.empty() || fields[0].trimmed().isEmpty() || !number(fields[3].toUtf8()) ||
        !invocation(fields[14]) || !digest(fields[15]))
        return {};
    const auto version = number(fields[4].toUtf8());
    if (!version || !*version)
        return {};
    for (const auto index : {1U, 2U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U})
        if (!digest(fields[index]))
            return {};
    const auto release = NativeDisplayOrdinaryReleaseIntent::parse(fields[16]);
    const auto current = NativeDisplayIntent::parse(fields[17]);
    if (!release || release->outcome != NativeDisplayOrdinaryReleaseIntent::Outcome::Keep ||
        !current || release->original.lock.boot != current->lock.boot ||
        release->original.lock.uid != current->lock.uid)
        return {};
    const auto oldScope = release->original.baseline.topology.split(QLatin1Char(':'));
    const auto newScope = current->baseline.topology.split(QLatin1Char(':'));
    // Nested intents already validate the exact complete topology/lock syntax.
    if (oldScope.size() != 9 || newScope.size() != 9 || oldScope[6] != newScope[6] ||
        (oldScope[7] == newScope[7] &&
         (release->original.lock.session != current->lock.session ||
          release->original.lock.createdMonotonicUs != current->lock.createdMonotonicUs)))
        return {};
    auto rows = fields[18].split(QLatin1Char(';'), Qt::KeepEmptyParts);
    if (rows.empty() || !rows.back().isEmpty())
        return {};
    rows.removeLast();
    if (rows.empty() || rows.size() > 16 ||
        static_cast<std::size_t>(rows.size()) != release->original.desired.outputs.size() ||
        static_cast<std::size_t>(rows.size()) != current->baseline.outputs.size())
        return {};
    std::map<Output, Output> mapping;
    std::set<Output> destinations;
    std::optional<Output> previous;
    for (const auto &row : rows) {
        const auto parts = row.split(QLatin1Char(':'));
        if (parts.size() != 4 || row.size() > 83)
            return {};
        std::array<quint64, 4> values{};
        for (std::size_t i = 0; i < values.size(); ++i) {
            const auto value = number(parts[static_cast<qsizetype>(i)].toUtf8());
            if (!value ||
                (i % 2 == 1 && (!*value || *value == std::numeric_limits<quint64>::max())))
                return {};
            values[i] = *value;
        }
        const Output source{values[0], values[1]}, destination{values[2], values[3]};
        if ((previous && source <= *previous) || !mapping.emplace(source, destination).second ||
            !destinations.insert(destination).second)
            return {};
        previous = source;
    }
    std::set<Output> currentInventory;
    for (const auto &row : current->baseline.outputs)
        currentInventory.insert(output(row));
    if (destinations != currentInventory)
        return {};
    auto remapped = release->original.desired;
    remapped.topology = current->desired.topology;
    for (auto &row : remapped.outputs) {
        const auto destination = mapping.find(output(row));
        if (destination == mapping.end())
            return {};
        row.handle = destination->second.first;
        row.generation = destination->second.second;
        if (row.mirror) {
            const auto mirror = mapping.find(*row.mirror);
            if (mirror == mapping.end())
                return {};
            row.mirror = mirror->second;
        }
    }
    std::sort(remapped.outputs.begin(), remapped.outputs.end(),
              [](const auto &a, const auto &b) { return output(a) < output(b); });
    if (remapped.encode() != current->desired.encode())
        return {}; // Retained baseline or coincident geometry cannot replace kept intent.
    NativeDisplayKeptAdoptionIntent result;
    result.canonical_ = text;
    std::copy_n(fields.begin(), result.lineage_.size(), result.lineage_.begin());
    result.protection_ = fields[14];
    result.sourceGuard_ = fields[15];
    result.release_ = *release;
    result.current_ = *current;
    result.outputs_ = std::move(mapping);
    return result;
}

bool NativeDisplayKeptAdoptionIntent::matchesCurrent(
    const NativeDisplaySnapshot &snapshot, const QString &exactTopology,
    const NativeLockIdentity &exactLock, const QString &actualProtectionInvocation) const
{
    return invocation(actualProtectionInvocation) && protection_ == actualProtectionInvocation &&
           current_.nativeOptions(snapshot, exactTopology, exactLock) &&
           current_.baseline.matchesGeometry(snapshot) &&
           snapshot.baselineGuard(current_.baseline.encode()) == std::optional{sourceGuard_};
}

std::optional<NativeKeptPredecessorReview> NativeKeptPredecessorReview::parse(const QString &text)
{
    static const QString prefix = QStringLiteral("LNKR-REVIEW:1\n");
    constexpr qsizetype digestLength = 64;
    constexpr qsizetype rowLength = digestLength + 1;
    if (text.size() > MaxBytes || text.size() <= prefix.size() + 2 * rowLength ||
        !text.startsWith(prefix) || text[prefix.size() + digestLength] != QLatin1Char('\n') ||
        text[prefix.size() + rowLength + digestLength] != QLatin1Char('\n'))
        return std::nullopt;
    const auto dispatch = text.mid(prefix.size(), digestLength);
    const auto comparison = text.mid(prefix.size() + rowLength, digestLength);
    const auto adoption =
        NativeDisplayKeptAdoptionIntent::parse(text.mid(prefix.size() + 2 * rowLength));
    if (!digest(dispatch) || !digest(comparison) || !adoption)
        return std::nullopt;
    return NativeKeptPredecessorReview{dispatch, comparison, *adoption};
}
} // namespace Linura::SecurityOwner
