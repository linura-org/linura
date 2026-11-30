#include "native_display_kept_adoption.h"
#include "native_display_restoration.h"

#include <QFile>
#include <QStringList>
#include <algorithm>
#include <cassert>

using namespace Linura::SecurityOwner;
namespace {
QString frame(const QString &prefix, const std::vector<QString> &fields)
{
    QString text = prefix;
    for (const auto &field : fields)
        text +=
            QString::number(field.toUtf8().size()) + QLatin1Char(':') + field + QLatin1Char(';');
    return text;
}
std::vector<QString> fields(const QString &text)
{
    auto rest = text.toUtf8().mid(7);
    std::vector<QString> values;
    while (!rest.isEmpty()) {
        const auto colon = rest.indexOf(':');
        assert(colon > 0);
        bool okay = false;
        const auto count = rest.left(colon).toInt(&okay);
        assert(okay && count >= 0 && rest.size() > colon + 1 + count);
        values.push_back(QString::fromUtf8(rest.mid(colon + 1, count)));
        assert(rest[colon + 1 + count] == ';');
        rest = rest.mid(colon + 2 + count);
    }
    return values;
}
NativeDisplaySnapshot snapshot(const NativeDisplayLayout &layout)
{
    NativeDisplaySnapshot result;
    result.generation = layout.topology.mid(layout.topology.lastIndexOf(':') + 1).toULongLong();
    for (const auto &row : layout.outputs) {
        NativeDisplayHead head;
        head.handle = row.handle;
        head.generation = row.generation;
        head.name = QStringLiteral("DP-%1").arg(row.handle);
        head.modes = {{1280, 720, 60000}, {1920, 1080, 60000}};
        head.enabled = row.enabled;
        if (row.enabled) {
            head.current = row.mode;
            head.x = row.x;
            head.y = row.y;
            head.transform = static_cast<qint32>(row.transform);
            head.scaleFixed = 256;
            head.scaleMilli = 1000;
            head.scaleFloatBits = 0x3f800000U;
        }
        head.baseRuleDigest = QString(64, QLatin1Char('d'));
        head.outputIdentityDigest = QString(64, QLatin1Char('e'));
        result.heads.push_back(head);
    }
    return result;
}
void material(const QString &kind)
{
    QFile fixture(QString::fromUtf8(LINURA_DISPLAY_KEPT_FIXTURES) +
                  QStringLiteral("/kept-adoption-%1.txt").arg(kind));
    assert(fixture.open(QIODevice::ReadOnly));
    auto bytes = fixture.read(NativeDisplayKeptAdoptionIntent::MaxBytes + 2);
    assert(fixture.atEnd() && bytes.endsWith('\n'));
    bytes.chop(1);
    const auto text = QString::fromUtf8(bytes);
    assert(text.toUtf8() == bytes);
    const auto parsed = NativeDisplayKeptAdoptionIntent::parse(text);
    assert(parsed && parsed->canonicalText() == text && parsed->outputs().size() == 3);
    const auto dispatch = QString(64, QLatin1Char('a'));
    const auto comparison = QString(64, QLatin1Char('b'));
    const auto encodeReview = [&](const QString &scope, const QString &digest) {
        return QStringLiteral("LNKR-REVIEW:1\n%1\n%2\n%3").arg(scope, digest, text);
    };
    const auto review = NativeKeptPredecessorReview::parse(encodeReview(dispatch, comparison));
    assert(review && review->adoptionDispatch == dispatch && review->comparison == comparison &&
           review->adoption.canonicalText() == text);
    assert(!NativeKeptPredecessorReview::parse(text));
    assert(
        !NativeKeptPredecessorReview::parse(encodeReview(dispatch, QString(64, QLatin1Char('0')))));
    assert(!NativeKeptPredecessorReview::parse(encodeReview(dispatch.toUpper(), comparison)));
    assert(parsed->release().outcome == NativeDisplayOrdinaryReleaseIntent::Outcome::Keep);
    assert((parsed->current().baseline.encode() == parsed->current().desired.encode()) ==
           (kind == QLatin1String("root")));
    // Old purposes cannot reinterpret these bytes as restoration/release.
    assert(!NativeDisplayRestorationIntent::parse(text));
    assert(!NativeDisplayOrdinaryReleaseIntent::parse(text));
    for (qsizetype length = 0; length < text.size(); ++length)
        assert(!NativeDisplayKeptAdoptionIntent::parse(text.left(length)));
    for (const auto &bad :
         {text + QStringLiteral("0:;"), text + QString(QChar(0)),
          QString(16 * 1024 + 1, QLatin1Char('x')), QStringLiteral("LNKA:2;") + text.mid(7),
          text.left(7) + QLatin1Char('0') + text.mid(7)})
        assert(!NativeDisplayKeptAdoptionIntent::parse(bad));
    const auto original = fields(text);
    assert(original.size() == 19);
    for (const auto index : {1U, 2U, 5U, 6U, 7U, 8U, 9U, 10U, 11U, 12U, 13U, 15U}) {
        for (const auto &bad : {QString(64, QLatin1Char('0')), QString(64, QLatin1Char('A')),
                                QString(63, QLatin1Char('a'))}) {
            auto changed = original;
            changed[index] = bad;
            assert(
                !NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
        }
    }
    for (const auto index : {3U, 4U}) {
        for (const auto &bad :
             {QStringLiteral("+1"), QStringLiteral("01"), QStringLiteral("18446744073709551616")}) {
            auto changed = original;
            changed[index] = bad;
            assert(
                !NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
        }
    }
    for (const auto &bad : {QStringLiteral("00000000-0000-0000-0000-000000000000"),
                            QStringLiteral("77777777-7777-4777-8777-77777777777A")}) {
        auto changed = original;
        changed[14] = bad;
        assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    }
    for (const auto &outcome : {QStringLiteral("revert"), QStringLiteral("expired")}) {
        auto changed = original;
        auto release = fields(changed[16]);
        release[8] = outcome;
        changed[16] = frame(QStringLiteral("LNOR:1;"), release);
        assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    }
    auto invalidUtf = original;
    invalidUtf[0] += QChar(0xd800);
    assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), invalidUtf)));
    for (unsigned fault = 0; fault < (kind == QLatin1String("root") ? 5U : 3U); ++fault) {
        auto candidate = parsed->current();
        auto scope = candidate.baseline.topology.split(QLatin1Char(':'));
        auto lockScope = candidate.lock.resource.split(QLatin1Char(':'));
        if (fault == 0) {
            scope[2] = lockScope[2] = QStringLiteral("99999999-9999-4999-8999-999999999999");
        } else if (fault == 1) {
            scope[3] = lockScope[3] = QStringLiteral("1001");
        } else if (fault == 2) {
            scope[6] = QStringLiteral("seat1");
        } else if (fault == 3) {
            scope[4] = lockScope[4] = QStringLiteral("foreign");
        } else {
            scope[5] = lockScope[5] = QStringLiteral("123456789");
        }
        const auto lock = NativeLockIdentity::parse(lockScope.join(QLatin1Char(':')));
        assert(lock);
        candidate.lock = *lock;
        candidate.baseline.topology = candidate.desired.topology = scope.join(QLatin1Char(':'));
        // Each nested candidate is valid by itself; it is its relation to the
        // retained kept scope that must refuse foreign or recycled authority.
        assert(NativeDisplayIntent::parse(candidate.encode()));
        auto changed = original;
        changed[17] = candidate.encode();
        assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    }
    if (kind == QLatin1String("root")) {
        auto candidate = parsed->current();
        auto lockScope = candidate.lock.resource.split(QLatin1Char(':'));
        lockScope[6] = QStringLiteral("99999999-9999-4999-8999-999999999999");
        const auto lock = NativeLockIdentity::parse(lockScope.join(QLatin1Char(':')));
        assert(lock);
        candidate.lock = *lock;
        auto changed = original;
        changed[17] = candidate.encode();
        // A new lock owner may be proposed in the same real login; this is
        // comparison material and still supplies no live protection or grant.
        assert(NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    } else {
        auto candidate = parsed->current();
        candidate.desired = candidate.baseline;
        assert(NativeDisplayIntent::parse(candidate.encode()));
        auto changed = original;
        changed[17] = candidate.encode();
        assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    }
    auto noMirror = parsed->current();
    const auto mirror =
        std::find_if(noMirror.desired.outputs.begin(), noMirror.desired.outputs.end(),
                     [](const auto &row) { return row.mirror.has_value(); });
    assert(mirror != noMirror.desired.outputs.end());
    mirror->mirror.reset();
    assert(NativeDisplayIntent::parse(noMirror.encode()));
    auto changedMirror = original;
    changedMirror[17] = noMirror.encode();
    assert(
        !NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changedMirror)));
    for (unsigned fault = 0; fault < 5; ++fault) {
        auto changed = original;
        auto rows = changed[18].split(QLatin1Char(';'));
        if (fault == 0)
            rows.removeFirst();
        else if (fault == 1)
            rows[1] = rows[0];
        else if (fault == 2)
            rows[0] = QStringLiteral("1:0:9:5");
        else if (fault == 3)
            rows[0] = QStringLiteral("1:2:999:5");
        else
            std::swap(rows[0], rows[1]);
        changed[18] = rows.join(QLatin1Char(';'));
        assert(!NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), changed)));
    }
    auto native = snapshot(parsed->current().baseline);
    const auto guard = native.baselineGuard(parsed->current().baseline.encode());
    assert(guard);
    auto currentFields = original;
    currentFields[15] = *guard;
    const auto bound =
        NativeDisplayKeptAdoptionIntent::parse(frame(QStringLiteral("LNKA:1;"), currentFields));
    assert(bound);
    const auto &layout = bound->current().baseline;
    const auto &lock = bound->current().lock;
    assert(bound->matchesCurrent(native, layout.topology, lock, bound->protectionInvocation()));
    assert(!bound->matchesCurrent(native, layout.topology, lock,
                                  QStringLiteral("88888888-8888-4888-8888-888888888888")));
    auto foreignLock = lock;
    ++foreignLock.generation;
    assert(!bound->matchesCurrent(native, layout.topology, foreignLock,
                                  bound->protectionInvocation()));
    ++native.heads[0].x;
    assert(!bound->matchesCurrent(native, layout.topology, lock, bound->protectionInvocation()));
    --native.heads[0].x;
    native.heads[0].outputIdentityDigest = QString(64, QLatin1Char('f'));
    assert(!bound->matchesCurrent(native, layout.topology, lock, bound->protectionInvocation()));
}
} // namespace
int main()
{
    // Synthetic comparison tests only; no actual Root/native lifetime or
    // independent mutation/recovery evidence is created by these fixtures.
    material(QStringLiteral("root"));
    material(QStringLiteral("compositor"));
}
