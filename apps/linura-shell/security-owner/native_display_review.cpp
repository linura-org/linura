#include "native_display_review.h"
#include "native_display_restoration.h"
#include "native_display_ordinary_release.h"

#include <QTextBoundaryFinder>
#include <algorithm>
#include <array>

namespace Linura::SecurityOwner {
namespace {
QString number(quint32 milli)
{
    return QString::number(milli / 1000) + QLatin1Char('.') +
           QString::number(milli % 1000).rightJustified(3, QLatin1Char('0'));
}
QString describe(const NativeDisplayTarget &row, const NativeDisplaySnapshot &snapshot)
{
    if (!row.enabled)
        return QStringLiteral("Disabled");
    static const std::array<const char *, 8> transforms{
        "normal",  "90 degrees",         "180 degrees",         "270 degrees",
        "flipped", "flipped 90 degrees", "flipped 180 degrees", "flipped 270 degrees"};
    QString text = QStringLiteral("%1 x %2 at %3 Hz; scale %4; %5; position (%6, %7)")
                       .arg(row.mode.width)
                       .arg(row.mode.height)
                       .arg(number(static_cast<quint32>(row.mode.refresh)))
                       .arg(number(row.scaleMilli))
                       .arg(QString::fromLatin1(transforms.at(row.transform)))
                       .arg(row.x)
                       .arg(row.y);
    if (row.mirror) {
        const auto target =
            std::find_if(snapshot.heads.begin(), snapshot.heads.end(), [&](const auto &head) {
                return head.handle == row.mirror->first && head.generation == row.mirror->second;
            });
        if (target == snapshot.heads.end())
            return {};
        text += QStringLiteral("; mirrors %1").arg(target->name);
    } else
        text += QStringLiteral("; independent output");
    return text;
}
bool appendReason(const NativeApprovalScope &scope, std::vector<NativeDisplayReviewPage> &pages)
{
    const auto &reason = scope.display->reason;
    QTextBoundaryFinder boundary(QTextBoundaryFinder::Grapheme, reason);
    qsizetype offset = 0;
    while (offset < reason.size()) {
        auto end = std::min(offset + 160, reason.size());
        boundary.setPosition(end);
        if (!boundary.isAtBoundary())
            end = boundary.toPreviousBoundary();
        if (end <= offset)
            return false;
        pages.push_back({QStringLiteral("Reason supplied with this request"),
                         reason.mid(offset, end - offset)});
        offset = end;
    }
    return true;
}

std::optional<std::vector<NativeDisplayReviewPage>>
backlightPages(const NativeApprovalScope &scope, const NativeDisplaySnapshot &snapshot)
{
    const auto review = NativeBacklightReview::parse(scope.display->material, scope.lock);
    if (!review || snapshot.generation != review->topology || snapshot.heads.empty())
        return std::nullopt;
    std::vector<NativeDisplayReviewPage> pages;
    pages.push_back(
        {QStringLiteral("Change panel brightness?"),
         QStringLiteral("Administrator approval is required for UID %1, session %2 "
                        "on %3. Dimming the panel may make it hard to read. Escape cancels.")
             .arg(scope.lock.uid)
             .arg(scope.lock.session, review->seat)});
    if (!appendReason(scope, pages))
        return std::nullopt;
    pages.push_back(
        {QStringLiteral("Physical backlight"),
         QStringLiteral("Device generation %1\nCalibrated minimum %2, native maximum %3.")
             .arg(review->device)
             .arg(review->minimum)
             .arg(review->maximum)});
    pages.push_back({QStringLiteral("Approve this brightness change?"),
                     QStringLiteral("Change brightness from %1 to %2 in native units. "
                                    "This approval is for one change on the reviewed panel. "
                                    "Escape cancels.")
                         .arg(review->original)
                         .arg(review->desired)});
    return pages;
}
} // namespace
std::optional<std::vector<NativeDisplayReviewPage>>
nativeDisplayReviewPages(const NativeApprovalScope &scope, const NativeDisplaySnapshot &snapshot)
{
    if (!scope.isDisplay() || !scope.valid())
        return std::nullopt;
    if (scope.purpose == ApprovalPurpose::ReviewStorage) {
        const auto review = scope.deviceReview();
        if (!review || snapshot.generation != review->topology || snapshot.heads.empty())
            return std::nullopt;
        const auto &op = review->operation;
        if (op == QLatin1String("probe")) {
            std::vector<NativeDisplayReviewPage> pages;
            pages.push_back({QStringLiteral("Inspect a quarantined USB device"),
                             QStringLiteral("UID %1, session %2 on %3. Loading a driver exposes "
                                            "the kernel to untrusted media. Escape cancels.")
                                 .arg(scope.lock.uid)
                                 .arg(scope.lock.session, review->seat)});
            if (!appendReason(scope, pages))
                return std::nullopt;
            pages.push_back({QStringLiteral("USB insertion generation"), review->generation});
            pages.push_back(
                {QStringLiteral("Allow one confined probe?"),
                 QStringLiteral(
                     "USB bus %1, port %2. Only identify this device. "
                     "Mount, unmount, eject and power off each require separate approval.")
                     .arg(review->drive, review->block)});
            return pages;
        }
        const auto consequence =
            op == QLatin1String("mount")
                ? QStringLiteral("Mount this filesystem and expose its contents to the session.")
            : op == QLatin1String("unmount")
                ? QStringLiteral("Unmount this filesystem. Applications may lose access to files.")
            : op == QLatin1String("eject")
                ? QStringLiteral("Eject the medium. All volumes on it will become unavailable.")
                : QStringLiteral(
                      "Power off the drive. All volumes sharing its power domain will disconnect.");
        std::vector<NativeDisplayReviewPage> pages;
        pages.push_back({QStringLiteral("Review removable storage"),
                         QStringLiteral("UID %1, session %2 on %3. %4 Escape cancels.")
                             .arg(scope.lock.uid)
                             .arg(scope.lock.session, review->seat, consequence)});
        if (!appendReason(scope, pages))
            return std::nullopt;
        pages.push_back({QStringLiteral("Removable drive"), review->drive});
        if (review->block != QLatin1String("-"))
            pages.push_back({QStringLiteral("Filesystem device"), review->block});
        pages.push_back({QStringLiteral("Media generation"), review->generation});
        pages.push_back(
            {QStringLiteral("Approve one operation?"),
             QStringLiteral("Allow %1 on %2 once. %3")
                 .arg(op, review->block == QLatin1String("-") ? review->drive : review->block,
                      consequence)});
        return pages;
    }
    if (scope.purpose == ApprovalPurpose::SetBacklight)
        return backlightPages(scope, snapshot);
    const auto intent = nativeDisplayApprovalIntent(scope);
    if (!intent || !intent->baseline.nativeOptions(snapshot) ||
        !intent->desired.nativeOptions(snapshot))
        return std::nullopt;
    for (const auto &head : snapshot.heads)
        if (head.name.isEmpty() || head.name.size() > 128 ||
            !std::all_of(head.name.begin(), head.name.end(), [](QChar c) {
                const auto n = c.unicode();
                return (n >= 'a' && n <= 'z') || (n >= 'A' && n <= 'Z') || (n >= '0' && n <= '9') ||
                       n == '-' || n == '_' || n == '.';
            }))
            return std::nullopt;
    const bool ordinary = scope.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay;
    const bool kept = scope.purpose == ApprovalPurpose::AdoptKeptDisplay;
    const bool retirement = scope.purpose == ApprovalPurpose::RetireKeptPredecessor;
    const bool terminal =
        scope.purpose == ApprovalPurpose::FinalizeOriginalDisplay || ordinary || retirement;
    const bool recovery = scope.purpose == ApprovalPurpose::RestoreOriginalDisplay;
    if (ordinary) {
        const auto release = NativeDisplayOrdinaryReleaseIntent::parse(scope.display->material);
        if (!release || !release->matchesCurrent(snapshot, intent->baseline.topology, scope.lock))
            return {};
    }
    if (recovery) {
        const auto material = NativeDisplayRestorationIntent::parse(scope.display->material);
        if (!material || !material->nativeOptions(snapshot, intent->baseline.topology, scope.lock))
            return std::nullopt;
    }
    const auto purpose = retirement ? QStringLiteral("Retire previous display ownership")
                         : kept     ? QStringLiteral("Adopt kept")
                         : ordinary ? QStringLiteral("Finish display change")
                         : terminal ? QStringLiteral("Finish recovery")
                         : recovery ? QStringLiteral("Restore original")
                         : scope.purpose == ApprovalPurpose::ApplyDisplay ? QStringLiteral("Apply")
                         : scope.purpose == ApprovalPurpose::KeepDisplay  ? QStringLiteral("Keep")
                                                                         : QStringLiteral("Revert");
    if (!kept && !recovery && !terminal && scope.purpose != ApprovalPurpose::ApplyDisplay) {
        // Apply already reviewed every setting and authenticated the canonical
        // plan. The fixed confirmation window needs one fresh human decision,
        // not another multi-page review or administrator conversation.
        return std::vector<NativeDisplayReviewPage>{
            {purpose + QStringLiteral(" the reviewed display layout?"),
             QStringLiteral("Session owner UID %1. %2 outputs. %3\n"
                            "Enter confirms this choice. Escape cancels. The original timer "
                            "continues; without Keep, the previous layout is restored. "
                            "Existing session-lock protection stays active.")
                 .arg(scope.lock.uid)
                 .arg(intent->desired.outputs.size())
                 .arg(scope.purpose == ApprovalPurpose::KeepDisplay
                          ? QStringLiteral("Keep the exact layout you reviewed.")
                          : QStringLiteral("Restore the previous reviewed layout."))}};
    }
    const auto introduction =
        QStringLiteral("%1 display layout for session owner UID %2. Security-sensitive system "
                       "change. Administrator authentication is required. Escape cancels.")
            .arg(purpose)
            .arg(scope.lock.uid);
    std::vector<NativeDisplayReviewPage> pages;
    pages.push_back({retirement ? QStringLiteral("Retire the previous display owner?")
                     : ordinary ? QStringLiteral("Finish this display change?")
                     : terminal ? QStringLiteral("Finish display recovery?")
                                : purpose + QStringLiteral(" display layout?"),
                     introduction});
    if (terminal && !intent->desired.matchesGeometry(snapshot))
        return std::nullopt;
    if (ordinary)
        pages.push_back({QStringLiteral("Return to normal display use"),
                         QStringLiteral("Finish the verified display change using the settings "
                                        "shown here. This cannot change monitor settings, unlock "
                                        "the session or authorize a power action. Protection "
                                        "stays active until the final independent checks finish. "
                                        "When the desktop returns, press Escape and release all "
                                        "keys and pointer buttons to resume input.")});
    if (retirement)
        pages.push_back({QStringLiteral("Keep the verified replacement"),
                         QStringLiteral("Authorize detaching the previous display owner's retained "
                                        "reference. The current display settings and session "
                                        "protection stay in effect.")});
    if (terminal && !ordinary && !retirement)
        pages.push_back({QStringLiteral("Finish the verified display recovery"),
                         QStringLiteral("The original display settings have been restored and "
                                        "independently checked. Fresh administrator authentication "
                                        "allows Linura to finish recovery. It cannot change the "
                                        "layout, unlock the session or authorize a power action. "
                                        "Protection remains active until final checks complete. "
                                        "When the desktop returns, press Escape and release all "
                                        "keys and pointer buttons to resume input.")});
    if (recovery)
        pages.push_back({QStringLiteral("Recover after an interrupted display change"),
                         QStringLiteral("Authorize restoring the original monitor rules, layout "
                                        "and ownership. This is a new administrator approval. "
                                        "It cannot keep the failed layout or reuse an earlier "
                                        "confirmation. Ordinary content remains protected until "
                                        "restoration is independently verified.")});
    if (!appendReason(scope, pages))
        return std::nullopt;
    for (std::size_t i = 0; i < intent->baseline.outputs.size(); ++i) {
        const auto &before = intent->baseline.outputs[i];
        const auto &after = intent->desired.outputs[i];
        const auto head =
            std::find_if(snapshot.heads.begin(), snapshot.heads.end(), [&](const auto &row) {
                return row.handle == before.handle && row.generation == before.generation;
            });
        if (head == snapshot.heads.end())
            return std::nullopt;
        const auto previous = describe(before, snapshot), desired = describe(after, snapshot);
        if (previous.isEmpty() || desired.isEmpty())
            return std::nullopt;
        pages.push_back(
            {QStringLiteral("%1 — output %2 of %3")
                 .arg(head->name)
                 .arg(i + 1)
                 .arg(intent->baseline.outputs.size()),
             ordinary || retirement ? QStringLiteral("Current settings: %1").arg(desired)
             : terminal             ? QStringLiteral("Restored settings: %1").arg(desired)
                        : QStringLiteral("Previous: %1\nRequested: %2").arg(previous, desired)});
    }
    pages.push_back(
        {retirement ? QStringLiteral("Detach the previous display owner?")
         : ordinary ? QStringLiteral("Finish this verified display change?")
         : terminal ? QStringLiteral("Finish this verified recovery?")
                    : purpose + QStringLiteral(" this exact layout?"),
         retirement ? QStringLiteral("The current display settings and protected session stay "
                                     "active after detachment.")
         : ordinary
             ? QStringLiteral("Finish only this verified display change. Existing session-lock "
                              "protection stays active. Normal display use resumes after "
                              "the final independent checks complete.")
         : terminal ? QStringLiteral("Finish only this verified recovery. Existing session-lock "
                                     "protection stays active. Ordinary content returns only "
                                     "after the final independent checks complete.")
         : kept     ? QStringLiteral("Adopt the kept display settings under the current "
                                         "display protection. Session-lock protection stays active.")
         : recovery ? QStringLiteral("Restore only the original display settings. This "
                                     "approval cannot apply a different layout, unlock the "
                                     "session or authorize a power transition.")
         : scope.purpose == ApprovalPurpose::ApplyDisplay
             ? QStringLiteral("Linura will apply the reviewed layout temporarily. "
                              "Keep requires a separate protected decision within "
                              "15 seconds; otherwise Linura restores the previous "
                              "layout. Existing session-lock protection stays active.")
         : scope.purpose == ApprovalPurpose::KeepDisplay
             ? QStringLiteral("Keep the reviewed layout before the ORIGINAL "
                              "confirmation deadline. This decision cannot change "
                              "the layout or authorize another apply.")
             : QStringLiteral("Restore the previous reviewed layout. This decision "
                              "cannot authorize a different layout or release a "
                              "session lock.")});
    return pages;
}
} // namespace Linura::SecurityOwner
