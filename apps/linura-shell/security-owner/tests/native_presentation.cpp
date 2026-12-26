// Software-renderer component checks, NOT visual/accessibility qualification.
#include "native_presentation.h"
#include "secret_entry.h"

#include <QGuiApplication>
#include <QKeyEvent>
#include <QQuickWindow>

#include <array>
#include <cassert>
#include <cstring>
#include <limits>

using namespace Linura::SecurityOwner;

// Exercise the queued repaint connection used by the real owner. The two
// output sizes alternate on one render control after a locked mode change.
static void settledLockRepaint(NativePresentation &presentation, QSize secondSize)
{
    QImage first(1280, 800, QImage::Format_RGB32);
    QImage second(secondSize, QImage::Format_RGB32);
    unsigned draws = 0;
    QObject receiver;
    QObject::connect(
        &presentation, &NativePresentation::repaintRequested, &receiver,
        [&] {
            ++draws;
            assert(presentation.paint(first));
            assert(presentation.paint(second));
        },
        Qt::QueuedConnection);
    presentation.present(NativePresentation::State::Locked);
    for (unsigned i = 0; i < 12; ++i)
        QCoreApplication::processEvents();
    assert(draws > 0);
    const auto settled = draws;
    for (unsigned i = 0; i < 12; ++i)
        QCoreApplication::processEvents();
    assert(draws == settled);
    if (first.size() == second.size())
        assert(first == second);
    const auto previousFirst = first.copy();
    const auto previousSecond = second.copy();
    // Wayland supplies separate storage on every output and may give back
    // a different free slot even if no scene property changed.
    first.fill(0xff00ff00U);
    second.fill(0xffff00ffU);
    assert(presentation.paint(first) && first == previousFirst);
    assert(presentation.paint(second) && second == previousSecond);
    presentation.present(NativePresentation::State::Denied);
    for (unsigned i = 0; i < 12; ++i)
        QCoreApplication::processEvents();
    assert(draws > settled);
    assert(first != previousFirst);
    assert(second != previousSecond);
    if (first.size() == second.size())
        assert(first == second);
    presentation.present(NativePresentation::State::Locked);
    for (unsigned i = 0; i < 12; ++i)
        QCoreApplication::processEvents();
    assert(first == previousFirst && second == previousSecond);
}

int main(int argc, char **argv)
{
    QQuickWindow::setSceneGraphBackend(QStringLiteral("software"));
    QGuiApplication application(argc, argv);
    NativePresentation presentation;
    assert(presentation.initialize());
    assert(presentation.ready());
    settledLockRepaint(presentation, QSize(1280, 800));
    settledLockRepaint(presentation, QSize(1280, 720));
    settledLockRepaint(presentation, QSize(800, 600));
    assert(!presentation.initialize());
    assert(presentation.metaObject()->indexOfMethod("paint()") == -1);
    assert(presentation.metaObject()->indexOfMethod("protectedEntry()") == -1);
    assert(presentation.metaObject()->indexOfMethod("presentAuthentication(ApprovalPurpose)") ==
           -1);
    assert(presentation.metaObject()->indexOfMethod("pointerTarget(QSize,QPointF)") == -1);
    assert(presentation.metaObject()->indexOfMethod("assistiveProjection(bool,bool)") == -1);
    auto &entry = presentation.protectedEntry();
    assert(entry.storageAvailable() && !entry.acceptsInput());
    assert(presentation.metaObject()->indexOfMethod("primaryRequestAvailable()") == -1);
    assert(presentation.metaObject()->indexOfMethod("presentDisplayReview()") == -1);
    assert(entry.metaObject()->indexOfProperty("text") == -1);
    assert(entry.metaObject()->indexOfProperty("password") == -1);

    QImage frame(640, 480, QImage::Format_RGB32);
    const auto *storage = frame.constBits();
    frame.fill(0xffff00ff);
    assert(presentation.paint(frame));
    assert(presentation.primaryRequestAvailable());
    assert(frame.constBits() == storage);
    assert(frame.pixel(0, 0) != 0xffff00ff);
    const auto findTarget = [&](QSize viewport, NativePointerTarget::Action wanted) {
        for (int y = 0; y < viewport.height(); y += 5)
            for (int x = 0; x < viewport.width(); x += 5) {
                const QPointF position(x, y);
                const auto target = presentation.pointerTarget(viewport, position);
                if (target.action == wanted)
                    return position;
            }
        assert(false);
        return QPointF();
    };
    const auto primary = findTarget(frame.size(), NativePointerTarget::Action::Primary);
    const auto originalTarget = presentation.pointerTarget(frame.size(), primary);
    assert(originalTarget.action == NativePointerTarget::Action::Primary &&
           originalTarget.revision != 0);
    assert(presentation.pointerTarget(frame.size(), QPointF(-1, 0)).action ==
           NativePointerTarget::Action::None);
    assert(presentation
               .pointerTarget(frame.size(), QPointF(std::numeric_limits<double>::quiet_NaN(), 0))
               .action == NativePointerTarget::Action::None);
    assert(presentation.pointerTarget(QSize(0, 480), primary).action ==
           NativePointerTarget::Action::None);
    presentation.present(NativePresentation::State::ConfirmingLock);
    assert(!presentation.primaryRequestAvailable());
    const auto cancel = findTarget(frame.size(), NativePointerTarget::Action::Cancel);
    assert(presentation.pointerTarget(frame.size(), cancel).action ==
           NativePointerTarget::Action::Cancel);
    const auto confirm = findTarget(frame.size(), NativePointerTarget::Action::Primary);
    assert(presentation.pointerTarget(frame.size(), confirm).revision != originalTarget.revision);
    // Per-output hit testing cannot reuse the last rendered monitor geometry.
    const auto smallPrimary = findTarget(QSize(320, 240), NativePointerTarget::Action::Primary);
    assert(presentation.pointerTarget(QSize(320, 240), smallPrimary).action ==
           NativePointerTarget::Action::Primary);
    assert(presentation.pointerTarget(frame.size(), smallPrimary).action ==
           NativePointerTarget::Action::None);

    presentation.present(NativePresentation::State::Authenticating);
    assert(!presentation.primaryRequestAvailable());
    assert(presentation.pointerTarget(frame.size(), primary).action ==
           NativePointerTarget::Action::None);
    QImage masked;
    for (unsigned character = 0; character < 2; ++character) {
        assert(entry.beginNativePrompt());
        assert(!presentation.primaryRequestAvailable());
        const auto metadata = presentation.assistiveProjection(true);
        assert(metadata.visible && metadata.accepting);
        assert(!presentation.assistiveProjection(false).accepting);
        const auto promptPrimary = findTarget(frame.size(), NativePointerTarget::Action::Primary);
        const auto promptTarget = presentation.pointerTarget(frame.size(), promptPrimary);
        assert(promptTarget.action == NativePointerTarget::Action::Primary);
        const QString text(1, QChar(static_cast<char16_t>(0x61 + character)));
        QKeyEvent key(QEvent::KeyPress, Qt::Key_unknown, Qt::NoModifier, text);
        QCoreApplication::sendEvent(&entry, &key); // Component fixture only.
        assert(entry.maskedLength() == 1);
        assert(presentation.assistiveProjection(true) == metadata);
        assert(presentation.pointerTarget(frame.size(), promptPrimary).revision !=
               promptTarget.revision);
        assert(presentation.paint(frame));
        if (character == 0)
            masked = frame.copy();
        else
            assert(masked == frame); // Response values never change rendered text.
        assert(entry.respondToNativePrompt(
            [](const char *response) { assert(std::strlen(response) == 1); }));
        assert(entry.maskedLength() == 0 && !entry.acceptsInput());
    }
    QImage firstPrompt, firstMasked;
    for (const auto kind : {NativePromptKind::Password, NativePromptKind::VerificationCode}) {
        assert(entry.beginNativePrompt(kind, 2, 1000));
        assert(presentation.paint(frame));
        assert(firstPrompt.isNull() || firstPrompt != frame);
        firstPrompt = frame.copy();
        const QString generated(1, QChar(char16_t(0x78)));
        QKeyEvent key(QEvent::KeyPress, Qt::Key_unknown, Qt::NoModifier, generated);
        QCoreApplication::sendEvent(&entry, &key);
        assert(presentation.paint(frame));
        assert(firstMasked.isNull() || firstMasked == frame);
        firstMasked = frame.copy(); // Fixed metadata never renders response contents.
        entry.cancelNativePrompt();
    }
    for (auto state : std::array{
             NativePresentation::State::Locked, NativePresentation::State::ConfirmingLock,
             NativePresentation::State::Denied, NativePresentation::State::Unavailable,
             NativePresentation::State::Recovering, NativePresentation::State::SleepNotVerified,
             NativePresentation::State::DisplayRecoveryRequired,
             NativePresentation::State::PreparingDisplay,
             NativePresentation::State::ApplyingDisplay}) {
        presentation.present(state);
        assert(presentation.primaryRequestAvailable() ==
               (state == NativePresentation::State::Locked ||
                state == NativePresentation::State::Recovering ||
                state == NativePresentation::State::DisplayRecoveryRequired ||
                state == NativePresentation::State::SleepNotVerified));
        for (auto size : std::array{QSize(320, 240), QSize(1280, 720), QSize(1920, 1080)}) {
            QImage resized(size, QImage::Format_RGB32);
            const auto *pixels = resized.constBits();
            assert(presentation.paint(resized));
            assert(resized.constBits() == pixels && resized.size() == size);
        }
    }
    presentation.present(NativePresentation::State::DisplayRecoveryRequired);
    assert(presentation.primaryRequestAvailable() && presentation.paint(frame));
    const auto recovery = presentation.assistiveProjection(true);
    assert(recovery.visible && !recovery.accepting);
    assert(recovery.heading == QStringLiteral("Display recovery required"));
    assert(recovery.description.contains(QStringLiteral("never replays")));
    const auto recoveryPrimary = findTarget(frame.size(), NativePointerTarget::Action::Primary);
    assert(presentation.pointerTarget(frame.size(), recoveryPrimary).action ==
           NativePointerTarget::Action::Primary);
    // Display progress is presentation-only, with no password field, generic
    // unlock action, Cancel action, provider handle or implied success receipt.
    QImage preparing;
    for (const auto state : {NativePresentation::State::PreparingDisplay,
                             NativePresentation::State::ApplyingDisplay}) {
        presentation.present(state);
        assert(!entry.acceptsInput() && !presentation.primaryRequestAvailable());
        assert(presentation.paint(frame));
        assert(preparing.isNull() || preparing != frame);
        preparing = frame.copy();
        const auto projection = presentation.assistiveProjection(true);
        assert(projection.visible && !projection.accepting);
        assert(projection.heading.contains(QStringLiteral("display")));
        for (int y = 0; y < frame.height(); y += 10)
            for (int x = 0; x < frame.width(); x += 10)
                assert(presentation.pointerTarget(frame.size(), QPointF(x, y)).action ==
                       NativePointerTarget::Action::None);
    }
    QImage invalid(640, 480, QImage::Format_ARGB32);
    assert(!presentation.paint(invalid));
    QImage scaled(640, 480, QImage::Format_RGB32);
    scaled.setDevicePixelRatio(2);
    assert(!presentation.paint(scaled));
    QImage empty;
    assert(!presentation.paint(empty));
    QImage previous;
    for (auto purpose :
         std::array{ApprovalPurpose::AuthenticateUnlock, ApprovalPurpose::AuthenticateSuspend,
                    ApprovalPurpose::AuthenticateLogout, ApprovalPurpose::AuthenticateReboot,
                    ApprovalPurpose::AuthenticatePowerOff, ApprovalPurpose::EnableProtectiveLock,
                    ApprovalPurpose::RevokeProtectiveLock}) {
        presentation.presentAuthentication(purpose);
        assert(presentation.ready() && presentation.paint(frame));
        assert(previous.isNull() || previous != frame);
        previous = frame.copy();
        assert(entry.beginNativePrompt());
        assert(!presentation.primaryRequestAvailable());
        for (auto size :
             std::array{QSize(320, 240), QSize(480, 320), QSize(1280, 720), QSize(1920, 1080)}) {
            QImage resized(size, QImage::Format_RGB32);
            assert(presentation.paint(resized));
            const QRectF input(entry.position(), entry.size());
            assert(input.width() > 0 && input.height() > 0);
            assert(QRectF(QPointF(0, 0), size).contains(input));
            const auto submit = findTarget(size, NativePointerTarget::Action::Primary);
            const auto cancel = findTarget(size, NativePointerTarget::Action::Cancel);
            assert(submit.y() > input.bottom() && cancel.y() > input.bottom());
        }
        entry.cancelNativePrompt();
    }
    const auto displayLock = NativeLockIdentity::parse(
        QStringLiteral("session:lock:11111111-1111-4111-8111-111111111111:1000:c2:42:22222222-2222-"
                       "4222-8222-222222222222:1"));
    assert(displayLock);
    NativeDisplaySnapshot displaySnapshot;
    displaySnapshot.generation = 3;
    NativeDisplayHead displayHead;
    displayHead.handle = 1;
    displayHead.generation = 2;
    displayHead.name = QStringLiteral("DP-1");
    displayHead.modes = {{1920, 1080, 60000}, {1280, 720, 59940}};
    displaySnapshot.heads.push_back(displayHead);
    const auto displayTopology =
        QStringLiteral("display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:"
                       "33333333-3333-4333-8333-333333333333:3");
    NativeApprovalScope displayReview{*displayLock,
                                      QStringLiteral("unix:uid:1000"),
                                      QStringLiteral("request:v010:display-layout:review"),
                                      QStringLiteral("request:v010:display-layout:review"),
                                      QStringLiteral("sha256:") + QString(64, QLatin1Char('1')),
                                      QStringLiteral("sha256:") + QString(64, QLatin1Char('2')),
                                      QStringLiteral("sha256:") + QString(64, QLatin1Char('3')),
                                      ApprovalPurpose::ApplyDisplay};
    displayReview.display = NativeDisplayApprovalBinding{
        QStringLiteral("LNDI:1;") + displayLock->resource + QStringLiteral(";LNDL:1;") +
            displayTopology + QStringLiteral(";1:2:enabled:1920:1080:60000:1000:0:0:0:-;LNDL:1;") +
            displayTopology + QStringLiteral(";1:2:enabled:1280:720:59940:1250:1:-100:20:-;"),
        {},
        1000,
        QStringLiteral("Make text easier to read"),
        1000};
    auto backlight = displayReview;
    backlight.purpose = ApprovalPurpose::SetBacklight;
    backlight.request = backlight.plan = QStringLiteral("request:v010:backlight:review");
    backlight.display->reason = QStringLiteral("Reduce glare");
    backlight.display->material =
        QStringLiteral("LNBL-REVIEW:1\nbacklight:physical:11111111-1111-4111-8111-111111111111:"
                       "1000:c2:42:44444444-4444-4444-8444-444444444444\n") +
        displayTopology + QStringLiteral("\n7\n70\n50\n10\n100");
    assert(backlight.protectedDisplayDigest() ==
           QStringLiteral("def4fe6e86aeaa55ae49b7c8e420d0c493b3cd24f3f6e6561927b9137a636c52"));
    auto stale = displaySnapshot;
    ++stale.generation;
    auto removableScope = displayReview;
    removableScope.purpose = ApprovalPurpose::ReviewStorage;
    removableScope.request = removableScope.plan = QStringLiteral("request:v010:storage:review");
    removableScope.display->reason = QStringLiteral("Read files");
    removableScope.display->material = QStringLiteral("LNST-REVIEW:1\n") +
                                       QString(64, QLatin1Char('a')) + QLatin1Char('\n') +
                                       displayTopology + QStringLiteral("\n7\nmount\nusb_A\nsda1");
    assert(removableScope.protectedDisplayDigest() ==
           QStringLiteral("5e577d12c0f51d3eecb1b1dabb2f8358de13fad9129385ca835e13026d022f1b"));
    assert(!nativeDisplayReviewPages(removableScope, stale));
    const auto removable = nativeDisplayReviewPages(removableScope, displaySnapshot);
    assert(removable && removable->size() == 6);
    QString storageText;
    for (std::size_t page = 0; page < removable->size(); ++page) {
        assert(presentation.presentDisplayReview(removableScope, displaySnapshot, page));
        assert(presentation.paint(frame) && presentation.primaryRequestAvailable());
        const auto metadata = presentation.assistiveProjection(true, true);
        assert(metadata.valid() && metadata.visible && !metadata.accepting);
        storageText += metadata.description;
    }
    for (const auto *expected : {"1000", "c2", "seat0", "Read files", "usb_A", "sda1", "mount"})
        assert(storageText.contains(QLatin1String(expected)));
    assert(storageText.contains(QString(64, QLatin1Char('a'))));
    auto admission = removableScope;
    admission.request = admission.plan =
        QStringLiteral("request:v010:storage:") + QString(64, QLatin1Char('a'));
    admission.display->reason = QStringLiteral("Inspect media");
    admission.display->material = QStringLiteral("LNST-ADMIT:1\n") + QString(64, QLatin1Char('a')) +
                                  QLatin1Char('\n') + displayTopology +
                                  QStringLiteral("\n7\nprobe\n2\n1");
    assert(admission.protectedDisplayDigest() ==
           QStringLiteral("845ef5ca525a15c4392d999b29ecf73f2f5e433c902089d6621daf2b2c980407"));
    assert(!nativeDisplayReviewPages(admission, stale));
    const auto probe = nativeDisplayReviewPages(admission, displaySnapshot);
    assert(probe && probe->size() == 4);
    QString text;
    for (std::size_t page = 0; page < probe->size(); ++page) {
        assert(presentation.presentDisplayReview(admission, displaySnapshot, page));
        assert(presentation.paint(frame) && presentation.primaryRequestAvailable());
        const auto metadata = presentation.assistiveProjection(true, true);
        assert(metadata.valid() && metadata.visible && !metadata.accepting);
        text += metadata.description;
    }
    for (const auto *expected : {"1000", "seat0", "Inspect media", "USB bus 2, port 1",
                                 "separate approval", "untrusted media"})
        assert(text.contains(QLatin1String(expected)));
    assert(text.contains(QString(64, QLatin1Char('a'))));
    for (const auto *invalid : {"mount\n2\n1", "probe\n0\n1", "probe\n2\n32", "probe\n02\n1"}) {
        auto wrong = admission;
        wrong.display->material.replace(QStringLiteral("probe\n2\n1"), QLatin1String(invalid));
        assert(!wrong.valid());
    }
    admission.plan = admission.request = removableScope.request;
    assert(!admission.valid());
    assert(!nativeDisplayReviewPages(backlight, stale));
    const auto pages = nativeDisplayReviewPages(backlight, displaySnapshot);
    assert(pages && pages->size() == 4);
    assert(!presentation.presentDisplayReview(backlight, displaySnapshot, 0, true));
    QString visible;
    for (std::size_t page = 0; page < pages->size(); ++page) {
        assert(presentation.presentDisplayReview(backlight, displaySnapshot, page));
        assert(presentation.paint(frame) && presentation.primaryRequestAvailable());
        const auto metadata = presentation.assistiveProjection(true, true);
        assert(metadata.valid() && metadata.visible && !metadata.accepting);
        visible += metadata.description;
    }
    for (const auto *expected : {"1000", "seat0", "c2", "44444444-4444-4444-8444-444444444444",
                                 "Reduce glare", "70 to 50", "minimum 10", "maximum 100"})
        assert(visible.contains(QLatin1String(expected)));
    assert(presentation.presentDisplayReview(backlight, displaySnapshot, pages->size() - 1, true));
    assert(presentation.paint(frame));
    const auto displayPages = nativeDisplayReviewPages(displayReview, displaySnapshot);
    assert(displayPages && displayPages->size() == 4);
    bool multiline = false;
    for (std::size_t page = 0; page < displayPages->size(); ++page) {
        assert(presentation.presentDisplayReview(displayReview, displaySnapshot, page));
        assert(presentation.paint(frame) && presentation.primaryRequestAvailable());
        const auto metadata = presentation.assistiveProjection(true);
        assert(metadata.heading.contains(displayPages->at(page).heading));
        auto description = displayPages->at(page).explanation;
        if (description.contains(QLatin1Char('\n'))) {
            multiline = true;
            auto unnormalized = metadata;
            unnormalized.description = description;
            assert(!unnormalized.valid());
        }
        assert(metadata.valid());
        assert(metadata.description == description.replace(QLatin1Char('\n'), QLatin1Char(' ')));
        assert(metadata.visible && metadata.reviewBlocked);
        const auto armed = presentation.assistiveProjection(true, true);
        assert(armed.visible && !armed.reviewBlocked && armed.heading == metadata.heading);
        assert(!armed.accepting && !entry.acceptsInput());
    }
    assert(multiline);
    auto keep = displayReview;
    keep.purpose = ApprovalPurpose::KeepDisplay;
    keep.display->decisionDigest = QStringLiteral("sha256:") + QString(64, QLatin1Char('4'));
    const auto decision = nativeDisplayReviewPages(keep, displaySnapshot);
    assert(decision && decision->size() == 1 &&
           decision->front().explanation.contains(QLatin1Char('\n')));
    assert(presentation.presentDisplayReview(keep, displaySnapshot, 0));
    assert(presentation.paint(frame));
    const auto keepMetadata = presentation.assistiveProjection(true, true);
    assert(keepMetadata.valid() && keepMetadata.visible && !keepMetadata.reviewBlocked);
    assert(keepMetadata.heading.startsWith(QStringLiteral("Keep")));
    assert(!presentation.presentDisplayReview(displayReview, displaySnapshot, 0, true));
    assert(
        !presentation.presentDisplayReview(displayReview, displaySnapshot, displayPages->size()));
    assert(presentation.presentDisplayReview(displayReview, displaySnapshot,
                                             displayPages->size() - 1, true));
    assert(presentation.paint(frame) && !presentation.primaryRequestAvailable());
    assert(entry.beginNativePrompt());
    assert(presentation.paint(frame) && presentation.assistiveProjection(true).accepting);
    entry.cancelNativePrompt();
    presentation.present(NativePresentation::State::Locked);
    assert(presentation.paint(frame));
    assert(!presentation.assistiveProjection(true).heading.contains(QStringLiteral("display")));
    QImage tooSmall(160, 80, QImage::Format_RGB32);
    assert(!presentation.paint(tooSmall)); // No overlapping or clipped security prompt.
    assert(presentation.pointerTarget(tooSmall.size(), QPointF(80, 40)).action ==
           NativePointerTarget::Action::None);
    assert(presentation.ready() && presentation.paint(frame));
    presentation.present(static_cast<NativePresentation::State>(99));
    assert(!presentation.ready() && !presentation.paint(frame));
    return 0;
}
