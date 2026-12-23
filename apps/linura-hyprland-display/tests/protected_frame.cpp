#include "protected_frame.h"

#include <cassert>
#include <limits>

using namespace Linura::HyprlandDisplay;
using Kind = ProtectedFrame::Kind;
using Presentation = ProtectedFrame::Presentation;

void retiredReviewCommitCannotAffectOpaqueApply()
{
    using Commit = ProtectedSurfaceContent::Commit;
    ProtectedSurfaceContent resized, unchanged;
    int oldBuffer = 0, safetyBuffer = 0, decisionBuffer = 0;
    ProtectedFrame scanout;
    for (auto *output : {&resized, &unchanged}) {
        assert(output->acknowledge());
        assert(output->commit(true, false, true) == Commit::First);
        assert(output->commit(true, false, true) == Commit::Updated);
    }
    assert(scanout.rendered(&oldBuffer, Kind::Content));
    assert(scanout.queued(&oldBuffer, 10));

    // Apply retires both heads before dispatching the native write. The
    // previous review's in-flight updates can arrive after it completes. On
    // the unchanged head the old pixels may even have the correct size.
    resized.invalidate();
    unchanged.invalidate();
    scanout.invalidate();
    assert(resized.commit(false, false, false) == Commit::Retired);
    assert(unchanged.commit(false, false, true) == Commit::Retired);
    assert(!resized.committed() && !unchanged.committed());
    assert(scanout.presented(10, true) == Presentation::Ignored);
    assert(scanout.rendered(&safetyBuffer, Kind::Safety));
    assert(scanout.queued(&safetyBuffer, 11));
    assert(scanout.submitted(11, true));
    assert(scanout.presented(11, true) == Presentation::Safety);

    // A replacement review can only bind a valid commit after its fresh ack.
    assert(resized.commit(true, false, true) == Commit::Invalid);
    assert(resized.acknowledge());
    assert(!resized.acknowledge());
    assert(resized.commit(true, false, false) == Commit::Invalid);
    assert(!resized.committed());
    assert(resized.commit(true, false, true) == Commit::First);
    assert(scanout.rendered(&decisionBuffer, Kind::Content));
    assert(scanout.queued(&decisionBuffer, 12));
    assert(scanout.submitted(12, true));
    assert(scanout.presented(12, true) == Presentation::Content);
}

void disabledOutputCannotContributeToTheDecisionReview()
{
    using Commit = ProtectedSurfaceContent::Commit;
    ProtectedSurfaceContent remaining, disabled;
    assert(disabled.acknowledge());
    assert(disabled.commit(true, false, true) == Commit::First);
    disabled.invalidate();

    assert(remaining.acknowledge());
    assert(remaining.commit(true, false, true) == Commit::First);
    assert(disabled.commit(true, true, true) == Commit::Retired);
    assert(disabled.commit(true, true, false) == Commit::Retired);
    assert(!disabled.acknowledged() && !disabled.committed());
    assert(remaining.committed());

    // Re-enabling requires a fresh configure acknowledgement and valid pixels.
    assert(disabled.commit(true, false, true) == Commit::Invalid);
    assert(disabled.acknowledge());
    assert(disabled.commit(true, false, false) == Commit::Invalid);
    assert(disabled.commit(true, false, true) == Commit::First);
}

int main()
{
    retiredReviewCommitCannotAffectOpaqueApply();
    disabledOutputCannotContributeToTheDecisionReview();
    int first = 0, replacement = 0;
    // Safety is a real hardware-presented opaque frame, never review evidence.
    ProtectedFrame frame;
    assert(!frame.completed());
    assert(frame.highWater() == std::optional<std::uint64_t>{0});
    assert(!frame.completedBuffer() && frame.completedCommit() == 0);
    assert(frame.queuedCommit() == 0);
    assert(frame.rendered(&first, Kind::Safety));
    assert(frame.preparedOpaque(&first) && !frame.preparedOpaque(&replacement));
    assert(!frame.holdsSafetyBuffer(&first));
    assert(!frame.completed()); // The opaque staging buffer has no queued proof.
    assert(frame.queued(&first, 1));
    assert(frame.holdsSafetyBuffer(&first) && !frame.holdsSafetyBuffer(&replacement));
    assert(!frame.holdsSafetyBuffer(nullptr) && !frame.completed());
    assert(frame.queuedCommit() == 1);
    assert(frame.highWater() == std::optional<std::uint64_t>{1});
    assert(frame.submitted(1, true));
    assert(!frame.completed());
    assert(frame.presented(1, true) == Presentation::Safety);
    assert(frame.holdsSafetyBuffer(&first));
    assert(frame.completed());
    assert(frame.completedBuffer() == &first && frame.completedCommit() == 1);
    assert(frame.presented(1, true) == Presentation::Ignored);
    assert(frame.rendered(&replacement, Kind::Content));
    assert(!frame.preparedOpaque(&replacement));
    assert(!frame.prepared(&first) && frame.prepared(&replacement));
    assert(frame.queued(&replacement, 2));
    assert(!frame.holdsSafetyBuffer(&first) && !frame.holdsSafetyBuffer(&replacement));
    assert(!frame.completed());
    assert(!frame.completedBuffer() && frame.completedCommit() == 0);
    assert(frame.submitted(1, false)); // Late failure of the old frame is irrelevant.
    assert(frame.presented(1, true) == Presentation::Ignored);
    assert(frame.submitted(2, true));
    assert(frame.presented(2, true) == Presentation::Content);
    assert(frame.completed());
    assert(frame.completedBuffer() == &replacement && frame.completedCommit() == 2);
    frame.invalidate();
    assert(!frame.completed());
    assert(frame.highWater() == std::optional<std::uint64_t>{2});
    assert(!frame.completedBuffer() && frame.completedCommit() == 0);
    assert(frame.queuedCommit() == 0);

    for (unsigned fault = 0; fault != 7; ++fault) {
        ProtectedFrame candidate;
        assert(candidate.rendered(&first, Kind::Content));
        if (fault == 0) {
            assert(!candidate.queued(&replacement, 1)); // Native buffer substitution.
        } else if (fault == 1) {
            assert(!candidate.queued(&first, 0));
        } else {
            assert(candidate.queued(&first, 10));
            if (fault == 2)
                assert(!candidate.submitted(10, false));
            if (fault == 3)
                assert(candidate.presented(10, true) == Presentation::Failed);
            if (fault == 4) {
                assert(candidate.submitted(10, true));
                assert(candidate.presented(10, false) == Presentation::Failed);
            }
            if (fault >= 5) {
                candidate.invalidate();
                assert(candidate.presented(10, true) == Presentation::Ignored);
                assert(candidate.rendered(&replacement, Kind::Safety));
                assert(!candidate.queued(&replacement, fault == 5 ? 10 : 9));
            }
        }
        assert(!candidate.rendered(&first, Kind::Content));
        assert(!candidate.highWater());
        assert(!candidate.holdsSafetyBuffer(&first));
        assert(candidate.queuedCommit() == 0);
        assert(candidate.presented(10, true) == Presentation::Failed);
    }
    // Resetting a configure cannot adopt any old buffer/result/presentation.
    ProtectedFrame configure;
    assert(configure.rendered(&first, Kind::Content));
    assert(configure.queued(&first, 11));
    configure.invalidate();
    assert(!configure.prepared(&first) && !configure.preparedOpaque(&first));
    assert(configure.submitted(11, true));
    assert(configure.presented(11, true) == Presentation::Ignored);
    assert(configure.rendered(&replacement, Kind::Safety));
    assert(configure.queued(&replacement, 12));
    assert(configure.submitted(12, true));
    assert(configure.presented(12, true) == Presentation::Safety);
    assert(configure.holdsSafetyBuffer(&replacement));
    auto invalidated = configure;
    invalidated.invalidate();
    assert(!invalidated.holdsSafetyBuffer(&replacement));
    // The post-commit ordinary scene is purpose-distinct from both opaque
    // protection and the protected review/PAM surface.
    assert(configure.rendered(&first, Kind::Ordinary));
    assert(configure.queued(&first, 13));
    assert(configure.submitted(13, true));
    assert(configure.presented(13, true) == Presentation::Ordinary);
    assert(configure.queuedKind() == Kind::Ordinary);
    assert(configure.completedBuffer() == &first);
    // A replacement session lock must prove its own scanout. It cannot
    // supply either a safety compensation frame or a review decision.
    assert(configure.rendered(&replacement, Kind::ReplacementLock));
    assert(!configure.preparedOpaque(&replacement));
    assert(configure.queued(&replacement, 14));
    assert(!configure.holdsSafetyBuffer(&replacement));
    assert(configure.presented(13, true) == Presentation::Ignored);
    auto missingSubmission = configure;
    assert(missingSubmission.presented(14, true) == Presentation::Failed);
    assert(configure.submitted(14, true));
    auto unconfirmed = configure;
    assert(unconfirmed.presented(14, false) == Presentation::Failed);
    assert(configure.presented(14, true) == Presentation::ReplacementLock);
    assert(configure.completedBuffer() == &replacement);
    assert(configure.presented(14, true) == Presentation::Ignored);
    configure.invalidate();
    assert(!configure.completed());
    assert(configure.presented(14, true) == Presentation::Ignored);
    // Exhaustion fails closed rather than wrapping the native commit namespace.
    ProtectedFrame exhausted;
    assert(exhausted.rendered(&first, Kind::Safety));
    assert(exhausted.queued(&first, std::numeric_limits<std::uint64_t>::max()));
    assert(exhausted.rendered(&replacement, Kind::Content));
    assert(!exhausted.queued(&replacement, 1));
}
