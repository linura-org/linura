#include "native_deadline.h"

#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace Linura::SecurityOwner {

namespace {
constexpr std::string_view timeoutDiagnostic(NativeDeadline::Stage stage) noexcept
{
    using Stage = NativeDeadline::Stage;
    switch (stage) {
    case Stage::BusAuthentication:
        return "native-owner-timeout stage=bus-authentication\n";
    case Stage::RuntimeInitialization:
        return "native-owner-timeout stage=runtime-initialization\n";
    case Stage::ApprovalArm:
        return "native-owner-timeout stage=approval-arm\n";
    case Stage::DisplayDispatch:
        return "native-owner-timeout stage=display-dispatch\n";
    case Stage::SleepEntry:
        return "native-owner-timeout stage=sleep-entry\n";
    case Stage::SleepRecovery:
        return "native-owner-timeout stage=sleep-recovery\n";
    case Stage::PowerPermission:
        return "native-owner-timeout stage=power-permission\n";
    case Stage::WaylandInitialization:
        return "native-owner-timeout stage=wayland-initialization\n";
    case Stage::WaylandPump:
        return "native-owner-timeout stage=wayland-pump\n";
    case Stage::WaylandRepaint:
        return "native-owner-timeout stage=wayland-repaint\n";
    case Stage::LockAcquisition:
        return "native-owner-timeout stage=lock-acquisition\n";
    case Stage::LockRelease:
        return "native-owner-timeout stage=lock-release\n";
    case Stage::AssistiveCallback:
        return "native-owner-timeout stage=assistive-callback\n";
    case Stage::Unclassified:
        break;
    }
    return "native-owner-timeout stage=unclassified\n";
}
} // namespace

NativeDeadline::Worker::Worker(Stage stage) : stage_(stage), thread_([this] { watch(); }) {}

NativeDeadline::Worker::~Worker()
{
    {
        std::lock_guard lock(mutex_);
        if (deadline_)
            expire();
        stopping_ = true;
    }
    condition_.notify_one();
    thread_.join();
}

void NativeDeadline::Worker::watch()
{
    std::unique_lock lock(mutex_);
    while (!stopping_) {
        if (!deadline_) {
            condition_.wait(lock);
            continue;
        }
        // wait_until releases the mutex. Copy the absolute time before
        // disarm can retire this scope and the next call can start.
        const auto end = *deadline_;
        if (Clock::now() >= end)
            expire();
        wakeAt_ = end;
        condition_.wait_until(lock, end);
        wakeAt_.reset();
    }
}

void NativeDeadline::Worker::arm(std::chrono::milliseconds duration)
{
    const auto start = Clock::now();
    std::lock_guard lock(mutex_);
    if (deadline_ || stopping_ || duration <= std::chrono::milliseconds::zero() ||
        duration >
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::time_point::max() - start))
        expire();
    deadline_ = start + duration;
    // A worker already due to wake sooner will check the active deadline
    // under this lock. An earlier deadline must interrupt its timed wait.
    if (!wakeAt_ || *deadline_ < *wakeAt_)
        condition_.notify_one();
}

void NativeDeadline::Worker::disarm()
{
    std::lock_guard lock(mutex_);
    // A delayed worker must never let a late return cancel an expired call.
    if (!deadline_ || Clock::now() >= *deadline_)
        expire();
    // Retire only this call. The scheduled wake can service another call
    // but never supplies its deadline. Destruction always wakes the worker.
    deadline_.reset();
}

void NativeDeadline::Worker::expire() const noexcept
{
    // A full/closed/non-socket stderr must never postpone the original exit.
    const auto diagnostic = timeoutDiagnostic(stage_);
    const auto written =
        ::send(STDERR_FILENO, diagnostic.data(), diagnostic.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
    (void)written;
    _exit(NativeBoundaryTimeoutExit);
}

NativeDeadline::NativeDeadline(std::chrono::milliseconds duration, Stage stage)
    : dedicated_(std::in_place, stage), worker_(*dedicated_)
{
    worker_.arm(duration);
}

NativeDeadline::NativeDeadline(Worker &worker, std::chrono::milliseconds duration) : worker_(worker)
{
    worker_.arm(duration);
}

NativeDeadline::~NativeDeadline()
{
    worker_.disarm();
}

} // namespace Linura::SecurityOwner
