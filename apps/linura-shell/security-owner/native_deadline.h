#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <thread>

namespace Linura::SecurityOwner {

// Native libraries with no cancellation hook cannot leave a security owner
// indefinitely wedged. Expiry terminates this invocation without QObject/Wayland
// cleanup (and therefore without unlock-and-destroy). The compositor's native
// crash behavior is separately qualified; no mutation success is synthesized.
class NativeDeadline final
{
  public:
    enum class Stage {
        Unclassified,
        BusAuthentication,
        RuntimeInitialization,
        ApprovalArm,
        DisplayDispatch,
        SleepEntry,
        SleepRecovery,
        PowerPermission,
        WaylandInitialization,
        WaylandPump,
        WaylandRepaint,
        LockAcquisition,
        LockRelease,
        AssistiveCallback
    };
    // One worker can guard successive, non-overlapping calls on a single
    // connection. Only the worker survives a call, never its deadline.
    class Worker final
    {
      public:
        explicit Worker(Stage stage);
        ~Worker();
        Worker(const Worker &) = delete;
        Worker &operator=(const Worker &) = delete;

      private:
        friend class NativeDeadline;
        using Clock = std::chrono::steady_clock;
        void watch();
        void arm(std::chrono::milliseconds duration);
        void disarm();
        [[noreturn]] void expire() const noexcept;

        const Stage stage_;
        std::mutex mutex_;
        std::condition_variable condition_;
        std::optional<Clock::time_point> deadline_;
        std::optional<Clock::time_point> wakeAt_;
        bool stopping_ = false;
        std::thread thread_;
    };

    explicit NativeDeadline(std::chrono::milliseconds duration, Stage stage = Stage::Unclassified);
    NativeDeadline(Worker &worker, std::chrono::milliseconds duration);
    ~NativeDeadline();
    NativeDeadline(const NativeDeadline &) = delete;
    NativeDeadline &operator=(const NativeDeadline &) = delete;

    static constexpr int NativeBoundaryTimeoutExit = 71;

  private:
    std::optional<Worker> dedicated_;
    Worker &worker_;
};

} // namespace Linura::SecurityOwner
