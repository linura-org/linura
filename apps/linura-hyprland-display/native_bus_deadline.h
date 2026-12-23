#pragma once

#include <chrono>
#include <cstdint>
#include <systemd/sd-bus.h>

namespace Linura::HyprlandDisplay {

// One private system-bus probe, including authentication, Hello and all
// subsequent method calls. A synchronous first call can otherwise wait for
// authentication before it even starts the configured method timeout.
class NativeBusDeadline final
{
  public:
    [[nodiscard]] bool arm(sd_bus *bus) const
    {
        const auto left = remainingUs();
        return left && sd_bus_set_method_call_timeout(bus, left) >= 0;
    }

    [[nodiscard]] bool ready(sd_bus *bus) const
    {
        for (;;) {
            const int state = sd_bus_is_ready(bus);
            if (state != 0)
                return state > 0 && arm(bus);
            if (!progress(bus))
                return false;
        }
    }

    [[nodiscard]] bool progress(sd_bus *bus) const
    {
        if (!remainingUs())
            return false;
        const int processed = sd_bus_process(bus, nullptr);
        if (processed < 0)
            return false;
        if (!processed) {
            const auto left = remainingUs();
            if (!left || sd_bus_wait(bus, left) < 0)
                return false;
        }
        return remainingUs() != 0;
    }

  private:
    using Clock = std::chrono::steady_clock;
    const Clock::time_point started_ = Clock::now();

    [[nodiscard]] std::uint64_t remainingUs() const
    {
        constexpr auto budget = std::chrono::milliseconds(250);
        const auto elapsed = Clock::now() - started_;
        if (elapsed < Clock::duration::zero() || elapsed >= budget)
            return 0;
        const auto left =
            std::chrono::duration_cast<std::chrono::microseconds>(budget - elapsed).count();
        return static_cast<std::uint64_t>(left);
    }
};

} // namespace Linura::HyprlandDisplay
