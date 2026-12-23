#pragma once

#include <chrono>
#include <functional>

struct wl_display;

namespace Linura::SecurityOwner {

// Availability only on the exclusive, already-attested connection, including
// during input binding. A sync reply never supplies identity or authority.
// An asynchronous reply may follow the sync callback. Both must arrive in
// the same absolute wait. The predicate observes local dispatch state only.
[[nodiscard]] bool waitForNativeWaylandReady(wl_display *display, std::chrono::milliseconds budget,
                                             const std::function<bool()> &replied = {});

} // namespace Linura::SecurityOwner
