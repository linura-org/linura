#pragma once

#include <aquamarine/output/Output.hpp>

#include <algorithm>
#include <cstdint>

namespace Linura::HyprlandDisplay {

// Aquamarine cannot bootstrap scanout through its asynchronous framebuffer
// queue. Admit the native on-connect mode and format only. The caller still
// owns the startup fence and must clear the exact swapchain buffer first.
[[nodiscard]] inline bool initialOpaqueModeset(const Aquamarine::IOutput &output,
                                               const Aquamarine::SOutputMode *selectedMode,
                                               std::uint32_t selectedFormat)
{
    using State = Aquamarine::COutputState;
    constexpr std::uint32_t initial = State::AQ_OUTPUT_STATE_ENABLED | State::AQ_OUTPUT_STATE_MODE |
                                      State::AQ_OUTPUT_STATE_FORMAT;
    constexpr std::uint32_t pixels = State::AQ_OUTPUT_STATE_BUFFER | State::AQ_OUTPUT_STATE_DAMAGE |
                                     State::AQ_OUTPUT_STATE_EXPLICIT_IN_FENCE;
    constexpr std::uint32_t cursor =
        State::AQ_OUTPUT_STATE_CURSOR_SHAPE | State::AQ_OUTPUT_STATE_CURSOR_POS;
    const auto &pending = output.state->state();
    const auto mode = pending.mode.lock();
    return (pending.committed & initial) != 0 &&
           (pending.committed & ~(initial | pixels | cursor)) == 0 &&
           (pending.committed & State::AQ_OUTPUT_STATE_BUFFER) != 0 && pending.enabled &&
           pending.buffer && !pending.customMode && mode && mode.get() == selectedMode &&
           std::ranges::find(output.modes, mode) != output.modes.end() &&
           selectedFormat != DRM_FORMAT_INVALID && pending.drmFormat == selectedFormat;
}

} // namespace Linura::HyprlandDisplay
