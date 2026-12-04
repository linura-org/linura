#pragma once

#include <aquamarine/allocator/Swapchain.hpp>
#include <aquamarine/output/Output.hpp>

namespace Linura::HyprlandDisplay {

// Hyprland's rule-disable path also stages VRR off. A handoff reassertion
// has no such permission. Neither path may submit pixels or color changes.
[[nodiscard]] inline bool stagedProtectedDisable(const Aquamarine::IOutput &output, bool handoff)
{
    using State = Aquamarine::COutputState;
    const auto &pending = output.state->state();
    constexpr std::uint32_t adaptiveSync = State::AQ_OUTPUT_STATE_ADAPTIVE_SYNC;
    const std::uint32_t allowed = State::AQ_OUTPUT_STATE_ENABLED | (handoff ? 0U : adaptiveSync);
    return !pending.enabled && (pending.committed & State::AQ_OUTPUT_STATE_ENABLED) &&
           (pending.committed & ~allowed) == 0 && !pending.adaptiveSync;
}

// Hyprland retains the old state buffer when it reconfigures the swapchain.
// A protected mode test and commit both need a buffer from the new chain.
// Selection grants no presentation proof. The commit still has to clear the
// buffer to opaque pixels and revalidate the protected write before submission.
[[nodiscard]] inline bool stageOwnedModesetBuffer(Aquamarine::IOutput &output)
{
    const auto &pending = output.state->state();
    const auto mode = pending.mode.lock();
    const auto &chain = output.swapchain;
    if (!pending.enabled || !mode || pending.customMode || !chain ||
        pending.drmFormat == DRM_FORMAT_INVALID)
        return false;
    const auto &options = chain->currentOptions();
    if (options.length != 3 || !options.scanout || options.size != mode->pixelSize ||
        options.format != pending.drmFormat)
        return false;

    const auto eligible = [&](const auto &buffer) {
        if (!buffer || buffer->size != options.size || !chain->contains(buffer) ||
            !buffer->good() || buffer->locked() || buffer->lockedByBackend ||
            buffer->backendPinCount() != 0)
            return false;
        const auto dma = buffer->dmabuf();
        return dma.success && dma.size == options.size && dma.format == options.format;
    };
    if (eligible(pending.buffer))
        return true;

    // Visit one full rotation to leave the render buffer cursor unchanged,
    // even if the first eligible buffer is after a scanned-out one.
    Hyprutils::Memory::CSharedPointer<Aquamarine::IBuffer> selected;
    for (std::size_t index = 0; index < options.length; ++index) {
        const auto candidate = chain->next(nullptr);
        if (!selected && eligible(candidate))
            selected = candidate;
    }
    if (!selected)
        return false;
    output.state->setBuffer(selected);
    return true;
}

} // namespace Linura::HyprlandDisplay
