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

[[nodiscard]] inline bool
writableScanout(Aquamarine::CSwapchain &chain,
                const Hyprutils::Memory::CSharedPointer<Aquamarine::IBuffer> &buffer)
{
    const auto &options = chain.currentOptions();
    if (!buffer || buffer->size != options.size || !chain.contains(buffer) || !buffer->good() ||
        buffer->locked() || buffer->lockedByBackend || buffer->backendPinCount() != 0)
        return false;
    const auto dma = buffer->dmabuf();
    return dma.success && dma.size == options.size && dma.format == options.format;
}

// Aquamarine 0.15 rotates without inspecting pins. The modeset may have
// scanned out the next buffer in that rotation. A protected renderer always
// repaints the whole output and must never draw into the retained scanout.
[[nodiscard]] inline Hyprutils::Memory::CSharedPointer<Aquamarine::IBuffer>
acquireProtectedRenderBuffer(Aquamarine::IOutput &output, int &age)
{
    const auto &chain = output.swapchain;
    if (!chain || !chain->currentOptions().scanout || chain->currentOptions().length != 3)
        return nullptr;
    for (std::size_t index = 0; index < chain->currentOptions().length; ++index) {
        const auto candidate = chain->next(&age);
        if (writableScanout(*chain, candidate)) {
            if (index != 0)
                age = 0; // Skipping a busy buffer invalidates the nominal rotation age.
            return candidate;
        }
    }
    return nullptr;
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

    if (writableScanout(*chain, pending.buffer))
        return true;

    // Visit one full rotation to leave the render buffer cursor unchanged,
    // even if the first eligible buffer is after a scanned-out one.
    Hyprutils::Memory::CSharedPointer<Aquamarine::IBuffer> selected;
    for (std::size_t index = 0; index < options.length; ++index) {
        const auto candidate = chain->next(nullptr);
        if (!selected && writableScanout(*chain, candidate))
            selected = candidate;
    }
    if (!selected)
        return false;
    output.state->setBuffer(selected);
    return true;
}

} // namespace Linura::HyprlandDisplay
