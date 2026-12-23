#pragma once

#include "native_first_frame_gate.h"

namespace Linura::HyprlandDisplay {
enum class FrameSourceOrder { KernelFirst, CommitsFirst };
struct NativeFrameSources final
{
    std::vector<NativeFirstFrameGate::NativeScanout> kernel;
    std::vector<NativeFirstFrameGate::Output> commits;
};

inline ClockSample intersectFrameWindow(ClockSample frame, std::optional<ClockSample> preparation)
{
    if (!preparation)
        return frame;
    return {std::min(frame.unixMs, preparation->unixMs),
            std::min(frame.bootMs, preparation->bootMs)};
}

// Bound a blocking BOOTTIME wait by BOTH producer clocks. The absolute
// cutoffs still have to be checked again after the wait.
inline std::optional<std::uint64_t> frameWaitLimit(ClockSample now, ClockSample end)
{
    if (!now.unixMs || !now.bootMs || now.unixMs >= end.unixMs || now.bootMs >= end.bootMs)
        return std::nullopt;
    return now.bootMs + std::min({end.unixMs - now.unixMs, end.bootMs - now.bootMs,
                                  NativeFirstFrameGate::MaxProofWindowMs});
}

// One synchronous observation on the compositor thread. The inventory and
// authenticated witness closing the first source also open the next one.
// Neither observation nor witness survives this call. In particular grant
// spend, receipt, transfer and activation each need a new observation.
inline std::optional<NativeFrameSources>
sampleOriginalFrameSources(const Snapshot &held, FrameSourceOrder order, ClockSample end,
                           const auto &clock, const auto &live, const auto &snapshot,
                           const auto &kernel, const auto &commits)
{
    if (held.heads.empty() || held.heads.size() > DisplayTransaction::MaxHeads)
        return std::nullopt;
    ClockSample last{};
    const auto budget = [&] {
        const auto now = clock();
        if (!now || now->unixMs < last.unixMs || now->bootMs < last.bootMs ||
            !frameWaitLimit(*now, end))
            return false;
        last = *now;
        return true;
    };
    const auto witness = [&] {
        if (!budget())
            return false;
        const auto limit = frameWaitLimit(last, end);
        return limit && live(*limit) && budget();
    };
    const auto inventory = [&] {
        const auto observed = snapshot();
        return observed && *observed == held && budget();
    };
    NativeFrameSources result;
    const auto readKernel = [&] {
        auto physical = kernel(budget);
        if (!physical || physical->size() != held.heads.size() || !budget() || !inventory())
            return false;
        result.kernel = std::move(*physical);
        return witness();
    };
    const auto readCommits = [&] {
        auto sampled = commits();
        if (!sampled || sampled->size() != held.heads.size() || !budget() || !inventory())
            return false;
        const auto confirmed = commits();
        if (!confirmed || confirmed->size() != sampled->size() || !budget())
            return false;
        for (std::size_t i = 0; i < sampled->size(); ++i)
            if ((*sampled)[i].key != held.heads[i].key ||
                (*sampled)[i].key != (*confirmed)[i].key ||
                (*sampled)[i].previousCommit != (*confirmed)[i].previousCommit)
                return false;
        // A commit counter cannot establish inventory identity for KMS.
        if (order == FrameSourceOrder::CommitsFirst && !inventory())
            return false;
        result.commits = std::move(*sampled);
        return witness();
    };
    if (!witness() || !inventory() || !witness())
        return std::nullopt;
    if (order == FrameSourceOrder::KernelFirst ? !readKernel() || !readCommits()
                                               : !readCommits() || !readKernel())
        return std::nullopt;
    return result;
}
} // namespace Linura::HyprlandDisplay
