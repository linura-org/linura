#pragma once

#include "wire_endpoint.h"

#include <array>
#include <cstdint>
#include <string>

namespace Linura::HyprlandDisplay {

// Private decoded root-systemd evidence. None of these fields are accepted
// from a Wayland client, environment, public SDK or native display request.
struct SupervisedDisplayOwner final
{
    std::uint32_t pid = 0, launchedPid = 0;
    std::string user, fragment, active, substate, image;
    WireEndpoint::OwnerInvocation invocation{};
    std::uint64_t startedRealtime = 0, startedMonotonic = 0;
    bool noDropIns = false, exactArguments = false, runningLaunch = false;
    bool immutableFragment = false, immutableImage = false;
};

[[nodiscard]] std::optional<WireEndpoint::OwnerInvocation>
validateDisplayOwner(pid_t, uid_t, const SupervisedDisplayOwner &);

namespace OwnerAdmission {
inline constexpr char Unit[] = "org.freedesktop.systemd1.Unit";
inline constexpr char Service[] = "org.freedesktop.systemd1.Service";
struct Property
{
    const char *interface;
    const char *name;
};

// Only fixed, read-only Gets can overlap. The original round has to be
// decoded and the supervisor re-identified before any fresh request.
inline bool readProperties(const auto &queue, const auto &initial, const auto &sameSupervisor,
                           const auto &fresh)
{
    constexpr std::array<Property, 8> first{{{Service, "MainPID"},
                                             {Unit, "InvocationID"},
                                             {Service, "User"},
                                             {Unit, "FragmentPath"},
                                             {Unit, "ActiveState"},
                                             {Unit, "SubState"},
                                             {Unit, "DropInPaths"},
                                             {Service, "ExecStart"}}};
    constexpr std::array<Property, 4> last{
        {{Service, "MainPID"}, {Unit, "InvocationID"}, {Unit, "ActiveState"}, {Unit, "SubState"}}};
    const auto submit = [&](const auto &fields) {
        for (std::size_t i = 0; i < fields.size(); ++i)
            if (!queue(i, fields[i]))
                return false;
        return true;
    };
    return submit(first) && initial() && sameSupervisor() && submit(last) && fresh();
}
} // namespace OwnerAdmission

// One bounded probe of the fixed kernel-root-peer system bus and root unique
// systemd owner. No activation, user bus, process launch or POSIX SID heuristic.
[[nodiscard]] std::optional<WireEndpoint::OwnerInvocation> attestDisplayOwner(pid_t,
                                                                              uid_t) noexcept;

} // namespace Linura::HyprlandDisplay
