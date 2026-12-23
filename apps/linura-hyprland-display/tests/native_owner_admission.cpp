#include "native_owner_admission.h"

#include <array>
#include <cassert>
#include <functional>
#include <string_view>

using namespace Linura::HyprlandDisplay;

namespace {
void verifyOwnerPropertyOrder()
{
    using namespace std::literals;
    constexpr std::array expected{
        "MainPID"sv,  "InvocationID"sv, "User"sv,        "FragmentPath"sv, "ActiveState"sv,
        "SubState"sv, "DropInPaths"sv,  "ExecStart"sv,   "initial"sv,      "owner"sv,
        "MainPID"sv,  "InvocationID"sv, "ActiveState"sv, "SubState"sv,     "fresh"sv};
    // Fail every queue operation and validation boundary in turn. No later
    // request may be issued after an error, replacement or exhausted budget.
    for (std::size_t fail = 0; fail <= expected.size(); ++fail) {
        std::size_t step = 0;
        const auto accept = [&](std::string_view event) {
            assert(step < expected.size() && expected[step] == event);
            return step++ != fail;
        };
        const auto queue = [&](std::size_t position, OwnerAdmission::Property field) {
            assert(position == (step < 8 ? step : step - 10));
            const std::string_view name = field.name;
            const bool service = name == "MainPID" || name == "User" || name == "ExecStart";
            assert(
                std::string_view(field.interface) ==
                (service ? "org.freedesktop.systemd1.Service" : "org.freedesktop.systemd1.Unit"));
            return accept(name);
        };
        const auto result = OwnerAdmission::readProperties(
            queue, [&] { return accept("initial"); }, [&] { return accept("owner"); },
            [&] { return accept("fresh"); });
        assert(result == (fail == expected.size()));
        assert(step == (result ? expected.size() : fail + 1));
    }
}
} // namespace

int main()
{
    verifyOwnerPropertyOrder();
    SupervisedDisplayOwner facts;
    facts.pid = facts.launchedPid = 42;
    facts.user = "1000";
    facts.fragment = "/usr/lib/systemd/system/linura-security-owner@.service";
    facts.active = "active";
    facts.substate = "running";
    facts.image = "/usr/lib/linura/linura-security-owner";
    facts.invocation[0] = 1;
    facts.startedRealtime = facts.startedMonotonic = 1;
    facts.noDropIns = facts.exactArguments = facts.runningLaunch = true;
    facts.immutableFragment = facts.immutableImage = true;
    assert(validateDisplayOwner(42, 1000, facts) == facts.invocation);
    assert(!validateDisplayOwner(0, 1000, facts));
    assert(!validateDisplayOwner(-1, 1000, facts));
    assert(!validateDisplayOwner(43, 1000, facts));
    assert(!validateDisplayOwner(42, 0, facts));
    assert(!validateDisplayOwner(42, 1001, facts));
    const std::array<std::function<void(SupervisedDisplayOwner &)>, 17> substitutions{
        [](auto &v) { v.pid = 43; },
        [](auto &v) { v.launchedPid = 43; },
        [](auto &v) { v.user = "root"; },
        [](auto &v) { v.fragment = "/run/systemd/system/linura-security-owner@.service"; },
        [](auto &v) { v.active = "activating"; },
        [](auto &v) { v.substate = "exited"; },
        [](auto &v) { v.image = "/home/user/linura-security-owner"; },
        [](auto &v) { v.invocation.fill(0); },
        [](auto &v) { v.startedRealtime = 0; },
        [](auto &v) { v.startedMonotonic = 0; },
        [](auto &v) { v.noDropIns = false; },
        [](auto &v) { v.exactArguments = false; },
        [](auto &v) { v.runningLaunch = false; },
        [](auto &v) { v.immutableFragment = false; },
        [](auto &v) { v.immutableImage = false; },
        [](auto &v) { v.user = "01000"; },
        [](auto &v) { v.image += " --display"; },
    };
    for (const auto &substitute : substitutions) {
        auto wrong = facts;
        substitute(wrong);
        assert(!validateDisplayOwner(42, 1000, wrong));
    }
}
