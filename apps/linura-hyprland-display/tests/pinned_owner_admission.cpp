// The live sd-bus adapter is compiled and tested inside the pinned SDK. Host
// component tests need no second, unpinned host libsystemd development package.
#include "native_owner_admission.h"
#include "native_bus_deadline.h"
#include "owned_native_fd.h"

#include <chrono>
#include <memory>
#include <sys/socket.h>
#include <unistd.h>
#include <gtest/gtest.h>

using namespace Linura::HyprlandDisplay;

TEST(LinuraDisplayOwnerAdmission, SilentAuthenticationPeerConsumesOnlyTheOriginalBudget)
{
    sd_bus *raw = nullptr;
    ASSERT_GE(sd_bus_new(&raw), 0);
    std::unique_ptr<sd_bus, decltype(&sd_bus_unref)> bus(raw, sd_bus_unref);
    int pair[2]{};
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair), 0);
    OwnedNativeFd silentPeer(pair[1]);
    // On success sd-bus owns the other endpoint. No service is contacted.
    const int installed = sd_bus_set_fd(bus.get(), pair[0], pair[0]);
    if (installed < 0)
        close(pair[0]);
    ASSERT_GE(installed, 0);
    ASSERT_GE(sd_bus_set_bus_client(bus.get(), 1), 0);
    const auto started = std::chrono::steady_clock::now();
    const NativeBusDeadline deadline;
    ASSERT_TRUE(deadline.arm(bus.get()));
    ASSERT_GE(sd_bus_start(bus.get()), 0);
    ASSERT_EQ(sd_bus_is_ready(bus.get()), 0);
    EXPECT_FALSE(deadline.ready(bus.get()));
    EXPECT_FALSE(deadline.arm(bus.get()));
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(1));
}

TEST(LinuraDisplayOwnerAdmission, SameUidOrdinaryExecutableIsNotSupervisedOwner)
{
    const auto started = std::chrono::steady_clock::now();
    EXPECT_FALSE(attestDisplayOwner(getpid(), getuid()));
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(1));
    EXPECT_FALSE(attestDisplayOwner(0, getuid()));
    EXPECT_FALSE(attestDisplayOwner(getpid(), 0));
}
