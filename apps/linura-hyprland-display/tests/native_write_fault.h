#pragma once

// This fixture is linked only into a disposable-guest fault candidate.
#include <array>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace Linura::HyprlandDisplay::Qualification {

enum class NativeWritePhase { Apply, Restore, OriginalRestore };

[[nodiscard]] inline const char *phaseName(NativeWritePhase phase)
{
    switch (phase) {
    case NativeWritePhase::Apply:
        return "apply";
    case NativeWritePhase::Restore:
        return "restore";
    case NativeWritePhase::OriginalRestore:
        return "original-restore";
    }
    std::abort();
}

[[nodiscard]] inline bool armedNativeWrite(std::string_view arm, std::string_view boot, pid_t pid,
                                           NativeWritePhase phase)
{
    if (boot.size() != 36 || pid <= 1)
        return false;
    std::array<char, 112> expected = {};
    const int size = std::snprintf(expected.data(), expected.size(), "LNS21W:1\n%.*s\n%ld\n%s\n",
                                   static_cast<int>(boot.size()), boot.data(),
                                   static_cast<long>(pid), phaseName(phase));
    return size > 0 && static_cast<std::size_t>(size) < expected.size() &&
           arm == std::string_view(expected.data(), static_cast<std::size_t>(size));
}

inline void stopNativeWriter(NativeWritePhase phase)
{
    const int marker =
        open("/run/linura-s21-native-write-fault", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (marker < 0)
        return;
    struct stat identity
    {};
    std::array<char, 112> arm = {};
    ssize_t size = -1;
    if (fstat(marker, &identity) == 0 && S_ISREG(identity.st_mode) && identity.st_uid == 0 &&
        identity.st_nlink == 1 && (identity.st_mode & 07777) == 0444 && identity.st_size > 0 &&
        identity.st_size < static_cast<off_t>(arm.size()))
        size = read(marker, arm.data(), arm.size());
    close(marker);
    if (size <= 0 || size != identity.st_size)
        return;
    const int bootFile = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (bootFile < 0)
        return;
    std::array<char, 38> boot = {};
    const ssize_t bootSize = read(bootFile, boot.data(), boot.size());
    close(bootFile);
    if (bootSize != 37 || boot[36] != '\n' ||
        !armedNativeWrite(std::string_view(arm.data(), static_cast<std::size_t>(size)),
                          std::string_view(boot.data(), 36), getpid(), phase))
        return;
    std::fprintf(stderr, "linura-s21-write-fault: %s\n", phaseName(phase));
    std::raise(SIGSTOP);
    // No additional write may happen if the suspended candidate is resumed.
    std::_Exit(79);
}

} // namespace Linura::HyprlandDisplay::Qualification
