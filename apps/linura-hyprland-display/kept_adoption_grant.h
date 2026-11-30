#pragma once

#include "compositor_display_service.h"
#include "ordinary_release_intent.h"
#include "owned_native_fd.h"

#include <algorithm>
#include <cerrno>
#include <functional>
#include <limits>
#include <memory>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <utility>

namespace Linura::HyprlandDisplay {

struct KeptAdoptionIntentView final
{
    OriginalGrantCodec::Intent current;
    std::string_view root, guard, priorRelease, releaseDispatch, originalDispatch;
    bool sameCompositor;

    [[nodiscard]] static std::optional<KeptAdoptionIntentView> decode(std::string_view text)
    {
        if (!text.starts_with("LNKA:1;") || text.size() > 16 * 1024)
            return std::nullopt;
        text.remove_prefix(7);
        const auto field = [&text](std::size_t maximum) -> std::optional<std::string_view> {
            const auto delimiter = text.find(':');
            if (delimiter == std::string_view::npos || delimiter > 5)
                return std::nullopt;
            const auto size = OriginalGrantCodec::number(text.substr(0, delimiter));
            text.remove_prefix(delimiter + 1);
            if (!size || *size > maximum || *size >= text.size() || text[*size] != ';')
                return std::nullopt;
            const auto result = text.substr(0, *size);
            text.remove_prefix(*size + 1);
            return result;
        };
        std::string_view releaseDispatch;
        for (unsigned index = 0; index < 14; ++index) {
            const auto entry = field(index == 0 ? 256 : 64);
            if (!entry)
                return std::nullopt;
            if (index == 1)
                releaseDispatch = *entry;
        }
        const auto root = field(36), guard = field(64), release = field(12 * 1024);
        const auto candidate = field(4096), mapping = field(16 * 84);
        if (!root || root->size() != 36 || !guard || !OriginalGrantCodec::digest(*guard) ||
            !OriginalGrantCodec::digest(releaseDispatch) || !release || !candidate || !mapping ||
            mapping->empty() || !text.empty())
            return std::nullopt;
        const auto original = OrdinaryReleaseCodec::decode(*release);
        auto current = OriginalGrantCodec::intent(*candidate);
        if (!original || original->outcome != OrdinaryReleaseCodec::Outcome::Keep || !current)
            return std::nullopt;
        const auto invocation = [](std::string_view topology) {
            return topology.substr(0, topology.rfind(':'));
        };
        const auto sameCompositor =
            invocation(original->layout.topology) == invocation(current->topology);
        return KeptAdoptionIntentView{
            std::move(*current), *root,         *guard, *release, releaseDispatch,
            original->dispatch,  sameCompositor};
    }
};

// Bounded native peer protocol for a Root replacement reservation. The peer
// predicate must bind the descriptor to the same recovery lease and protected
// interaction throughout use. No method admits ordinary presentation or
// performs an output write.
class KeptAdoptionGrant final
{
  public:
    using Authenticate = std::function<bool(int)>;
    KeptAdoptionGrant(const KeptAdoptionGrant &) = delete;
    KeptAdoptionGrant &operator=(const KeptAdoptionGrant &) = delete;

    [[nodiscard]] static std::unique_ptr<KeptAdoptionGrant>
    receive(OwnedNativeFd fd, const Correlation &binding, std::uint64_t sampledBoot,
            std::string_view reviewedMaterialDigest, Authenticate authenticate)
    {
        auto grant = std::unique_ptr<KeptAdoptionGrant>(new KeptAdoptionGrant(
            std::move(fd), sampledBoot, binding.deadlineUnixMs, std::move(authenticate)));
        std::string frame(259, '\0');
        if (!OriginalGrantCodec::digest(binding.effectDigest) ||
            !OriginalGrantCodec::digest(binding.dispatchDigest) ||
            !OriginalGrantCodec::digest(reviewedMaterialDigest) ||
            !grant->transfer(frame, false, true) || frame.compare(0, 8, "LNKG:1\n\0", 8) != 0 ||
            frame.compare(40, 64, binding.dispatchDigest) != 0 ||
            frame.compare(104, 64, binding.effectDigest) != 0 ||
            frame.compare(168, 64, reviewedMaterialDigest) != 0 ||
            !OriginalGrantCodec::deadlineBinding(std::string_view(frame).substr(232, 8),
                                                 binding.deadlineUnixMs) ||
            OriginalGrantCodec::clockField(std::string_view(frame).substr(240, 8)) !=
                std::optional{sampledBoot} ||
            frame.compare(248, 11, "LNKG-END:1\n") != 0)
            return {};
        grant->reservationDigest_ = frame.substr(8, 32);
        if (grant->reservationDigest_.find_first_not_of('\0') == std::string::npos)
            return {};
        return grant;
    }

    [[nodiscard]] bool spend()
    {
        if (attempted_ || failed_)
            return fail();
        attempted_ = true;
        auto request = sequenceFrame(std::string("LNKW:1\n\0", 8), 1);
        request += reservationDigest_;
        std::string reply(request.size(), '\0');
        if (!transfer(request, true, true) || !transfer(reply, false, true) || reply != request)
            return fail();
        spent_ = true;
        return true;
    }

    [[nodiscard]] bool live()
    {
        if (!spent_ || !peerCurrent())
            return fail();
        pollfd event{descriptor_.get(), POLLIN, 0};
        if (poll(&event, 1, 0) != 0 || event.revents != 0)
            return fail();
        return true;
    }

    [[nodiscard]] bool freshForDispatch()
    {
        const auto now = compositorClock();
        return now && now->unixMs < deadlineUnix_ &&
               OriginalGrantCodec::freshSample(sampledBoot_, now->bootMs) && live();
    }

    [[nodiscard]] std::string reservationDigest() const
    {
        constexpr char hex[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (const char byte : reservationDigest_) {
            const auto bits = static_cast<unsigned char>(byte);
            result += hex[bits >> 4U];
            result += hex[bits & 15U];
        }
        return result;
    }

    [[nodiscard]] bool verify()
    {
        return exchange(std::string("LNRV:1\n\0", 8));
    }

    [[nodiscard]] bool finish()
    {
        if (finishAttempted_)
            return false;
        finishAttempted_ = true;
        finished_ = exchange(std::string("LNKT:1\n\0", 8));
        return finished_;
    }

    [[nodiscard]] bool finished() const noexcept
    {
        return finished_ && !failed_;
    }

    [[nodiscard]] bool spendRetirement(std::string_view dispatch)
    {
        if (!finished() || retirementAttempted_ || !OriginalGrantCodec::digest(dispatch))
            return false;
        retirementAttempted_ = true;
        retirementDispatch_ = std::string(dispatch);
        return retirementExchange(std::string("LNKD:1\n\0", 8));
    }

    [[nodiscard]] bool confirmDetachment(std::string_view dispatch)
    {
        if (!finished() || !retirementAttempted_ || detachmentAttempted_ ||
            dispatch != retirementDispatch_)
            return false;
        detachmentAttempted_ = true;
        return retirementExchange(std::string("LNKE:1\n\0", 8));
    }

  private:
    [[nodiscard]] bool retirementExchange(std::string prefix)
    {
        const auto digit = [](char value) { return value <= '9' ? value - '0' : value - 'a' + 10; };
        std::string body;
        body.reserve(32);
        for (std::size_t index = 0; index < retirementDispatch_.size(); index += 2)
            body += static_cast<char>(digit(retirementDispatch_[index]) * 16 +
                                      digit(retirementDispatch_[index + 1]));
        return exchange(std::move(prefix), body);
    }

    [[nodiscard]] bool exchange(std::string prefix, std::string_view body = {})
    {
        if (!spent_ || sequence_ == std::numeric_limits<std::uint64_t>::max())
            return fail();
        auto request = sequenceFrame(std::move(prefix), sequence_);
        request += body;
        std::string reply(request.size(), '\0');
        if (!transfer(request, true, false) || !transfer(reply, false, false) || reply != request)
            return fail();
        ++sequence_;
        return true;
    }

    KeptAdoptionGrant(OwnedNativeFd fd, std::uint64_t sampledBoot, std::uint64_t deadlineUnix,
                      Authenticate authenticate)
        : descriptor_(std::move(fd)), authenticate_(std::move(authenticate)),
          sampledBoot_(sampledBoot), deadlineUnix_(deadlineUnix)
    {}

    [[nodiscard]] static std::string sequenceFrame(std::string prefix, std::uint64_t sequence)
    {
        for (unsigned shift = 64; shift != 0; shift -= 8)
            prefix += static_cast<char>((sequence >> (shift - 8)) & 255U);
        return prefix;
    }

    [[nodiscard]] bool peerCurrent() const
    {
        return !failed_ && descriptor_.get() >= 0 && authenticate_ &&
               authenticate_(descriptor_.get());
    }

    [[nodiscard]] bool fail() noexcept
    {
        failed_ = true;
        return false;
    }

    [[nodiscard]] bool transfer(std::string &frame, bool sending, bool freshRequired)
    {
        const auto start = compositorClock();
        if (!start || start->bootMs > std::numeric_limits<std::uint64_t>::max() - 1000 ||
            (freshRequired && sampledBoot_ > std::numeric_limits<std::uint64_t>::max() - 2000))
            return false;
        const auto stop = freshRequired ? std::min(start->bootMs + 1000, sampledBoot_ + 2000)
                                        : start->bootMs + 1000;
        const auto current = [&]() -> std::optional<ClockSample> {
            const auto now = compositorClock();
            if (!now || !peerCurrent() || now->bootMs < start->bootMs ||
                now->unixMs < start->unixMs || now->bootMs >= stop ||
                (freshRequired && (now->unixMs >= deadlineUnix_ ||
                                   !OriginalGrantCodec::freshSample(sampledBoot_, now->bootMs))))
                return std::nullopt;
            return now;
        };
        std::size_t done = 0;
        while (done < frame.size()) {
            const auto now = current();
            if (!now)
                return false;
            const auto count = sending ? send(descriptor_.get(), frame.data() + done,
                                              frame.size() - done, MSG_DONTWAIT | MSG_NOSIGNAL)
                                       : recv(descriptor_.get(), frame.data() + done,
                                              frame.size() - done, MSG_DONTWAIT);
            if (count > 0) {
                done += static_cast<std::size_t>(count);
            } else if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                pollfd event{descriptor_.get(), static_cast<short>(sending ? POLLOUT : POLLIN), 0};
                if (poll(&event, 1, static_cast<int>(stop - now->bootMs)) != 1 ||
                    event.revents != event.events)
                    return false;
            } else {
                return false;
            }
        }
        return current().has_value();
    }

    OwnedNativeFd descriptor_;
    Authenticate authenticate_;
    std::string reservationDigest_;
    std::string retirementDispatch_;
    std::uint64_t sampledBoot_, deadlineUnix_, sequence_ = 1;
    bool attempted_ = false, spent_ = false, failed_ = false;
    bool finishAttempted_ = false, finished_ = false;
    bool retirementAttempted_ = false, detachmentAttempted_ = false;
};

} // namespace Linura::HyprlandDisplay
