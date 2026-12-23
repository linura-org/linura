#pragma once

#include <cstdint>
#include <optional>

namespace Linura::HyprlandDisplay {

// Review content and native scanout completion have separate lifetimes. An
// owner can have sent its last review buffer before the compositor retires
// that review and enters an opaque write. Dispatch can deliver that commit
// afterwards. It can neither fault an opaque write nor bind new content.
class ProtectedSurfaceContent final
{
  public:
    enum class Commit { Retired, Invalid, First, Updated };

    [[nodiscard]] bool acknowledge() noexcept
    {
        if (acknowledged_)
            return false;
        acknowledged_ = true;
        return true;
    }
    [[nodiscard]] Commit commit(bool reviewActive, bool outputDisabled, bool validBuffer) noexcept
    {
        // A disabled output retains its role for a later restore. It gets no
        // configure or review frame while disabled, even during a live review
        // on the other outputs. The old surface cannot contribute evidence.
        if (!reviewActive || outputDisabled)
            return Commit::Retired;
        if (!acknowledged_ || !validBuffer)
            return Commit::Invalid;
        const auto result = committed_ ? Commit::Updated : Commit::First;
        committed_ = true;
        return result;
    }
    [[nodiscard]] bool acknowledged() const noexcept
    {
        return acknowledged_;
    }
    [[nodiscard]] bool committed() const noexcept
    {
        return committed_;
    }
    void invalidate() noexcept
    {
        acknowledged_ = committed_ = false;
    }

  private:
    bool acknowledged_ = false, committed_ = false;
};

// One actual native output, not wire assertions. A rendered safety frame may
// hide the ordinary scene, but can NEVER attest the owner's review/PAM content.
// The adapter supplies buffer identity, queued commit result and hardware event
// independently. Reconfiguration retires all in-flight evidence, not highWater.
class ProtectedFrame final
{
  public:
    enum class Kind { Safety, Content, Ordinary, ReplacementLock };
    enum class Presentation { Ignored, Safety, Content, Ordinary, ReplacementLock, Failed };

    [[nodiscard]] bool rendered(const void *buffer, Kind kind) noexcept
    {
        if (failed_ || !buffer)
            return false;
        pending_ = buffer;
        pendingKind_ = kind;
        return true;
    }
    [[nodiscard]] bool prepared(const void *buffer) const noexcept
    {
        return !failed_ && buffer && pending_ == buffer;
    }
    [[nodiscard]] bool preparedOpaque(const void *buffer) const noexcept
    {
        return prepared(buffer) && pendingKind_ == Kind::Safety;
    }
    [[nodiscard]] bool queued(const void *buffer, std::uint64_t id) noexcept
    {
        if (!prepared(buffer) || id == 0 || id <= highWater_) {
            fail();
            return false;
        }
        pending_ = nullptr;
        buffer_ = buffer;
        kind_ = pendingKind_;
        id_ = highWater_ = id;
        submitted_ = presented_ = false;
        return true;
    }
    [[nodiscard]] bool submitted(std::uint64_t id, bool accepted) noexcept
    {
        if (failed_)
            return false;
        if (id == 0 || id != id_)
            return true; // A retired configure/commit cannot change this frame.
        if (!accepted) {
            fail();
            return false;
        }
        submitted_ = true;
        return true;
    }
    [[nodiscard]] Presentation presented(std::uint64_t id, bool hardwareCompleted) noexcept
    {
        if (failed_)
            return Presentation::Failed;
        if (id == 0 || id != id_ || presented_)
            return Presentation::Ignored;
        if (!submitted_ || !hardwareCompleted) {
            fail();
            return Presentation::Failed;
        }
        presented_ = true;
        if (kind_ == Kind::ReplacementLock)
            return Presentation::ReplacementLock;
        if (kind_ == Kind::Ordinary)
            return Presentation::Ordinary;
        return kind_ == Kind::Content ? Presentation::Content : Presentation::Safety;
    }
    [[nodiscard]] Kind queuedKind() const noexcept
    {
        return kind_;
    }
    // Scheduling only. This is true during submission as well as after
    // presentation, and never substitutes for the hardware completion check.
    [[nodiscard]] bool holdsSafetyBuffer(const void *buffer) const noexcept
    {
        return !failed_ && buffer && id_ != 0 && kind_ == Kind::Safety && buffer_ == buffer;
    }
    [[nodiscard]] bool completed() const noexcept
    {
        return !failed_ && id_ != 0 && submitted_ && presented_;
    }
    // Native comparison only. Callers must retain the actual immutable buffer
    // lease, match the current post-write epoch and independently read scanout.
    [[nodiscard]] const void *completedBuffer() const noexcept
    {
        return completed() ? buffer_ : nullptr;
    }
    [[nodiscard]] std::uint64_t completedCommit() const noexcept
    {
        return completed() ? id_ : 0;
    }
    // Output-local queued commit, not physical completion and never a
    // substitute for the separately subscribed IOutput commit history.
    [[nodiscard]] std::uint64_t queuedCommit() const noexcept
    {
        return failed_ ? 0 : id_;
    }
    [[nodiscard]] Kind pendingKind() const noexcept
    {
        return pendingKind_;
    }
    // Scene-owned queued commit high-water survives invalidation. A failed
    // tracker is ineligible. Not output-wide authority or a release grant.
    [[nodiscard]] std::optional<std::uint64_t> highWater() const noexcept
    {
        return failed_ ? std::nullopt : std::optional{highWater_};
    }
    void invalidate() noexcept
    {
        pending_ = nullptr;
        buffer_ = nullptr;
        id_ = 0;
        submitted_ = presented_ = false;
        // Failure is terminal for this native output lifetime.
    }

  private:
    void fail() noexcept
    {
        failed_ = true;
        invalidate();
    }
    const void *pending_ = nullptr, *buffer_ = nullptr;
    Kind pendingKind_ = Kind::Safety, kind_ = Kind::Safety;
    std::uint64_t id_ = 0, highWater_ = 0;
    bool submitted_ = false, presented_ = false, failed_ = false;
};

} // namespace Linura::HyprlandDisplay
