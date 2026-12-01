#pragma once

#include "native_display_ordinary_release.h"
#include <array>
#include <map>

namespace Linura::SecurityOwner {

// Closed comparison data for a separately reviewed replacement purpose. This
// never authenticates history, proves Root loss or creates a native lifetime,
// approval, frame, executor grant or permission to retire shared references.
class NativeDisplayKeptAdoptionIntent final
{
  public:
    using Output = std::pair<quint64, quint64>;
    static constexpr qsizetype MaxBytes = 16 * 1024;
    [[nodiscard]] static std::optional<NativeDisplayKeptAdoptionIntent> parse(const QString &);
    [[nodiscard]] const QString &canonicalText() const
    {
        return canonical_;
    }
    [[nodiscard]] const QString &protectionInvocation() const
    {
        return protection_;
    }
    [[nodiscard]] const NativeDisplayOrdinaryReleaseIntent &release() const
    {
        return release_;
    }
    [[nodiscard]] const NativeDisplayIntent &current() const
    {
        return current_;
    }
    [[nodiscard]] const std::map<Output, Output> &outputs() const
    {
        return outputs_;
    }
    // The caller must obtain every argument independently from actual current
    // native/Root peers. Equality is not authentication or execution authority.
    [[nodiscard]] bool matchesCurrent(const NativeDisplaySnapshot &, const QString &exactTopology,
                                      const NativeLockIdentity &exactLock,
                                      const QString &actualProtectionInvocation) const;

  private:
    NativeDisplayKeptAdoptionIntent() = default;
    QString canonical_, protection_, sourceGuard_;
    std::array<QString, 14> lineage_;
    NativeDisplayOrdinaryReleaseIntent release_;
    NativeDisplayIntent current_;
    std::map<Output, Output> outputs_;
};

struct NativeKeptPredecessorReview final
{
    QString adoptionDispatch, comparison;
    NativeDisplayKeptAdoptionIntent adoption;
    static constexpr qsizetype MaxBytes = NativeDisplayKeptAdoptionIntent::MaxBytes + 144;
    [[nodiscard]] static std::optional<NativeKeptPredecessorReview> parse(const QString &);
};
} // namespace Linura::SecurityOwner
