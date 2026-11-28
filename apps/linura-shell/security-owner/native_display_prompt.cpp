#include "native_display_prompt.h"
#include <QUuid>
#include <algorithm>

namespace Linura::SecurityOwner {
bool NativeDisplayPromptScope::valid() const noexcept
{
    const auto root = QUuid::fromString(keptRoot);
    if (purpose == Purpose::KeptAdoption
            ? root.isNull() || root.toString(QUuid::WithoutBraces) != keptRoot
            : !keptRoot.isEmpty())
        return false;
    return digest.size() == 64 &&
           std::any_of(digest.begin(), digest.end(),
                       [](QChar c) { return c != QLatin1Char('0'); }) &&
           std::all_of(digest.begin(), digest.end(),
                       [](QChar c) {
                           return (c >= QLatin1Char('0') && c <= QLatin1Char('9')) ||
                                  (c >= QLatin1Char('a') && c <= QLatin1Char('f'));
                       }) &&
           deadlineUnixMs != 0 && deadlineBootMs != 0 &&
           (purpose == Purpose::Apply || purpose == Purpose::Keep || purpose == Purpose::Revert ||
            purpose == Purpose::Recovery || purpose == Purpose::Finalization ||
            purpose == Purpose::OrdinaryRelease || purpose == Purpose::KeptAdoption);
}
} // namespace Linura::SecurityOwner
