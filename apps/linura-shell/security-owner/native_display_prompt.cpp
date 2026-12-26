#include "native_display_prompt.h"
#include <QUuid>
#include <algorithm>

namespace Linura::SecurityOwner {
bool NativeDisplayPromptScope::valid() const noexcept
{
    const auto validDigest = [](const QString &value) {
        return value.size() == 64 &&
               std::any_of(value.begin(), value.end(),
                           [](QChar c) { return c != QLatin1Char('0'); }) &&
               std::all_of(value.begin(), value.end(), [](QChar c) {
                   return (c >= QLatin1Char('0') && c <= QLatin1Char('9')) ||
                          (c >= QLatin1Char('a') && c <= QLatin1Char('f'));
               });
    };
    const auto root = QUuid::fromString(keptRoot);
    if (purpose == Purpose::KeptAdoption
            ? root.isNull() || root.toString(QUuid::WithoutBraces) != keptRoot ||
                  !validDigest(keptMaterialDigest)
            : !keptRoot.isEmpty() || !keptMaterialDigest.isEmpty())
        return false;
    return validDigest(digest) && deadlineUnixMs != 0 && deadlineBootMs != 0 &&
           (purpose == Purpose::Apply || purpose == Purpose::Keep || purpose == Purpose::Revert ||
            purpose == Purpose::Recovery || purpose == Purpose::Finalization ||
            purpose == Purpose::OrdinaryRelease || purpose == Purpose::KeptAdoption ||
            purpose == Purpose::KeptPredecessorRetirement || purpose == Purpose::SetBacklight ||
            purpose == Purpose::ReviewStorage);
}
} // namespace Linura::SecurityOwner
