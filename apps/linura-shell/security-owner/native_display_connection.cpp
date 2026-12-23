#include "native_display_connection.h"
#include "native_display_restoration.h"
#include "native_wayland_readiness.h"
#include "linura-display-management-v1-client-protocol.h"
#include "ext-session-lock-v1-client-protocol.h"
#include "linura-display-integration-build.h"
#include "recovery_lineage.h"

#include <QUuid>
#include <QCryptographicHash>
#include <algorithm>
#include <bit>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <time.h>
#include <wayland-client.h>

namespace Linura::SecurityOwner {
namespace {
constexpr char Upstream[] = "efb50993780079460b0cbed1363e2166a2de1d9f";
constexpr auto ProbeBudget = std::chrono::milliseconds(250);
quint64 joined(quint32 hi, quint32 lo)
{
    return (static_cast<quint64>(hi) << 32U) | lo;
}
bool validGeneration(quint64 value)
{
    return value != 0 && value != std::numeric_limits<quint64>::max();
}
bool name(const char *value)
{
    if (!value)
        return false;
    const auto size = strnlen(value, 129);
    return size > 0 && size <= 128 && std::all_of(value, value + size, [](unsigned char c) {
               return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '_' || c == '.';
           });
}
bool digest(const QString &value)
{
    const auto bytes = value.toLatin1();
    return bytes.size() == 64 && bytes != QByteArray(64, '0') &&
           std::all_of(bytes.begin(), bytes.end(),
                       [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool correlation(const NativeDisplayCorrelation &value)
{
    const auto text = value.transaction.toLatin1();
    return text.startsWith("transaction:") && text.size() > 12 && text.size() <= 256 &&
           std::all_of(text.begin(), text.end(),
                       [](char c) {
                           return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ':' ||
                                  c == '-';
                       }) &&
           digest(value.effectDigest) && digest(value.dispatchDigest) && value.deadlineUnixMs != 0;
}
std::optional<std::array<quint32, 3>> kernelBinding(const QByteArray &identity)
{
    constexpr auto prefix = "LNDF:2;";
    if (!identity.startsWith(prefix))
        return std::nullopt;
    std::array<quint32, 3> key{};
    const char *next = identity.constData() + std::strlen(prefix);
    const char *end = identity.constData() + identity.size();
    for (auto &value : key) {
        const char *separator = std::find(next, end, ';');
        if (separator == end || next == separator || separator - next > 10)
            return std::nullopt;
        const auto parsed = std::from_chars(next, separator, value);
        if (parsed.ec != std::errc{} || parsed.ptr != separator ||
            QByteArray(next, separator - next) != QByteArray::number(value))
            return std::nullopt;
        next = separator + 1;
    }
    if (next >= end ||
        (key != std::array<quint32, 3>{} && (key[0] != 226 || key[1] > 63 || key[2] == 0)))
        return std::nullopt;
    return key;
}
std::optional<quint64> milliseconds(clockid_t clock)
{
    timespec value{};
    if (clock_gettime(clock, &value) != 0 || value.tv_sec < 0 || value.tv_nsec < 0 ||
        value.tv_nsec >= 1'000'000'000 ||
        static_cast<quint64>(value.tv_sec) > (std::numeric_limits<quint64>::max() - 999U) / 1000U)
        return std::nullopt;
    return static_cast<quint64>(value.tv_sec) * 1000U +
           static_cast<quint64>(value.tv_nsec) / 1'000'000U;
}
bool mode(const NativeDisplayMode &value)
{
    return value.width > 0 && value.width <= 32768 && value.height > 0 && value.height <= 32768 &&
           value.refresh > 0 && value.refresh <= 1'000'000;
}
} // namespace

class NativeDisplayConnection::Impl final
{
  public:
    struct Capture;
    struct Head final
    {
        Capture *owner = nullptr;
        linura_display_head_v1 *native = nullptr;
        NativeDisplayHead facts;
        NativeDisplayTarget current;
        bool currentReceived = false, mirrorReceived = false, recoveryReceived = false,
             done = false, powered = false;
        ~Head()
        {
            if (native)
                linura_display_head_v1_destroy(native);
        }
    };
    struct Capture final
    {
        enum class Kind { Full, Topology };
        const Kind kind;
        linura_display_snapshot_v1 *native = nullptr;
        NativePinnedDisplaySample sample;
        std::map<quint64, std::unique_ptr<Head>> heads;
        bool identityReceived = false, done = false, invalid = false;
        explicit Capture(Kind request) : kind(request) {}
        ~Capture()
        {
            heads.clear();
            if (native)
                linura_display_snapshot_v1_destroy(native);
        }
    };
    struct Attempt final : NativeDisplayAttemptState
    {
        linura_display_attempt_v1 *native = nullptr;
        ~Attempt()
        {
            if (native)
                linura_display_attempt_v1_destroy(native);
        }
    };
    wl_display *display;
    linura_display_manager_v1 *manager = nullptr;
    quint32 global = 0;
    bool healthy = true;
    std::unique_ptr<Capture> capture;
    // Terminal reservations remain in the compositor; this bounded observation
    // map never grants a replay right.
    std::map<QString, std::unique_ptr<Attempt>> attempts;
    explicit Impl(wl_display *connection) : display(connection) {}
    ~Impl()
    {
        attempts.clear();
        capture.reset();
        if (manager)
            linura_display_manager_v1_destroy(manager);
    }
    template <class F> static void callback(Capture &capture, F &&fn) noexcept
    {
        try {
            if (!capture.invalid)
                fn();
        } catch (...) {
            capture.invalid = true;
        }
    }
    static void identity(void *data, linura_display_snapshot_v1 *, const char *instance,
                         const char *upstream, const char *integration, uint32_t generationHi,
                         uint32_t generationLo, uint32_t securityHi, uint32_t securityLo,
                         uint32_t unixHi, uint32_t unixLo, uint32_t bootHi, uint32_t bootLo,
                         uint32_t coverage, uint32_t fenced, uint32_t startupPhase)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            if (capture.identityReceived || capture.done || !instance || !upstream ||
                !integration || strnlen(instance, 37) != 36 ||
                std::strcmp(upstream, Upstream) != 0 ||
                std::strcmp(integration, HyprlandDisplay::IntegrationSourceDigest) != 0 ||
                coverage > 3 || fenced > 1 || startupPhase > 5 ||
                (startupPhase != 1 && fenced == 0)) {
                capture.invalid = true;
                return;
            }
            const auto compositor = QString::fromLatin1(instance);
            const auto uuid = QUuid::fromString(compositor);
            auto &sample = capture.sample;
            sample.compositor = compositor;
            sample.topology.generation = joined(generationHi, generationLo);
            sample.securityEpoch = joined(securityHi, securityLo);
            sample.sampledUnixMs = joined(unixHi, unixLo);
            sample.sampledBootMs = joined(bootHi, bootLo);
            sample.coverage = coverage;
            sample.fenced = fenced != 0;
            sample.startupPhase = startupPhase;
            capture.identityReceived = true;
            if (uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != compositor ||
                !validGeneration(sample.topology.generation) ||
                !validGeneration(sample.securityEpoch) || sample.sampledUnixMs == 0 ||
                sample.sampledBootMs == 0)
                capture.invalid = true;
        });
    }
    static void headMode(void *data, linura_display_head_v1 *, int32_t width, int32_t height,
                         int32_t refresh)
    {
        auto &head = *static_cast<Head *>(data);
        callback(*head.owner, [&] {
            const NativeDisplayMode candidate{width, height, refresh};
            if (head.done || head.facts.modes.size() >= 128 || !mode(candidate) ||
                std::find(head.facts.modes.begin(), head.facts.modes.end(), candidate) !=
                    head.facts.modes.end())
                head.owner->invalid = true;
            else
                head.facts.modes.push_back(candidate);
        });
    }
    static void current(void *data, linura_display_head_v1 *, uint32_t enabled, int32_t width,
                        int32_t height, int32_t refresh, uint32_t scaleMilli,
                        uint32_t nativeScaleBits, uint32_t transform, int32_t x, int32_t y,
                        uint32_t powered, uint32_t covered)
    {
        auto &head = *static_cast<Head *>(data);
        callback(*head.owner, [&] {
            if (head.done || head.currentReceived || enabled > 1 || powered > 1 || covered > 1 ||
                transform > 7 || x < -65536 || x > 65536 || y < -65536 || y > 65536 ||
                (enabled &&
                 (!mode({width, height, refresh}) || scaleMilli < 500 || scaleMilli > 4000 ||
                  std::bit_cast<float>(nativeScaleBits) !=
                      static_cast<float>(scaleMilli) / 1000.F)) ||
                (!enabled && (width || height || refresh || scaleMilli || nativeScaleBits ||
                              transform || x || y || powered))) {
                head.owner->invalid = true;
                return;
            }
            head.currentReceived = true;
            head.powered = powered != 0;
            head.current = {head.facts.handle,
                            head.facts.generation,
                            enabled != 0,
                            {width, height, refresh},
                            scaleMilli,
                            transform,
                            x,
                            y,
                            {}};
            head.facts.enabled = enabled != 0;
            head.facts.covered = covered != 0;
            if (enabled) {
                head.facts.current = NativeDisplayMode{width, height, refresh};
                head.facts.x = x;
                head.facts.y = y;
                head.facts.transform = static_cast<qint32>(transform);
                head.facts.scaleFixed = wl_fixed_from_double(std::bit_cast<float>(nativeScaleBits));
                head.facts.scaleMilli = scaleMilli;
                head.facts.scaleFloatBits = nativeScaleBits;
            }
        });
    }
    static void mirror(void *data, linura_display_head_v1 *, uint32_t handleHi, uint32_t handleLo,
                       uint32_t generationHi, uint32_t generationLo)
    {
        auto &head = *static_cast<Head *>(data);
        callback(*head.owner, [&] {
            if (head.done || head.mirrorReceived || !head.currentReceived || !head.current.enabled)
                head.owner->invalid = true;
            head.mirrorReceived = true;
            head.current.mirror =
                std::pair{joined(handleHi, handleLo), joined(generationHi, generationLo)};
        });
    }
    static std::optional<QByteArray> witness(const char *raw, const char *prefix,
                                             std::size_t maximum)
    {
        if (!raw)
            return std::nullopt;
        const auto size = strnlen(raw, maximum + 1);
        const auto prefixSize = std::strlen(prefix);
        if (size <= prefixSize || size > maximum || std::strncmp(raw, prefix, prefixSize) != 0 ||
            raw[size - 1] != ';' || !std::all_of(raw + prefixSize, raw + size, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ';' || c == '-';
            }))
            return std::nullopt;
        return QByteArray(raw, static_cast<qsizetype>(size));
    }
    static void recoveryWitness(void *data, linura_display_head_v1 *, uint32_t owned,
                                const char *target, const char *baseRule, const char *identity)
    {
        auto &head = *static_cast<Head *>(data);
        callback(*head.owner, [&] {
            const auto base =
                witness(baseRule, "LNRL:2;", HyprlandDisplay::RecoveryLineage::MaxBytes);
            const auto native = witness(identity, "LNDF:2;", 16 * 1024);
            const auto kernel = native ? kernelBinding(*native) : std::nullopt;
            const auto overlay = owned == 1 ? witness(target, "LNOT:1;", 512)
                                            : std::optional<QByteArray>{QByteArray{}};
            const auto rule = base ? HyprlandDisplay::RecoveryLineage::decode(std::string_view(
                                         base->constData(), static_cast<std::size_t>(base->size())))
                                   : std::nullopt;
            if (head.done || head.recoveryReceived || !head.currentReceived || owned > 1 || !rule ||
                !native || !kernel || !overlay || !target || (owned == 0 && target[0] != '\0')) {
                head.owner->invalid = true;
                return;
            }
            head.recoveryReceived = true;
            head.facts.linuraOwned = owned == 1;
            head.facts.kernelDrm = *kernel;
            head.facts.ownedTarget = QString::fromLatin1(*overlay);
            // Native identifiers may contain monitor serials. Retain only their
            // source-versioned digest; never publish raw identity/config bytes.
            head.facts.baseRuleDigest = QString::fromLatin1(
                QCryptographicHash::hash(*base, QCryptographicHash::Sha256).toHex());
            head.facts.baseRulePreimage = QString::fromLatin1(*base);
            head.facts.outputIdentityDigest = QString::fromLatin1(
                QCryptographicHash::hash(*native, QCryptographicHash::Sha256).toHex());
        });
    }
    static void headDone(void *data, linura_display_head_v1 *)
    {
        auto &head = *static_cast<Head *>(data);
        callback(*head.owner, [&] {
            if (head.done || !head.currentReceived || !head.recoveryReceived ||
                head.facts.modes.empty() ||
                (head.current.enabled && std::find(head.facts.modes.begin(), head.facts.modes.end(),
                                                   head.current.mode) == head.facts.modes.end()))
                head.owner->invalid = true;
            head.done = true;
        });
    }
    static void head(void *data, linura_display_snapshot_v1 *, linura_display_head_v1 *native,
                     uint32_t handleHi, uint32_t handleLo, uint32_t generationHi,
                     uint32_t generationLo, const char *label)
    {
        auto &capture = *static_cast<Capture *>(data);
        // Even an unsupported build can have already queued child objects.
        // Retire those proxies instead of leaking them after identity denial.
        if (capture.invalid) {
            if (native)
                linura_display_head_v1_destroy(native);
            return;
        }
        callback(capture, [&] {
            auto head = std::make_unique<Head>();
            head->owner = &capture;
            head->native = native;
            head->facts.handle = joined(handleHi, handleLo);
            head->facts.generation = joined(generationHi, generationLo);
            if (!native || capture.done || !capture.identityReceived ||
                capture.heads.size() >= 16 || !name(label) ||
                !validGeneration(head->facts.generation) ||
                capture.heads.contains(head->facts.handle)) {
                capture.invalid = true;
                return;
            }
            head->facts.name = QString::fromLatin1(label);
            static const linura_display_head_v1_listener listener{headMode, current, mirror,
                                                                  recoveryWitness, headDone};
            if (linura_display_head_v1_add_listener(native, &listener, head.get()) != 0)
                capture.invalid = true;
            capture.heads.emplace(head->facts.handle, std::move(head));
        });
    }
    static void originalRestorationPresentation(void *data, linura_display_snapshot_v1 *,
                                                const char *facts)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            const auto size = facts ? strnlen(facts, 16 * 1024 + 1) : 0;
            if (!capture.identityReceived || capture.done ||
                !capture.sample.originalRestorationPresentation.isEmpty() ||
                !capture.sample.ordinaryHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryCurrentPresentation.isEmpty() ||
                !capture.sample.nativeHandoffPresentation.isEmpty() || size == 0 ||
                !capture.sample.nativeCurrentPresentation.isEmpty() || size > 16 * 1024 ||
                capture.sample.startupPhase != 2 || !capture.sample.fenced) {
                capture.invalid = true;
                return;
            }
            capture.sample.originalRestorationPresentation =
                QByteArray(facts, static_cast<qsizetype>(size));
        });
    }
    static void nativeHandoffPresentation(void *data, linura_display_snapshot_v1 *,
                                          const char *facts)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            const auto size = facts ? strnlen(facts, 16 * 1024 + 1) : 0;
            if (!capture.identityReceived || capture.done ||
                !capture.sample.nativeHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryCurrentPresentation.isEmpty() ||
                !capture.sample.originalRestorationPresentation.isEmpty() || size == 0 ||
                !capture.sample.nativeCurrentPresentation.isEmpty() || size > 16 * 1024 ||
                capture.sample.startupPhase != 2 || !capture.sample.fenced) {
                capture.invalid = true;
                return;
            }
            capture.sample.nativeHandoffPresentation =
                QByteArray(facts, static_cast<qsizetype>(size));
        });
    }
    static void nativeCurrentPresentation(void *data, linura_display_snapshot_v1 *,
                                          const char *facts)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            const auto size = facts ? strnlen(facts, 16 * 1024 + 1) : 0;
            if (!capture.identityReceived || capture.done ||
                !capture.sample.nativeCurrentPresentation.isEmpty() ||
                !capture.sample.ordinaryHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryCurrentPresentation.isEmpty() ||
                !capture.sample.originalRestorationPresentation.isEmpty() ||
                !capture.sample.nativeHandoffPresentation.isEmpty() || size == 0 ||
                size > 16 * 1024 ||
                (capture.sample.startupPhase != 4 && capture.sample.startupPhase != 5) ||
                !capture.sample.fenced) {
                capture.invalid = true;
                return;
            }
            capture.sample.nativeCurrentPresentation =
                QByteArray(facts, static_cast<qsizetype>(size));
        });
    }
    static void ordinaryCurrentPresentation(void *data, linura_display_snapshot_v1 *,
                                            const char *facts)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            const auto size = facts ? strnlen(facts, 16 * 1024 + 1) : 0;
            if (!capture.identityReceived || capture.done ||
                !capture.sample.nativeCurrentPresentation.isEmpty() ||
                !capture.sample.ordinaryHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryCurrentPresentation.isEmpty() ||
                !capture.sample.originalRestorationPresentation.isEmpty() ||
                !capture.sample.nativeHandoffPresentation.isEmpty() || size == 0 ||
                size > 16 * 1024 ||
                (capture.sample.startupPhase != 4 && capture.sample.startupPhase != 5) ||
                !capture.sample.fenced) {
                capture.invalid = true;
                return;
            }
            capture.sample.ordinaryCurrentPresentation =
                QByteArray(facts, static_cast<qsizetype>(size));
        });
    }
    static void ordinaryHandoffPresentation(void *data, linura_display_snapshot_v1 *,
                                            const char *facts)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            const auto size = facts ? strnlen(facts, 16 * 1024 + 1) : 0;
            if (!capture.identityReceived || capture.done || size == 0 || size > 16 * 1024 ||
                !capture.sample.originalRestorationPresentation.isEmpty() ||
                !capture.sample.nativeHandoffPresentation.isEmpty() ||
                !capture.sample.nativeCurrentPresentation.isEmpty() ||
                !capture.sample.ordinaryHandoffPresentation.isEmpty() ||
                !capture.sample.ordinaryCurrentPresentation.isEmpty() ||
                (capture.sample.startupPhase != 1 && capture.sample.startupPhase != 4) ||
                !capture.sample.fenced) {
                capture.invalid = true;
                return;
            }
            capture.sample.ordinaryHandoffPresentation =
                QByteArray(facts, static_cast<qsizetype>(size));
        });
    }
    static void done(void *data, linura_display_snapshot_v1 *)
    {
        auto &capture = *static_cast<Capture *>(data);
        callback(capture, [&] {
            if (capture.done || !capture.identityReceived || capture.heads.empty()) {
                capture.invalid = true;
                return;
            }
            std::set<QString> names;
            std::set<std::array<quint32, 3>> kernelOutputs;
            for (const auto &[handle, head] : capture.heads) {
                (void)handle;
                if (!head->done || !names.insert(head->facts.name).second ||
                    (head->facts.kernelDrm != std::array<quint32, 3>{} &&
                     !kernelOutputs.insert(head->facts.kernelDrm).second)) {
                    capture.invalid = true;
                    return;
                }
                if (head->current.mirror) {
                    const auto source = capture.heads.find(head->current.mirror->first);
                    if (source == capture.heads.end() || source->second.get() == head.get() ||
                        source->second->facts.generation != head->current.mirror->second ||
                        !source->second->current.enabled || source->second->current.mirror ||
                        source->second->current.x != head->current.x ||
                        source->second->current.y != head->current.y) {
                        capture.invalid = true;
                        return;
                    }
                }
                capture.sample.topology.heads.push_back(head->facts);
                capture.sample.current.outputs.push_back(head->current);
            }
            capture.done = true;
        });
    }
    static void unavailable(void *data, linura_display_snapshot_v1 *)
    {
        static_cast<Capture *>(data)->invalid = true;
    }
    static void unexpectedPresentation(void *data, linura_display_snapshot_v1 *snapshot,
                                       const char *)
    {
        unavailable(data, snapshot);
    }
    bool readSnapshot(Capture &next, std::chrono::milliseconds budget);
    bool sync(std::chrono::milliseconds budget = ProbeBudget, const Capture *snapshot = nullptr)
    {
        const auto replied = [snapshot] {
            return !snapshot || snapshot->done || snapshot->invalid;
        };
        if (!healthy || !display || !manager ||
            !waitForNativeWaylandReady(display, budget, replied)) {
            if (snapshot)
                std::fputs(snapshot->kind == Capture::Kind::Full
                               ? "linura-s21-display: owner-display-frame-sync\n"
                               : "linura-s21-display: owner-display-topology-sync\n",
                           stderr);
            healthy = false;
            return false;
        }
        return healthy && wl_display_get_error(display) == 0;
    }
    Attempt *attempt(const NativeDisplayCorrelation &bound)
    {
        if (!healthy || !manager || !correlation(bound))
            return nullptr;
        auto retained = attempts.find(bound.transaction);
        if (retained != attempts.end() && retained->second->bound != bound)
            return nullptr;
        if (retained == attempts.end()) {
            if (attempts.size() >= 256)
                return nullptr;
            auto value = std::make_unique<Attempt>();
            value->bound = bound;
            retained = attempts.emplace(bound.transaction, std::move(value)).first;
        }
        auto &value = *retained->second;
        if (value.native)
            return &value;
        value.native = linura_display_manager_v1_get_attempt(
            manager, bound.transaction.toLatin1().constData(),
            bound.effectDigest.toLatin1().constData(), bound.dispatchDigest.toLatin1().constData(),
            static_cast<quint32>(bound.deadlineUnixMs >> 32U),
            static_cast<quint32>(bound.deadlineUnixMs));
        static const linura_display_attempt_v1_listener listener{
            [](void *data, linura_display_attempt_v1 *, uint32_t phase) {
                auto &attempt = *static_cast<Attempt *>(data);
                attempt.phase = phase <= 8 ? std::optional(phase) : std::nullopt;
            }};
        if (!value.native ||
            linura_display_attempt_v1_add_listener(value.native, &listener, &value) != 0)
            return nullptr;
        return &value;
    }
    std::optional<quint32> completed(Attempt &attempt,
                                     std::chrono::milliseconds budget = ProbeBudget)
    {
        return finishAttempt(attempt, sync(budget));
    }
    static std::optional<quint32> finishAttempt(Attempt &attempt, bool replied)
    {
        const auto phase = replied ? attempt.phase : std::nullopt;
        // Keep the original capability for a verified replacement. A newly
        // read-only status object carries the same correlation but cannot
        // retire the predecessor. No reply permits replay of Apply or Finish.
        const bool kept = attempt.original && !attempt.keptMaterial.isEmpty() &&
                          !attempt.keptRetirementUsed && (!phase || *phase == 2 || *phase == 4);
        if (!kept &&
            (!attempt.original || attempt.decisionUsed || (phase && *phase != 2 && *phase != 3))) {
            if (attempt.native) {
                linura_display_attempt_v1_destroy(attempt.native);
                attempt.native = nullptr;
            }
        }
        // Keep the local correlation and one-use flags. Retiring a wire object
        // never evicts a dispatch tombstone or creates another apply right.
        return phase;
    }
};

NativeDisplayConnection::NativeDisplayConnection(wl_display *ownedConnection)
    : impl_(std::make_unique<Impl>(ownedConnection))
{}
NativeDisplayConnection::~NativeDisplayConnection() = default;
void NativeDisplayConnection::announce(wl_registry *registry, quint32 name, quint32 version)
{
    if (!impl_->healthy || !registry || version < 1 || impl_->global != 0) {
        impl_->healthy = false;
        return;
    }
    impl_->global = name;
    impl_->manager = static_cast<linura_display_manager_v1 *>(
        wl_registry_bind(registry, name, &linura_display_manager_v1_interface, 1));
    if (!impl_->manager)
        impl_->healthy = false;
}
void NativeDisplayConnection::removed(quint32 name)
{
    if (name == impl_->global)
        impl_->healthy = false; // No rebind/adoption of a replacement compositor.
}
bool NativeDisplayConnection::advertised() const noexcept
{
    return impl_->global != 0;
}
ext_session_lock_v1 *NativeDisplayConnection::recoverLockSurfaces()
{
    if (!advertised() || !impl_->healthy || !impl_->manager)
        return nullptr;
    return static_cast<ext_session_lock_v1 *>(linura_display_manager_v1_recover_lock_surfaces(
        impl_->manager, &ext_session_lock_v1_interface, 1));
}
bool NativeDisplayConnection::securityTransitionAllowed(bool currentlySecure)
{
    if (!impl_->display || !impl_->healthy || wl_display_get_error(impl_->display) != 0)
        return false;
    if (!advertised())
        return true;
    const auto current = sample();
    return current && (!current->fenced || current->startupPhase == 5) &&
           current->coverage == (currentlySecure ? 1U : 0U);
}
std::optional<NativePinnedDisplaySample> NativeDisplayConnection::sample()
{
    return sample(ProbeBudget);
}
std::optional<NativePinnedDisplaySample>
NativeDisplayConnection::sample(std::chrono::milliseconds budget)
{
    if (!impl_->healthy || !impl_->manager || budget <= std::chrono::milliseconds::zero() ||
        budget > ProbeBudget)
        return std::nullopt;
    impl_->capture.reset();
    auto next = std::make_unique<Impl::Capture>(Impl::Capture::Kind::Full);
    if (!impl_->readSnapshot(*next, budget))
        return std::nullopt;
    impl_->capture = std::move(next);
    return impl_->capture->sample;
}
std::optional<NativePinnedDisplaySample>
NativeDisplayConnection::topologySample(NativeDisplayWait *wait)
{
    impl_->capture.reset();
    const auto budget = wait ? wait->remaining(ProbeBudget) : ProbeBudget;
    if (!impl_->healthy || !impl_->manager || budget.count() <= 0) {
        std::fputs("linura-s21-display: owner-display-connection-invalid\n", stderr);
        return std::nullopt;
    }
    Impl::Capture topology(Impl::Capture::Kind::Topology);
    if (!impl_->readSnapshot(topology, budget) || (wait && !wait->current()))
        return std::nullopt;
    return std::move(topology.sample);
}
bool NativeDisplayConnection::hasLostStartupPhase()
{
    const auto sample = topologySample();
    return sample && sample->fenced && sample->startupPhase == 3;
}
bool NativeDisplayConnection::hasCurrentHandoffPhase(const QString &compositor,
                                                     NativeDisplayWait *wait)
{
    // The first current frame may still be pending. Only the independent
    // presentation observation should drive the compositor's frame probe.
    const auto sample = topologySample(wait);
    return sample && sample->fenced && (sample->startupPhase == 4 || sample->startupPhase == 5) &&
           sample->compositor == compositor;
}
bool NativeDisplayConnection::hasCurrentOriginalHandoff(const NativeDisplayCorrelation &restoration,
                                                        const QString &compositor,
                                                        NativeDisplayWait *wait)
{
    if (wait && wait->remaining(ProbeBudget).count() <= 0)
        return false;
    auto *attempt = impl_->attempt(restoration);
    if (!attempt)
        return false;
    // Both reads use the same exclusive connection. The topology request
    // follows the fresh attempt query and its sync covers both replies.
    // Neither request drives the presentation gate or authorizes a write.
    attempt->phase.reset();
    linura_display_attempt_v1_get_status(attempt->native);
    const bool current = hasCurrentHandoffPhase(compositor, wait);
    const auto phase = Impl::finishAttempt(*attempt, impl_->healthy);
    return current && phase == 3 && (!wait || wait->current());
}
bool NativeDisplayConnection::Impl::readSnapshot(Capture &next, std::chrono::milliseconds budget)
{
    static const linura_display_snapshot_v1_listener fullListener{identity,
                                                                  head,
                                                                  done,
                                                                  unavailable,
                                                                  originalRestorationPresentation,
                                                                  nativeHandoffPresentation,
                                                                  nativeCurrentPresentation,
                                                                  ordinaryHandoffPresentation,
                                                                  ordinaryCurrentPresentation};
    static const linura_display_snapshot_v1_listener topologyListener{identity,
                                                                      head,
                                                                      done,
                                                                      unavailable,
                                                                      unexpectedPresentation,
                                                                      unexpectedPresentation,
                                                                      unexpectedPresentation,
                                                                      unexpectedPresentation,
                                                                      unexpectedPresentation};
    const bool full = next.kind == Capture::Kind::Full;
    next.native = full ? linura_display_manager_v1_get_snapshot(manager)
                       : linura_display_manager_v1_get_topology_snapshot(manager);
    const auto &listener = full ? fullListener : topologyListener;
    if (!next.native ||
        linura_display_snapshot_v1_add_listener(next.native, &listener, &next) != 0 ||
        !sync(budget, &next) || next.invalid || !next.done) {
        if (healthy)
            std::fputs(full ? "linura-s21-display: owner-display-frame-invalid\n"
                            : "linura-s21-display: owner-display-topology-invalid\n",
                       stderr);
        healthy = false;
        return false;
    }
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    const auto &facts = next.sample;
    return wall && boot && *wall >= facts.sampledUnixMs && *boot >= facts.sampledBootMs &&
           *wall - facts.sampledUnixMs < 2000 && *boot - facts.sampledBootMs < 2000;
}
bool NativeDisplayConnection::admitStartup(int lease, bool ordinary, quint32 guardPid,
                                           const QString &root, const QString &compositor)
{
    const auto uuid = QUuid::fromString(root);
    if (!impl_->healthy || !impl_->manager || lease < 0 || guardPid == 0 || !impl_->capture ||
        uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != root ||
        impl_->capture->sample.startupPhase != 0 || compositor != impl_->capture->sample.compositor)
        return false;
    linura_display_manager_v1_admit_startup(impl_->manager, lease, ordinary ? 1U : 0U, guardPid,
                                            root.toLatin1().constData(),
                                            compositor.toLatin1().constData());
    if (!impl_->sync())
        return false;
    const auto fresh = sample();
    return fresh && fresh->compositor == compositor && fresh->startupPhase == (ordinary ? 1U : 2U);
}
std::optional<NativeReplacementProtectionSample> NativeDisplayConnection::replacementProtection()
{
    if (!impl_->healthy || !impl_->manager)
        return std::nullopt;
    struct Capture final
    {
        NativeReplacementProtectionSample sample;
        bool received = false, invalid = false;
    } capture;
    auto *status = linura_display_manager_v1_get_replacement_protection(impl_->manager);
    if (!status)
        return std::nullopt;
    static const linura_display_replacement_protection_v1_listener listener{
        [](void *data, linura_display_replacement_protection_v1 *, const char *root, uint32_t phase,
           uint32_t unixHi, uint32_t unixLo, uint32_t bootHi, uint32_t bootLo) {
            auto &result = *static_cast<Capture *>(data);
            try {
                if (result.received || result.invalid || !root || strnlen(root, 37) > 36 ||
                    (phase != 0 && phase != 1 && phase != 3)) {
                    result.invalid = true;
                    return;
                }
                const QString identity = QString::fromLatin1(root);
                const auto uuid = QUuid::fromString(identity);
                if (phase == 0 ? !identity.isEmpty()
                               : uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != identity) {
                    result.invalid = true;
                    return;
                }
                result.sample = {identity, phase, joined(unixHi, unixLo), joined(bootHi, bootLo)};
                result.received = true;
            } catch (...) {
                result.invalid = true;
            }
        },
        [](void *data, linura_display_replacement_protection_v1 *) {
            static_cast<Capture *>(data)->invalid = true;
        }};
    const bool listened =
        linura_display_replacement_protection_v1_add_listener(status, &listener, &capture) == 0;
    const bool synchronized = listened && impl_->sync();
    linura_display_replacement_protection_v1_destroy(status);
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    const auto &sample = capture.sample;
    if (!synchronized || !capture.received || capture.invalid || !wall || !boot ||
        sample.sampledUnixMs == 0 || sample.sampledBootMs == 0 || *wall < sample.sampledUnixMs ||
        *boot < sample.sampledBootMs || *wall - sample.sampledUnixMs >= 2000 ||
        *boot - sample.sampledBootMs >= 2000)
        return std::nullopt;
    return sample;
}

bool NativeDisplayConnection::admitReplacementProtection(int lease, quint32 guardPid,
                                                         const QString &root,
                                                         const QString &compositor)
{
    const auto uuid = QUuid::fromString(root);
    if (!impl_->healthy || !impl_->manager || lease < 0 || guardPid == 0 || !impl_->capture ||
        impl_->capture->sample.startupPhase != 3 ||
        compositor != impl_->capture->sample.compositor || uuid.isNull() ||
        uuid.toString(QUuid::WithoutBraces) != root)
        return false;
    const auto before = replacementProtection();
    if (!before || before->phase == 1 || before->rootInvocation == root)
        return false;
    linura_display_manager_v1_admit_replacement_protection(impl_->manager, lease, guardPid,
                                                           root.toLatin1().constData(),
                                                           compositor.toLatin1().constData());
    if (!impl_->sync())
        return false; // The descriptor may be consumed. No transparent retry.
    const auto fresh = replacementProtection();
    const auto original = sample();
    return fresh && fresh->phase == 1 && fresh->rootInvocation == root && original &&
           original->startupPhase == 3 && original->compositor == compositor;
}

std::optional<quint32> NativeDisplayConnection::apply(
    const NativeDisplayCorrelation &bound, const NativeDisplayLayout &baseline,
    const NativeDisplayLayout &desired, linura_protected_display_interaction_v1 *protection)
{
    return submit(bound, baseline, desired, protection, std::nullopt);
}
std::optional<quint32> NativeDisplayConnection::restoreOriginal(
    const NativeDisplayCorrelation &bound, const NativeDisplayRestorationIntent &intent,
    int originalGrant, linura_protected_display_interaction_v1 *protection)
{
    if (originalGrant < 0 || !NativeDisplayRestorationIntent::parse(intent.encode()))
        return std::nullopt;
    return submit(bound, intent.replacement.baseline, intent.replacement.desired, protection,
                  originalGrant);
}
std::optional<quint32>
NativeDisplayConnection::applySuccessor(const NativeDisplayCorrelation &bound,
                                        const NativeDisplayLayout &baseline,
                                        const NativeDisplayLayout &desired, int preparation,
                                        linura_protected_display_interaction_v1 *protection)
{
    if (preparation < 0)
        return std::nullopt;
    return submit(bound, baseline, desired, protection, std::nullopt, preparation);
}
std::optional<quint32> NativeDisplayConnection::adoptKept(
    const NativeDisplayCorrelation &bound, const NativeDisplayLayout &baseline,
    const NativeDisplayLayout &desired, const QString &material, int grant, quint64 sampledBoot,
    linura_protected_display_interaction_v1 *protection)
{
    if (grant < 0 || sampledBoot == 0)
        return std::nullopt;
    return submit(bound, baseline, desired, protection, {}, {},
                  KeptAdoptionDispatch{grant, material, sampledBoot});
}
std::optional<quint32> NativeDisplayConnection::submit(
    const NativeDisplayCorrelation &bound, const NativeDisplayLayout &baseline,
    const NativeDisplayLayout &desired, linura_protected_display_interaction_v1 *protection,
    std::optional<int> originalGrant, std::optional<int> successorPreparation,
    std::optional<KeptAdoptionDispatch> kept)
{
    if (!protection || !impl_->capture || impl_->capture->invalid || !impl_->capture->done ||
        (originalGrant && successorPreparation) ||
        (kept && (originalGrant || successorPreparation)) ||
        (kept ? (!impl_->capture->sample.fenced || (impl_->capture->sample.startupPhase != 2 &&
                                                    impl_->capture->sample.startupPhase != 3))
         : successorPreparation
             ? (!impl_->capture->sample.fenced || impl_->capture->sample.startupPhase != 5 ||
                baseline.encode() == desired.encode())
         : originalGrant
             ? (!impl_->capture->sample.fenced || impl_->capture->sample.startupPhase != 2)
             : (impl_->capture->sample.fenced || impl_->capture->sample.startupPhase != 1 ||
                baseline.encode() == desired.encode())) ||
        baseline.topology != desired.topology ||
        baseline.topology.section(QLatin1Char(':'), 7, 7) != impl_->capture->sample.compositor ||
        !baseline.nativeOptions(impl_->capture->sample.topology) ||
        !desired.nativeOptions(impl_->capture->sample.topology) ||
        baseline.outputs.size() != impl_->capture->heads.size() ||
        desired.outputs.size() != impl_->capture->heads.size() ||
        baseline.outputs.size() != impl_->capture->sample.current.outputs.size() ||
        impl_->attempts.contains(bound.transaction))
        return std::nullopt;
    // Rust's independently validated visibility precondition must still hold
    // in this last native snapshot. DPMS can change without a topology epoch or
    // layout diff; do not remove the only currently powered independent root.
    if (!std::any_of(desired.outputs.begin(), desired.outputs.end(), [&](const auto &target) {
            const auto head = impl_->capture->heads.find(target.handle);
            return target.enabled && !target.mirror && head != impl_->capture->heads.end() &&
                   head->second->facts.generation == target.generation && head->second->powered;
        }))
        return std::nullopt;
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    const auto &sample = impl_->capture->sample;
    if (!wall || !boot || *wall < sample.sampledUnixMs || *boot < sample.sampledBootMs ||
        *wall - sample.sampledUnixMs >= 2000 || *boot - sample.sampledBootMs >= 2000 ||
        bound.deadlineUnixMs <= *wall || bound.deadlineUnixMs - sample.sampledUnixMs > 15'000)
        return std::nullopt;
    for (std::size_t i = 0; i < baseline.outputs.size(); ++i)
        if (baseline.outputs[i].encode() != impl_->capture->sample.current.outputs[i].encode())
            return std::nullopt;
    auto *attempt = impl_->attempt(bound);
    if (!attempt)
        return std::nullopt;
    // Reserve before every potentially effectful wire request. A lost sync
    // cannot recreate an original attempt or grant another apply/decision.
    attempt->original = true;
    attempt->restoration = originalGrant.has_value();
    if (kept)
        attempt->keptMaterial = kept->material;
    attempt->startedUnixMs = *wall;
    attempt->startedBootMs = *boot;
    // The compositor uses this SAME original native snapshot clock pair.
    // A later decision cannot remap from its arrival time or refresh the bound.
    const auto remaining = bound.deadlineUnixMs - sample.sampledUnixMs;
    if (sample.sampledBootMs > std::numeric_limits<quint64>::max() - remaining)
        return std::nullopt;
    attempt->deadlineBootMs = sample.sampledBootMs + remaining;
    linura_display_attempt_v1_configure(attempt->native, impl_->capture->native);
    for (const auto &target : desired.outputs) {
        const auto head = impl_->capture->heads.find(target.handle);
        if (head == impl_->capture->heads.end() ||
            head->second->facts.generation != target.generation)
            return std::nullopt;
        if (!target.enabled)
            linura_display_attempt_v1_disable_head(attempt->native, head->second->native);
        else {
            linura_display_head_v1 *mirror = nullptr;
            if (target.mirror) {
                const auto root = impl_->capture->heads.find(target.mirror->first);
                if (root == impl_->capture->heads.end() ||
                    root->second->facts.generation != target.mirror->second)
                    return std::nullopt;
                mirror = root->second->native;
            }
            linura_display_attempt_v1_enable_head(attempt->native, head->second->native,
                                                  target.mode.width, target.mode.height,
                                                  target.mode.refresh, target.scaleMilli,
                                                  target.transform, target.x, target.y, mirror);
        }
    }
    attempt->phase.reset();
    if (kept) {
        const auto material = kept->material.toUtf8();
        linura_display_attempt_v1_adopt_kept(attempt->native, kept->grant, protection,
                                             material.constData(),
                                             static_cast<quint32>(kept->sampledBoot >> 32U),
                                             static_cast<quint32>(kept->sampledBoot));
    } else if (successorPreparation)
        linura_display_attempt_v1_apply_successor(attempt->native, *successorPreparation,
                                                  protection);
    else if (originalGrant)
        linura_display_attempt_v1_restore_original(attempt->native, *originalGrant, protection);
    else
        linura_display_attempt_v1_apply(attempt->native, protection);
    return impl_->completed(*attempt);
}
std::optional<quint32> NativeDisplayConnection::status(const NativeDisplayCorrelation &bound,
                                                       NativeDisplayWait *wait)
{
    const auto budget = wait ? wait->remaining(ProbeBudget) : ProbeBudget;
    if (budget.count() <= 0)
        return std::nullopt;
    auto *attempt = impl_->attempt(bound);
    if (!attempt)
        return std::nullopt;
    attempt->phase.reset();
    linura_display_attempt_v1_get_status(attempt->native);
    const auto phase = impl_->completed(*attempt, budget);
    return wait && !wait->current() ? std::nullopt : phase;
}

bool NativeDisplayAttemptState::pendingKeptAdoption(const NativeDisplayCorrelation &request,
                                                    const QString &material,
                                                    NativeDisplayClock now) const
{
    return original && !restoration && !decisionUsed && !keptRetirementUsed && phase == 2 &&
           bound == request && !material.isEmpty() && keptMaterial == material &&
           now.bootMs < deadlineBootMs &&
           bound.decisionWindow(startedUnixMs, startedBootMs, now.unixMs, now.bootMs);
}
bool NativeDisplayConnection::pendingKeptAdoption(const NativeDisplayCorrelation &bound,
                                                  const QString &material) const
{
    const auto retained = impl_->attempts.find(bound.transaction);
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    return impl_->healthy && retained != impl_->attempts.end() && retained->second->native &&
           wall && boot && retained->second->pendingKeptAdoption(bound, material, {*wall, *boot});
}
std::optional<quint32>
NativeDisplayConnection::finishKeptAdoption(const NativeDisplayCorrelation &bound,
                                            const QString &material)
{
    if (!pendingKeptAdoption(bound, material))
        return std::nullopt;
    auto &attempt = *impl_->attempts.at(bound.transaction);
    attempt.decisionUsed = true;
    attempt.phase.reset();
    linura_display_attempt_v1_finish_kept_adoption(attempt.native);
    return impl_->completed(attempt);
}

std::optional<quint32>
NativeDisplayConnection::retireKeptPredecessor(const NativeDisplayCorrelation &bound,
                                               const QString &material, const QString &retirement,
                                               const QString &comparison)
{
    const auto retained = impl_->attempts.find(bound.transaction);
    if (!impl_->healthy || retained == impl_->attempts.end() || material.isEmpty() ||
        !digest(retirement) || !digest(comparison))
        return std::nullopt;
    auto &attempt = *retained->second;
    if (!attempt.original || !attempt.native || attempt.bound != bound ||
        attempt.keptMaterial != material || !attempt.decisionUsed || attempt.phase != 4 ||
        attempt.keptRetirementUsed)
        return std::nullopt;
    attempt.keptRetirementUsed = true;
    attempt.phase.reset();
    linura_display_attempt_v1_retire_kept_predecessor(
        attempt.native, retirement.toLatin1().constData(), comparison.toLatin1().constData());
    return impl_->completed(attempt);
}

std::optional<QString> NativeDisplayConnection::keptAdoptionPresentation()
{
    if (!impl_->healthy || !impl_->manager)
        return std::nullopt;
    struct Sample final
    {
        QByteArray bytes;
        bool invalid = false;
    } sample;
    auto *observation = linura_display_manager_v1_get_kept_adoption_presentation(impl_->manager);
    if (!observation)
        return std::nullopt;
    static const linura_kept_adoption_observation_v1_listener listener{
        [](void *data, linura_kept_adoption_observation_v1 *, const char *text) {
            auto &sample = *static_cast<Sample *>(data);
            try {
                constexpr std::size_t maxSize = 16 * 1024;
                const auto size = text ? strnlen(text, maxSize + 1) : 0;
                if (sample.invalid || !sample.bytes.isEmpty() || size == 0 || size > maxSize) {
                    sample.invalid = true;
                    return;
                }
                sample.bytes = QByteArray(text, static_cast<qsizetype>(size));
            } catch (...) {
                sample.invalid = true;
            }
        },
        [](void *data, linura_kept_adoption_observation_v1 *) {
            static_cast<Sample *>(data)->invalid = true;
        }};
    const bool synchronized =
        linura_kept_adoption_observation_v1_add_listener(observation, &listener, &sample) == 0 &&
        impl_->sync();
    linura_kept_adoption_observation_v1_destroy(observation);
    if (!synchronized || sample.invalid || sample.bytes.isEmpty())
        return std::nullopt;
    const auto decoded = QString::fromUtf8(sample.bytes);
    return decoded.toUtf8() == sample.bytes ? std::optional{decoded} : std::nullopt;
}
std::optional<quint64>
NativeDisplayConnection::decisionBootDeadline(const NativeDisplayCorrelation &bound) const
{
    const auto found = impl_->attempts.find(bound.transaction);
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    if (!impl_->healthy || found == impl_->attempts.end() || !wall || !boot)
        return std::nullopt;
    const auto &attempt = *found->second;
    if (!attempt.original || attempt.restoration || !attempt.keptMaterial.isEmpty() ||
        attempt.bound != bound || !attempt.phase || *attempt.phase != 2 || attempt.decisionUsed ||
        !bound.decisionWindow(attempt.startedUnixMs, attempt.startedBootMs, *wall, *boot) ||
        attempt.deadlineBootMs == 0 || *boot >= attempt.deadlineBootMs)
        return std::nullopt;
    return attempt.deadlineBootMs;
}
bool NativeDisplayCorrelation::valid() const
{
    return correlation(*this);
}
bool NativeDisplayCorrelation::continues(const NativeDisplayCorrelation &original) const
{
    return valid() && original.valid() && transaction == original.transaction &&
           effectDigest == original.effectDigest && dispatchDigest == original.dispatchDigest &&
           deadlineUnixMs <= original.deadlineUnixMs;
}
std::optional<quint64>
NativeDisplayConnection::restorationBootDeadline(const NativeDisplayCorrelation &bound) const
{
    const auto found = impl_->attempts.find(bound.transaction);
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    if (!impl_->healthy || found == impl_->attempts.end() || !wall || !boot)
        return std::nullopt;
    const auto &attempt = *found->second;
    if (!attempt.original || !attempt.restoration || attempt.bound != bound || attempt.phase != 3 ||
        attempt.decisionUsed ||
        !bound.decisionWindow(attempt.startedUnixMs, attempt.startedBootMs, *wall, *boot) ||
        attempt.deadlineBootMs == 0 || *boot >= attempt.deadlineBootMs)
        return std::nullopt;
    return attempt.deadlineBootMs;
}
bool NativeDisplayDecision::valid() const
{
    return correlation.valid() && digest(decisionDigest) && digest(protectedDecisionDigest);
}
NativeDisplayWait::NativeDisplayWait(quint64 deadlineUnixMs, NativeDisplayClock started,
                                     quint64 bootBudgetMs)
    : last_(started), wallEnd_(deadlineUnixMs)
{
    if (started.unixMs && started.bootMs && wallEnd_ > started.unixMs && bootBudgetMs <= 2000 &&
        started.bootMs <= std::numeric_limits<quint64>::max() - bootBudgetMs)
        bootEnd_ = started.bootMs + std::min(bootBudgetMs, wallEnd_ - started.unixMs);
}
std::chrono::milliseconds NativeDisplayWait::remaining(std::chrono::milliseconds ceiling,
                                                       std::optional<NativeDisplayClock> now)
{
    if (!now || now->unixMs < last_.unixMs || now->bootMs < last_.bootMs ||
        now->unixMs >= wallEnd_ || now->bootMs >= bootEnd_ || ceiling.count() <= 0) {
        bootEnd_ = 0;
        return {};
    }
    last_ = *now;
    const auto left = std::min(wallEnd_ - now->unixMs, bootEnd_ - now->bootMs);
    bootEnd_ = now->bootMs + left;
    return std::min(ceiling, std::chrono::milliseconds(static_cast<qint64>(left)));
}
bool NativeDisplayCorrelation::dispatchWindow(quint64 sampledBootMs, quint64 nowBootMs,
                                              quint64 nowUnixMs) const
{
    return valid() && sampledBootMs != 0 && nowBootMs >= sampledBootMs &&
           nowBootMs - sampledBootMs < 2000 && nowUnixMs != 0 && deadlineUnixMs > nowUnixMs &&
           deadlineUnixMs - nowUnixMs <= 15'000;
}
bool NativeDisplayCorrelation::decisionWindow(quint64 startedUnixMs, quint64 startedBootMs,
                                              quint64 nowUnixMs, quint64 nowBootMs) const
{
    return valid() && startedUnixMs != 0 && startedBootMs != 0 && deadlineUnixMs > startedUnixMs &&
           deadlineUnixMs - startedUnixMs <= 15'000 && nowUnixMs >= startedUnixMs &&
           nowUnixMs < deadlineUnixMs && nowBootMs >= startedBootMs &&
           nowBootMs - startedBootMs < deadlineUnixMs - startedUnixMs;
}
std::optional<quint32> NativeDisplayConnection::decide(const NativeDisplayCorrelation &bound,
                                                       bool confirm)
{
    const auto retained = impl_->attempts.find(bound.transaction);
    if (retained == impl_->attempts.end() || retained->second->bound != bound ||
        !retained->second->original || retained->second->restoration ||
        !retained->second->keptMaterial.isEmpty() || retained->second->decisionUsed ||
        !impl_->healthy)
        return std::nullopt;
    const auto wall = milliseconds(CLOCK_REALTIME), boot = milliseconds(CLOCK_BOOTTIME);
    const auto &original = *retained->second;
    if (!wall || !boot ||
        !bound.decisionWindow(original.startedUnixMs, original.startedBootMs, *wall, *boot))
        return std::nullopt;
    auto *current = impl_->attempt(bound);
    if (!current)
        return std::nullopt;
    auto &attempt = *current;
    attempt.decisionUsed = true;
    attempt.phase.reset();
    if (confirm)
        linura_display_attempt_v1_confirm(attempt.native);
    else
        linura_display_attempt_v1_restore(attempt.native);
    return impl_->completed(attempt);
}

} // namespace Linura::SecurityOwner
