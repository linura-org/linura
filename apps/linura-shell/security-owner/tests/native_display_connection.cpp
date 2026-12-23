#include "recovery_lineage.h"
#include "protected_wire.h"
#include "linura-display-management-v1-server-protocol.h"
#include "linura-protected-display-v1-client-protocol.h"
#include "tests/wire_scene_fixture.h"
#include "tests/recovery_rule_fixture.h"
// Real private protocol client/server component fixture. No native session,
// root peer, prepared authority, actual compositor or qualification is simulated
// into a support claim by this test.
#include "native_display_connection.h"
#include "native_wayland_readiness.h"
#include "wire_endpoint.h"
#include "linura-display-integration-build.h"
#include <atomic>
#include <array>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QCryptographicHash>
#include <cassert>
#include <chrono>
#include <cstring>
#include <mutex>
#include <limits>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>
#include <wayland-client.h>
#include <wayland-server-core.h>

using namespace Linura::SecurityOwner;
using namespace Linura::HyprlandDisplay;
using namespace std::chrono_literals;

namespace {
constexpr char Instance[] = "74e3ca24-b38b-4b62-9671-ae32dc38fd57";
constexpr char ReplacementInstance[] = "a12ae886-0dd7-48de-ab8c-d42dc17e2389";
class Fixture final : public Backend
{
  public:
    std::mutex mutex;
    const Mode full{1920, 1080, 60'000}, small{1280, 720, 60'000};
    Snapshot facts{1,
                   1,
                   {{OutputKey{1, 1},
                     {full, small},
                     Target{OutputKey{1, 1}, true, full, 1000, 0, 0, 0, {}},
                     true,
                     false,
                     false,
                     Test::RulePreimage,
                     "LNDF:2;0;0;0;0;",
                     ""}},
                   Coverage::Unlocked};
    std::atomic<unsigned> writes{0};
    std::atomic<unsigned> reads{0};
    std::atomic<bool> expireProbe{false};
    std::atomic<bool> failRestore{false};
    bool inhibited = false;
    bool restoredOwnedState() override
    {
        return true;
    }
    bool restoreOwnedLayout(const Layout &layout, const Snapshot &expected) override
    {
        if (failRestore.load())
            return false;
        return applyOwnedLayout(layout, expected);
    }
    std::optional<ClockSample> clock() override
    {
        auto now = compositorClock();
        if (now && expireProbe)
            now->bootMs += 250;
        return now;
    }
    std::optional<Snapshot> snapshot() override
    {
        const std::lock_guard lock(mutex);
        ++reads;
        return facts;
    }
    bool inhibitPowerTransitions() override
    {
        assert(!inhibited);
        return inhibited = true;
    }
    void releasePowerInhibitor() noexcept override
    {
        assert(inhibited);
        inhibited = false;
    }
    bool applyOwnedLayout(const Layout &layout, const Snapshot &expected) override
    {
        const std::lock_guard lock(mutex);
        assert(inhibited && facts.generation == expected.generation);
        facts.heads[0].current = layout[0];
        ++writes;
        return true;
    }
};
class Harness final
{
  public:
    Fixture backend;
    wl_display *display = wl_display_create();
    std::unique_ptr<CompositorDisplayService> service;
    std::unique_ptr<WireEndpoint> endpoint;
    std::unique_ptr<ProtectedWireEndpoint> protectedEndpoint;
    std::vector<int> descriptors;
    std::atomic<bool> stopped{false};
    std::atomic<unsigned> currentPresentationReads{0}, deferredReads{0};
    std::atomic<unsigned> barriers{0}, statusRequests{0}, originalPhase{0};
    std::thread worker;
    std::pair<unsigned, std::string> replacementState{0U, {}};
    using PresentationEvent = void (*)(wl_resource *, const char *);
    PresentationEvent injectedEvent;
    wl_protocol_logger *injector = nullptr;
    enum class Flip { Immediate, Complete, Stalled, OwnerLost, Replaced, Drift, Expired, Missing };
    NativeOriginalRestorationPort::PresentationWake waiting;
    bool presented = false;
    enum class BuildMismatch { None, Upstream, SourceRecipe };
    enum class PresentationFixture {
        None,
        LostStartup,
        RecoveryWithoutFrame,
        CurrentWithoutFrame,
        Handoff,
        Opaque,
        Both,
        Empty,
        Oversized,
        Ordinary,
        Current,
        CurrentRetired,
        CurrentRecovery,
        CurrentOrdinary,
        CurrentBoth,
        CurrentEmpty,
        CurrentOversized,
        OrdinaryCurrent,
        OrdinaryCurrentRetired,
        OrdinaryCurrentRecovery,
        OrdinaryCurrentUnadmitted,
        OrdinaryCurrentBoth,
        OrdinaryCurrentEmpty,
        OrdinaryCurrentOversized
    };
    explicit Harness(BuildMismatch mismatch = BuildMismatch::None, bool publishIntegration = true,
                     const char *instance = Instance,
                     PresentationFixture presentation = PresentationFixture::None,
                     PresentationEvent unsolicited = nullptr, Flip flip = Flip::Immediate)
        : injectedEvent(unsolicited)
    {
        assert(display);
        // Count readback round trips and optionally inject a presentation
        // between identity and done on the real wire.
        injector = wl_display_add_protocol_logger(
            display,
            [](void *data, wl_protocol_logger_type direction,
               const wl_protocol_logger_message *message) {
                auto &harness = *static_cast<Harness *>(data);
                if (direction == WL_PROTOCOL_LOGGER_REQUEST &&
                    std::strcmp(message->message->name, "sync") == 0 &&
                    std::strcmp(wl_resource_get_class(message->resource), "wl_display") == 0)
                    ++harness.barriers;
                if (direction == WL_PROTOCOL_LOGGER_REQUEST &&
                    std::strcmp(message->message->name, "get_status") == 0 &&
                    std::strcmp(wl_resource_get_class(message->resource),
                                "linura_display_attempt_v1") == 0)
                    ++harness.statusRequests;
                if (harness.injectedEvent && direction == WL_PROTOCOL_LOGGER_EVENT &&
                    std::strcmp(message->message->name, "head") == 0 &&
                    std::strcmp(wl_resource_get_class(message->resource),
                                "linura_display_snapshot_v1") == 0)
                    harness.injectedEvent(message->resource, "{}");
            },
            this);
        assert(injector);
        auto *loop = wl_display_get_event_loop(display);
        service = std::make_unique<CompositorDisplayService>(*loop, backend);
        if (publishIntegration)
            endpoint = std::make_unique<WireEndpoint>(
                *display, backend, *service,
                NativeBuildIdentity{instance,
                                    mismatch == BuildMismatch::Upstream
                                        ? std::string(40, 'a')
                                        : "efb50993780079460b0cbed1363e2166a2de1d9f",
                                    mismatch == BuildMismatch::SourceRecipe
                                        ? std::string(64, 'a')
                                        : IntegrationSourceDigest},
                [](OutputKey key) -> std::optional<std::string> {
                    if (key == OutputKey{1, 1})
                        return "DP-1";
                    if (key == OutputKey{2, 1})
                        return "HDMI-A-1";
                    return std::nullopt;
                },
                [this, flip](pid_t pid, uid_t uid) -> std::optional<WireEndpoint::OwnerInvocation> {
                    if (presented && flip == Flip::OwnerLost)
                        return std::nullopt;
                    assert(pid == getpid() && uid == getuid());
                    WireEndpoint::OwnerInvocation invocation{};
                    invocation[0] = presented && flip == Flip::Replaced ? 2 : 1;
                    return invocation;
                },
                NativeStartupPort{
                    [presentation] {
                        if (presentation == PresentationFixture::LostStartup)
                            return 3U;
                        if (presentation == PresentationFixture::CurrentRetired ||
                            presentation == PresentationFixture::OrdinaryCurrentRetired)
                            return 5U;
                        if (presentation == PresentationFixture::Current ||
                            presentation == PresentationFixture::CurrentWithoutFrame ||
                            presentation == PresentationFixture::CurrentBoth ||
                            presentation == PresentationFixture::CurrentEmpty ||
                            presentation == PresentationFixture::CurrentOversized ||
                            presentation == PresentationFixture::OrdinaryCurrent ||
                            presentation == PresentationFixture::OrdinaryCurrentBoth ||
                            presentation == PresentationFixture::OrdinaryCurrentEmpty ||
                            presentation == PresentationFixture::OrdinaryCurrentOversized)
                            return 4U;
                        return presentation == PresentationFixture::None ||
                                       presentation == PresentationFixture::Ordinary ||
                                       presentation == PresentationFixture::CurrentOrdinary ||
                                       presentation ==
                                           PresentationFixture::OrdinaryCurrentUnadmitted
                                   ? 1U
                                   : 2U;
                    },
                    [](int, bool, std::uint32_t, const std::string &) { return false; },
                    [this] {
                        const std::lock_guard lock(backend.mutex);
                        return replacementState;
                    },
                    [](int, std::uint32_t, const std::string &) { return false; }},
                NativeOriginalRestorationPort{
                    [](OwnedNativeFd, const Correlation &, const Layout &, const Snapshot &,
                       ClockSample, wl_resource *,
                       wl_client *) -> std::optional<std::uint32_t> { return std::nullopt; },
                    [this](const Correlation &request) -> std::optional<std::uint32_t> {
                        if (request.transaction == "transaction:readback")
                            return originalPhase.load();
                        return std::nullopt;
                    },
                    [presentation]() -> std::optional<std::string> {
                        return presentation == PresentationFixture::Opaque ||
                                       presentation == PresentationFixture::Both
                                   ? std::optional<std::string>("{\"fixture\":\"opaque\"}")
                                   : std::nullopt;
                    },
                    [presentation]() -> std::optional<std::string> {
                        if (presentation == PresentationFixture::Empty)
                            return std::string{};
                        if (presentation == PresentationFixture::Oversized)
                            return std::string(16 * 1024 + 1, 'x');
                        return presentation == PresentationFixture::Handoff ||
                                       presentation == PresentationFixture::Both ||
                                       presentation == PresentationFixture::Ordinary ||
                                       presentation == PresentationFixture::CurrentBoth
                                   ? std::optional<std::string>("{\"fixture\":\"ordinary\"}")
                                   : std::nullopt;
                    },
                    [this, presentation]() -> std::optional<std::string> {
                        ++currentPresentationReads;
                        if (presentation == PresentationFixture::CurrentEmpty)
                            return std::string{};
                        if (presentation == PresentationFixture::CurrentOversized)
                            return std::string(16 * 1024 + 1, 'x');
                        return presentation == PresentationFixture::Current ||
                                       presentation == PresentationFixture::CurrentRetired ||
                                       presentation == PresentationFixture::CurrentRecovery ||
                                       presentation == PresentationFixture::CurrentOrdinary ||
                                       presentation == PresentationFixture::CurrentBoth ||
                                       presentation == PresentationFixture::OrdinaryCurrentBoth
                                   ? std::optional<std::string>("{\"fixture\":\"current\"}")
                                   : std::nullopt;
                    },
                    []() -> std::optional<std::string> { return {}; },
                    [this, presentation, flip]() -> std::optional<std::string> {
                        if (flip != Flip::Immediate && (!presented || flip == Flip::Missing))
                            return {};
                        if (presentation == PresentationFixture::OrdinaryCurrentEmpty)
                            return std::string{};
                        if (presentation == PresentationFixture::OrdinaryCurrentOversized)
                            return std::string(16 * 1024 + 1, 'x');
                        return presentation == PresentationFixture::OrdinaryCurrent ||
                                       presentation ==
                                           PresentationFixture::OrdinaryCurrentRetired ||
                                       presentation ==
                                           PresentationFixture::OrdinaryCurrentRecovery ||
                                       presentation ==
                                           PresentationFixture::OrdinaryCurrentUnadmitted ||
                                       presentation == PresentationFixture::OrdinaryCurrentBoth
                                   ? std::optional<std::string>(
                                         "{\"fixture\":\"ordinary-current\"}")
                                   : std::nullopt;
                    },
                    []() -> std::optional<std::string> { return {}; },
                    [this, flip](NativeOriginalRestorationPort::PresentationWake wake) {
                        if (flip == Flip::Immediate)
                            return false;
                        assert(waiting.expired() && !presented && currentPresentationReads == 0);
                        ++deferredReads;
                        waiting = std::move(wake);
                        return true;
                    }});
        assert(!publishIntegration || (endpoint && endpoint->available()));
        protectedEndpoint = std::make_unique<ProtectedWireEndpoint>(
            *display,
            [](pid_t pid, uid_t uid) -> std::optional<WireEndpoint::OwnerInvocation> {
                assert(pid == getpid() && uid == getuid());
                WireEndpoint::OwnerInvocation invocation{};
                invocation[0] = 1;
                if (invocation[0] == 0)
                    return std::nullopt;
                return invocation;
            },
            [](const ProtectedInteraction::Scope &) {
                return std::make_unique<Test::WireSceneFixture>();
            });
        assert(protectedEndpoint->available());
        for (int i = 0; i < 3; ++i) {
            int pair[2];
            assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
            assert(wl_client_create(display, pair[0]));
            descriptors.push_back(pair[1]);
        }
        worker = std::thread([this, loop, flip] {
            while (!stopped.load()) {
                assert(wl_event_loop_dispatch(loop, 10) == 0);
                wl_display_flush_clients(display);
                // The sync reply is already flushed. Deliver a distinct native
                // edge on the server thread without issuing a second request.
                if (flip != Flip::Stalled && !waiting.expired()) {
                    auto notify = waiting.lock();
                    presented = true;
                    if (flip == Flip::Drift) {
                        const std::lock_guard lock(backend.mutex);
                        ++backend.facts.securityEpoch;
                    }
                    if (flip == Flip::Expired)
                        backend.expireProbe = true;
                    (*notify)();
                    (*notify)(); // A duplicate edge cannot publish a second sample.
                    notify.reset();
                    assert(waiting.expired());
                    wl_display_flush_clients(display);
                }
            }
        });
    }
    ~Harness()
    {
        stopped = true;
        worker.join();
        if (injector)
            wl_protocol_logger_destroy(injector);
        wl_display_destroy_clients(display);
        endpoint.reset();
        protectedEndpoint.reset();
        service.reset();
        wl_display_destroy(display);
    }
};
class Client final
{
  public:
    wl_display *display;
    wl_registry *registry;
    linura_protected_display_manager_v1 *protectedManager = nullptr;
    std::vector<linura_protected_display_interaction_v1 *> protections;
    std::unique_ptr<NativeDisplayConnection> connection;
    explicit Client(int descriptor, bool expectedIntegration = true)
    {
        display = wl_display_connect_to_fd(descriptor);
        assert(display);
        connection = std::make_unique<NativeDisplayConnection>(display);
        registry = wl_display_get_registry(display);
        static const wl_registry_listener listener{
            [](void *data, wl_registry *registry, uint32_t name, const char *interface,
               uint32_t version) {
                if (std::strcmp(interface, "linura_protected_display_manager_v1") == 0) {
                    auto &owner = *static_cast<Client *>(data);
                    owner.protectedManager =
                        static_cast<linura_protected_display_manager_v1 *>(wl_registry_bind(
                            registry, name, &linura_protected_display_manager_v1_interface, 1));
                }
                if (std::strcmp(interface, "linura_display_manager_v1") == 0)
                    static_cast<Client *>(data)->connection->announce(registry, name, version);
            },
            [](void *data, wl_registry *, uint32_t name) {
                static_cast<Client *>(data)->connection->removed(name);
            }};
        assert(wl_registry_add_listener(registry, &listener, this) == 0);
        assert(waitForNativeWaylandReady(display, 250ms));
        assert(connection->advertised() == expectedIntegration);
    }
    linura_protected_display_interaction_v1 *protection(bool consume = true)
    {
        const auto now = compositorClock();
        assert(now && protectedManager);
        const std::string scope(64, 'e');
        const auto wall = now->unixMs + 10'000, boot = now->bootMs + 10'000;
        auto *scene = linura_protected_display_manager_v1_begin(
            protectedManager, scope.c_str(), 0, static_cast<std::uint32_t>(wall >> 32U),
            static_cast<std::uint32_t>(wall), static_cast<std::uint32_t>(boot >> 32U),
            static_cast<std::uint32_t>(boot));
        assert(scene);
        static const linura_protected_display_interaction_v1_listener listener{
            [](void *, linura_protected_display_interaction_v1 *, const char *, std::uint32_t,
               std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t) {},
            [](void *, linura_protected_display_interaction_v1 *) {}};
        linura_protected_display_interaction_v1_add_listener(scene, &listener, nullptr);
        if (consume)
            linura_protected_display_interaction_v1_consume(scene, scope.c_str(), 0, 1);
        protections.push_back(scene);
        return scene;
    }
    ~Client()
    {
        for (auto *scene : protections)
            linura_protected_display_interaction_v1_destroy(scene);
        protections.clear();
        if (protectedManager)
            linura_protected_display_manager_v1_destroy(protectedManager);
        connection.reset();
        wl_registry_destroy(registry);
        wl_display_flush(display);
        wl_display_disconnect(display);
    }
};
NativeDisplayLayout baseline(const NativePinnedDisplaySample &sample)
{
    auto layout = sample.current;
    layout.topology = QStringLiteral("display:topology:11111111-1111-4111-8111-111111111111:") +
                      QStringLiteral("1000:c2:42:seat0:") + sample.compositor + QLatin1Char(':') +
                      QString::number(sample.topology.generation);
    assert(layout.nativeOptions(sample.topology));
    return layout;
}
NativeDisplayCorrelation bound(const QString &transaction, quint64 window = 15'000)
{
    return {transaction, QString(64, QLatin1Char('a')), QString(64, QLatin1Char('b')),
            compositorClock()->unixMs + window};
}
void topologyIsFreshAndCannotSupplyAConfiguration()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto request = bound(QStringLiteral("transaction:read-only-topology"));
    const auto full = owner.connection->sample();
    const auto read = owner.connection->topologySample();
    assert(full && read && full->compositor == read->compositor &&
           full->topology == read->topology && full->securityEpoch == read->securityEpoch &&
           full->startupPhase == read->startupPhase && full->coverage == read->coverage &&
           full->fenced == read->fenced && read->sampledBootMs >= full->sampledBootMs);
    auto prior = baseline(*full), desired = prior;
    desired.outputs[0].x = 100;
    auto *protection = owner.protection();
    // Neither the previous full capture nor the new topology may configure.
    // Refusal must precede reservation of the protected one-use attempt.
    assert(!owner.connection->apply(request, prior, desired, protection));
    assert(harness.backend.writes == 0);
    assert(owner.connection->sample());
    assert(owner.connection->apply(request, prior, desired, protection) == 2);
    const auto deadline = owner.connection->decisionBootDeadline(request);
    const auto changed = owner.connection->topologySample();
    assert(changed && changed->fenced && changed->topology.heads[0].x == 100);
    assert(deadline && owner.connection->decisionBootDeadline(request) == deadline);
    assert(owner.connection->decide(request, true) == 4 && harness.backend.writes == 1);
    assert(!owner.connection->decide(request, false));
}
void topologyCannotCarryPresentationEvidence()
{
    using F = Harness::PresentationFixture;
    Harness harness(Harness::BuildMismatch::None, true, Instance, F::Handoff);
    Client owner(harness.descriptors[0]);
    const auto read = owner.connection->topologySample();
    assert(read && read->fenced && read->startupPhase == 2 &&
           read->originalRestorationPresentation.isEmpty() &&
           read->nativeHandoffPresentation.isEmpty() && read->nativeCurrentPresentation.isEmpty() &&
           read->ordinaryHandoffPresentation.isEmpty() &&
           read->ordinaryCurrentPresentation.isEmpty());
    const auto proof = owner.connection->sample();
    assert(proof && proof->topology == read->topology &&
           proof->nativeHandoffPresentation == QByteArray("{\"fixture\":\"ordinary\"}"));
    constexpr auto recovery = F::RecoveryWithoutFrame, current = F::CurrentWithoutFrame;
    constexpr std::pair<F, Harness::PresentationEvent> injections[] = {
        {recovery, &linura_display_snapshot_v1_send_original_restoration_presentation},
        {recovery, &linura_display_snapshot_v1_send_native_handoff_presentation},
        {current, &linura_display_snapshot_v1_send_native_current_presentation},
        {current, &linura_display_snapshot_v1_send_ordinary_handoff_presentation},
        {current, &linura_display_snapshot_v1_send_ordinary_current_presentation}};
    for (const auto &[phase, send] : injections) {
        Harness peer(Harness::BuildMismatch::None, true, Instance, phase, send);
        Client rejected(peer.descriptors[0]);
        assert(rejected.connection->sample()); // The same event is valid on a full snapshot.
        assert(!rejected.connection->topologySample());
        assert(!rejected.connection->sample() && peer.backend.writes == 0);
    }
}
void originalReadbackRequiresBothRepliesWithinOneBarrier()
{
    const auto instance = QString::fromLatin1(Instance);
    const auto request = bound(QStringLiteral("transaction:readback"));
    using F = Harness::PresentationFixture;
    for (const auto kind : {F::CurrentWithoutFrame, F::CurrentRetired, F::LostStartup}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        const auto start = NativeDisplayClock::sample();
        assert(start);
        NativeDisplayWait wait(start->unixMs + 2000, *start, 2000);
        harness.originalPhase = 3;
        const auto before = harness.barriers.load();
        assert(owner.connection->hasCurrentOriginalHandoff(request, instance, &wait) ==
               (kind != F::LostStartup));
        assert(harness.barriers == before + 1 && harness.statusRequests == 1);
        harness.originalPhase = 6;
        assert(!owner.connection->hasCurrentOriginalHandoff(request, instance, &wait));
        harness.originalPhase = 3;
        assert(!owner.connection->hasCurrentOriginalHandoff(
            request, QString::fromLatin1(ReplacementInstance), &wait));
        assert(!wait.current(NativeDisplayClock{start->unixMs, start->bootMs + 2000}));
        const auto expired = harness.barriers.load();
        assert(!owner.connection->hasCurrentOriginalHandoff(request, instance, &wait));
        assert(harness.barriers == expired && harness.statusRequests == 3 &&
               harness.currentPresentationReads == 0 && harness.backend.writes == 0);
    }
}
void originalHandoffReadbackLeavesCurrentFramesForIndependentVerification()
{
    using F = Harness::PresentationFixture;
    const auto instance = QString::fromLatin1(Instance);
    for (const auto kind : {F::None, F::RecoveryWithoutFrame, F::CurrentWithoutFrame, F::Current,
                            F::CurrentRetired}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        const bool current =
            kind == F::CurrentWithoutFrame || kind == F::Current || kind == F::CurrentRetired;
        // Even a current native lifetime cannot authorize a fresh 250 ms
        // probe after the original transfer window closed during the ACK.
        const auto start = NativeDisplayClock::sample();
        assert(start);
        NativeDisplayWait transfer(start->unixMs + 2000, *start, 2000);
        assert(!transfer.current(NativeDisplayClock{start->unixMs, start->bootMs + 2000}));
        const auto before = harness.backend.reads.load();
        assert(!owner.connection->hasCurrentHandoffPhase(instance, &transfer));
        assert(harness.backend.reads == before);
        assert(!owner.connection->hasCurrentHandoffPhase(QString::fromLatin1(ReplacementInstance)));
        NativeDisplayWait live(start->unixMs + 2000, *start, 2000);
        assert(owner.connection->hasCurrentHandoffPhase(instance, &live) == current);
        assert(harness.currentPresentationReads == 0);
        const auto proof = owner.connection->sample();
        assert(proof && harness.currentPresentationReads == 1);
        assert(proof->nativeCurrentPresentation.isEmpty() ==
               (kind != F::Current && kind != F::CurrentRetired));
        assert(harness.backend.writes == 0);
    }
    Harness peer(Harness::BuildMismatch::None, true, Instance, F::CurrentWithoutFrame,
                 &linura_display_snapshot_v1_send_native_current_presentation);
    Client rejected(peer.descriptors[0]);
    assert(!rejected.connection->hasCurrentHandoffPhase(instance));
    assert(!rejected.connection->sample() && peer.currentPresentationReads == 0);
}
void replacementMaintenanceCannotConsumeCurrentPresentation()
{
    using F = Harness::PresentationFixture;
    using Flip = Harness::Flip;
    for (const auto kind :
         {F::Current, F::CurrentRetired, F::OrdinaryCurrent, F::OrdinaryCurrentRetired}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind, nullptr, Flip::Stalled);
        Client owner(harness.descriptors[0]);
        assert(!owner.connection->hasLostStartupPhase());
        // A pending flip cannot be allowed to break the topology connection
        // during a background check for a lost startup lease.
        assert(owner.connection->topologySample());
        assert(harness.deferredReads == 0 && harness.currentPresentationReads == 0);
        assert(!owner.connection->sample(50ms));
        assert(harness.deferredReads == 1 && !owner.connection->topologySample());
        assert(harness.backend.writes == 0);
    }
    for (const auto kind : {F::None, F::RecoveryWithoutFrame, F::LostStartup}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        assert(owner.connection->hasLostStartupPhase() == (kind == F::LostStartup));
        assert(harness.currentPresentationReads == 0 && harness.backend.writes == 0);
    }
}
void currentSnapshotRequiresPresentationAfterSync()
{
    using Flip = Harness::Flip;
    for (auto flip : {Flip::Complete, Flip::Stalled, Flip::OwnerLost, Flip::Replaced, Flip::Drift,
                      Flip::Expired, Flip::Missing}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance,
                        Harness::PresentationFixture::OrdinaryCurrent, nullptr, flip);
        Client owner(harness.descriptors[0]);
        assert(owner.connection->hasCurrentHandoffPhase(QString::fromLatin1(Instance)));
        assert(harness.currentPresentationReads == 0);
        const auto started = std::chrono::steady_clock::now();
        const auto sample = owner.connection->sample(flip == Flip::Stalled ? 50ms : 250ms);
        if (flip == Flip::Stalled)
            assert(std::chrono::steady_clock::now() - started >= 50ms);
        if (flip == Flip::Complete) {
            assert(sample &&
                   sample->ordinaryCurrentPresentation == R"({"fixture":"ordinary-current"})");
            // The former second proof attempt ran before presentation and
            // could only delay the event. One deferred request, one fresh proof.
            assert(harness.deferredReads == 1 && harness.currentPresentationReads == 1);
        } else {
            assert(!sample);
            assert(!owner.connection->sample());
            assert(harness.deferredReads == 1);
            assert(harness.currentPresentationReads == (flip == Flip::Missing ? 1U : 0U));
        }
        assert(harness.backend.writes == 0);
    }
}
void nestedNativeWaitsPreserveBothDeadlines()
{
    using Clock = NativeDisplayClock;
    constexpr Clock start{10'000, 5000};
    NativeDisplayWait spend(12'000, start, 700);
    assert(spend.remaining(250ms, start) == 250ms);
    assert(spend.remaining(250ms, Clock{10'100, 5600}) == 100ms);
    assert(spend.remaining(2000ms, Clock{10'120, 5699}) == 1ms);
    assert(!spend.current(Clock{10'120, 5700}));

    NativeDisplayWait wall(10'120, start, 2000);
    assert(wall.remaining(1000ms, start) == 120ms);
    assert(wall.remaining(250ms, Clock{10'119, 5001}) == 1ms);
    assert(!wall.current(Clock{10'120, 5001}));
    NativeDisplayWait frozenWall(10'120, start, 2000);
    assert(!frozenWall.current(Clock{10'000, 5120}));

    NativeDisplayWait transfer(12'000, start, 2000);
    const auto cap = transfer.remaining(1000ms, start);
    assert(cap == 1000ms);
    NativeDisplayWait ack(12'000, start, static_cast<quint64>(cap.count()));
    assert(ack.remaining(1000ms, Clock{10'500, 5750}) == 250ms);
    assert(!ack.current(Clock{10'999, 6000}));

    for (auto bad : {std::optional(Clock{10'001, 5002}), std::optional(Clock{10'002, 5001}),
                     std::optional<Clock>{}}) {
        NativeDisplayWait rollback(12'000, start, 2000);
        assert(rollback.current(Clock{10'002, 5002}));
        assert(!rollback.current(bad));
        assert(!rollback.current(Clock{10'003, 5003}));
    }
    const Clock maximum{10'000, std::numeric_limits<quint64>::max()};
    NativeDisplayWait overflow(12'000, maximum, 2000);
    assert(!overflow.current(maximum));

    Harness harness;
    Client owner(harness.descriptors[0]);
    NativeDisplayWait expired(10'000, start, 2000);
    assert(!owner.connection->topologySample(&expired));
    assert(!owner.connection->status(bound(QStringLiteral("transaction:expired")), &expired));
    assert(owner.connection->sample() && harness.backend.writes == 0);
}

void identityAndContinuationOwnership()
{
    Harness harness;
    Client owner(harness.descriptors[0]), observer(harness.descriptors[1]);
    assert(owner.connection->securityTransitionAllowed(false));
    assert(observer.connection->securityTransitionAllowed(false));
    auto correlation = bound(QStringLiteral("transaction:private-client"));
    assert(!owner.connection->sample(0ms));
    assert(!owner.connection->sample(251ms));
    const auto captured = owner.connection->sample(250ms), other = observer.connection->sample();
    assert(captured && other && captured->compositor == other->compositor &&
           captured->topology == other->topology && captured->sampledBootMs != 0);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].scaleMilli = 1126; // Requires exact native float plus wlr projection.
    desired.outputs[0].x = 100;
    assert(!owner.connection->apply(correlation, prior, desired, nullptr));
    assert(harness.backend.writes == 0);
    assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    assert(!owner.connection->pendingKeptAdoption(correlation, QStringLiteral("kept")));
    assert(owner.connection->decisionBootDeadline(correlation) ==
           captured->sampledBootMs + correlation.deadlineUnixMs - captured->sampledUnixMs);
    assert(!observer.connection->decisionBootDeadline(correlation));
    assert(harness.backend.writes == 1);
    assert(!owner.connection->securityTransitionAllowed(false));
    assert(!observer.connection->securityTransitionAllowed(false));
    assert(observer.connection->status(correlation) == 2);
    assert(!observer.connection->pendingKeptAdoption(correlation, QStringLiteral("kept")));
    assert(!observer.connection->decide(correlation, true));
    assert(!observer.connection->apply(correlation, prior, desired, observer.protection()));
    assert(!owner.connection->apply(correlation, prior, desired, owner.protection()));
    auto substituted = correlation;
    substituted.dispatchDigest[0] = QLatin1Char('c');
    assert(!owner.connection->status(substituted));
    assert(!owner.connection->decisionBootDeadline(substituted));
    assert(owner.connection->decide(correlation, true) == 4);
    assert(!owner.connection->decisionBootDeadline(correlation));
    assert(!owner.connection->securityTransitionAllowed(false));
    assert(!observer.connection->securityTransitionAllowed(false));
    assert(!owner.connection->decide(correlation, false));
    assert(observer.connection->status(correlation) == 4 && harness.backend.writes == 1);
    const auto current = observer.connection->sample();
    assert(current && current->current.outputs[0].scaleMilli == 1126 &&
           current->topology.heads[0].scaleMilli == 1126 && current->fenced);
}
void clientLossDoesNotDisarmNativeRecovery()
{
    Harness harness;
    const auto correlation = bound(QStringLiteral("transaction:private-client-loss"), 500);
    {
        Client owner(harness.descriptors[0]);
        const auto captured = owner.connection->sample();
        assert(captured);
        auto prior = baseline(*captured), desired = prior;
        desired.outputs[0].x = 100;
        assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    }
    Client replacement(harness.descriptors[1]);
    assert(!replacement.connection->securityTransitionAllowed(false));
    assert(!replacement.connection->decide(correlation, false));
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (replacement.connection->status(correlation) != 5) {
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(10ms);
    }
    const auto restored = replacement.connection->sample();
    assert(restored && restored->current.outputs[0].x == 0 && restored->fenced &&
           harness.backend.writes == 2);
    assert(!replacement.connection->securityTransitionAllowed(false));
}
void explicitRevertCannotBecomeAnotherApplyOrDecision()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto correlation = bound(QStringLiteral("transaction:private-revert"));
    const auto captured = owner.connection->sample();
    assert(captured);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].x = 100;
    assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    assert(owner.connection->decide(correlation, false) == 3); // Acknowledged, not verified.
    assert(!owner.connection->decide(correlation, false));
    assert(!owner.connection->decide(correlation, true));
    assert(!owner.connection->apply(correlation, prior, desired, owner.protection()));
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (owner.connection->status(correlation) != 5) {
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(10ms);
    }
    const auto restored = owner.connection->sample();
    assert(restored && restored->current.outputs[0].x == 0 && restored->fenced &&
           harness.backend.writes == 2);
    assert(!owner.connection->securityTransitionAllowed(false));
}
void expiredDecisionLeavesTheIndependentNativeTimerResponsible()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto correlation = bound(QStringLiteral("transaction:expired-decision"), 1000);
    const auto captured = owner.connection->sample();
    assert(captured);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].x = 100;
    assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    // Expiry cannot disarm or extend the timer. Both actions remain refused
    // locally even if the client has not observed the restoration reply.
    const auto expiryBudget = std::chrono::steady_clock::now() + 2s;
    while (compositorClock()->unixMs <= correlation.deadlineUnixMs) {
        assert(std::chrono::steady_clock::now() < expiryBudget);
        std::this_thread::sleep_for(10ms);
    }
    assert(!owner.connection->decide(correlation, true));
    assert(!owner.connection->decide(correlation, false));
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (owner.connection->status(correlation) != 5) {
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(10ms);
    }
    assert(harness.backend.writes == 2);
}
void unsupportedBuildAndSubstitutedSnapshotCannotWrite()
{
    for (auto mismatch : {Harness::BuildMismatch::Upstream, Harness::BuildMismatch::SourceRecipe}) {
        Harness harness(mismatch);
        Client owner(harness.descriptors[0]);
        Client observer(harness.descriptors[1]);
        assert(!observer.connection->topologySample());
        assert(!observer.connection->sample());
        assert(!owner.connection->sample());
        assert(!owner.connection->sample());
        assert(!owner.connection->securityTransitionAllowed(false));
        assert(harness.backend.writes == 0);
    }
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto correlation = bound(QStringLiteral("transaction:substituted-capture"));
    const auto captured = owner.connection->sample();
    assert(captured);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].x = 100;
    auto renewed = correlation;
    renewed.deadlineUnixMs = captured->sampledUnixMs + 15'001;
    assert(!owner.connection->apply(renewed, prior, desired, owner.protection()));
    assert(harness.backend.writes == 0);
    auto wrongBaseline = prior;
    wrongBaseline.outputs[0].x = -100;
    assert(!owner.connection->apply(correlation, wrongBaseline, desired, owner.protection()));
    desired.outputs[0].generation++;
    assert(!owner.connection->apply(correlation, prior, desired, owner.protection()));
    assert(harness.backend.writes == 0);
}
void terminalWireObjectsRetireWithoutEvictingOneUseReservations()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto original = bound(QStringLiteral("transaction:bounded-first"));
    const auto captured = owner.connection->sample();
    assert(captured);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].x = 100;
    assert(owner.connection->apply(original, prior, desired, owner.protection()) == 2);
    assert(owner.connection->decide(original, true) == 4);
    assert(owner.connection->status(original) == 4);
    // The consumed scene's wire objects are not qualified retirement.
    // They may be destroyed, but the compositor must retain the actual
    // native fence and original one-use reservation.
    for (auto *scene : owner.protections)
        linura_protected_display_interaction_v1_destroy(scene);
    owner.protections.clear();
    for (unsigned i = 2; i <= 70; ++i) {
        auto correlation = bound(QStringLiteral("transaction:bounded-%1").arg(i));
        correlation.dispatchDigest = QString::number(i, 16).rightJustified(64, QLatin1Char('0'));
        const auto sample = owner.connection->sample();
        assert(sample && sample->fenced);
        auto nextBaseline = baseline(*sample), nextDesired = nextBaseline;
        nextDesired.outputs[0].x = 0;
        const auto protection = owner.protection();
        assert(!owner.connection->apply(correlation, nextBaseline, nextDesired, protection));
        // An unreserved attempt can report Building (0), never a retained
        // successful phase or permission for a second native write.
        assert(owner.connection->status(correlation) == 0);
        assert(owner.connection->status(original) == 4);
        for (auto *scene : owner.protections)
            linura_protected_display_interaction_v1_destroy(scene);
        owner.protections.clear();
    }
    assert(harness.backend.writes == 1 && !owner.connection->securityTransitionAllowed(false));
}
void finalNativePowerStateCannotReuseAnEarlierVisibilityReview()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto earlier = owner.connection->sample();
    assert(earlier);
    auto prior = baseline(*earlier), desired = prior;
    desired.outputs[0].x = 100;
    {
        const std::lock_guard lock(harness.backend.mutex);
        harness.backend.facts.heads[0].powered = false;
    }
    const auto drift = bound(QStringLiteral("transaction:dpms-drift"));
    const auto fresh = owner.connection->sample();
    assert(fresh && fresh->topology == earlier->topology &&
           fresh->current.outputs[0].encode() == earlier->current.outputs[0].encode());
    assert(!owner.connection->apply(drift, prior, desired, owner.protection()));
    assert(harness.backend.writes == 0 && !fresh->fenced);
    {
        const std::lock_guard lock(harness.backend.mutex);
        harness.backend.facts.heads[0].powered = true;
    }
    // A separate deliberate fixture attempt, never an automatic effect retry.
    const auto next = bound(QStringLiteral("transaction:powered-root"));
    assert(owner.connection->sample());
    assert(owner.connection->apply(next, prior, desired, owner.protection()) == 2);
    assert(owner.connection->decide(next, false) == 3); // Restoration is not yet verification.
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (owner.connection->status(next) != 5) {
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(10ms);
    }
    const auto restored = owner.connection->sample();
    assert(restored && restored->fenced && restored->current.outputs[0].x == 0);
    assert(harness.backend.writes == 2);
}
void compositorFenceCoverageCannotBecomeOwnerSurfaceCoverage()
{
    Harness harness;
    {
        const std::lock_guard lock(harness.backend.mutex);
        harness.backend.facts.coverage = Coverage::Secure;
        harness.backend.facts.heads[0].covered = true;
        harness.backend.facts.heads.push_back({OutputKey{2, 1},
                                               {harness.backend.full, harness.backend.small},
                                               Target{OutputKey{2, 1}, false, {}, 0, 0, 0, 0, {}},
                                               false,
                                               true,
                                               false,
                                               Test::DisabledRulePreimage,
                                               "LNDF:2;0;0;0;1;",
                                               ""});
    }
    Client owner(harness.descriptors[0]);
    const auto sampled = owner.connection->sample();
    assert(sampled && sampled->coverage == 1 && sampled->topology.heads.size() == 2);
    assert(owner.connection->securityTransitionAllowed(true));
    assert(!owner.connection->securityTransitionAllowed(false));
    // Actual wire decoding retains compositor fence semantics; projection must
    // discard them even for a disabled head with no wl_output/owner surface.
    assert(sampled->topology.heads[0].covered && sampled->topology.heads[1].covered &&
           !sampled->topology.heads[1].enabled);
    const auto projected = projectOwnerDisplayCoverage(sampled->topology, {{"DP-1", true}});
    assert(projected && projected->heads[0].covered && !projected->heads[1].covered);
    assert(projected->generation == sampled->topology.generation &&
           projected->heads[1].handle == sampled->topology.heads[1].handle &&
           projected->heads[1].modes == sampled->topology.heads[1].modes);
    const auto encoded = QJsonDocument::fromJson(projected->encode().toUtf8()).object();
    assert(encoded["schema"].toInt() == 4);
    const auto heads = encoded["heads"].toArray();
    assert(heads[0].toObject()["covered"].toBool() && !heads[1].toObject()["covered"].toBool());
    const auto missing = projectOwnerDisplayCoverage(sampled->topology, {});
    const auto pending = projectOwnerDisplayCoverage(sampled->topology, {{"DP-1", false}});
    assert(missing && pending && !missing->heads[0].covered && !pending->heads[0].covered &&
           !missing->heads[1].covered && !pending->heads[1].covered);
    assert(!projectOwnerDisplayCoverage(sampled->topology, {{"HDMI-A-1", true}}));
    assert(!projectOwnerDisplayCoverage(sampled->topology, {{"DP-1", true}, {"DP-1", true}}));
    assert(!projectOwnerDisplayCoverage(sampled->topology, {{"unknown-output", true}}));
    assert(!projectOwnerDisplayCoverage(sampled->topology, {{"", true}}));
    assert(harness.backend.writes == 0); // Observation cannot configure anything.
}

void recoveryMetadataIsBoundedAndNeverPublishesNativeIdentityPreimages()
{
    const auto lineage = Linura::HyprlandDisplay::RecoveryLineage::decode(Test::RulePreimage);
    assert(lineage);
    for (const std::string &bad :
         {std::string{}, std::string("LNDR:1;0;"), std::string("LNDR:2;0;"),
          lineage->native().encode(), std::string(Test::RulePreimage) + "0;",
          std::string(Test::RulePreimage).replace(7, 1, "2"),
          std::string(Test::RulePreimage).replace(9, 16, "7ff8000000000000"),
          std::string(Linura::HyprlandDisplay::RecoveryLineage::MaxBytes + 1, '0')}) {
        Harness invalid;
        {
            const std::lock_guard lock(invalid.backend.mutex);
            invalid.backend.facts.heads[0].baseRuleWitness = bad;
        }
        Client rejected(invalid.descriptors[0]);
        assert(!rejected.connection->sample());
        assert(invalid.backend.writes == 0);
    }
    Harness harness;
    Client observer(harness.descriptors[0]);
    const auto initial = observer.connection->sample();
    assert(initial);
    assert(initial->topology.recoveryPreimage().isEmpty()); // Non-DRM stays read-only.
    const auto base = QString::fromLatin1(
        QCryptographicHash::hash(Test::RulePreimage, QCryptographicHash::Sha256).toHex());
    assert(initial->topology.heads[0].baseRuleDigest == base);
    {
        const std::lock_guard lock(harness.backend.mutex);
        harness.backend.facts.heads[0].outputIdentityWitness = "LNDF:2;226;0;1;abcdef;";
        harness.backend.facts.heads[0].linuraOwned = true;
        harness.backend.facts.heads[0].ownedTargetWitness =
            "LNOT:1;1;1;1;1920;1080;60000;1000;0;0;0;0;0;";
    }
    const auto owned = observer.connection->sample();
    assert(owned && owned->topology.heads[0].linuraOwned &&
           owned->topology.heads[0].baseRuleDigest == base &&
           owned->topology.heads[0].outputIdentityDigest !=
               initial->topology.heads[0].outputIdentityDigest);
    assert((owned->topology.heads[0].kernelDrm == std::array<quint32, 3>{226, 0, 1}));
    const auto serialized = owned->topology.encode();
    assert(!serialized.contains("LNDF:") && !serialized.contains("LNDR:"));
    const auto preimage = owned->topology.recoveryPreimage();
    const auto recovery = QJsonDocument::fromJson(preimage.toUtf8()).object();
    assert(!preimage.isEmpty() && recovery.value("schema").toInt() == 2 &&
           recovery.value("upstream").toString() ==
               QStringLiteral("efb50993780079460b0cbed1363e2166a2de1d9f") &&
           recovery.value("integration").toString() ==
               QString::fromLatin1(IntegrationSourceDigest));
    const auto saved = recovery.value("heads").toArray().at(0).toObject();
    assert(saved.value("base_rule").toString() == QString::fromLatin1(Test::RulePreimage) &&
           saved.value("owned_target").toString() == owned->topology.heads[0].ownedTarget);
    auto corrupted = owned->topology;
    corrupted.heads[0].baseRulePreimage += QStringLiteral("0;");
    assert(corrupted.recoveryPreimage().isEmpty());
    corrupted = owned->topology;
    corrupted.heads[0].baseRuleDigest = QString(64, QLatin1Char('a'));
    assert(corrupted.recoveryPreimage().isEmpty());
    corrupted = owned->topology;
    corrupted.heads.push_back(corrupted.heads[0]);
    assert(corrupted.recoveryPreimage().isEmpty());
    for (const std::string &bad :
         {std::string{}, std::string("LNDF:1;0;"), std::string("LNDF:2;0;"),
          std::string("LNDF:2;226;0;1;\n;"), std::string("LNDF:2;0226;0;1;0;"),
          std::string("LNDF:2;226;64;1;0;"), std::string("LNDF:2;226;0;0;0;"),
          std::string("LNDF:2;0;0;1;0;"), std::string("LNDF:2;226;0;4294967296;0;"),
          "LNDF:2;226;0;1;" + std::string(16 * 1024, '0') + ';'}) {
        Harness invalid;
        {
            const std::lock_guard lock(invalid.backend.mutex);
            invalid.backend.facts.heads[0].outputIdentityWitness = bad;
        }
        Client rejected(invalid.descriptors[0]);
        assert(!rejected.connection->sample());
        assert(invalid.backend.writes == 0);
    }
    Harness ambiguous;
    {
        const std::lock_guard lock(ambiguous.backend.mutex);
        auto &facts = ambiguous.backend.facts;
        facts.heads[0].outputIdentityWitness = "LNDF:2;226;0;1;0;";
        auto duplicate = facts.heads[0];
        duplicate.key = {2, 1};
        duplicate.current.output = duplicate.key;
        facts.heads.push_back(duplicate);
    }
    Client rejected(ambiguous.descriptors[0]);
    assert(!rejected.connection->sample() && ambiguous.backend.writes == 0);
    assert(harness.backend.writes == 0);
}

void replacementCompositorCannotAdoptOldTopologyOrContinuation()
{
    // Two independent real Wayland fixture servers model distinct compositor
    // invocations. This tests identity-bound refusal, NOT compositor SIGKILL,
    // persistent native rules, kernel continuity or durable restoration.
    Harness original;
    Client owner(original.descriptors[0]);
    // Match production ordering: Control fixes the absolute deadline before
    // native capture. Recomputing a full window afterwards can exceed the
    // original sample's bound even when only one millisecond has elapsed.
    const auto correlation = bound(QStringLiteral("transaction:prior-compositor"));
    const auto first = owner.connection->sample();
    assert(first);
    const auto prior = baseline(*first);
    auto desired = prior;
    desired.outputs[0].x = 100;
    assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    assert(original.backend.writes == 1);

    Harness replacement(Harness::BuildMismatch::None, true, ReplacementInstance);
    Client newOwner(replacement.descriptors[0]);
    const auto current = newOwner.connection->sample();
    assert(current && current->compositor != first->compositor);
    const auto replacementLayout = baseline(*current);
    assert(replacementLayout.topology != prior.topology);
    assert(replacementLayout.outputs.size() == prior.outputs.size());
    for (std::size_t i = 0; i < prior.outputs.size(); ++i)
        assert(replacementLayout.outputs[i].encode() == prior.outputs[i].encode());
    // Verify topology refusal BEFORE querying status: the client must not
    // reject this stale apply merely because an earlier status probe already
    // reserved a local transaction tombstone.
    assert(!newOwner.connection->apply(correlation, prior, desired, newOwner.protection()));
    assert(replacement.backend.writes == 0);
    // A fresh compositor contains no old transaction or decision right.
    // BUILDING is a newly queried wire object, never the prior dispatch.
    assert(newOwner.connection->status(correlation) == 0);
    assert(!newOwner.connection->decide(correlation, true));
    assert(!newOwner.connection->decide(correlation, false));
    assert(!newOwner.connection->decisionBootDeadline(correlation));
    assert(newOwner.connection->securityTransitionAllowed(false));
}

void securityAdmissionRejectsUnknownStateAndRetainsFailedRecoveryFence()
{
    NativeDisplayConnection unavailable(nullptr);
    assert(!unavailable.securityTransitionAllowed(false));
    {
        // A completed registry read on an otherwise valid legacy compositor
        // has no S21 mutation mechanism; preserve its qualified S17 behavior.
        Harness legacy(Harness::BuildMismatch::None, false);
        Client plain(legacy.descriptors[0], false);
        assert(plain.connection->securityTransitionAllowed(false));
        assert(!plain.connection->sample());
        assert(plain.connection->securityTransitionAllowed(false));
    }
    Harness harness;
    Client owner(harness.descriptors[0]), observer(harness.descriptors[1]);
    for (const auto coverage : {Coverage::Transitioning, Coverage::Unknown, Coverage::Unlocked}) {
        {
            const std::lock_guard lock(harness.backend.mutex);
            harness.backend.facts.coverage = coverage;
        }
        assert(owner.connection->securityTransitionAllowed(false) ==
               (coverage == Coverage::Unlocked));
    }
    const auto correlation = bound(QStringLiteral("transaction:failed-restoration-fence"));
    const auto captured = owner.connection->sample();
    assert(captured);
    auto prior = baseline(*captured), desired = prior;
    desired.outputs[0].x = 100;
    assert(owner.connection->apply(correlation, prior, desired, owner.protection()) == 2);
    harness.backend.failRestore = true;
    assert(owner.connection->decide(correlation, false) == 6);
    assert(!owner.connection->securityTransitionAllowed(false));
    assert(!observer.connection->securityTransitionAllowed(false));
    assert(observer.connection->status(correlation) == 6);
    assert(!observer.connection->securityTransitionAllowed(false));
    assert(harness.backend.writes == 1); // Admission reads never compensate/replay.
}
} // namespace
void firstOrdinaryFrameObservationStaysDistinctAndCannotReleaseFences()
{
    using F = Harness::PresentationFixture;
    for (const auto kind : {F::Handoff, F::Opaque, F::Both, F::Empty, F::Oversized, F::Ordinary}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        const auto sample = owner.connection->sample();
        if (kind == F::Handoff || kind == F::Opaque) {
            assert(sample && sample->fenced && sample->startupPhase == 2);
            assert(sample->nativeHandoffPresentation ==
                   (kind == F::Handoff ? QByteArray("{\"fixture\":\"ordinary\"}") : QByteArray{}));
            assert(sample->originalRestorationPresentation ==
                   (kind == F::Opaque ? QByteArray("{\"fixture\":\"opaque\"}") : QByteArray{}));
            assert(!owner.connection->securityTransitionAllowed(false));
        } else {
            assert(!sample); // Conflicting, unbounded or non-recovery evidence.
        }
        assert(harness.backend.writes == 0);
    }
}

void currentScanoutRequiresDistinctCurrentAdmission()
{
    using F = Harness::PresentationFixture;
    for (const auto kind : {F::Current, F::CurrentRetired, F::CurrentRecovery, F::CurrentOrdinary,
                            F::CurrentBoth, F::CurrentEmpty, F::CurrentOversized}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        const auto sample = owner.connection->sample();
        if (kind == F::Current || kind == F::CurrentRetired) {
            assert(sample && sample->fenced &&
                   sample->startupPhase == (kind == F::CurrentRetired ? 5U : 4U));
            assert(sample->nativeCurrentPresentation == QByteArray("{\"fixture\":\"current\"}"));
            assert(sample->nativeHandoffPresentation.isEmpty());
            assert(sample->originalRestorationPresentation.isEmpty());
            assert(owner.connection->securityTransitionAllowed(false) ==
                   (kind == F::CurrentRetired));
            auto desired = baseline(*sample);
            desired.outputs[0].x = 100;
            assert(
                !owner.connection->apply(bound(QStringLiteral("transaction:ordinary-over-current")),
                                         baseline(*sample), desired, owner.protection()));
        } else {
            assert(!sample);
        }
        assert(harness.backend.writes == 0);
    }
}

void ordinaryCurrentRequiresSeparateLiveAdmissionAndRejectsMixedProofs()
{
    using F = Harness::PresentationFixture;
    for (const auto kind :
         {F::OrdinaryCurrent, F::OrdinaryCurrentRetired, F::OrdinaryCurrentRecovery,
          F::OrdinaryCurrentUnadmitted, F::OrdinaryCurrentBoth, F::OrdinaryCurrentEmpty,
          F::OrdinaryCurrentOversized}) {
        Harness harness(Harness::BuildMismatch::None, true, Instance, kind);
        Client owner(harness.descriptors[0]);
        const auto sample = owner.connection->sample();
        if (kind == F::OrdinaryCurrent || kind == F::OrdinaryCurrentRetired) {
            assert(sample && sample->fenced &&
                   sample->startupPhase == (kind == F::OrdinaryCurrent ? 4U : 5U));
            assert(sample->ordinaryCurrentPresentation ==
                   QByteArray("{\"fixture\":\"ordinary-current\"}"));
            assert(sample->nativeCurrentPresentation.isEmpty() &&
                   sample->ordinaryHandoffPresentation.isEmpty());
            assert(sample->nativeHandoffPresentation.isEmpty() &&
                   sample->originalRestorationPresentation.isEmpty());
            auto desired = baseline(*sample);
            desired.outputs[0].x = 100;
            assert(!owner.connection->apply(
                bound(QStringLiteral("transaction:ordinary-current-no-apply")), baseline(*sample),
                desired, owner.protection()));
        } else {
            assert(!sample);
        }
        assert(harness.backend.writes == 0);
    }
}

void separateReplacementProtectionReadbackIsNeverStartupAdmission()
{
    Harness harness;
    Client owner(harness.descriptors[0]);
    const auto absent = owner.connection->replacementProtection();
    assert(absent && absent->phase == 0 && absent->rootInvocation.isEmpty());
    assert(absent->sampledUnixMs > 0 && absent->sampledBootMs > 0);
    const std::string root = "00000000-0000-0000-0000-000000000001";
    for (const unsigned phase : {1U, 3U}) {
        {
            const std::lock_guard lock(harness.backend.mutex);
            harness.replacementState = {phase, root};
        }
        const auto sample = owner.connection->replacementProtection();
        assert(sample && sample->phase == phase &&
               sample->rootInvocation == QString::fromStdString(root));
        // Reading a separate comparison cannot change the original admission.
        const auto original = owner.connection->sample();
        assert(original && original->startupPhase == 1);
        assert(harness.backend.writes == 0);
    }
    for (const auto &invalid :
         {std::pair{0U, root}, std::pair{1U, std::string{}}, std::pair{2U, root},
          std::pair{4U, root}, std::pair{1U, std::string(36, 'a')}}) {
        {
            const std::lock_guard lock(harness.backend.mutex);
            harness.replacementState = invalid;
        }
        assert(!owner.connection->replacementProtection());
        assert(harness.backend.writes == 0);
    }
}

int main()
{
    currentSnapshotRequiresPresentationAfterSync();
    nestedNativeWaitsPreserveBothDeadlines();
    topologyIsFreshAndCannotSupplyAConfiguration();
    topologyCannotCarryPresentationEvidence();
    originalHandoffReadbackLeavesCurrentFramesForIndependentVerification();
    originalReadbackRequiresBothRepliesWithinOneBarrier();
    replacementMaintenanceCannotConsumeCurrentPresentation();
    separateReplacementProtectionReadbackIsNeverStartupAdmission();
    ordinaryCurrentRequiresSeparateLiveAdmissionAndRejectsMixedProofs();
    currentScanoutRequiresDistinctCurrentAdmission();
    const NativeDisplayCorrelation window{QStringLiteral("transaction:prepared-window"),
                                          QString(64, QLatin1Char('a')),
                                          QString(64, QLatin1Char('b')), 25'000};
    assert(window.dispatchWindow(1000, 1000, 10'000));
    // Phase 2 must keep the original scene through independent proof, but
    // cannot reconstruct a decision from a read-only or expired attempt.
    NativeDisplayAttemptState pending;
    pending.bound = window;
    pending.phase = 2;
    pending.original = true;
    pending.keptMaterial = QStringLiteral("kept");
    pending.startedUnixMs = 10'000;
    pending.startedBootMs = 1000;
    pending.deadlineBootMs = 15'950;
    const auto live = [&window](const NativeDisplayAttemptState &state,
                                NativeDisplayClock clock = {24'999, 15'949}) {
        return state.pendingKeptAdoption(window, QStringLiteral("kept"), clock);
    };
    assert(live(pending));
    assert(!live(pending, {25'000, 15'949}) && !live(pending, {24'999, 15'950}));
    assert(!live(pending, {9'999, 1000}) && !live(pending, {10'000, 999}));
    for (unsigned phase = 0; phase <= 8; ++phase) {
        auto other = pending;
        other.phase = phase;
        assert(live(other) == (phase == 2));
    }
    for (auto flag : {&NativeDisplayAttemptState::original, &NativeDisplayAttemptState::restoration,
                      &NativeDisplayAttemptState::decisionUsed,
                      &NativeDisplayAttemptState::keptRetirementUsed}) {
        auto other = pending;
        other.*flag = !(other.*flag);
        assert(!live(other));
    }
    auto other = pending;
    other.keptMaterial.clear();
    assert(!live(other));
    other = pending;
    other.bound.deadlineUnixMs--;
    assert(!live(other));
    auto continuation = window;
    assert(continuation.continues(window));
    continuation.deadlineUnixMs -= 1000;
    assert(continuation.continues(window));
    assert(continuation != window);
    continuation.deadlineUnixMs = window.deadlineUnixMs + 1;
    assert(!continuation.continues(window));
    continuation.deadlineUnixMs = 0;
    assert(!continuation.continues(window));
    for (unsigned field = 0; field < 3; ++field) {
        continuation = window;
        if (field == 0)
            continuation.transaction += QLatin1Char('x');
        else if (field == 1)
            continuation.effectDigest[0] = QLatin1Char('e');
        else
            continuation.dispatchDigest[0] = QLatin1Char('f');
        assert(!continuation.continues(window));
    }
    assert(window.dispatchWindow(1000, 2999, 24'999));
    assert(!window.dispatchWindow(1000, 3000, 10'000));
    assert(!window.dispatchWindow(1000, 999, 10'000));
    assert(!window.dispatchWindow(0, 1000, 10'000));
    assert(!window.dispatchWindow(1000, 1000, 9999));
    assert(!window.dispatchWindow(1000, 1000, 25'000));
    assert(!window.dispatchWindow(1000, 1000, 0));
    assert(window.decisionWindow(10'000, 1000, 10'000, 1000));
    assert(window.decisionWindow(10'000, 1000, 24'999, 15'999));
    for (const auto &clock : std::vector<std::array<quint64, 4>>{
             {0, 1000, 10'000, 1000},
             {10'000, 0, 10'000, 1000},
             {9999, 1000, 10'000, 1000},
             {10'000, 1000, 9999, 1000},
             {10'000, 1000, 10'000, 999},
             {25'000, 1000, 25'000, 1000},
             {10'000, 1000, 25'000, 1000},
             {10'000, 1000, 10'000, 16'000},
             {10'000, 1000, 10'000, std::numeric_limits<quint64>::max()}})
        assert(!window.decisionWindow(clock[0], clock[1], clock[2], clock[3]));
    NativeDisplayDecision decision{window, QString(64, QLatin1Char('c')),
                                   QString(64, QLatin1Char('d')), true};
    assert(decision.valid());
    for (const auto &bad :
         {QString{}, QString(64, QLatin1Char('0')), QString(64, QLatin1Char('A')),
          QString(65, QLatin1Char('a')), QString(63, QLatin1Char('a')) + QLatin1Char('\n')}) {
        auto changed = decision;
        changed.decisionDigest = bad;
        assert(!changed.valid());
        changed = decision;
        changed.protectedDecisionDigest = bad;
        assert(!changed.valid());
    }
    identityAndContinuationOwnership();
    firstOrdinaryFrameObservationStaysDistinctAndCannotReleaseFences();
    clientLossDoesNotDisarmNativeRecovery();
    explicitRevertCannotBecomeAnotherApplyOrDecision();
    expiredDecisionLeavesTheIndependentNativeTimerResponsible();
    unsupportedBuildAndSubstitutedSnapshotCannotWrite();
    terminalWireObjectsRetireWithoutEvictingOneUseReservations();
    finalNativePowerStateCannotReuseAnEarlierVisibilityReview();
    compositorFenceCoverageCannotBecomeOwnerSurfaceCoverage();
    recoveryMetadataIsBoundedAndNeverPublishesNativeIdentityPreimages();
    securityAdmissionRejectsUnknownStateAndRetainsFailedRecoveryFence();
    replacementCompositorCannotAdoptOldTopologyOrContinuation();
}
