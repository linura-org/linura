#include "wire_endpoint.h"
#include "replacement_protection_fences.h"
#include "protected_wire.h"
#include "native_scale.h"
#include "linura-display-management-v1-server-protocol.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cstddef>
#include <map>
#include <poll.h>
#include <sys/syscall.h>
#include <set>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <wayland-server-core.h>

namespace Linura::HyprlandDisplay {
namespace {
std::uint32_t high(std::uint64_t value)
{
    return static_cast<std::uint32_t>(value >> 32);
}
std::uint32_t low(std::uint64_t value)
{
    return static_cast<std::uint32_t>(value);
}
bool scalar(const char *value, std::size_t maximum, bool hexadecimal)
{
    if (!value)
        return false;
    const auto length = strnlen(value, maximum + 1);
    return length > 0 && length <= maximum && std::all_of(value, value + length, [=](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= (hexadecimal ? 'f' : 'z')) ||
                      (!hexadecimal && (c == ':' || c == '-'));
           });
}
std::uint32_t wirePhase(CompositorDisplayService::Phase phase)
{
    using Phase = CompositorDisplayService::Phase;
    switch (phase) {
    case Phase::RejectedBeforeDispatch:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_REJECTED_BEFORE_DISPATCH;
    case Phase::Pending:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_PENDING;
    case Phase::Restoring:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_RESTORING;
    case Phase::Confirmed:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_CONFIRMED;
    case Phase::Restored:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_RESTORED;
    case Phase::RecoveryFailed:
        return LINURA_DISPLAY_ATTEMPT_V1_PHASE_RECOVERY_FAILED;
    }
    return LINURA_DISPLAY_ATTEMPT_V1_PHASE_UNKNOWN;
}
} // namespace

class WireEndpoint::Impl final
{
  public:
    static constexpr std::size_t MaxClients = 8, MaxResources = 64, MaxSnapshots = 2;
    struct Client final
    {
        wl_listener destroyed{};
        Impl *owner = nullptr;
        wl_client *native = nullptr;
        bool alive = true;
        pid_t pid = 0;
        uid_t uid = 0;
        OwnerInvocation invocation{};
        std::size_t resources = 0, snapshots = 0;
    };
    struct Captured final
    {
        std::shared_ptr<Client> client;
        Snapshot sample;
        ClockSample at;
        Captured(std::shared_ptr<Client> value, Snapshot facts, ClockSample clock)
            : client(std::move(value)), sample(std::move(facts)), at(clock)
        {
            ++client->snapshots;
        }
        ~Captured()
        {
            --client->snapshots;
        }
    };
    struct Resource
    {
        Impl &owner;
        std::shared_ptr<Client> client;
        wl_resource *native = nullptr;
        Resource(Impl &endpoint, std::shared_ptr<Client> peer)
            : owner(endpoint), client(std::move(peer))
        {}
        virtual ~Resource()
        {
            if (native) {
                owner.resources.erase(native);
                --client->resources;
            }
        }
    };
    struct Manager final : Resource
    {
        using Resource::Resource;
    };
    struct SnapshotResource final : Resource
    {
        using Resource::Resource;
        std::shared_ptr<Captured> captured;
        bool configurable = false;
        std::shared_ptr<const std::function<void()>> wake;
    };
    struct HeadResource final : Resource
    {
        using Resource::Resource;
        std::shared_ptr<Captured> captured;
        std::size_t index = 0;
    };
    struct Attempt final : Resource
    {
        using Resource::Resource;
        Correlation bound;
        std::shared_ptr<Captured> captured;
        std::map<OutputKey, Target> targets;
        bool used = false, invalid = false;
        void status()
        {
            if (invalid) {
                linura_display_attempt_v1_send_status(native,
                                                      LINURA_DISPLAY_ATTEMPT_V1_PHASE_DENIED);
                return;
            }
            const auto original = owner.originalRestoration.status(bound);
            if (original) {
                linura_display_attempt_v1_send_status(native, *original);
                return;
            }
            const auto phase = owner.service.status(bound);
            linura_display_attempt_v1_send_status(
                native, phase ? wirePhase(*phase)
                              : static_cast<std::uint32_t>(
                                    used ? LINURA_DISPLAY_ATTEMPT_V1_PHASE_UNKNOWN
                                         : LINURA_DISPLAY_ATTEMPT_V1_PHASE_BUILDING));
        }
        void deny()
        {
            invalid = true;
            linura_display_attempt_v1_send_status(native, LINURA_DISPLAY_ATTEMPT_V1_PHASE_DENIED);
        }
        bool original() const
        {
            const auto found = owner.origins.find(bound.transaction);
            if (!client->alive || found == owner.origins.end() ||
                found->second.client.lock() != client)
                return false;
            const auto fresh = owner.admitOwner(client->pid, client->uid);
            return fresh && *fresh == client->invocation && *fresh == found->second.invocation;
        }
    };

    Backend &backend;
    CompositorDisplayService &service;
    NativeBuildIdentity identity;
    OutputName outputName;
    AdmitOwner admitOwner;
    NativeStartupPort startup;
    NativeOriginalRestorationPort originalRestoration;
    wl_global *global = nullptr;
    std::map<wl_client *, std::shared_ptr<Client>> clients;
    // Retain the actual connection lifetime, including after clientDestroyed.
    // An address, PID or a replacement systemd unit alone cannot prove loss.
    struct LockOwner final
    {
        std::shared_ptr<Client> client;
        OwnedNativeFd process{-1};
        bool rendered = false;
        bool replacement = false;
        bool exited() const
        {
            pollfd descriptor{process.get(), POLLIN, 0};
            return descriptor.fd >= 0 && poll(&descriptor, 1, 0) == 1 &&
                   (descriptor.revents & POLLIN) != 0 &&
                   (descriptor.revents & ~(POLLIN | POLLHUP)) == 0;
        }
    };
    LockOwner lockOwner;
    RecoverSurfaces recoverSurfaces;

    OwnedNativeFd pinOwner(const Client &client)
    {
        OwnedNativeFd process(static_cast<int>(syscall(SYS_pidfd_open, client.pid, 0)));
        pollfd descriptor{process.get(), POLLIN, 0};
        if (descriptor.fd < 0 || !client.alive || !client.native ||
            admitOwner(client.pid, client.uid) != client.invocation || poll(&descriptor, 1, 0) != 0)
            return OwnedNativeFd(-1);
        return process;
    }

    static void recoverLockSurfaces(wl_client *native, wl_resource *resource, const char *interface,
                                    uint32_t version, uint32_t id)
    {
        auto &manager = object<Manager>(resource);
        auto &self = manager.owner;
        const auto &next = manager.client;
        auto &prior = self.lockOwner;
        try {
            if (interface && std::strcmp(interface, "ext_session_lock_v1") == 0 && version == 1 &&
                self.recoverSurfaces && next->native == native && prior.client && prior.rendered &&
                !prior.client->alive && !prior.client->native && prior.exited() &&
                prior.client->uid == next->uid && prior.client->invocation != next->invocation) {
                auto process = self.pinOwner(*next);
                if (process.get() >= 0 && self.recoverSurfaces(native, id)) {
                    prior = {next, std::move(process), false, true};
                    return;
                }
            }
        } catch (...) {
            // A failed request never falls back to the ordinary lock opcode.
        }
        wl_client_post_implementation_error(native, "session lock coverage unavailable");
    }
    std::set<wl_resource *> resources;
    struct Origin final
    {
        std::weak_ptr<Client> client;
        OwnerInvocation invocation;
        bool successor = false;
        bool keptAdoption = false;
    };
    std::map<std::string, Origin> origins;
    static_assert(std::is_standard_layout_v<Client> && offsetof(Client, destroyed) == 0);

    template <typename T> static T &object(wl_resource *resource)
    {
        return *static_cast<T *>(static_cast<Resource *>(wl_resource_get_user_data(resource)));
    }

    Impl(wl_display &display, Backend &native, CompositorDisplayService &attempts,
         NativeBuildIdentity build, OutputName names, AdmitOwner admission,
         NativeStartupPort startupPort, NativeOriginalRestorationPort originalPort)
        : backend(native), service(attempts), identity(std::move(build)),
          outputName(std::move(names)), admitOwner(std::move(admission)),
          startup(std::move(startupPort)), originalRestoration(std::move(originalPort))
    {
        if (getuid() == 0 || getuid() != geteuid() || identity.compositorInstance.size() != 36 ||
            identity.upstreamCommit.size() != 40 || identity.integrationDigest.size() != 64 ||
            !scalar(identity.upstreamCommit.c_str(), 40, true) ||
            !scalar(identity.integrationDigest.c_str(), 64, true) || !outputName || !admitOwner ||
            !startup.phase || !startup.admit || !startup.replacement || !startup.admitReplacement ||
            !originalRestoration.dispatch || !originalRestoration.status ||
            !originalRestoration.presentation || !originalRestoration.handoffPresentation ||
            !originalRestoration.currentPresentation || !originalRestoration.ordinaryPresentation ||
            !originalRestoration.ordinaryCurrentPresentation)
            return;
        global = wl_global_create(&display, &linura_display_manager_v1_interface, 1, this, bind);
    }
    ~Impl()
    {
        if (global)
            wl_global_destroy(global);
        while (!resources.empty())
            wl_resource_destroy(*resources.begin());
        for (auto &[native, client] : clients) {
            (void)native;
            wl_list_remove(&client->destroyed.link);
            client->alive = false;
            client->native = nullptr;
        }
    }
    static void release(wl_client *, wl_resource *resource)
    {
        wl_resource_destroy(resource);
    }
    static void destroyedResource(wl_resource *resource)
    {
        delete static_cast<Resource *>(wl_resource_get_user_data(resource));
    }
    template <typename T, typename... Args>
    T *make(const std::shared_ptr<Client> &client, const wl_interface &interface,
            const void *implementation, std::uint32_t id, Args &&...args)
    {
        if (!client->alive || client->resources >= MaxResources) {
            wl_client_post_no_memory(client->native);
            return nullptr;
        }
        auto value = std::make_unique<T>(*this, client, std::forward<Args>(args)...);
        auto *native = wl_resource_create(client->native, &interface, 1, id);
        if (!native) {
            wl_client_post_no_memory(client->native);
            return nullptr;
        }
        try {
            resources.insert(native);
        } catch (...) {
            wl_resource_destroy(native);
            throw;
        }
        ++client->resources;
        value->native = native;
        wl_resource_set_implementation(value->native, implementation,
                                       static_cast<Resource *>(value.get()), destroyedResource);
        return value.release();
    }
    static void clientDestroyed(wl_listener *listener, void *)
    {
        // Client is the listener's standard-layout owner; no PID, address or
        // connection identity is reused after this notification.
        auto *client = reinterpret_cast<Client *>(listener);
        auto &self = *client->owner;
        const auto found = self.clients.find(client->native);
        if (found == self.clients.end())
            return;
        const auto retained = found->second;
        (void)retained; // Keep the listener owner alive until callback completion.
        client->alive = false;
        wl_list_remove(&client->destroyed.link);
        // The compositor timer continues independently. Every old weak origin
        // is permanently ineligible for confirmation after connection death.
        self.clients.erase(client->native);
        client->native = nullptr;
    }
    static void bind(wl_client *native, void *data, std::uint32_t, std::uint32_t id)
    {
        auto &self = *static_cast<Impl *>(data);
        pid_t pid = 0;
        uid_t uid = 0;
        gid_t gid = 0;
        wl_client_get_credentials(native, &pid, &uid, &gid);
        (void)gid;
        if (pid <= 0 || uid != getuid()) {
            wl_client_post_implementation_error(native, "native display session unavailable");
            return;
        }
        try {
            auto found = self.clients.find(native);
            if (found == self.clients.end()) {
                const auto invocation = self.admitOwner(pid, uid);
                if (!invocation || std::all_of(invocation->begin(), invocation->end(),
                                               [](unsigned char byte) { return byte == 0; })) {
                    // Reject before accounting or installing a destroy listener.
                    // Ordinary clients cannot consume every protected-owner
                    // slot merely by binding the private advertised global.
                    wl_client_post_implementation_error(native, "native display owner unavailable");
                    return;
                }
                if (self.clients.size() >= MaxClients) {
                    wl_client_post_no_memory(native);
                    return;
                }
                auto client = std::make_shared<Client>();
                client->owner = &self;
                client->native = native;
                client->pid = pid;
                client->uid = uid;
                client->invocation = *invocation;
                client->destroyed.notify = clientDestroyed;
                found = self.clients.emplace(native, std::move(client)).first;
                wl_client_add_destroy_listener(native, &found->second->destroyed);
            }
            self.make<Manager>(found->second, linura_display_manager_v1_interface,
                               &managerImplementation, id);
        } catch (...) {
            wl_client_post_no_memory(native);
        }
    }
    static void snapshot(wl_client *client, wl_resource *resource, std::uint32_t id)
    {
        capture(client, resource, id, true);
    }
    static void topologySnapshot(wl_client *client, wl_resource *resource, std::uint32_t id)
    {
        capture(client, resource, id, false);
    }
    static void capture(wl_client *client, wl_resource *resource, std::uint32_t id, bool full)
    {
        auto &manager = object<Manager>(resource);
        auto &self = manager.owner;
        try {
            auto *result = self.make<SnapshotResource>(
                manager.client, linura_display_snapshot_v1_interface, &snapshotImplementation, id);
            if (result)
                sampleSnapshot(result, full);
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void sampleSnapshot(SnapshotResource *result, bool full)
    {
        auto &self = result->owner;
        const auto &client = result->client;
        if (!client->alive)
            return;
        try {
            const auto prior = std::move(result->captured);
            result->wake.reset();
            const auto at = self.backend.clock();
            const auto withinProbe = [&](ClockSample now) {
                return now.unixMs >= prior->at.unixMs && now.bootMs >= prior->at.bootMs &&
                       now.unixMs - prior->at.unixMs < 250 && now.bootMs - prior->at.bootMs < 250;
            };
            if (prior && (!at || !withinProbe(*at) ||
                          self.admitOwner(client->pid, client->uid) != client->invocation)) {
                linura_display_snapshot_v1_send_unavailable(result->native);
                return;
            }
            const auto sample = self.backend.snapshot();
            if (!at || !sample || sample->heads.empty() ||
                sample->heads.size() > DisplayTransaction::MaxHeads ||
                (!prior && client->snapshots >= MaxSnapshots) ||
                (prior && *sample != prior->sample)) {
                linura_display_snapshot_v1_send_unavailable(result->native);
                return;
            }
            result->captured = std::make_shared<Captured>(client, *sample, *at);
            // Check scheduling before starting a physical comparison. Running
            // the grant/KMS probes during a flip would itself block delivery of
            // the hardware event on this same compositor thread.
            const auto &proof = self.originalRestoration;
            if (full && !prior && proof.awaitPresentation) {
                const std::weak_ptr<Captured> pending = result->captured;
                result->wake = std::make_shared<const std::function<void()>>([result, pending] {
                    if (!pending.expired())
                        sampleSnapshot(result, true);
                });
                if (proof.awaitPresentation(result->wake)) {
                    const auto phase = self.startup.phase();
                    if (phase != 4 && phase != 5) {
                        result->wake.reset();
                        result->captured.reset();
                        linura_display_snapshot_v1_send_unavailable(result->native);
                    }
                    return;
                }
                result->wake.reset();
            }
            // Topology never drives presentation gates. A deferred full read
            // still obtains every independent proof from scratch at delivery.
            const auto presentation = full ? proof.presentation() : std::nullopt;
            const auto handoff = full ? proof.handoffPresentation() : std::nullopt;
            const auto current = full ? proof.currentPresentation() : std::nullopt;
            const auto ordinary = full ? proof.ordinaryPresentation() : std::nullopt;
            const auto ordinaryCurrent = full ? proof.ordinaryCurrentPresentation() : std::nullopt;
            const auto completed = self.backend.clock();
            if (!completed || completed->unixMs < at->unixMs || completed->bootMs < at->bootMs ||
                completed->unixMs - at->unixMs >= 2000 || completed->bootMs - at->bootMs >= 2000 ||
                (prior && ((!current && !ordinaryCurrent) || !withinProbe(*completed))) ||
                (presentation && (presentation->empty() || presentation->size() > 16 * 1024)) ||
                (handoff && (handoff->empty() || handoff->size() > 16 * 1024)) ||
                (current && (current->empty() || current->size() > 16 * 1024)) ||
                (ordinary && (ordinary->empty() || ordinary->size() > 16 * 1024)) ||
                (presentation && handoff) || (current && (presentation || handoff)) ||
                (ordinary && (presentation || handoff || current)) ||
                (ordinaryCurrent &&
                 (ordinaryCurrent->empty() || ordinaryCurrent->size() > 16 * 1024 || presentation ||
                  handoff || current || ordinary))) {
                linura_display_snapshot_v1_send_unavailable(result->native);
                return;
            }
            const auto startupPhase = self.startup.phase();
            linura_display_snapshot_v1_send_identity(
                result->native, self.identity.compositorInstance.c_str(),
                self.identity.upstreamCommit.c_str(), self.identity.integrationDigest.c_str(),
                high(sample->generation), low(sample->generation), high(sample->securityEpoch),
                low(sample->securityEpoch), high(at->unixMs), low(at->unixMs), high(at->bootMs),
                low(at->bootMs), static_cast<std::uint32_t>(sample->coverage),
                self.service.fenced() || startupPhase != 1 ? 1U : 0U, startupPhase);
            for (std::size_t i = 0; i < sample->heads.size(); ++i) {
                const auto &head = sample->heads[i];
                const auto name = self.outputName(head.key);
                if (!name || name->empty() || name->size() > 128 ||
                    head.modes.size() > DisplayTransaction::MaxModes) {
                    linura_display_snapshot_v1_send_unavailable(result->native);
                    return;
                }
                auto *wire = self.make<HeadResource>(client, linura_display_head_v1_interface,
                                                     &headImplementation, 0);
                if (!wire)
                    return;
                wire->captured = result->captured;
                wire->index = i;
                linura_display_snapshot_v1_send_head(
                    result->native, wire->native, high(head.key.handle), low(head.key.handle),
                    high(head.key.generation), low(head.key.generation), name->c_str());
                for (const auto &mode : head.modes)
                    linura_display_head_v1_send_mode(wire->native, mode.width, mode.height,
                                                     mode.refreshMilliHz);
                const auto &current = head.current;
                linura_display_head_v1_send_current(
                    wire->native, current.enabled ? 1U : 0U, current.mode.width,
                    current.mode.height, current.mode.refreshMilliHz, current.scaleMilli,
                    nativeScaleBits(current.scaleMilli), current.transform, current.x, current.y,
                    head.powered ? 1U : 0U, head.covered ? 1U : 0U);
                if (current.mirror)
                    linura_display_head_v1_send_mirror(
                        wire->native, high(current.mirror->handle), low(current.mirror->handle),
                        high(current.mirror->generation), low(current.mirror->generation));
                linura_display_head_v1_send_recovery_witness(
                    wire->native, head.linuraOwned ? 1U : 0U, head.ownedTargetWitness.c_str(),
                    head.baseRuleWitness.c_str(), head.outputIdentityWitness.c_str());
                linura_display_head_v1_send_done(wire->native);
            }
            if (presentation)
                linura_display_snapshot_v1_send_original_restoration_presentation(
                    result->native, presentation->c_str());
            if (handoff)
                linura_display_snapshot_v1_send_native_handoff_presentation(result->native,
                                                                            handoff->c_str());
            if (current)
                linura_display_snapshot_v1_send_native_current_presentation(result->native,
                                                                            current->c_str());
            if (ordinary)
                linura_display_snapshot_v1_send_ordinary_handoff_presentation(result->native,
                                                                              ordinary->c_str());
            if (ordinaryCurrent)
                linura_display_snapshot_v1_send_ordinary_current_presentation(
                    result->native, ordinaryCurrent->c_str());
            result->configurable = full;
            linura_display_snapshot_v1_send_done(result->native);
        } catch (...) {
            wl_client_post_no_memory(client->native);
        }
    }
    static void attempt(wl_client *client, wl_resource *resource, std::uint32_t id,
                        const char *transaction, const char *effect, const char *dispatch,
                        std::uint32_t deadlineHi, std::uint32_t deadlineLo)
    {
        auto &manager = object<Manager>(resource);
        try {
            auto *result = manager.owner.make<Attempt>(
                manager.client, linura_display_attempt_v1_interface, &attemptImplementation, id);
            if (!result)
                return;
            if (!scalar(transaction, 256, false) || !scalar(effect, 64, true) ||
                !scalar(dispatch, 64, true) || strnlen(effect, 65) != 64 ||
                strnlen(dispatch, 65) != 64) {
                result->deny();
                return;
            }
            result->bound = {transaction, effect, dispatch,
                             (static_cast<std::uint64_t>(deadlineHi) << 32) | deadlineLo};
            result->used = manager.owner.service.status(result->bound).has_value() ||
                           manager.owner.originalRestoration.status(result->bound).has_value();
            result->status();
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void configure(wl_client *, wl_resource *resource, wl_resource *snapshot)
    {
        auto &attempt = object<Attempt>(resource);
        if (attempt.used || attempt.invalid || attempt.captured ||
            !wl_resource_instance_of(snapshot, &linura_display_snapshot_v1_interface,
                                     &snapshotImplementation) ||
            wl_resource_get_client(resource) != wl_resource_get_client(snapshot)) {
            attempt.deny();
            return;
        }
        auto &sample = object<SnapshotResource>(snapshot);
        if (!sample.configurable || !sample.captured || sample.client != attempt.client) {
            attempt.deny();
            return;
        }
        attempt.captured = sample.captured;
    }
    static HeadResource *headFor(Attempt &attempt, wl_resource *head)
    {
        if (!head || !attempt.captured || attempt.used || attempt.invalid ||
            !wl_resource_instance_of(head, &linura_display_head_v1_interface, &headImplementation))
            return nullptr;
        auto *value = &object<HeadResource>(head);
        return value->client == attempt.client && value->captured == attempt.captured ? value
                                                                                      : nullptr;
    }
    static void enable(wl_client *client, wl_resource *resource, wl_resource *head,
                       std::int32_t width, std::int32_t height, std::int32_t refresh,
                       std::uint32_t scale, std::uint32_t transform, std::int32_t x, std::int32_t y,
                       wl_resource *mirror)
    {
        auto &attempt = object<Attempt>(resource);
        try {
            const auto *native = headFor(attempt, head);
            const auto *source = mirror ? headFor(attempt, mirror) : nullptr;
            if (!native || (mirror && !source)) {
                attempt.deny();
                return;
            }
            const auto key = native->captured->sample.heads[native->index].key;
            Target target{key, true, Mode{width, height, refresh}, scale, transform, x, y, {}};
            if (source)
                target.mirror = source->captured->sample.heads[source->index].key;
            if (!attempt.targets.emplace(key, target).second)
                attempt.deny();
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void disable(wl_client *client, wl_resource *resource, wl_resource *head)
    {
        auto &attempt = object<Attempt>(resource);
        try {
            const auto *native = headFor(attempt, head);
            if (!native) {
                attempt.deny();
                return;
            }
            Target target;
            target.output = native->captured->sample.heads[native->index].key;
            if (!attempt.targets.emplace(target.output, target).second)
                attempt.deny();
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void apply(wl_client *client, wl_resource *resource, wl_resource *protection)
    {
        auto &attempt = object<Attempt>(resource);
        if (attempt.used || attempt.invalid || attempt.owner.startup.phase() != 1 ||
            !attempt.captured || attempt.owner.origins.contains(attempt.bound.transaction)) {
            attempt.deny();
            return;
        }
        attempt.used = true; // Before constructing a potentially effectful call.
        try {
            const auto invocation =
                attempt.owner.admitOwner(attempt.client->pid, attempt.client->uid);
            if (!invocation || *invocation != attempt.client->invocation) {
                attempt.deny();
                return;
            }
            std::fputs("linura-s21-display: compositor-apply-received\n", stderr);
            Layout baseline, desired;
            for (const auto &head : attempt.captured->sample.heads)
                baseline.push_back(head.current);
            for (const auto &[key, target] : attempt.targets) {
                (void)key;
                desired.push_back(target);
            }
            if (!DisplayTransaction::validLayout(desired, attempt.captured->sample)) {
                attempt.deny();
                return;
            }
            if (attempt.owner.origins.size() >= CompositorDisplayService::MaxReservations) {
                attempt.deny();
                return;
            }
            auto fence = ProtectedWireEndpoint::reserveMutation(
                protection, client, attempt.bound, baseline, desired, attempt.captured->sample,
                attempt.captured->at);
            if (!fence) {
                std::fputs("linura-s21-display: compositor-apply-fence\n", stderr);
                attempt.deny();
                return;
            }
            attempt.owner.origins.emplace(attempt.bound.transaction,
                                          Origin{attempt.client, *invocation});
            const auto outcome = attempt.owner.service.begin(
                attempt.bound, baseline, desired, attempt.captured->sample, attempt.captured->at,
                std::move(fence));
            if (outcome == CompositorDisplayService::Begin::Rejected)
                std::fputs("linura-s21-display: compositor-apply-rejected\n", stderr);
            if (!attempt.owner.service.status(attempt.bound))
                attempt.owner.origins.erase(attempt.bound.transaction);
            attempt.status();
        } catch (...) {
            // A retained reservation remains queryable. Memory/transport loss
            // after entry never becomes a definite pre-dispatch rejection.
            wl_client_post_no_memory(client);
        }
    }
    static void applySuccessor(wl_client *client, wl_resource *resource, int descriptor,
                               wl_resource *protection)
    {
        OwnedNativeFd preparation(descriptor);
        auto &attempt = object<Attempt>(resource);
        if (attempt.used || attempt.invalid || attempt.owner.startup.phase() != 5 ||
            !attempt.captured || attempt.owner.origins.contains(attempt.bound.transaction)) {
            attempt.deny();
            return;
        }
        attempt.used = true; // Before constructing a potentially effectful call.
        try {
            const auto invocation =
                attempt.owner.admitOwner(attempt.client->pid, attempt.client->uid);
            if (!invocation || *invocation != attempt.client->invocation) {
                attempt.deny();
                return;
            }
            Layout baseline, desired;
            for (const auto &head : attempt.captured->sample.heads)
                baseline.push_back(head.current);
            for (const auto &[key, target] : attempt.targets) {
                (void)key;
                desired.push_back(target);
            }
            if (!DisplayTransaction::validLayout(desired, attempt.captured->sample)) {
                attempt.deny();
                return;
            }
            if (attempt.owner.origins.size() >= CompositorDisplayService::MaxReservations) {
                attempt.deny();
                return;
            }
            auto fence = ProtectedWireEndpoint::reserveSuccessorMutation(
                protection, client, std::move(preparation), attempt.bound, baseline, desired,
                attempt.captured->sample, attempt.captured->at);
            if (!fence) {
                attempt.deny();
                return;
            }
            attempt.owner.origins.emplace(attempt.bound.transaction,
                                          Origin{attempt.client, *invocation, true});
            (void)attempt.owner.service.begin(attempt.bound, baseline, desired,
                                              attempt.captured->sample, attempt.captured->at,
                                              std::move(fence));
            if (!attempt.owner.service.status(attempt.bound))
                attempt.owner.origins.erase(attempt.bound.transaction);
            attempt.status();
        } catch (...) {
            // A retained reservation remains queryable. Memory/transport loss
            // after entry never becomes a definite pre-dispatch rejection.
            wl_client_post_no_memory(client);
        }
    }
    static void restoreOriginal(wl_client *client, wl_resource *resource, int descriptor,
                                wl_resource *protection)
    {
        OwnedNativeFd grant{descriptor};
        auto &attempt = object<Attempt>(resource);
        if (attempt.used || attempt.invalid || attempt.owner.startup.phase() != 2 ||
            !attempt.captured || attempt.owner.origins.contains(attempt.bound.transaction)) {
            attempt.deny();
            return;
        }
        attempt.used = true;
        try {
            const auto invocation =
                attempt.owner.admitOwner(attempt.client->pid, attempt.client->uid);
            if (!invocation || *invocation != attempt.client->invocation) {
                attempt.deny();
                return;
            }
            Layout desired;
            for (const auto &[key, target] : attempt.targets) {
                (void)key;
                desired.push_back(target);
            }
            if (!DisplayTransaction::validLayout(desired, attempt.captured->sample)) {
                attempt.deny();
                return;
            }
            if (attempt.owner.origins.size() >= CompositorDisplayService::MaxReservations) {
                attempt.deny();
                return;
            }
            attempt.owner.origins.emplace(attempt.bound.transaction,
                                          Origin{attempt.client, *invocation});
            const auto phase = attempt.owner.originalRestoration.dispatch(
                std::move(grant), attempt.bound, desired, attempt.captured->sample,
                attempt.captured->at, protection, client);
            if (!phase || *phase < 1 || *phase > 8) {
                attempt.deny();
                return;
            }
            linura_display_attempt_v1_send_status(attempt.native, *phase);
        } catch (...) {
            // The endpoint/reservation remains consumed on an uncertain return.
            wl_client_post_no_memory(client);
        }
    }
    static void adoptKept(wl_client *client, wl_resource *resource, int descriptor,
                          wl_resource *protection, const char *material,
                          std::uint32_t sampledBootHi, std::uint32_t sampledBootLo)
    {
        OwnedNativeFd grant{descriptor};
        auto &attempt = object<Attempt>(resource);
        const auto phase = attempt.owner.startup.phase();
        constexpr std::size_t maxMaterial = 16 * 1024;
        const std::size_t size = material ? strnlen(material, maxMaterial + 1) : 0;
        if (attempt.used || attempt.invalid || (phase != 2 && phase != 3) || !attempt.captured ||
            size == 0 || size > maxMaterial ||
            attempt.owner.origins.contains(attempt.bound.transaction) ||
            attempt.owner.origins.size() >= CompositorDisplayService::MaxReservations) {
            attempt.deny();
            return;
        }
        attempt.used = true;
        try {
            const auto invocation =
                attempt.owner.admitOwner(attempt.client->pid, attempt.client->uid);
            if (!invocation || *invocation != attempt.client->invocation) {
                attempt.deny();
                return;
            }
            Layout baseline, desired;
            for (const auto &head : attempt.captured->sample.heads)
                baseline.push_back(head.current);
            for (const auto &[key, target] : attempt.targets) {
                (void)key;
                desired.push_back(target);
            }
            const auto sampledBoot =
                (static_cast<std::uint64_t>(sampledBootHi) << 32U) | sampledBootLo;
            auto fence = ProtectedWireEndpoint::reserveKeptAdoption(
                protection, client, std::move(grant), attempt.bound, baseline, desired,
                attempt.captured->sample, attempt.captured->at, std::string_view(material, size),
                sampledBoot);
            if (!fence) {
                linura_display_attempt_v1_send_status(attempt.native, 7);
                return;
            }
            attempt.owner.origins.emplace(attempt.bound.transaction,
                                          Origin{attempt.client, *invocation, false, true});
            if (attempt.owner.service.begin(attempt.bound, baseline, desired,
                                            attempt.captured->sample, attempt.captured->at,
                                            std::move(fence)) !=
                CompositorDisplayService::Begin::Started) {
                linura_display_attempt_v1_send_status(attempt.native, 7);
                return;
            }
            attempt.status();
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void confirm(wl_client *, wl_resource *resource)
    {
        auto &attempt = object<Attempt>(resource);
        const auto phase = attempt.owner.startup.phase();
        const auto origin = attempt.owner.origins.find(attempt.bound.transaction);
        const bool admitted = phase == 1 || (phase == 4 && origin != attempt.owner.origins.end() &&
                                             origin->second.successor);
        if (attempt.invalid || !admitted || !attempt.original()) {
            attempt.deny();
            return;
        }
        (void)attempt.owner.service.confirm(attempt.bound);
        attempt.status();
    }
    static void finishKeptAdoption(wl_client *, wl_resource *resource)
    {
        auto &attempt = object<Attempt>(resource);
        const auto origin = attempt.owner.origins.find(attempt.bound.transaction);
        if (attempt.invalid || !attempt.used || origin == attempt.owner.origins.end() ||
            !origin->second.keptAdoption || !attempt.original()) {
            attempt.deny();
            return;
        }
        (void)attempt.owner.service.confirmKeptAdoption(attempt.bound);
        attempt.status();
    }
    static void retireKeptPredecessor(wl_client *, wl_resource *resource, const char *dispatch,
                                      const char *comparison)
    {
        auto &attempt = object<Attempt>(resource);
        const auto origin = attempt.owner.origins.find(attempt.bound.transaction);
        if (attempt.invalid || !attempt.used || !dispatch || strnlen(dispatch, 65) != 64 ||
            origin == attempt.owner.origins.end() || !origin->second.keptAdoption ||
            !attempt.original() || !scalar(comparison, 64, true) || strnlen(comparison, 65) != 64 ||
            !attempt.owner.service.retireKeptPredecessor(attempt.bound, dispatch, comparison)) {
            attempt.deny();
            return;
        }
        attempt.status();
    }
    static void restore(wl_client *, wl_resource *resource)
    {
        auto &attempt = object<Attempt>(resource);
        if (attempt.invalid || !attempt.original()) {
            attempt.deny();
            return;
        }
        (void)attempt.owner.service.restore(attempt.bound);
        attempt.status();
    }
    static void status(wl_client *, wl_resource *resource)
    {
        object<Attempt>(resource).status();
    }
    static void admitStartup(wl_client *, wl_resource *resource, int32_t descriptor,
                             uint32_t ordinary, uint32_t guardPid, const char *root,
                             const char *instance)
    {
        bool transferred = false;
        try {
            auto &manager = object<Manager>(resource);
            auto &self = manager.owner;
            const auto fresh = self.admitOwner(manager.client->pid, manager.client->uid);
            if (manager.client->alive && fresh && *fresh == manager.client->invocation &&
                ordinary <= 1 && guardPid != 0 && root && strnlen(root, 37) == 36 &&
                ReplacementProtectionFences::validInvocation(root) && instance &&
                strnlen(instance, 37) == 36 && self.identity.compositorInstance == instance)
                transferred = self.startup.admit(descriptor, ordinary == 1, guardPid, root);
        } catch (...) {
            // No diagnostics contain private identities. Failure remains fenced.
        }
        if (!transferred && descriptor >= 0)
            close(descriptor);
    }
    static void admitReplacement(wl_client *, wl_resource *resource, int32_t descriptor,
                                 uint32_t guardPid, const char *root, const char *instance)
    {
        bool transferred = false;
        try {
            auto &manager = object<Manager>(resource);
            auto &self = manager.owner;
            const auto fresh = self.admitOwner(manager.client->pid, manager.client->uid);
            if (manager.client->alive && fresh && *fresh == manager.client->invocation &&
                guardPid != 0 && instance && strnlen(instance, 37) == 36 && root &&
                strnlen(root, 37) == 36 && ReplacementProtectionFences::validInvocation(root) &&
                self.identity.compositorInstance == instance)
                transferred = self.startup.admitReplacement(descriptor, guardPid, root);
        } catch (...) {
            // Preserve opacity, original terminal admission and every spent slot.
        }
        if (!transferred && descriptor >= 0)
            close(descriptor);
    }
    static void replacement(wl_client *client, wl_resource *resource, uint32_t id)
    {
        auto &manager = object<Manager>(resource);
        auto &self = manager.owner;
        Resource *result = nullptr;
        try {
            result = self.make<Resource>(manager.client,
                                         linura_display_replacement_protection_v1_interface,
                                         &replacementImplementation, id);
            if (!result)
                return;
            const auto at = self.backend.clock();
            const auto fresh = self.admitOwner(manager.client->pid, manager.client->uid);
            const auto state = self.startup.replacement();
            const auto completed = self.backend.clock();
            if (!manager.client->alive || !fresh || *fresh != manager.client->invocation || !at ||
                !completed || at->unixMs == 0 || at->bootMs == 0 ||
                completed->unixMs < at->unixMs || completed->bootMs < at->bootMs ||
                completed->unixMs - at->unixMs >= 2000 || completed->bootMs - at->bootMs >= 2000 ||
                (state.first != 0 && state.first != 1 && state.first != 3) ||
                (state.first == 0 ? !state.second.empty()
                                  : !ReplacementProtectionFences::validInvocation(state.second))) {
                linura_display_replacement_protection_v1_send_unavailable(result->native);
                return;
            }
            linura_display_replacement_protection_v1_send_state(
                result->native, state.second.c_str(), state.first, high(at->unixMs),
                low(at->unixMs), high(at->bootMs), low(at->bootMs));
        } catch (...) {
            if (result)
                linura_display_replacement_protection_v1_send_unavailable(result->native);
            else
                wl_client_post_no_memory(client);
        }
    }
    static void keptAdoptionPresentation(wl_client *client, wl_resource *resource, uint32_t id)
    {
        auto &manager = object<Manager>(resource);
        auto &self = manager.owner;
        Resource *result = nullptr;
        try {
            result =
                self.make<Resource>(manager.client, linura_kept_adoption_observation_v1_interface,
                                    &keptAdoptionObservationImplementation, id);
            if (!result)
                return;
            const auto peer = self.admitOwner(manager.client->pid, manager.client->uid);
            if (manager.client->alive && peer && *peer == manager.client->invocation) {
                const auto sample = self.originalRestoration.keptAdoptionPresentation();
                if (sample && !sample->empty() && sample->size() <= 16 * 1024 &&
                    self.admitOwner(manager.client->pid, manager.client->uid) == peer) {
                    linura_kept_adoption_observation_v1_send_sample(result->native,
                                                                    sample->c_str());
                    return;
                }
            }
            linura_kept_adoption_observation_v1_send_unavailable(result->native);
        } catch (...) {
            if (result)
                linura_kept_adoption_observation_v1_send_unavailable(result->native);
            else
                wl_client_post_no_memory(client);
        }
    }
    static const struct linura_kept_adoption_observation_v1_interface
        keptAdoptionObservationImplementation;
    static const struct linura_display_manager_v1_interface managerImplementation;
    static const struct linura_display_snapshot_v1_interface snapshotImplementation;
    static const struct linura_display_head_v1_interface headImplementation;
    static const struct linura_display_attempt_v1_interface attemptImplementation;
    static const struct linura_display_replacement_protection_v1_interface
        replacementImplementation;
};
const struct linura_display_manager_v1_interface WireEndpoint::Impl::managerImplementation
{
    release, snapshot, attempt, admitStartup, admitReplacement, replacement,
        keptAdoptionPresentation, topologySnapshot, recoverLockSurfaces
};
const struct linura_display_snapshot_v1_interface WireEndpoint::Impl::snapshotImplementation
{
    release
};
const struct linura_display_head_v1_interface WireEndpoint::Impl::headImplementation
{
    release
};
const struct linura_display_attempt_v1_interface WireEndpoint::Impl::attemptImplementation
{
    release, configure, enable, disable, apply, confirm, restore, status, restoreOriginal,
        applySuccessor, adoptKept, finishKeptAdoption, retireKeptPredecessor
};
const struct linura_display_replacement_protection_v1_interface
    WireEndpoint::Impl::replacementImplementation
{
    release
};
const struct linura_kept_adoption_observation_v1_interface
    WireEndpoint::Impl::keptAdoptionObservationImplementation
{
    release
};

WireEndpoint::WireEndpoint(wl_display &display, Backend &backend, CompositorDisplayService &service,
                           NativeBuildIdentity identity, OutputName names, AdmitOwner admission,
                           NativeStartupPort startup, NativeOriginalRestorationPort original)
    : impl_(std::make_unique<Impl>(display, backend, service, std::move(identity), std::move(names),
                                   std::move(admission), std::move(startup), std::move(original)))
{}
WireEndpoint::~WireEndpoint() = default;
void WireEndpoint::bindLockRecovery(RecoverSurfaces recover)
{
    impl_->recoverSurfaces = std::move(recover);
}
void WireEndpoint::lockStarted(wl_client *native)
{
    const auto found = impl_->clients.find(native);
    if (found == impl_->clients.end())
        return;
    const auto &client = found->second;
    impl_->lockOwner = {client, impl_->pinOwner(*client), false};
}
void WireEndpoint::lockRendered()
{
    if (impl_->lockOwner.client && impl_->lockOwner.client->alive)
        impl_->lockOwner.rendered = true;
}
void WireEndpoint::lockReleased()
{
    impl_->lockOwner = {};
}
bool WireEndpoint::hasManagedLock() const
{
    return impl_->lockOwner.client != nullptr;
}
bool WireEndpoint::isReplacementLockOwner(wl_client *native) const
{
    const auto &owner = impl_->lockOwner;
    const auto &client = owner.client;
    pollfd descriptor{owner.process.get(), POLLIN, 0};
    if (!native || !owner.replacement || !client || !client->alive || client->native != native ||
        descriptor.fd < 0)
        return false;
    try {
        return impl_->admitOwner(client->pid, client->uid) == client->invocation &&
               poll(&descriptor, 1, 0) == 0;
    } catch (...) {
        return false;
    }
}
bool WireEndpoint::available() const noexcept
{
    return impl_->global != nullptr;
}

} // namespace Linura::HyprlandDisplay
