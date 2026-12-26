#include "protected_wire.h"
#include "sealed_native_material.h"
#include "ordinary_release_intent.h"
#include "linura-protected-display-v1-server-protocol.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <utility>
#include <unistd.h>
#include <wayland-server-core.h>

namespace Linura::HyprlandDisplay {
namespace {
std::uint64_t joined(std::uint32_t high, std::uint32_t low)
{
    return (static_cast<std::uint64_t>(high) << 32U) | low;
}
bool digest(const char *value)
{
    return value && strnlen(value, 65) == 64 &&
           std::any_of(value, value + 64, [](char c) { return c != '0'; }) &&
           std::all_of(value, value + 64,
                       [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); });
}
bool instance(const std::string &value)
{
    if (value.size() != 36)
        return false;
    bool nonzero = false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-')
                return false;
        } else {
            if (!((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f')))
                return false;
            nonzero = nonzero || value[i] != '0';
        }
    }
    return nonzero;
}
} // namespace
class ProtectedWireEndpoint::Impl final
{
  public:
    struct Peer final
    {
        pid_t pid = 0;
        uid_t uid = 0;
        WireEndpoint::OwnerInvocation invocation{};
    };
    struct PendingCurrent final
    {
        OwnedNativeFd descriptor;
        std::string digest;
        ClockSample started;
        std::shared_ptr<const std::function<void()>> wake;
        wl_event_source *expiry = nullptr;
        PendingCurrent(OwnedNativeFd fd, const char *value, ClockSample clock)
            : descriptor(std::move(fd)), digest(value), started(clock)
        {}
        // The native ACK ceiling starts at request receipt, before owner
        // admission. The sealed preparation expiry is checked independently.
        int remainingMs() const
        {
            const auto now = compositorClock();
            if (!now || now->unixMs < started.unixMs || now->bootMs < started.bootMs)
                return 0;
            const auto elapsed =
                std::max(now->unixMs - started.unixMs, now->bootMs - started.bootMs);
            return elapsed < 1000 ? static_cast<int>(1000 - elapsed) : 0;
        }
        ~PendingCurrent()
        {
            if (expiry)
                wl_event_source_remove(expiry);
        }
    };
    struct State final
    {
        std::unique_ptr<ProtectedScene> scene;
        std::shared_ptr<PendingCurrent> pending;
        bool closed = false;
        void close() noexcept
        {
            if (closed)
                return;
            closed = true;
            pending.reset();
            if (scene)
                scene->close();
        }
        ~State()
        {
            close();
        }
    };
    struct Resource
    {
        Impl &owner;
        Peer peer;
        wl_resource *native = nullptr;
        Resource(Impl &parent, Peer identity) : owner(parent), peer(identity) {}
        virtual ~Resource()
        {
            if (native)
                owner.resources.erase(native);
        }
    };
    struct Manager final : Resource
    {
        using Resource::Resource;
    };
    struct Interaction final : Resource
    {
        using Resource::Resource;
        std::shared_ptr<State> state;
        ~Interaction() override
        {
            if (state)
                state->close();
        }
    };
    struct Surface final : Resource
    {
        using Resource::Resource;
        std::shared_ptr<State> state;
        OutputKey output;
        ~Surface() override
        {
            if (state)
                state->close();
        }
    };
    WireEndpoint::AdmitOwner admit;
    Begin begin;
    wl_global *global = nullptr;
    std::set<wl_resource *> resources;
    Impl(wl_display &display, WireEndpoint::AdmitOwner admission, Begin factory)
        : admit(std::move(admission)), begin(std::move(factory))
    {
        if (getuid() == 0 || getuid() != geteuid() || !admit || !begin)
            return;
        global = wl_global_create(&display, &linura_protected_display_manager_v1_interface, 1, this,
                                  bind);
    }
    ~Impl()
    {
        if (global)
            wl_global_destroy(global);
        while (!resources.empty())
            wl_resource_destroy(*resources.begin());
    }
    template <typename T> static T &object(wl_resource *resource)
    {
        return *static_cast<T *>(static_cast<Resource *>(wl_resource_get_user_data(resource)));
    }
    template <typename T>
    bool publish(std::unique_ptr<T> value, wl_client *client, const wl_interface &interface,
                 std::uint32_t id, const void *implementation)
    {
        if (resources.size() >= 128)
            return false;
        value->native = wl_resource_create(client, &interface, 1, id);
        if (!value->native)
            return false;
        try {
            resources.insert(value->native);
        } catch (...) {
            wl_resource_destroy(value->native);
            value->native = nullptr;
            return false;
        }
        auto *resource = value->native;
        wl_resource_set_implementation(
            resource, implementation, value.release(), [](wl_resource *res) {
                delete static_cast<Resource *>(wl_resource_get_user_data(res));
            });
        return true;
    }
    bool current(const Resource &value)
    {
        const auto now = admit(value.peer.pid, value.peer.uid);
        return now && *now == value.peer.invocation;
    }
    bool current(const Interaction &interaction)
    {
        return interaction.state && !interaction.state->pending &&
               current(static_cast<const Resource &>(interaction));
    }
    static void destroy(wl_client *, wl_resource *resource)
    {
        wl_resource_destroy(resource);
    }
    static void bind(wl_client *client, void *data, std::uint32_t, std::uint32_t id)
    {
        auto &owner = *static_cast<Impl *>(data);
        Peer peer;
        gid_t gid = 0;
        wl_client_get_credentials(client, &peer.pid, &peer.uid, &gid);
        try {
            const auto identity = owner.admit(peer.pid, peer.uid);
            if (!identity || peer.pid <= 1 || peer.uid != getuid() ||
                std::all_of(identity->begin(), identity->end(),
                            [](auto byte) { return byte == 0; })) {
                wl_client_post_implementation_error(client,
                                                    "Protected display owner admission denied");
                return;
            }
            peer.invocation = *identity;
            if (!owner.publish(std::make_unique<Manager>(owner, peer), client,
                               linura_protected_display_manager_v1_interface, id, &managerImpl))
                wl_client_post_no_memory(client);
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void publishInteraction(wl_client *client, wl_resource *resource, std::uint32_t id,
                                   std::optional<ProtectedInteraction::Scope> scope)
    {
        auto &manager = object<Manager>(resource);
        try {
            auto value = std::make_unique<Interaction>(manager.owner, manager.peer);
            value->state = std::make_shared<State>();
            auto state = value->state;
            if (!manager.owner.publish(std::move(value), client,
                                       linura_protected_display_interaction_v1_interface, id,
                                       &interactionImpl)) {
                wl_client_post_no_memory(client);
                return;
            }
            auto *created = wl_client_get_object(client, id);
            if (scope && manager.owner.current(manager))
                state->scene = manager.owner.begin(*scope);
            if (!state->scene) {
                std::fputs("linura-s21-display: compositor-wire-begin\n", stderr);
                linura_protected_display_interaction_v1_send_denied(created);
            } else
                std::fputs("linura-s21-display: compositor-scene-admitted\n", stderr);
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void beginInteraction(wl_client *client, wl_resource *resource, std::uint32_t id,
                                 const char *scope, std::uint32_t purpose, std::uint32_t high,
                                 std::uint32_t low, std::uint32_t bootHigh, std::uint32_t bootLow)
    {
        try {
            std::optional<ProtectedInteraction::Scope> requested;
            if (digest(scope) &&
                (purpose <= 3 ||
                 purpose ==
                     static_cast<std::uint32_t>(ProtectedInteraction::Purpose::SetBacklight) ||
                 purpose ==
                     static_cast<std::uint32_t>(ProtectedInteraction::Purpose::ReviewStorage)) &&
                joined(high, low) != 0 && joined(bootHigh, bootLow) != 0)
                requested = ProtectedInteraction::Scope{
                    scope, static_cast<ProtectedInteraction::Purpose>(purpose), joined(high, low),
                    joined(bootHigh, bootLow)};
            publishInteraction(client, resource, id, std::move(requested));
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void beginKeptAdoption(wl_client *client, wl_resource *resource, std::uint32_t id,
                                  const char *scope, const char *material, const char *root,
                                  std::uint32_t basis, std::uint32_t epochHi, std::uint32_t epochLo,
                                  std::uint32_t high, std::uint32_t low, std::uint32_t bootHigh,
                                  std::uint32_t bootLow)
    {
        try {
            std::optional<ProtectedInteraction::Scope> requested;
            const auto epoch = joined(epochHi, epochLo);
            if (digest(scope) && digest(material) && root && strnlen(root, 37) == 36 &&
                instance(root) && basis <= 1 && epoch != 0 &&
                epoch != std::numeric_limits<std::uint64_t>::max() && joined(high, low) != 0 &&
                joined(bootHigh, bootLow) != 0)
                requested = ProtectedInteraction::Scope{
                    scope, ProtectedInteraction::Purpose::KeptAdoption, joined(high, low),
                    joined(bootHigh, bootLow),
                    KeptAdoptionReviewProtection{
                        basis == 0 ? KeptAdoptionReviewProtection::Basis::StartupRecovery
                                   : KeptAdoptionReviewProtection::Basis::ReplacementRecovery,
                        root, epoch, material}};
            publishInteraction(client, resource, id, std::move(requested));
        } catch (...) {
            wl_client_post_no_memory(client);
        }
    }
    static void getSurface(wl_client *client, wl_resource *resource, std::uint32_t id,
                           wl_resource *surface, std::uint32_t hi, std::uint32_t lo,
                           std::uint32_t genHi, std::uint32_t genLo)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            auto value = std::make_unique<Surface>(interaction.owner, interaction.peer);
            value->state = interaction.state;
            value->output = {joined(hi, lo), joined(genHi, genLo)};
            auto *retained = value.get();
            if (!interaction.owner.publish(std::move(value), client,
                                           linura_protected_display_surface_v1_interface, id,
                                           &surfaceImpl)) {
                wl_client_post_no_memory(client);
                return;
            }
            const auto state = retained->state;
            if (!state || !state->scene || state->closed || !surface ||
                wl_resource_get_client(surface) != client ||
                !interaction.owner.current(interaction) ||
                !state->scene->attach(
                    retained->output, surface,
                    [weak = std::weak_ptr<State>(state), native = retained->native](
                        std::uint32_t serial, std::uint32_t width, std::uint32_t height) {
                        const auto live = weak.lock();
                        if (!live || live->closed)
                            return;
                        if (serial == 0 || width == 0 || height == 0 || width > 32768 ||
                            height > 32768) {
                            live->close();
                            return;
                        }
                        linura_protected_display_surface_v1_send_configure(native, serial, width,
                                                                           height);
                    })) {
                std::fputs("linura-s21-display: compositor-wire-attach\n", stderr);
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            } else
                std::fputs("linura-s21-display: compositor-surface-attached\n", stderr);
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            wl_client_post_no_memory(client);
        }
    }
    static void acknowledge(wl_client *, wl_resource *resource, std::uint32_t serial)
    {
        auto &surface = object<Surface>(resource);
        try {
            if (!surface.state || !surface.state->scene || surface.state->closed ||
                !surface.owner.current(surface) ||
                !surface.state->scene->acknowledge(surface.output, serial)) {
                std::fputs("linura-s21-display: compositor-wire-ack\n", stderr);
                if (surface.state)
                    surface.state->close();
            } else
                std::fputs("linura-s21-display: compositor-surface-acked\n", stderr);
        } catch (...) {
            if (surface.state)
                surface.state->close();
        }
    }
    static void status(wl_client *, wl_resource *resource)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            const auto facts =
                state && state->scene && !state->closed && interaction.owner.current(interaction)
                    ? state->scene->status()
                    : std::nullopt;
            if (!facts || !instance(facts->compositor) || facts->topology == 0 ||
                facts->topology == std::numeric_limits<std::uint64_t>::max() || facts->epoch == 0 ||
                facts->epoch == std::numeric_limits<std::uint64_t>::max() ||
                static_cast<unsigned>(facts->phase) >
                    static_cast<unsigned>(ProtectedInteraction::Phase::Cancelled)) {
                std::fputs("linura-s21-display: compositor-wire-status\n", stderr);
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            linura_protected_display_interaction_v1_send_status(
                resource, facts->compositor.c_str(),
                static_cast<std::uint32_t>(facts->topology >> 32U),
                static_cast<std::uint32_t>(facts->topology),
                static_cast<std::uint32_t>(facts->epoch >> 32U),
                static_cast<std::uint32_t>(facts->epoch), static_cast<std::uint32_t>(facts->phase));
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void refreshPresentation(wl_client *, wl_resource *resource)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) || !state->scene->refreshPresentation()) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            }
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void consume(wl_client *, wl_resource *resource, const char *scope, std::uint32_t high,
                        std::uint32_t low)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!digest(scope) || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) ||
                !state->scene->consume(scope, joined(high, low))) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            status(nullptr, resource);
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static std::shared_ptr<MutationProtection> reserve(wl_resource *resource, wl_client *client,
                                                       const Correlation &bound,
                                                       const Layout &baseline,
                                                       const Layout &desired,
                                                       const Snapshot &captured, ClockSample clock)
    {
        if (!resource || !client || wl_resource_get_client(resource) != client ||
            !wl_resource_instance_of(resource, &linura_protected_display_interaction_v1_interface,
                                     &interactionImpl))
            return {};
        auto &interaction = object<Interaction>(resource);
        const auto &state = interaction.state;
        if (!state || state->closed || !state->scene || !interaction.owner.current(interaction))
            return {};
        return state->scene->reserveMutation(bound, baseline, desired, captured, clock);
    }
    static std::shared_ptr<MutationProtection>
    reserveSuccessorMutation(wl_resource *resource, wl_client *client, OwnedNativeFd descriptor,
                             const Correlation &bound, const Layout &baseline,
                             const Layout &desired, const Snapshot &captured, ClockSample clock)
    {
        if (!resource || !client || wl_resource_get_client(resource) != client ||
            !wl_resource_instance_of(resource, &linura_protected_display_interaction_v1_interface,
                                     &interactionImpl))
            return {};
        auto &interaction = object<Interaction>(resource);
        const auto &state = interaction.state;
        if (!state || state->closed || !state->scene || !interaction.owner.current(interaction))
            return {};
        return state->scene->reserveSuccessorMutation(std::move(descriptor), bound, baseline,
                                                      desired, captured, clock);
    }
    static std::shared_ptr<MutationProtection>
    reserveKeptAdoption(wl_resource *resource, wl_client *client, OwnedNativeFd descriptor,
                        const Correlation &bound, const Layout &baseline, const Layout &desired,
                        const Snapshot &captured, ClockSample clock, std::string_view material,
                        std::uint64_t sampledBoot)
    {
        if (!resource || !client || wl_resource_get_client(resource) != client ||
            !wl_resource_instance_of(resource, &linura_protected_display_interaction_v1_interface,
                                     &interactionImpl))
            return {};
        auto &interaction = object<Interaction>(resource);
        const auto &state = interaction.state;
        if (!state || state->closed || !state->scene || !interaction.owner.current(interaction))
            return {};
        return state->scene->reserveKeptAdoption(std::move(descriptor), bound, baseline, desired,
                                                 captured, clock, material, sampledBoot);
    }
    static std::shared_ptr<MutationProtection> reserveOriginalRestoration(
        wl_resource *resource, wl_client *client, const Correlation &bound, const Layout &baseline,
        const Layout &desired, const Snapshot &captured, ClockSample clock,
        const std::map<OutputKey, std::string> &restoredSources,
        const std::string &authenticatedMaterial, std::function<bool()> originalAlive)
    {
        if (!resource || !client || wl_resource_get_client(resource) != client ||
            !wl_resource_instance_of(resource, &linura_protected_display_interaction_v1_interface,
                                     &interactionImpl))
            return {};
        auto &interaction = object<Interaction>(resource);
        const auto &state = interaction.state;
        if (!state || state->closed || !state->scene || !interaction.owner.current(interaction))
            return {};
        return state->scene->reserveOriginalRestoration(bound, baseline, desired, captured, clock,
                                                        restoredSources, authenticatedMaterial,
                                                        std::move(originalAlive));
    }
    static void beginDecision(wl_client *, wl_resource *resource, const char *scope,
                              std::uint32_t purpose, std::uint32_t high, std::uint32_t low,
                              std::uint32_t bootHigh, std::uint32_t bootLow)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!digest(scope) || purpose < 1 || purpose > 2 || !state || !state->scene ||
                state->closed || !interaction.owner.current(interaction) ||
                !state->scene->beginDecision({scope,
                                              static_cast<ProtectedInteraction::Purpose>(purpose),
                                              joined(high, low), joined(bootHigh, bootLow)})) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            }
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void beginFinalization(wl_client *, wl_resource *resource, const char *scope,
                                  std::int32_t descriptor, std::uint32_t high, std::uint32_t low,
                                  std::uint32_t bootHigh, std::uint32_t bootLow)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            // Reattest the actual retained owner before touching file content.
            const bool current =
                state && state->scene && !state->closed && interaction.owner.current(interaction);
            const auto material =
                current ? SealedNativeMaterial::read(std::move(owned)) : std::nullopt;
            if (!digest(scope) || !material || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) ||
                !state->scene->beginFinalization({scope,
                                                  ProtectedInteraction::Purpose::Finalization,
                                                  joined(high, low), joined(bootHigh, bootLow)},
                                                 *material)) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            }
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void beginOrdinaryRelease(wl_client *, wl_resource *resource, const char *scope,
                                     std::int32_t descriptor, std::uint32_t high, std::uint32_t low,
                                     std::uint32_t bootHigh, std::uint32_t bootLow)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            const bool current =
                state && state->scene && !state->closed && interaction.owner.current(interaction);
            const auto material =
                current ? SealedNativeMaterial::read<OrdinaryReleaseCodec::MaxMaterial>(
                              std::move(owned))
                        : std::nullopt;
            const bool valid = digest(scope) && material && current;
            if (!valid || !state->scene->beginOrdinaryRelease(
                              {scope, ProtectedInteraction::Purpose::OrdinaryRelease,
                               joined(high, low), joined(bootHigh, bootLow)},
                              *material)) {
                if (!valid)
                    std::fputs("linura-s21-display: compositor-ordinary-wire\n", stderr);
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            }
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void beginKeptPredecessorRetirement(wl_client *, wl_resource *resource,
                                               const char *scope, const char *adoption,
                                               const char *comparison, std::uint32_t high,
                                               std::uint32_t low, std::uint32_t bootHigh,
                                               std::uint32_t bootLow)
    {
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!digest(scope) || !digest(adoption) || !digest(comparison) || !state ||
                !state->scene || state->closed || !interaction.owner.current(interaction) ||
                !state->scene->beginKeptPredecessorRetirement(
                    {scope, ProtectedInteraction::Purpose::KeptPredecessorRetirement,
                     joined(high, low), joined(bootHigh, bootLow)},
                    adoption, comparison)) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
            }
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void spendOrdinaryRelease(wl_client *, wl_resource *resource, std::int32_t descriptor,
                                     const char *transaction, const char *effect,
                                     const char *dispatch, std::uint32_t high, std::uint32_t low)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!transaction || strnlen(transaction, 257) > 256 ||
                !std::string_view(transaction).starts_with("transaction:") || !digest(effect) ||
                !digest(dispatch) || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) ||
                !state->scene->spendOrdinaryRelease(
                    std::move(owned), {transaction, effect, dispatch, joined(high, low)})) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            status(nullptr, resource);
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void quiesceFinalization(wl_client *, wl_resource *resource, std::int32_t descriptor,
                                    const char *transaction, const char *effect,
                                    const char *dispatch, std::uint32_t high, std::uint32_t low,
                                    std::uint32_t bootHigh, std::uint32_t bootLow)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!transaction || strnlen(transaction, 257) > 256 ||
                !std::string_view(transaction).starts_with("transaction:") || !digest(effect) ||
                !digest(dispatch) || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) ||
                !state->scene->quiesceFinalization(
                    std::move(owned), {transaction, effect, dispatch, joined(high, low)},
                    joined(bootHigh, bootLow))) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            status(nullptr, resource); // Acknowledgement only, never completion.
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void spendNativeRelease(wl_client *, wl_resource *resource, std::int32_t descriptor,
                                   const char *transaction, const char *effect,
                                   const char *dispatch, std::uint32_t deadlineHi,
                                   std::uint32_t deadlineLo, std::uint32_t bootHi,
                                   std::uint32_t bootLo, std::uint32_t versionHi,
                                   std::uint32_t versionLo, const char *binding,
                                   const char *observation)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            const bool identityValid = transaction && strnlen(transaction, 257) <= 256 &&
                                       std::string_view(transaction).starts_with("transaction:");
            const bool digestsValid =
                digest(effect) && digest(dispatch) && digest(binding) && digest(observation);
            const bool sceneValid =
                state && state->scene && !state->closed && interaction.owner.current(interaction);
            if (!identityValid || !digestsValid || !sceneValid ||
                !state->scene->spendNativeRelease(
                    std::move(owned),
                    {transaction, effect, dispatch, joined(deadlineHi, deadlineLo)},
                    joined(bootHi, bootLo), joined(versionHi, versionLo), binding, observation)) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            status(nullptr, resource); // One Root spend acknowledgement, never completion.
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static void denyCurrent(Interaction &interaction)
    {
        if (interaction.state)
            interaction.state->close();
        linura_protected_display_interaction_v1_send_denied(interaction.native);
    }
    // No dispatch has happened while waiting. The weak wake belongs to this
    // interaction only. Closing the scene drops both the descriptor and timer.
    template <auto Operation> static void resumeCurrent(Interaction &interaction)
    {
        auto &state = *interaction.state;
        auto pending = std::move(state.pending);
        if (!pending || state.closed)
            return;
        try {
            if (!interaction.owner.current(interaction) || !pending->remainingMs() ||
                !(state.scene.get()->*Operation)(std::move(pending->descriptor), pending->digest))
                return denyCurrent(interaction);
            status(nullptr, interaction.native);
        } catch (...) {
            denyCurrent(interaction);
        }
    }
    template <auto Operation>
    static void currentRequest(wl_client *client, wl_resource *resource, std::int32_t descriptor,
                               const char *preparation)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            const auto started = compositorClock();
            if (!started || !digest(preparation) || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction))
                return denyCurrent(interaction);
            auto request =
                std::make_shared<PendingCurrent>(std::move(owned), preparation, *started);
            const std::weak_ptr<PendingCurrent> ticket = request;
            request->wake = std::make_shared<const std::function<void()>>([ticket, resource] {
                // A stale event cannot consume a subsequent operation, even
                // on the same live interaction.
                if (!ticket.expired())
                    resumeCurrent<Operation>(object<Interaction>(resource));
            });
            if (state->scene->awaitCurrentPresentation(request->wake)) {
                state->pending = std::move(request);
                auto &pending = *state->pending;
                pending.expiry = wl_event_loop_add_timer(
                    wl_display_get_event_loop(wl_client_get_display(client)),
                    [](void *data) {
                        denyCurrent(*static_cast<Interaction *>(data));
                        return 0;
                    },
                    &interaction);
                const int remaining = pending.remainingMs();
                if (!pending.expiry || !remaining ||
                    wl_event_source_timer_update(pending.expiry, remaining) < 0)
                    denyCurrent(interaction);
                return;
            }
            if (!request->remainingMs() ||
                !(state->scene.get()->*Operation)(std::move(request->descriptor), request->digest))
                return denyCurrent(interaction);
            status(nullptr, resource);
        } catch (...) {
            denyCurrent(interaction);
        }
    }
    static void transferCompletion(wl_client *, wl_resource *resource, std::int32_t descriptor,
                                   const char *preparation)
    {
        OwnedNativeFd owned{descriptor};
        auto &interaction = object<Interaction>(resource);
        try {
            const auto &state = interaction.state;
            if (!digest(preparation) || !state || !state->scene || state->closed ||
                !interaction.owner.current(interaction) ||
                !state->scene->transferCompletion(std::move(owned), preparation)) {
                if (state)
                    state->close();
                linura_protected_display_interaction_v1_send_denied(resource);
                return;
            }
            status(nullptr, resource); // Lifetime ACK only; all physical fences held.
        } catch (...) {
            if (interaction.state)
                interaction.state->close();
            linura_protected_display_interaction_v1_send_denied(resource);
        }
    }
    static const struct linura_protected_display_manager_v1_interface managerImpl;
    static const struct linura_protected_display_interaction_v1_interface interactionImpl;
    static const struct linura_protected_display_surface_v1_interface surfaceImpl;
};
const struct linura_protected_display_manager_v1_interface ProtectedWireEndpoint::Impl::managerImpl
{
    destroy, beginInteraction, beginKeptAdoption
};
const struct linura_protected_display_interaction_v1_interface
    ProtectedWireEndpoint::Impl::interactionImpl
{
    destroy, getSurface, status, refreshPresentation, consume, beginDecision, beginFinalization,
        quiesceFinalization, spendNativeRelease, currentRequest<&ProtectedScene::retireCurrent>,
        currentRequest<&ProtectedScene::commitCurrent>,
        currentRequest<&ProtectedScene::retirePower>, transferCompletion, beginOrdinaryRelease,
        spendOrdinaryRelease, beginKeptPredecessorRetirement
};
const struct linura_protected_display_surface_v1_interface ProtectedWireEndpoint::Impl::surfaceImpl
{
    destroy, acknowledge
};
ProtectedWireEndpoint::ProtectedWireEndpoint(wl_display &display, WireEndpoint::AdmitOwner admit,
                                             Begin begin)
    : impl_(std::make_unique<Impl>(display, std::move(admit), std::move(begin)))
{}
ProtectedWireEndpoint::~ProtectedWireEndpoint() = default;
bool ProtectedWireEndpoint::available() const noexcept
{
    return impl_->global != nullptr;
}
std::shared_ptr<MutationProtection> ProtectedWireEndpoint::reserveMutation(
    wl_resource *resource, wl_client *client, const Correlation &bound, const Layout &baseline,
    const Layout &desired, const Snapshot &captured, ClockSample clock)
{
    return Impl::reserve(resource, client, bound, baseline, desired, captured, clock);
}
std::shared_ptr<MutationProtection> ProtectedWireEndpoint::reserveOriginalRestoration(
    wl_resource *resource, wl_client *client, const Correlation &bound, const Layout &baseline,
    const Layout &desired, const Snapshot &captured, ClockSample clock,
    const std::map<OutputKey, std::string> &restoredSources,
    const std::string &authenticatedMaterial, std::function<bool()> originalAlive)
{
    return Impl::reserveOriginalRestoration(resource, client, bound, baseline, desired, captured,
                                            clock, restoredSources, authenticatedMaterial,
                                            std::move(originalAlive));
}
std::shared_ptr<MutationProtection> ProtectedWireEndpoint::reserveSuccessorMutation(
    wl_resource *resource, wl_client *client, OwnedNativeFd descriptor, const Correlation &bound,
    const Layout &baseline, const Layout &desired, const Snapshot &captured, ClockSample clock)
{
    return Impl::reserveSuccessorMutation(resource, client, std::move(descriptor), bound, baseline,
                                          desired, captured, clock);
}
std::shared_ptr<MutationProtection> ProtectedWireEndpoint::reserveKeptAdoption(
    wl_resource *resource, wl_client *client, OwnedNativeFd descriptor, const Correlation &bound,
    const Layout &baseline, const Layout &desired, const Snapshot &captured, ClockSample clock,
    std::string_view material, std::uint64_t sampledBoot)
{
    return Impl::reserveKeptAdoption(resource, client, std::move(descriptor), bound, baseline,
                                     desired, captured, clock, material, sampledBoot);
}
} // namespace Linura::HyprlandDisplay
