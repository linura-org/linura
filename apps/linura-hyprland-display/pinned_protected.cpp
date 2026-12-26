#include "pinned_protected.h"
#include "pinned_integration.h"
#include "pinned_modeset_buffer.h"
#include "pinned_startup_output.h"
#include "protected_wire.h"
#include "original_finalization_intent.h"
#include "original_finalization_grant.h"
#include "original_native_release_grant.h"
#include "ordinary_release_grant.h"
#include "kept_adoption_grant.h"
#include "original_completion_grant.h"
#include "original_power_retirement.h"
#include "original_current_commit.h"
#include "original_final_retirement.h"
#include "original_successor_preparation.h"
#include "sealed_native_material.h"
#include "native_current_frame_gate.h"
#include "protected_input_retirement.h"
#include "protected_key_delivery.h"
#include "protected_frame.h"
#include "protected_scope_history.h"
#include "protected_opaque_buffer.h"
#include "native_owner_admission.h"
#include "native_kernel_scanout.h"
#ifdef LINURA_S21_NATIVE_WRITE_FAULTS
#include "tests/native_write_fault.h"
#endif

#include "src/Compositor.hpp"
#include "src/config/ConfigValue.hpp"
#include "src/plugins/PluginSystem.hpp"
#include "src/managers/input/InputManager.hpp"
#include "src/managers/SeatManager.hpp"
#include "src/managers/SessionLockManager.hpp"
#include "src/managers/eventLoop/EventLoopManager.hpp"
#include "src/output/Monitor.hpp"
#include "src/pointer/PointerManager.hpp"
#include "src/protocols/core/Compositor.hpp"
#include "src/render/Renderer.hpp"
#include "src/render/OpenGL.hpp"
#include "src/render/Renderbuffer.hpp"
#include "src/render/pass/RectPassElement.hpp"
#include "src/render/pass/SurfacePassElement.hpp"
#include "src/state/MonitorState.hpp"

#include <aquamarine/backend/DRM.hpp>
#include <array>
#include <aquamarine/input/Input.hpp>
#include <libinput.h>
#include <libudev.h>
#include <cstring>
#include <cstdio>
#include <string_view>
#include <algorithm>
#include <cmath>
#include <limits>
#include <linux/input-event-codes.h>
#include <map>
#include <memory>
#include <wayland-server-core.h>

namespace Linura::HyprlandDisplay {
namespace {
bool verifyTerminalUntil(OriginalFinalizationGrant &grant, ClockSample end)
{
    const auto now = compositorClock();
    const auto limit = now ? frameWaitLimit(*now, end) : std::nullopt;
    if (!limit || !grant.verifyUntil(*limit))
        return false;
    const auto after = compositorClock();
    return after && after->unixMs >= now->unixMs && after->bootMs >= now->bootMs &&
           frameWaitLimit(*after, end);
}
struct NativeHandoffComparison final
{
    NativeFirstFrameGate::Receipt receipt;
    std::vector<NativeFirstFrameGate::Output> commits;
    std::vector<NativeFirstFrameGate::NativeScanout> kernel;
};
std::optional<NativeHandoffComparison>
readHandoffComparison(const Correlation &, bool, std::optional<ClockSample> preparation = {});
} // namespace

namespace {
class PrivateRole final : public ISurfaceRole
{
  public:
    eSurfaceRole role() override
    {
        return SURFACE_ROLE_LINURA_PROTECTED;
    }
};
struct NativeData;
std::weak_ptr<NativeData> active;
// A failed/abandoned transaction must not drop its fence when wire objects die.
// Only verified terminal retirement releases this compositor-owned reference.
std::shared_ptr<NativeData> mutationFence;
NativeData *activeNative = nullptr;
ProtectedInputRetirement inputRetirement;
std::unique_ptr<ProtectedWireEndpoint> endpoint;
std::uint64_t nextEpoch = 1;
ProtectedScopeHistory scopes;
wl_event_source *drainTimer = nullptr;
std::map<std::pair<IPointer *, std::uint32_t>, WP<IPointer>> heldButtons;
constexpr std::uint32_t CursorShape = Aquamarine::COutputState::AQ_OUTPUT_STATE_CURSOR_SHAPE;

bool protectionAllowsScene(const ProtectedInteraction::Scope &scope, bool originalRestoration)
{
    if (scope.purpose == ProtectedInteraction::Purpose::SetBacklight ||
        scope.purpose == ProtectedInteraction::Purpose::ReviewStorage)
        return !originalRestoration && !mutationFence && !startupBlocked();
    if (scope.purpose == ProtectedInteraction::Purpose::KeptAdoption ||
        scope.purpose == ProtectedInteraction::Purpose::KeptPredecessorRetirement)
        return scope.keptAdoption && keptAdoptionReviewProtectionCurrent(*scope.keptAdoption);
    return originalRestoration || scope.purpose == ProtectedInteraction::Purpose::Recovery
               ? startupRecoveryAvailable()
               : !startupBlocked();
}

bool nativeInputOrigin(libinput_device *device)
{
    if (!device)
        return false;
    auto *native = libinput_device_get_udev_device(device);
    if (!native)
        return false;
    const char *path = udev_device_get_syspath(native);
    const auto length = path ? strnlen(path, 4097) : 0;
    const std::string_view value =
        path && length <= 4096 ? std::string_view(path, length) : std::string_view{};
    // This is the live libinput device's udev object, not a client-supplied
    // name or a lookup which can adopt a recycled event node. Guest virtio/USB
    // devices remain native guest input; this makes no physical Q11 claim.
    const bool accepted =
        value.starts_with("/sys/devices/") && value.find("/virtual/") == std::string_view::npos;
    udev_device_unref(native);
    return accepted;
}
bool nativeKeyboardDevice(const SP<IKeyboard> &keyboard)
{
    const auto native = keyboard && !keyboard->isVirtual() ? keyboard->aq() : nullptr;
    return native && nativeInputOrigin(native->getLibinputHandle());
}
bool nativePointerDevice(const SP<IPointer> &pointer)
{
    const auto native = pointer && !pointer->isVirtual() ? pointer->aq() : nullptr;
    return native && nativeInputOrigin(native->getLibinputHandle());
}
ProtectedInputRetirement::Held heldInput()
{
    ProtectedInputRetirement::Held held{!heldButtons.empty(), false, !heldButtons.empty()};
    if (!g_pInputManager)
        return {true, false, true};
    for (const auto &keyboard : g_pInputManager->m_keyboards) {
        if (!nativeKeyboardDevice(keyboard))
            continue;
        for (std::uint32_t key = 0; key <= KEY_MAX; ++key) {
            if (!keyboard->getPressed(key))
                continue;
            held.any = true;
            if (key == KEY_ESC)
                held.escape = true;
            else
                held.other = true;
        }
    }
    return held;
}
bool keysHeld()
{
    return heldInput().any;
}
bool supportedPresentation()
{
    static auto shader = CConfigValue<std::string>("decoration:screen_shader");
    return g_pPluginSystem && g_pPluginSystem->pluginCount() == 0 &&
           ((*shader).empty() || *shader == STRVAL_EMPTY);
}
// A modeset placeholder is allocated, not initialized. Render directly into
// that exact future-size scanout buffer before it can reach the backend. The
// pinned FULL_FAKE path binds the supplied FB without importing the ordinary
// scene or committing an output; no nested render pass is permitted here.
bool renderOpaqueBuffer(Monitor::CMonitor *monitor, const SP<Aquamarine::IBuffer> &buffer,
                        bool reportModesetFailure = false)
{
    const auto refuse = [reportModesetFailure](const char *stage) {
        if (reportModesetFailure)
            std::fprintf(stderr, "linura-s21-display: %s\n", stage);
        return false;
    };
    if (!monitor || !monitor->m_output || !buffer || !buffer->good() || !g_pHyprRenderer ||
        !Render::GL::g_pHyprOpenGL || g_pHyprRenderer->renderData().pMonitor)
        return refuse("compositor-opaque-renderer");
    // Never modify a client buffer or an existing scanout in place.
    if (!monitor->m_output->swapchain || !monitor->m_output->swapchain->contains(buffer) ||
        buffer->locked() || buffer->lockedByBackend || buffer->backendPinCount() != 0)
        return refuse("compositor-opaque-buffer-ownership");
    const auto &state = monitor->m_output->state->state();
    const auto mode = state.mode ? state.mode : state.customMode;
    if (!state.enabled || !mode || buffer->size != mode->pixelSize || buffer->size.x < 1 ||
        buffer->size.y < 1 || buffer->size.x > 32768 || buffer->size.y > 32768 ||
        buffer->size.x * buffer->size.y > 8 * 1024 * 1024 ||
        buffer->size.x != std::floor(buffer->size.x) ||
        buffer->size.y != std::floor(buffer->size.y))
        return refuse("compositor-opaque-buffer-size");
    Render::GL::g_pHyprOpenGL->makeEGLCurrent();
    if (glGetError() != GL_NO_ERROR || glGetGraphicsResetStatus() != GL_NO_ERROR)
        return refuse("compositor-opaque-context");
    const auto renderbuffer = g_pHyprRenderer->getOrCreateRenderbuffer(buffer, state.drmFormat);
    const auto framebuffer = renderbuffer ? renderbuffer->getFB() : nullptr;
    if (!framebuffer || framebuffer->m_size != buffer->size)
        return refuse("compositor-opaque-framebuffer");
    CRegion damage{0, 0, static_cast<int>(buffer->size.x), static_cast<int>(buffer->size.y)};
    if (!g_pHyprRenderer->beginFullFakeRender(monitor->m_self.lock(), damage, framebuffer))
        return refuse("compositor-opaque-render-begin");
    // Clear is independent of the old monitor transform, viewport, damage,
    // color management and scene contents. Restrictive inherited write masks
    // cannot leave uninitialized pixels outside the old output geometry.
    const bool cleared = clearProtectedFramebuffer();
    g_pHyprRenderer->endRender();
    // This path has no renderer-produced acquire fence. Complete the actual
    // write before handing the buffer to queued native submission. Completion
    // here is NOT a hardware presentation acknowledgement.
    if (!cleared)
        return refuse("compositor-opaque-clear");
    return (glGetError() == GL_NO_ERROR && glGetGraphicsResetStatus() == GL_NO_ERROR) ||
           refuse("compositor-opaque-render-end");
}
bool draining()
{
    return inputRetirement.blocked() || !heldButtons.empty();
}
void scheduleRefocus()
{
    if (g_pEventLoopManager)
        g_pEventLoopManager->doLater([] {
            if (!active.expired() || draining() || !g_pInputManager)
                return;
            g_pInputManager->refocus();
        });
}
struct ImmutablePresentationBuffer final
{
    explicit ImmutablePresentationBuffer(SP<Aquamarine::IBuffer> value) : buffer(std::move(value))
    {
        buffer->lock();
    }
    ~ImmutablePresentationBuffer()
    {
        buffer->unlock();
    }
    ImmutablePresentationBuffer(const ImmutablePresentationBuffer &) = delete;
    ImmutablePresentationBuffer &operator=(const ImmutablePresentationBuffer &) = delete;
    SP<Aquamarine::IBuffer> buffer;
};
struct NativeData final : std::enable_shared_from_this<NativeData>
{
    struct Surface final
    {
        OutputKey output;
        PHLMONITORREF monitor;
        WP<CWLSurfaceResource> resource;
        SP<ISurfaceRole> role;
        ProtectedScene::Configure configure;
        std::uint32_t serial = 0;
        std::uint32_t initialDrmFormat = DRM_FORMAT_INVALID;
        ProtectedSurfaceContent content;
        ProtectedFrame::Kind selected = ProtectedFrame::Kind::Safety;
        WP<CWLSurfaceResource> pendingLock, queuedLock;
        ProtectedFrame frame;
        std::uint64_t disableCommit = 0;
        bool disableSubmitted = false;
        SP<Aquamarine::IBuffer> renderedBuffer;
        std::shared_ptr<const ImmutablePresentationBuffer> submittedBuffer;
        CHyprSignalListener commit, destroy, present, result;
    };
    ProtectedInteraction interaction;
    std::map<OutputKey, Surface> surfaces;
    struct Keyboard final
    {
        WP<IKeyboard> device;
        std::shared_ptr<xkb_keymap> keymap;
        bool enabled = false, allowed = false;
        CHyprSignalListener changed;
    };
    std::vector<Keyboard> keyboards;
    ProtectedKeyDelivery keys;
    std::vector<WP<IPointer>> pointers;
    bool closed = false;
    bool originalRestoration = false;
    std::map<OutputKey, std::string> restoredSources;
    std::function<bool()> originalAlive;
    std::string originalMaterial;
    bool terminalActive = false, terminalConsumed = false;
    bool ordinaryRelease = false;
    std::unique_ptr<OrdinaryReleaseGrant> ordinaryGrant;
    bool terminalQuiescenceAttempted = false;
    std::string terminalMaterial;
    std::unique_ptr<OriginalFinalizationGrant> terminalGrant;
    std::unique_ptr<OriginalCompletionGrant> completionGrant;
    std::unique_ptr<OriginalCompletionGrant::CommittedCurrent> committedCurrent;
    std::unique_ptr<OriginalCompletionGrant::RetiredCurrent> retiredCurrent;
    std::unique_ptr<OriginalCompletionGrant> successorRoot;
    std::unique_ptr<OriginalCompletionGrant::SuccessorCurrent> successorCurrent;
    std::shared_ptr<NativeData> predecessor;
    std::unique_ptr<KeptAdoptionGrant> keptAdoptionGrant;
    bool keptAdoptionConfirmed = false;
    bool keptRetirementDetached = false;
    std::string keptRetirementReview;
    std::string keptPredecessorRetirement;
    bool keptAdoptionAttempted = false;
    bool successorAttempted = false, successorPreparing = false;
    bool successorOriginalRequired = true;
    bool finalRetirementAttempted = false;
    bool currentCommitAttempted = false;
    std::string nativeReleaseParent;
    std::string ordinaryReleasePreparationDigest;
    bool completionAttempted = false;
    bool currentMode = false;
    bool powerRetirementAttempted = false, nativePowerRetired = false;
    std::optional<NativeCurrentFrameGate> currentFrames;
    std::vector<NativeOriginalRestorationPort::PresentationWake> currentWaiters;
    void waitForCurrent(NativeOriginalRestorationPort::PresentationWake wake)
    {
        std::erase_if(currentWaiters, [](const auto &item) { return item.expired(); });
        currentWaiters.push_back(std::move(wake));
    }
    std::optional<Correlation> terminalBound;
    bool nativeReleaseAttempted = false, nativeReleaseSpent = false;
    bool nativeHandoffActive = false;
    std::optional<NativeFirstFrameGate> nativeReleaseGate;
    bool mutation = false, ownerLost = false, mutationFault = false, writing = false;
    bool drainingRestore = false;
    std::uint64_t postWriteEpoch = 0, terminalEpoch = 0;
    bool decisionActive = false, decisionStarted = false, decisionUsed = false;
    MutationProtection::Write lastWrite = MutationProtection::Write::Apply;
    Snapshot mutationInventory, stableInventory;
    Layout baseline, desired;
    Correlation bound;
    std::uint64_t retainedReviewEpoch = 0, mutationDeadlineBootMs = 0;
    ClockSample mutationClock;
    bool escapeDown = false;
    bool failureReported = false;
    std::uint64_t exitBootMs = 0, exitEpoch = 0;
    wl_event_source *timer = nullptr;
    NativeData(ProtectedInteraction value) : interaction(std::move(value))
    {
        for (const auto &keyboard : g_pInputManager->m_keyboards) {
            std::shared_ptr<xkb_keymap> retained;
            if (keyboard->m_xkbKeymap)
                retained = {xkb_keymap_ref(keyboard->m_xkbKeymap), xkb_keymap_unref};
            keyboards.push_back(
                {keyboard, std::move(retained), keyboard->m_enabled, keyboard->m_allowed, {}});
        }
        for (const auto &pointer : g_pInputManager->m_pointers)
            pointers.emplace_back(pointer);
    }
    void reportFailure(const char *stage)
    {
        if (!failureReported) {
            std::fprintf(stderr, "linura-s21-display: %s\n", stage);
            failureReported = true;
        }
    }
    // Closed diagnostics only. A later owner status request may see a gate
    // that was already invalidated by a watchdog or a frame comparison.
    void reportOriginalFrameFailure()
    {
        if (!nativeReleaseGate)
            return reportFailure("compositor-original-gate-missing");
        using Failure = NativeFirstFrameGate::SampleFailure;
        switch (nativeReleaseGate->sampleFailure()) {
        case Failure::None:
            return reportFailure("compositor-original-comparison-fault");
        case Failure::Inventory:
            return reportFailure("compositor-original-frame-inventory");
        case Failure::Regression:
            return reportFailure("compositor-original-frame-regression");
        case Failure::WallDeadline:
            return reportFailure("compositor-original-frame-wall-expired");
        case Failure::BootDeadline:
            return reportFailure("compositor-original-frame-boot-expired");
        }
    }
    bool devicesCurrent() const
    {
        if (!g_pInputManager || keyboards.size() != g_pInputManager->m_keyboards.size() ||
            pointers.size() != g_pInputManager->m_pointers.size())
            return false;
        for (std::size_t i = 0; i < keyboards.size(); ++i) {
            const auto keyboard = keyboards[i].device.lock();
            if (!keyboard || keyboard != g_pInputManager->m_keyboards[i] ||
                keyboard->m_xkbKeymap != keyboards[i].keymap.get() ||
                keyboard->m_enabled != keyboards[i].enabled ||
                keyboard->m_allowed != keyboards[i].allowed)
                return false;
        }
        for (std::size_t i = 0; i < pointers.size(); ++i)
            if (!pointers[i].lock() || pointers[i].lock() != g_pInputManager->m_pointers[i])
                return false;
        return true;
    }
    // Exact managed display-source comparison after the separate final grant
    // retires obsolete display/input/S17-review bindings. Ongoing S17 authority
    // remains in its native session-lock implementation; this never unlocks it.
    bool sameReleasedSource(const Snapshot &fresh) const
    {
        if (fresh.generation != stableInventory.generation ||
            fresh.heads.size() != stableInventory.heads.size())
            return false;
        for (std::size_t i = 0; i < fresh.heads.size(); ++i) {
            const auto &a = fresh.heads[i];
            const auto &b = stableInventory.heads[i];
            if (a.key != b.key || a.modes != b.modes || a.current != b.current ||
                a.powered != b.powered || a.linuraOwned != b.linuraOwned ||
                a.baseRuleWitness != b.baseRuleWitness ||
                a.outputIdentityWitness != b.outputIdentityWitness ||
                a.ownedTargetWitness != b.ownedTargetWitness)
                return false;
        }
        return true;
    }
    bool ordinarySourceCurrent() const
    {
        const auto intent = OrdinaryReleaseCodec::decode(terminalMaterial);
        const auto phase =
            nativeTransactions() ? nativeTransactions()->status(bound) : std::nullopt;
        const auto expected = intent && intent->outcome == OrdinaryReleaseCodec::Outcome::Keep
                                  ? CompositorDisplayService::Phase::Confirmed
                                  : CompositorDisplayService::Phase::Restored;
        return intent && phase == std::optional{expected} &&
               OrdinaryReleaseCodec::matchesHeld(*intent, bound, baseline, desired,
                                                 stableInventory);
    }
    bool refreshCurrent()
    {
        auto *backend = nativeBackend();
        const auto facts = backend ? backend->snapshot() : std::nullopt;
        const auto clock = compositorClock();
        const auto refuse = [this](const char *stage) {
            if (ordinaryRelease)
                reportFailure(stage);
            mutationFault = true;
            if (completionGrant)
                completionGrant->invalidate();
            return false;
        };
        if (!currentMode || closed || ownerLost || mutationFault)
            return refuse("compositor-ordinary-current-lifetime");
        if (!completionGrant || !completionGrant->live())
            return refuse("compositor-ordinary-current-grant");
        if (nativePowerRetired == nativePowerFenceHeld())
            return refuse("compositor-ordinary-current-power");
        if (!currentFrames || currentFrames->phase() != NativeCurrentFrameGate::Phase::Active)
            return refuse("compositor-ordinary-current-inactive");
        if (!(ordinaryRelease ? ordinarySourceCurrent() : originalAlive && originalAlive()))
            return refuse("compositor-ordinary-current-source");
        if (!facts || !clock)
            return refuse("compositor-ordinary-current-snapshot");
        if (retiredCurrent ? (!retiredCurrent->live() || !sameReleasedSource(*facts))
                           : (!devicesCurrent() || *facts != stableInventory))
            return refuse("compositor-ordinary-current-inventory");
        if (clock->unixMs < mutationClock.unixMs || clock->bootMs < mutationClock.bootMs)
            return refuse("compositor-ordinary-current-clock");
        if (committedCurrent ? !committedCurrent->live()
                             : (clock->unixMs >= interaction.scope().deadlineUnixMs ||
                                clock->bootMs >= interaction.scope().deadlineBootMs))
            return refuse("compositor-ordinary-current-expired");
        mutationClock = *clock;
        return true;
    }
    bool refresh()
    {
        if (currentMode)
            return refreshCurrent();
        const auto refuse = [this](const char *stage) {
            if (originalRestoration && nativeReleaseSpent)
                reportFailure(stage);
            return false;
        };
        if (!protectionAllowsScene(interaction.scope(), originalRestoration))
            return refuse("compositor-original-scene");
        if (closed)
            return refuse("compositor-original-closed");
        if (!supportedPresentation())
            return refuse("compositor-original-presentation");
        if (!Pointer::mgr() || !Pointer::mgr()->protectedCursorFenceReady())
            return refuse("compositor-original-cursor");
        auto *backend = nativeBackend();
        const auto facts = backend ? backend->snapshot() : std::nullopt;
        const auto clock = compositorClock();
        const bool devices = devicesCurrent();
        if (mutation) {
            if (keptAdoptionAttempted && (!keptAdoptionGrant || !keptAdoptionGrant->live())) {
                mutationFault = true;
                interaction.cancel();
                return false;
            }
            if (ordinaryRelease && nativeReleaseSpent &&
                (!ordinaryGrant || !ordinaryGrant->live())) {
                const bool expired = ordinaryGrant && clock &&
                                     (clock->unixMs >= ordinaryGrant->window().deadline.unixMs ||
                                      clock->bootMs >= ordinaryGrant->window().deadline.bootMs);
                reportFailure(expired ? "compositor-ordinary-window-expired"
                                      : "compositor-ordinary-grant-lost");
                mutationFault = true;
                interaction.cancel();
                return false;
            }
            if (originalRestoration) {
                const bool alive = originalAlive && originalAlive();
                if (!alive || (completionGrant ? !completionGrant->live()
                                               : terminalGrant && !terminalGrant->live())) {
                    mutationFault = true;
                    interaction.cancel();
                    return refuse(!alive            ? "compositor-original-restoration-grant"
                                  : completionGrant ? "compositor-original-completion-grant"
                                                    : "compositor-original-terminal-grant");
                }
            }
            if (!devices) {
                mutationFault = true; // Retire authority, retain opaque rendering.
                interaction.cancel();
            }
            if (!facts || !clock || !mutationScope(*facts)) {
                mutationFault = true;
                return refuse(!facts   ? "compositor-original-snapshot"
                              : !clock ? "compositor-original-clock"
                                       : "compositor-original-mutation-scope");
            }
            // Geometry may vary only inside this reserved compositor write.
            // Outside that stack, even a compatible-looking external change
            // fences the attempt instead of being adopted as desired state.
            if (!(writing && ownedModesetInProgress()) && *facts != stableInventory) {
                mutationFault = true;
                return refuse("compositor-original-inventory");
            }
            if (clock->unixMs < mutationClock.unixMs || clock->bootMs < mutationClock.bootMs)
                mutationFault = true;
            else
                mutationClock = *clock;
            if (terminalActive && !keptRetirementDetached &&
                (clock->unixMs >= interaction.scope().deadlineUnixMs ||
                 clock->bootMs >= interaction.scope().deadlineBootMs))
                mutationFault = true;
            if ((decisionActive || (terminalActive && !terminalConsumed)) &&
                !interaction.refresh(*facts, *clock))
                mutationFault = true;
            // LNRX is irreversible: an unobserved frame cannot silently
            // remain eligible indefinitely or gain a new release window.
            // The existing compositor watchdog rechecks the original window,
            // retaining every Root/S17/input/power/startup fence on failure.
            if (nativeReleaseSpent &&
                (!nativeReleaseGate || !nativeReleaseGate->retain(*facts, *clock))) {
                if (ordinaryRelease)
                    reportFailure("compositor-ordinary-frame-retention");
                else if (originalRestoration)
                    reportOriginalFrameFailure();
                mutationFault = true;
                interaction.cancel();
                return false;
            }
            return true;
        }
        if (!devices || !facts || !clock) {
            reportFailure("compositor-state-inventory");
            interaction.cancel();
            return false;
        }
        using Failure = ProtectedInteraction::RefreshFailure;
        Failure failure = Failure::Cancelled;
        if (!interaction.refresh(*facts, *clock, &failure)) {
            switch (failure) {
            case Failure::Cancelled:
                reportFailure("compositor-state-cancelled");
                break;
            case Failure::InventoryChanged:
                reportFailure("compositor-state-inventory-change");
                break;
            case Failure::ClockRegressed:
                reportFailure("compositor-state-clock-regressed");
                break;
            case Failure::DeadlineReached:
                reportFailure("compositor-state-deadline");
                break;
            }
            return false;
        }
        return true;
    }
    // Deliberately independent of StartupFence::currentAvailable: this is the
    // new callback owned by that fence and must never recurse through it.
    bool successorScopeAlive()
    {
        auto *backend = nativeBackend();
        const auto facts = backend ? backend->snapshot() : std::nullopt;
        const auto clock = compositorClock();
        const bool valid = mutation && !closed && !ownerLost && !mutationFault && successorRoot &&
                           successorRoot->live() &&
                           (!successorOriginalRequired || (originalAlive && originalAlive())) &&
                           (successorPreparing || (successorCurrent && successorCurrent->live())) &&
                           facts && clock && devicesCurrent() && mutationScope(*facts) &&
                           ((writing && ownedModesetInProgress()) || *facts == stableInventory) &&
                           clock->unixMs >= mutationClock.unixMs &&
                           clock->bootMs >= mutationClock.bootMs;
        if (!valid) {
            mutationFault = true;
            if (successorRoot)
                successorRoot->invalidate();
            return false;
        }
        mutationClock = *clock;
        return true;
    }
    void cancelInput() noexcept
    {
        interaction.cancel();
        if (mutation)
            mutationFault = true;
    }
    bool mutationScope(const Snapshot &facts) const
    {
        if (facts.generation != mutationInventory.generation ||
            facts.securityEpoch != mutationInventory.securityEpoch ||
            facts.heads.size() != mutationInventory.heads.size() ||
            (facts.coverage != Coverage::Unlocked && facts.coverage != Coverage::Secure) ||
            (mutationInventory.coverage == Coverage::Secure && facts.coverage != Coverage::Secure))
            return false;
        for (std::size_t i = 0; i < facts.heads.size(); ++i) {
            const auto &head = facts.heads[i];
            const auto &original = mutationInventory.heads[i];
            if (head.key != original.key || head.modes != original.modes ||
                (head.baseRuleWitness != original.baseRuleWitness &&
                 !(originalRestoration && writing && ownedModesetInProgress() &&
                   restoredSources.contains(head.key) &&
                   restoredSources.at(head.key) == head.baseRuleWitness)) ||
                head.outputIdentityWitness != original.outputIdentityWitness ||
                (head.current.enabled && facts.coverage == Coverage::Secure && !head.covered))
                return false;
        }
        return true;
    }
    void invalidateFrames()
    {
        for (auto &[key, surface] : surfaces) {
            (void)key;
            const bool held = surface.submittedBuffer && surface.frame.holdsSafetyBuffer(
                                                             surface.submittedBuffer->buffer.get());
            surface.content.invalidate();
            surface.selected = ProtectedFrame::Kind::Safety;
            surface.pendingLock.reset();
            surface.queuedLock.reset();
            surface.frame.invalidate();
            surface.renderedBuffer.reset();
            surface.submittedBuffer.reset();
            // A suppressed render can leave full damage already pending.
            // Explicitly wake the output even when damage() adds no new pixels.
            if (held) {
                if (const auto monitor = surface.monitor.lock(); monitor && monitor->m_enabled)
                    monitor->scheduleFrame();
            }
        }
        if (g_pSeatManager) {
            g_pSeatManager->setKeyboardFocus(nullptr);
            g_pSeatManager->setPointerFocus(nullptr, {});
        }
        damage();
    }
    void damage()
    {
        if (!State::monitorState() || !g_pHyprRenderer)
            return;
        for (const auto &monitor : State::monitorState()->monitors())
            if (monitor && monitor->m_enabled)
                g_pHyprRenderer->damageMonitor(monitor);
    }
    void close() noexcept
    {
        if (closed)
            return;
        // Every close route, including wl_surface destruction, reaches this
        // boundary. Only the actual final-retirement lifetime detaches obsolete
        // review ownership; early Committed/current transfer cannot do so.
        try {
            if (currentMode && retiredCurrent && retiredCurrent->live() && refreshCurrent())
                return;
        } catch (...) {
            // Unknown current continuity still follows the faulting close path.
        }
        if (mutation) {
            // Losing authentication/input resources cancels continuation, not
            // the opaque native fence. The independent transaction timer sees
            // ownerLost and reserves compensation after the current write.
            ownerLost = true;
            decisionActive = false;
            interaction.cancel();
            invalidateFrames();
            return;
        }
        closed = true;
        if (timer) {
            wl_event_source_remove(timer);
            timer = nullptr;
        }
        if (activeNative == this) {
            const auto clock = compositorClock();
            const bool explicitExit = exitBootMs != 0 && clock && clock->bootMs >= exitBootMs &&
                                      clock->bootMs - exitBootMs <= 500 &&
                                      exitEpoch == interaction.epoch() &&
                                      interaction.phase() != ProtectedInteraction::Phase::Cancelled;
            inputRetirement.close(explicitExit, heldInput());
            activeNative = nullptr;
            active.reset();
            // Unknown loss also quarantines subsequent typing. Returning to an
            // ordinary focus needs a new physical Escape and a complete drain.
            if (drainTimer && draining())
                wl_event_source_timer_update(drainTimer, 100);
            if (g_pSeatManager) {
                g_pSeatManager->setKeyboardFocus(nullptr);
                g_pSeatManager->setPointerFocus(nullptr, {});
            }
        }
        interaction.cancel();
        if (Pointer::mgr())
            Pointer::mgr()->refreshProtectedCursorFence();
        for (auto &[key, surface] : surfaces) {
            (void)key;
            surface.commit.reset();
            surface.destroy.reset();
            surface.present.reset();
            surface.result.reset();
            if (const auto resource = surface.resource.lock();
                resource && resource->m_role == surface.role) {
                resource->unmap();
                // The private role remains assigned for the wl_surface lifetime.
                // A closed authentication surface cannot become an application.
            }
        }
        keyboards.clear();
        pointers.clear();
        damage();
        if (!draining())
            scheduleRefocus();
    }
    ~NativeData()
    {
        close();
    }
    Surface *forMonitor(Monitor::CMonitor *monitor)
    {
        for (auto &[key, surface] : surfaces) {
            (void)key;
            if (surface.monitor.lock().get() == monitor)
                return &surface;
        }
        return nullptr;
    }
    SP<CWLSurfaceResource> preferredKeyboardSurface()
    {
        if (!refresh())
            return nullptr;
        for (auto &[key, surface] : surfaces) {
            const auto resource = surface.resource.lock();
            const auto monitor = surface.monitor.lock();
            (void)key;
            if (resource && monitor && monitor->m_enabled && monitor->m_dpmsStatus &&
                !monitor->isMirror() && surface.content.acknowledged())
                return resource;
        }
        return nullptr;
    }
    bool interactiveContent() const noexcept
    {
        return !mutation || decisionActive ||
               (terminalActive && !terminalConsumed && !ownerLost && !mutationFault);
    }
    // Called only after refresh(). The replacement has no S21 role. It can
    // cover the abandoned scene only after independent baseline restoration.
    bool replacementWindow() const
    {
        if (!ownerLost)
            return false;
        const auto *service = nativeTransactions();
        return mutationFence.get() == this && activeNative == this && mutation && !mutationFault &&
               !writing && !drainingRestore && !nativeHandoffActive && !originalRestoration &&
               !ordinaryRelease && !terminalActive && !decisionActive && !currentMode &&
               lastWrite == MutationProtection::Write::Restore &&
               stableInventory.coverage == Coverage::Secure && !startupBlocked() &&
               nativePowerFenceHeld() && service &&
               service->restoredBy(bound, DisplayTransaction::RestorationCause::SafetyCompensation);
    }
    static SP<CWLSurfaceResource> mappedLock(Monitor::CMonitor *monitor)
    {
        if (!monitor || !monitor->m_enabled || !monitor->m_dpmsStatus || !g_pSessionLockManager ||
            !g_pSessionLockManager->isSessionLocked() || g_pSessionLockManager->clientDenied())
            return {};
        const auto lock =
            g_pSessionLockManager->getSessionLockSurfaceForMonitor(monitor->m_id).lock();
        if (!lock || !lock->mapped)
            return {};
        const auto resource = lock->pWlrSurface.lock();
        if (!resource || !resource->m_mapped || !resource->m_current.texture ||
            resource->m_current.size != monitor->m_size || !resource->m_subsurfaces.empty())
            return {};
        return resource;
    }
    void acknowledgeReplacement()
    {
        if (!replacementWindow() || !g_pSessionLockManager || g_pSessionLockManager->clientLocked())
            return;
        // The manager accumulates monitor ids. Supply none until the entire
        // live set has completed hardware commits for this one connection.
        wl_client *owner = nullptr;
        std::array<std::uint64_t, DisplayTransaction::MaxHeads> monitors{};
        std::size_t count = 0;
        for (const auto &head : stableInventory.heads) {
            if (!head.current.enabled)
                continue;
            const auto found = surfaces.find(head.key);
            if (found == surfaces.end())
                return;
            const auto &surface = found->second;
            const auto monitor = surface.monitor.lock();
            const auto resource = mappedLock(monitor.get());
            if (!monitor || !resource || resource != surface.queuedLock.lock() ||
                surface.frame.queuedKind() != ProtectedFrame::Kind::ReplacementLock ||
                !surface.frame.completed() || !resource->client() ||
                (owner && resource->client() != owner) || count == monitors.size())
                return;
            owner = resource->client();
            monitors[count++] = monitor->m_id;
        }
        if (!owner || !isReplacementLockOwner(owner) || !refresh() || !replacementWindow())
            return;
        std::fputs("linura-s21-display: compositor-replacement-lock-presented\n", stderr);
        for (std::size_t i = 0; i < count; ++i)
            g_pSessionLockManager->onLockscreenRenderedOnMonitor(monitors[i]);
    }
    bool inputReady()
    {
        if (!interactiveContent())
            return false;
        if (!refresh())
            return false;
        const auto resource = preferredKeyboardSurface();
        if (!resource || !g_pSeatManager || g_pSeatManager->m_state.keyboardFocus != resource) {
            interaction.focus(std::nullopt);
            return false;
        }
        auto *backend = nativeBackend();
        const auto facts = backend ? backend->snapshot() : std::nullopt;
        const auto clock = compositorClock();
        return facts && clock && interaction.eligible(interaction.epoch(), *facts, *clock);
    }
    bool ownsKeyboardFocus() const
    {
        return g_pSeatManager && std::ranges::any_of(surfaces, [&](const auto &item) {
                   const auto resource = item.second.resource.lock();
                   return resource && resource == g_pSeatManager->m_state.keyboardFocus;
               });
    }
};
class PinnedMutation final : public MutationProtection
{
  public:
    explicit PinnedMutation(std::shared_ptr<NativeData> data) : data_(std::move(data)) {}
    ~PinnedMutation() override
    {
        if (!wrote_)
            release(); // Rejection before the first possible native write.
    }
    bool healthy() override
    {
        return data_->mutation && data_->refresh() && !data_->ownerLost && !data_->mutationFault;
    }
    bool keptAdoption() const noexcept override
    {
        return data_->keptAdoptionGrant != nullptr;
    }
    bool replacesTerminalKept(const Correlation &prior) const noexcept override
    {
        return data_->keptAdoptionGrant && data_->predecessor && data_->predecessor->bound == prior;
    }
    bool freshBeforeApply() override
    {
        return !data_->keptAdoptionGrant || data_->keptAdoptionGrant->freshForDispatch();
    }
    RestoreReadiness prepareRestore() override
    {
        if (!data_->mutation || data_->writing || data_ != mutationFence ||
            data_->surfaces.size() != data_->baseline.size())
            return RestoreReadiness::Unavailable;
        // Aquamarine 0.15 cannot cancel a submitted async page flip in test().
        // Its completion callback runs on this same compositor thread. Keep
        // every head quiet until it runs, even if only one CRTC is busy.
        bool pending = false;
        for (const auto &target : data_->baseline) {
            const auto surface = data_->surfaces.find(target.output);
            if (surface == data_->surfaces.end())
                return RestoreReadiness::Unavailable;
            const auto monitor = surface->second.monitor.lock();
            if (!monitor || !monitor->m_output || !monitor->m_output->state)
                return RestoreReadiness::Unavailable;
            pending |= monitor->m_output->pendingPageFlip();
        }
        if (!pending)
            return RestoreReadiness::Ready;
        if (!data_->drainingRestore) {
            data_->drainingRestore = true;
            data_->decisionActive = false;
            data_->decisionStarted = true;
            data_->invalidateFrames();
            std::fputs("linura-s21-display: compositor-restore-draining\n", stderr);
        }
        return RestoreReadiness::FlipPending;
    }
    void abandonRestore() noexcept override
    {
        data_->drainingRestore = false;
        data_->decisionActive = false;
        data_->decisionStarted = true;
        data_->mutationFault = true;
        try {
            data_->invalidateFrames();
        } catch (...) {
            // Never reopen the interaction or release protection on failure.
        }
        std::fputs("linura-s21-display: compositor-restore-unavailable\n", stderr);
    }
    bool beginWrite(Write kind, const Snapshot &captured) override
    {
        auto *backend = nativeBackend();
        const auto current = backend ? backend->snapshot() : std::nullopt;
        if (!data_->mutation || data_->writing || !current || *current != captured ||
            !data_->mutationScope(*current) || (kind == Write::Apply && (wrote_ || !healthy())) ||
            (data_->originalRestoration && (kind != Write::Restore || wrote_ || !healthy())))
            return false;
        if (kind == Write::Apply && data_->keptAdoptionGrant &&
            (!data_->keptAdoptionGrant->verify() || !data_->ownsKeyboardFocus() ||
             !data_->interaction.retireKeptFocus(data_->retainedReviewEpoch))) {
            data_->reportFailure("compositor-kept-apply-focus");
            return false;
        }
        if (data_->originalRestoration) {
            const auto now = backend->clock();
            const auto &review = data_->interaction.scope();
            if (!now || now->unixMs >= review.deadlineUnixMs ||
                now->bootMs >= review.deadlineBootMs ||
                now->unixMs >= data_->bound.deadlineUnixMs ||
                now->bootMs >= data_->mutationDeadlineBootMs ||
                now->unixMs < data_->mutationClock.unixMs ||
                now->bootMs < data_->mutationClock.bootMs)
                return false;
        }
        // Compensation remains confined to this original baseline even if the
        // owner or human proof has gone away. No new client gains an effect.
        wrote_ = true;
        data_->drainingRestore = false;
        data_->lastWrite = kind;
        data_->writing = true;
        data_->decisionActive = false;
        const auto &targets = kind == Write::Apply ? data_->desired : data_->baseline;
        for (std::size_t i = 0; i < targets.size(); ++i) {
            auto &surface = data_->surfaces.at(targets[i].output);
            surface.disableCommit = 0;
            surface.disableSubmitted = !targets[i].enabled && !captured.heads[i].current.enabled;
        }
        data_->invalidateFrames();
        return true;
    }
    void endWrite(Write kind) noexcept override
    {
        try {
            const auto sample = nativeBackend()->snapshot();
            bool originalSources = true;
            if (data_->originalRestoration) {
                originalSources = sample && data_->restoredSources.size() == sample->heads.size();
                if (sample)
                    for (const auto &head : sample->heads) {
                        const auto expected = data_->restoredSources.find(head.key);
                        originalSources = originalSources &&
                                          expected != data_->restoredSources.end() &&
                                          expected->second == head.baseRuleWitness;
                    }
            }
            // During the reserved write only the exact retained post-source may
            // replace its preimage. Outside that stack the new witnesses are
            // fixed; a partial source write cannot become a healthy result.
            if (!sample || !originalSources || !data_->mutationScope(*sample) ||
                data_->lastWrite != kind)
                data_->mutationFault = true;
            else {
                data_->stableInventory = *sample;
                if (data_->originalRestoration)
                    data_->mutationInventory = *sample;
            }
            data_->invalidateFrames();
            if (data_->postWriteEpoch == std::numeric_limits<std::uint64_t>::max())
                data_->mutationFault = true;
            else
                ++data_->postWriteEpoch;
        } catch (...) {
            data_->mutationFault = true;
        }
        data_->writing = false;
    }

    bool presented(Write kind) override
    {
        if (!data_->mutation || data_->writing || data_->lastWrite != kind || !data_->refresh())
            return false;
        const auto &targets = kind == Write::Apply ? data_->desired : data_->baseline;
        if (targets.size() != data_->stableInventory.heads.size())
            return false;
        for (std::size_t i = 0; i < targets.size(); ++i) {
            const auto &target = targets[i];
            const auto surface = data_->surfaces.find(target.output);
            if (target != data_->stableInventory.heads[i].current ||
                (target.enabled &&
                 (surface == data_->surfaces.end() || !surface->second.frame.completed() ||
                  surface->second.frame.queuedKind() == ProtectedFrame::Kind::ReplacementLock)) ||
                (!target.enabled &&
                 (surface == data_->surfaces.end() || !surface->second.disableSubmitted)))
                return false;
        }
        // A replacement may have mapped while the last safety flip was
        // pending. Wake the renderer after the transaction records Restored.
        if (kind == Write::Restore && data_->ownerLost) {
            std::fputs("linura-s21-display: compositor-owner-loss-compensated\n", stderr);
            data_->damage();
        }
        return true;
    }
    bool consumeKeepDecision() override
    {
        return consumeDecision(ProtectedInteraction::Purpose::Keep);
    }
    bool finishKeptAdoption() override
    {
        // Recheck actual frame/DRM evidence immediately before using the Root
        // arm. A successful spend still retains every presentation fence.
        return data_ == mutationFence && data_->keptAdoptionGrant && !heldInput().any &&
               readKeptAdoptionPresentation() && !heldInput().any &&
               data_->keptAdoptionGrant->finish();
    }
    void keptAdoptionConfirmed() noexcept override
    {
        data_->keptAdoptionConfirmed = true;
    }
    bool retireKeptPredecessor(std::string_view retirement, std::string_view comparison) override
    {
        if (data_ != mutationFence || !data_->keptAdoptionGrant || !data_->keptAdoptionConfirmed ||
            data_->interaction.scope().purpose !=
                ProtectedInteraction::Purpose::KeptPredecessorRetirement ||
            !data_->terminalActive || !data_->terminalConsumed ||
            data_->keptRetirementReview != comparison ||
            !data_->keptPredecessorRetirement.empty() || heldInput().any ||
            !OriginalGrantCodec::digest(retirement) || !readKeptAdoptionPresentation())
            return false;
        const auto prior = data_->predecessor;
        if (prior &&
            (!prior->ordinaryRelease || !prior->nativePowerRetired || !prior->retiredCurrent ||
             !prior->terminalBound || !OriginalGrantCodec::digest(prior->bound.dispatchDigest)))
            return false;
        if (heldInput().any || !data_->keptAdoptionGrant->spendRetirement(retirement) ||
            heldInput().any || !readKeptAdoptionPresentation())
            return false;
        // Only the completed replacement retains presentation and recovery
        // protection. The old scene is never asked to restore or write modes.
        if (prior) {
            if (!detachKeptPredecessorCheckpoint())
                return false;
            if (prior->timer) {
                wl_event_source_remove(prior->timer);
                prior->timer = nullptr;
            }
            prior->mutation = false;
            prior->closed = true;
            data_->predecessor.reset();
        }
        data_->keptPredecessorRetirement = std::string(retirement);
        if (heldInput().any || !readKeptAdoptionPresentation() ||
            !data_->keptAdoptionGrant->confirmDetachment(retirement))
            return false;
        // Keep the new consumed epoch and its opaque frame protection after
        // detachment. Only the completed Root exchange ends the review timer.
        data_->keptRetirementDetached = true;
        return true;
    }
    bool consumeRevertDecision() override
    {
        return consumeDecision(ProtectedInteraction::Purpose::Revert);
    }
    void release() noexcept override
    {
        if (!data_->mutation || wrote_ || data_->successorAttempted || data_->keptAdoptionAttempted)
            return; // Any native write retains protection until qualified Control
                    // retirement. Ordinary Keep/Revert are not an exception.
                    // This path only clears never-written pre-effect scenes.
        data_->mutation = false;
        if (mutationFence == data_)
            mutationFence.reset();
        data_->close();
    }

  private:
    bool consumeDecision(ProtectedInteraction::Purpose purpose)
    {
        if (!healthy() || !data_->decisionActive || data_->decisionUsed ||
            data_->interaction.phase() != ProtectedInteraction::Phase::Consumed ||
            data_->interaction.scope().purpose != purpose || !presented(Write::Apply))
            return false;
        // A rollback retires the rendered review frames. Keep the epoch of the
        // consumed decision for status while the native mutation fence survives.
        // The owner still binds that exact epoch and must start a fresh review
        // for ordinary release.
        data_->retainedReviewEpoch = data_->interaction.epoch();
        data_->decisionUsed = true;
        return true;
    }
    std::shared_ptr<NativeData> data_;
    bool wrote_ = false;
};
std::optional<NativeCurrentFrameGate::Receipt> readNativeCurrentComparison();
class PinnedScene final : public ProtectedScene
{
  public:
    std::shared_ptr<NativeData> data;
    explicit PinnedScene(std::shared_ptr<NativeData> native) : data(std::move(native)) {}
    ~PinnedScene() override
    {
        close();
    }
    void close() noexcept override
    {
        data->close();
    }
    std::shared_ptr<MutationProtection>
    reserveMutation(const Correlation &bound, const Layout &baseline, const Layout &desired,
                    const Snapshot &captured, ClockSample capturedClock) override
    {
        return reserve(bound, baseline, desired, captured, capturedClock, false, {}, {}, {});
    }
    std::shared_ptr<MutationProtection>
    reserveKeptAdoption(OwnedNativeFd descriptor, const Correlation &bound, const Layout &baseline,
                        const Layout &desired, const Snapshot &captured, ClockSample capturedClock,
                        std::string_view material, std::uint64_t sampledBoot) override
    {
        const auto refuse = [this](const char *stage) -> std::shared_ptr<MutationProtection> {
            data->reportFailure(stage);
            return {};
        };
        const auto &scope = data->interaction.scope();
        if (scope.purpose != ProtectedInteraction::Purpose::KeptAdoption || !scope.keptAdoption ||
            data->interaction.phase() != ProtectedInteraction::Phase::Consumed ||
            !data->refresh() || data->keptAdoptionAttempted || heldInput().any ||
            scope.deadlineUnixMs < bound.deadlineUnixMs ||
            bound.deadlineUnixMs <= capturedClock.unixMs || capturedClock.bootMs == 0 ||
            capturedClock.unixMs == 0 ||
            bound.deadlineUnixMs - capturedClock.unixMs > DisplayTransaction::WindowMs ||
            capturedClock.bootMs > std::numeric_limits<std::uint64_t>::max() -
                                       (bound.deadlineUnixMs - capturedClock.unixMs) ||
            !DisplayTransaction::validLayout(baseline, captured) ||
            !DisplayTransaction::validLayout(desired, captured) ||
            data->surfaces.size() != captured.heads.size())
            return refuse("compositor-kept-review");
        const auto intent = KeptAdoptionIntentView::decode(material);
        if (!intent || intent->root != scope.keptAdoption->rootInvocation ||
            nativeSha256(material) != std::optional{scope.keptAdoption->materialDigest} ||
            intent->current.baseline != baseline || intent->current.desired != desired ||
            nativeBaselineGuard(captured, intent->current.baselineText) !=
                std::optional{std::string(intent->guard)})
            return refuse("compositor-kept-material");
        const auto prior = mutationFence;
        if (intent->sameCompositor != static_cast<bool>(prior))
            return refuse("compositor-kept-ownership");
        if (prior && (scope.keptAdoption->basis !=
                          KeptAdoptionReviewProtection::Basis::ReplacementRecovery ||
                      prior == data || !prior->ordinaryRelease || !prior->currentMode ||
                      !prior->nativePowerRetired || !prior->retiredCurrent ||
                      !prior->terminalBound || prior->terminalMaterial != intent->priorRelease ||
                      prior->terminalBound->dispatchDigest != intent->releaseDispatch ||
                      prior->bound.dispatchDigest != intent->originalDispatch ||
                      !prior->sameReleasedSource(captured)))
            return refuse("compositor-kept-predecessor");
        const auto deadlineBoot =
            capturedClock.bootMs + bound.deadlineUnixMs - capturedClock.unixMs;
        if (deadlineBoot > scope.deadlineBootMs ||
            nativeBackend()->snapshot() != std::optional{captured})
            return refuse("compositor-kept-snapshot");
        for (std::size_t i = 0; i < captured.heads.size(); ++i)
            if (!data->surfaces.contains(captured.heads[i].key) ||
                baseline[i] != captured.heads[i].current)
                return refuse("compositor-kept-baseline");
        auto grant = KeptAdoptionGrant::receive(
            std::move(descriptor), bound, sampledBoot, scope.keptAdoption->materialDigest,
            [protection = *scope.keptAdoption](int fd) {
                return authenticatesKeptAdoptionGrant(protection, fd);
            });
        if (!grant || nativeBackend()->snapshot() != std::optional{captured} || heldInput().any)
            return refuse("compositor-kept-grant");
        auto lease = std::make_shared<PinnedMutation>(data);
        data->mutationInventory = data->stableInventory = captured;
        data->baseline = baseline;
        data->desired = desired;
        data->bound = bound;
        data->retainedReviewEpoch = data->interaction.epoch();
        data->mutationDeadlineBootMs = deadlineBoot;
        data->mutationClock = capturedClock;
        data->predecessor = prior;
        data->mutation = data->keptAdoptionAttempted = true;
        mutationFence = data;
        // Retain all input and recovery fences even if the spend reply is lost.
        if (!grant->spend()) {
            data->reportFailure("compositor-kept-spend");
            data->mutationFault = true;
            return {};
        }
        data->keptAdoptionGrant = std::move(grant);
        // The released predecessor still owns its rollback. Preserve it
        // separately before inhibition or any new write can touch the slot.
        if (prior && !retainKeptPredecessorCheckpoint(prior->baseline, captured)) {
            data->reportFailure("compositor-kept-checkpoint");
            data->mutationFault = true;
            return {};
        }
        return lease;
    }
    std::shared_ptr<MutationProtection>
    reserveSuccessorMutation(OwnedNativeFd descriptor, const Correlation &bound,
                             const Layout &baseline, const Layout &desired,
                             const Snapshot &captured, ClockSample capturedClock) override
    {
        const auto previous = mutationFence;
        const auto bytes = SealedNativeMaterial::read<OriginalSuccessorCodec::MaxPreparation>(
            std::move(descriptor));
        const auto now = compositorClock();
        const auto facts = nativeBackend() ? nativeBackend()->snapshot() : std::nullopt;
        if (!previous || previous == data || !bytes || !now || !facts || *facts != captured ||
            !previous->retiredCurrent || !previous->retiredCurrent->live() ||
            !previous->refreshCurrent() || !previous->sameReleasedSource(captured) ||
            data->successorAttempted || data->mutation || !data->refresh() ||
            data->interaction.phase() != ProtectedInteraction::Phase::Consumed ||
            data->interaction.scope().purpose != ProtectedInteraction::Purpose::Apply ||
            data->surfaces.size() != captured.heads.size() || heldInput().any ||
            capturedClock.unixMs == 0 || capturedClock.bootMs == 0 ||
            bound.deadlineUnixMs <= capturedClock.unixMs ||
            bound.deadlineUnixMs - capturedClock.unixMs > DisplayTransaction::WindowMs ||
            capturedClock.bootMs > std::numeric_limits<std::uint64_t>::max() -
                                       (bound.deadlineUnixMs - capturedClock.unixMs))
            return {};
        // The source guard is recomputed from this exact native inventory;
        // neither the sealed bytes nor Root's acknowledgement can supply it.
        auto materialBytes = std::string_view(*bytes);
        const auto domain = OriginalGrantCodec::field(materialBytes, 64);
        const auto parent = OriginalGrantCodec::field(
            materialBytes, OriginalFinalRetirementCodec::MaxPreparation + 512);
        const auto material = OriginalGrantCodec::field(materialBytes, 4096);
        const auto intent = material ? OriginalGrantCodec::intent(*material) : std::nullopt;
        const auto guard =
            intent ? nativeBaselineGuard(captured, intent->baselineText) : std::nullopt;
        if (!domain || !parent || !intent || !guard ||
            !OriginalSuccessorCodec::matches(*bytes, previous->retiredCurrent->comparisonDigest(),
                                             bound, baseline, desired, captured, capturedClock,
                                             *now, *guard, previous->ordinaryRelease))
            return {};
        for (std::size_t i = 0; i < captured.heads.size(); ++i)
            if (!data->surfaces.contains(captured.heads[i].key) ||
                baseline[i] != captured.heads[i].current)
                return {};
        const auto digest = nativeSha256(*bytes);
        if (!digest)
            return {};
        auto lease = std::make_shared<PinnedMutation>(data);
        data->mutationInventory = data->stableInventory = captured;
        data->baseline = baseline;
        data->desired = desired;
        data->bound = bound;
        data->retainedReviewEpoch = data->interaction.epoch();
        data->mutationDeadlineBootMs =
            capturedClock.bootMs + bound.deadlineUnixMs - capturedClock.unixMs;
        data->mutationClock = capturedClock;
        data->mutation = true;
        data->successorAttempted = data->successorPreparing = true;
        data->predecessor = previous; // Retain both sides through every ambiguous path.
        data->successorRoot = std::move(previous->completionGrant);
        data->originalAlive = std::move(previous->originalAlive);
        // Ordinary completion has its own actual original-spend anchor in
        // successorRoot. A restoration additionally retains its original
        // recovery callback; an ordinary source never had that callback.
        data->successorOriginalRequired = !previous->ordinaryRelease;
        mutationFence = data; // New opaque protection exists before the sole Root spend.
        const auto refuse = [&]() -> std::shared_ptr<MutationProtection> {
            data->successorPreparing = false;
            data->mutationFault = true;
            data->successorRoot->invalidate();
            data->damage();
            return {};
        };
        std::weak_ptr<NativeData> successor = data;
        auto current = data->successorRoot->transferSuccessor(*digest, bound, [successor] {
            const auto live = successor.lock();
            return live && live->successorScopeAlive();
        });
        const auto finished = compositorClock();
        const auto after = nativeBackend()->snapshot();
        if (!current || !finished || !after || *after != captured || heldInput().any ||
            !OriginalSuccessorCodec::matches(*bytes, previous->retiredCurrent->comparisonDigest(),
                                             bound, baseline, desired, captured, capturedClock,
                                             *finished, *guard, previous->ordinaryRelease))
            return refuse();
        data->successorCurrent = std::move(current);
        data->successorPreparing = false;
        // Only after the new actual protection and Root lifetime both exist may
        // the obsolete scene/timer be retired. Recovery bytes stay in Root.
        if (previous->timer) {
            wl_event_source_remove(previous->timer);
            previous->timer = nullptr;
        }
        previous->mutation = false;
        previous->closed = true;
        data->predecessor.reset();
        return data->successorScopeAlive() && data->refresh() ? lease : refuse();
    }
    std::shared_ptr<MutationProtection>
    reserveOriginalRestoration(const Correlation &bound, const Layout &baseline,
                               const Layout &desired, const Snapshot &captured, ClockSample clock,
                               const std::map<OutputKey, std::string> &sources,
                               const std::string &material, std::function<bool()> alive) override
    {
        return reserve(bound, baseline, desired, captured, clock, true, sources, material,
                       std::move(alive));
    }
    std::shared_ptr<MutationProtection> reserve(const Correlation &bound, const Layout &baseline,
                                                const Layout &desired, const Snapshot &captured,
                                                ClockSample capturedClock, bool original,
                                                const std::map<OutputKey, std::string> &sources,
                                                const std::string &material,
                                                std::function<bool()> alive)
    {
        if (data->mutation || mutationFence || !data->refresh() ||
            data->interaction.phase() != ProtectedInteraction::Phase::Consumed ||
            data->interaction.scope().purpose != (original
                                                      ? ProtectedInteraction::Purpose::Recovery
                                                      : ProtectedInteraction::Purpose::Apply) ||
            (original && (!alive || !alive() || sources.size() != captured.heads.size() ||
                          !OriginalGrantCodec::materialFields(material))) ||
            data->surfaces.size() != captured.heads.size() || (!original && baseline == desired) ||
            !DisplayTransaction::validLayout(baseline, captured) ||
            !DisplayTransaction::validLayout(desired, captured) || capturedClock.unixMs == 0 ||
            capturedClock.bootMs == 0 || bound.deadlineUnixMs <= capturedClock.unixMs ||
            bound.deadlineUnixMs - capturedClock.unixMs > DisplayTransaction::WindowMs ||
            capturedClock.bootMs > std::numeric_limits<std::uint64_t>::max() -
                                       (bound.deadlineUnixMs - capturedClock.unixMs))
            return {};
        const auto now = nativeBackend()->snapshot();
        if (!now || *now != captured)
            return {};
        for (std::size_t i = 0; i < captured.heads.size(); ++i)
            if (!data->surfaces.contains(captured.heads[i].key) ||
                baseline[i] != captured.heads[i].current ||
                (original && !sources.contains(captured.heads[i].key)))
                return {};
        auto lease = std::make_shared<PinnedMutation>(data);
        data->mutationInventory = data->stableInventory = captured;
        data->originalRestoration = original;
        data->restoredSources = sources;
        data->originalAlive = std::move(alive);
        data->originalMaterial = material;
        data->baseline = original ? desired : baseline;
        data->desired = desired;
        data->bound = bound;
        data->retainedReviewEpoch = data->interaction.epoch();
        data->mutationDeadlineBootMs =
            capturedClock.bootMs + bound.deadlineUnixMs - capturedClock.unixMs;
        data->mutationClock = capturedClock;
        data->mutation = true;
        mutationFence = data;
        return lease;
    }
    bool beginDecision(const ProtectedInteraction::Scope &scope) override
    {
        if (!data->mutation || !data->refresh() || data->ownerLost || data->mutationFault ||
            data->writing || data->decisionStarted ||
            data->lastWrite != MutationProtection::Write::Apply ||
            (scope.purpose != ProtectedInteraction::Purpose::Keep &&
             scope.purpose != ProtectedInteraction::Purpose::Revert) ||
            scope.digest == data->interaction.scope().digest ||
            scope.deadlineUnixMs != data->bound.deadlineUnixMs ||
            scope.deadlineBootMs != data->mutationDeadlineBootMs || heldInput().any)
            return false;
        for (std::size_t i = 0; i < data->desired.size(); ++i)
            if (data->stableInventory.heads[i].current != data->desired[i])
                return false;
        const auto clock = compositorClock();
        const auto epoch = std::max(nextEpoch, data->interaction.epoch() + 1);
        if (!clock || epoch >= std::numeric_limits<std::uint64_t>::max() - 1)
            return false;
        auto decision = ProtectedInteraction::start(scope, data->stableInventory, *clock, epoch);
        if (!decision || !scopes.reserve(scope, *clock))
            return false;
        nextEpoch = epoch + 1;
        data->decisionStarted = true;
        data->interaction = std::move(*decision);
        data->invalidateFrames();
        data->decisionActive = true;
        return reconfigureReview();
    }
    bool beginOrdinaryRelease(const ProtectedInteraction::Scope &scope,
                              const std::string &material) override
    {
        const auto refuse = [&](const char *stage) {
            data->reportFailure(stage);
            return false;
        };
        if (!data->mutation || data->originalRestoration || data->currentMode || data->writing ||
            data->terminalActive || data->ownerLost || data->mutationFault || !data->postWriteEpoch)
            return refuse("compositor-ordinary-state");
        if (scope.purpose != ProtectedInteraction::Purpose::OrdinaryRelease ||
            scope.digest == data->interaction.scope().digest)
            return refuse("compositor-ordinary-scope");
        if (heldInput().any)
            return refuse("compositor-ordinary-input");
        if (!data->refresh())
            return refuse("compositor-ordinary-current");
        const auto intent = OrdinaryReleaseCodec::decode(material);
        if (!intent)
            return refuse("compositor-ordinary-material");
        const auto *transaction = nativeTransactions();
        if (!transaction)
            return refuse("compositor-ordinary-phase");
        using Outcome = OrdinaryReleaseCodec::Outcome;
        using Cause = DisplayTransaction::RestorationCause;
        if (intent->outcome == Outcome::Keep) {
            if (transaction->status(data->bound) != CompositorDisplayService::Phase::Confirmed)
                return refuse("compositor-ordinary-phase");
            if (data->interaction.phase() != ProtectedInteraction::Phase::Consumed)
                return refuse("compositor-ordinary-consumed");
        } else {
            // Restoration resets the old input focus. Before starting a
            // separate review, require the exact live transaction to have
            // completed the matching protected Revert or deadline rollback.
            const auto cause = intent->outcome == Outcome::Revert ? Cause::ExplicitRevert
                                                                  : Cause::ConfirmationExpired;
            if (!transaction->restoredBy(data->bound, cause))
                return refuse("compositor-ordinary-phase");
        }
        if (!OrdinaryReleaseCodec::matchesHeld(*intent, data->bound, data->baseline, data->desired,
                                               data->stableInventory))
            return refuse("compositor-ordinary-source");
        const auto clock = compositorClock();
        const auto epoch = std::max(nextEpoch, data->interaction.epoch() + 1);
        if (!clock || epoch >= std::numeric_limits<std::uint64_t>::max() - 1)
            return refuse("compositor-ordinary-clock");
        if (clock->unixMs < data->mutationClock.unixMs ||
            clock->bootMs < data->mutationClock.bootMs || data->mutationFault || data->ownerLost)
            return refuse("compositor-ordinary-current");
        auto review = ProtectedInteraction::start(scope, data->stableInventory, *clock, epoch);
        if (!review || !scopes.reserve(scope, *clock))
            return refuse("compositor-ordinary-review");
        nextEpoch = epoch + 1;
        data->interaction = std::move(*review);
        data->decisionActive = false;
        data->ordinaryRelease = data->terminalActive = true;
        data->terminalMaterial = material;
        data->invalidateFrames();
        return reconfigureReview() || refuse("compositor-ordinary-configure");
    }
    bool beginKeptPredecessorRetirement(ProtectedInteraction::Scope scope,
                                        std::string_view adoption,
                                        std::string_view comparison) override
    {
        if (data != mutationFence || !data->keptAdoptionConfirmed || data->terminalActive ||
            !data->keptRetirementReview.empty() || adoption != data->bound.dispatchDigest ||
            !OriginalGrantCodec::digest(comparison) || heldInput().any ||
            !readKeptAdoptionPresentation() || heldInput().any)
            return false;
        scope.keptAdoption = data->interaction.scope().keptAdoption;
        const auto clock = compositorClock();
        const auto epoch = std::max(nextEpoch, data->interaction.epoch() + 1);
        if (!clock || epoch >= std::numeric_limits<std::uint64_t>::max() - 1)
            return false;
        auto review = ProtectedInteraction::start(scope, data->stableInventory, *clock, epoch);
        if (!review || !scopes.reserve(scope, *clock))
            return false;
        nextEpoch = epoch + 1;
        data->interaction = std::move(*review);
        data->terminalActive = true;
        data->keptRetirementReview = std::string(comparison);
        data->invalidateFrames();
        return reconfigureReview();
    }
    bool spendOrdinaryRelease(OwnedNativeFd descriptor, const Correlation &release) override
    {
        const auto refuse = [&] {
            data->mutationFault = true;
            data->damage();
            return false;
        };
        if (data->nativeReleaseAttempted)
            return refuse();
        data->nativeReleaseAttempted = true;
        if (!data->ordinaryRelease || data->originalRestoration || !data->mutation ||
            !data->terminalActive || !data->terminalConsumed || !data->terminalEpoch ||
            data->writing || data->ordinaryGrant || data->ownerLost || data->mutationFault ||
            heldInput().any || release.transaction == data->bound.transaction ||
            release.dispatchDigest == data->bound.dispatchDigest || !data->refresh() ||
            release.deadlineUnixMs > data->interaction.scope().deadlineUnixMs)
            return refuse();
        const auto intent = OrdinaryReleaseCodec::decode(data->terminalMaterial);
        const auto phase =
            nativeTransactions() ? nativeTransactions()->status(data->bound) : std::nullopt;
        const auto expected = intent && intent->outcome == OrdinaryReleaseCodec::Outcome::Keep
                                  ? CompositorDisplayService::Phase::Confirmed
                                  : CompositorDisplayService::Phase::Restored;
        if (!intent || phase != std::optional{expected} ||
            !OrdinaryReleaseCodec::matchesHeld(*intent, data->bound, data->baseline, data->desired,
                                               data->stableInventory))
            return refuse();
        auto grant =
            receiveOrdinaryReleaseGrant(std::move(descriptor), release, data->terminalMaterial);
        if (!grant || grant->window().deadline.unixMs > data->interaction.scope().deadlineUnixMs ||
            grant->window().deadline.bootMs > data->interaction.scope().deadlineBootMs)
            return refuse();
        data->ordinaryGrant = std::move(grant);
        const auto held = data->stableInventory;
        auto gate = nativeOrdinaryFirstFrameArm(data->bound, held);
        const auto window = data->ordinaryGrant->window();
        if (!gate || !gate->narrowProducerWindow(window.observed, window.deadline) ||
            !data->refresh() || data->ownerLost || data->mutationFault || heldInput().any ||
            !data->ordinaryGrant->spend())
            return refuse();
        data->nativeReleaseParent = data->ordinaryGrant->record();
        data->ordinaryReleasePreparationDigest = data->ordinaryGrant->comparisonDigest();
        const auto current = nativeBackend()->snapshot();
        const auto clock = compositorClock();
        const auto history = nativeOrdinaryOutputHighWater(data->bound, held);
        const auto kernel = nativeOrdinaryFrameKernel(data->bound, held);
        if (!current || !clock || !history || !kernel || !data->ordinaryGrant->spent() ||
            !gate->spend(*current, *clock, *history, *kernel) || !data->refresh() ||
            data->ownerLost || data->mutationFault || heldInput().any)
            return refuse();
        data->terminalBound = release;
        data->nativeReleaseGate.emplace(std::move(*gate));
        data->nativeReleaseSpent = data->nativeHandoffActive = true;
        data->invalidateFrames();
        for (auto &[key, surface] : data->surfaces) {
            (void)key;
            const auto monitor = surface.monitor.lock();
            if (!monitor || !monitor->m_output || !data->refresh() || data->mutationFault ||
                data->ownerLost || heldInput().any)
                return refuse();
            surface.disableCommit = 0;
            surface.disableSubmitted = false;
            if (monitor->m_enabled)
                continue;
            const auto &pending = monitor->m_output->state->state();
            if (pending.enabled ||
                (pending.committed & ~static_cast<std::uint32_t>(
                                         Aquamarine::COutputState::AQ_OUTPUT_STATE_ENABLED)) != 0)
                return refuse();
            monitor->m_output->state->setEnabled(false);
            if (commitProtectedDisplay(monitor.get()) != std::optional{true})
                return refuse();
        }
        data->damage();
        return true; // First presentation only; every other protective fence stays held.
    }
    bool beginFinalization(const ProtectedInteraction::Scope &scope,
                           const std::string &material) override
    {
        if (!data->mutation || !data->originalRestoration || !data->refresh() || data->ownerLost ||
            data->mutationFault || data->writing || data->terminalActive || data->decisionStarted ||
            data->lastWrite != MutationProtection::Write::Restore || data->postWriteEpoch == 0 ||
            scope.purpose != ProtectedInteraction::Purpose::Finalization ||
            scope.digest == data->interaction.scope().digest || heldInput().any)
            return false;
        const auto intent = OriginalFinalizationCodec::decode(material);
        if (!intent ||
            !OriginalFinalizationCodec::matchesHeld(*intent, data->originalMaterial, data->bound,
                                                    data->stableInventory, data->postWriteEpoch))
            return false;
        // Review can begin only from actual held post-write safety frames, never
        // an old owner frame, a pre-write buffer or an incomplete disabled head.
        for (const auto &head : data->stableInventory.heads) {
            const auto surface = data->surfaces.find(head.key);
            if (surface == data->surfaces.end())
                return false;
            const auto &frame = surface->second;
            if (head.current.enabled
                    ? (!frame.submittedBuffer ||
                       frame.frame.queuedKind() != ProtectedFrame::Kind::Safety ||
                       frame.frame.completedBuffer() != frame.submittedBuffer->buffer.get() ||
                       frame.frame.completedCommit() == 0)
                    : !frame.disableSubmitted)
                return false;
        }
        const auto clock = compositorClock();
        const auto epoch = std::max(nextEpoch, data->interaction.epoch() + 1);
        if (!clock || epoch >= std::numeric_limits<std::uint64_t>::max() - 1)
            return false;
        auto terminal = ProtectedInteraction::start(scope, data->stableInventory, *clock, epoch);
        if (!terminal || !scopes.reserve(scope, *clock))
            return false;
        nextEpoch = epoch + 1;
        data->interaction = std::move(*terminal);
        data->terminalActive = true;
        data->terminalMaterial = material;
        data->invalidateFrames();
        return reconfigureReview();
    }
    bool quiesceFinalization(OwnedNativeFd descriptor, const Correlation &bound,
                             std::uint64_t sampledBootMs) override
    {
        const auto refuse = [&] {
            data->mutationFault = true;
            return false; // Protection remains compositor-owned.
        };
        if (data->terminalQuiescenceAttempted)
            return refuse();
        data->terminalQuiescenceAttempted = true;
        if (!data->originalRestoration || !data->mutation || !data->terminalActive ||
            !data->terminalConsumed || data->terminalEpoch == 0 || data->writing ||
            data->terminalGrant || heldInput().any ||
            bound.transaction == data->bound.transaction ||
            bound.dispatchDigest == data->bound.dispatchDigest || !data->refresh() ||
            data->ownerLost || data->mutationFault)
            return refuse();
        const auto material = OriginalFinalizationCodec::decode(data->terminalMaterial);
        if (!material ||
            !OriginalFinalizationCodec::matchesHeld(*material, data->originalMaterial, data->bound,
                                                    data->stableInventory, data->postWriteEpoch))
            return refuse();
        auto grant = receiveOriginalFinalizationGrant(std::move(descriptor), bound,
                                                      data->terminalMaterial, sampledBootMs);
        // Current KMS plus hardware-completed opaque buffers, not owner frames
        // or acknowledgement, surround the actual-native Root transition.
        if (!grant || !originalRestorationPresented(data->bound) || !data->refresh() ||
            !grant->quiesce() || !originalRestorationPresented(data->bound) || !data->refresh() ||
            !grant->verify())
            return refuse();
        data->terminalBound = bound;
        data->terminalGrant = std::move(grant);
        return true; // No witness, power, lock, input or startup fence is released.
    }
    bool spendNativeRelease(OwnedNativeFd descriptor, const Correlation &terminal,
                            std::uint64_t sampledBootMs, std::uint64_t controlVersion,
                            std::string_view controlBinding,
                            std::string_view controlObservation) override
    {
        const auto refuse = [&] {
            data->mutationFault = true;
            return false;
        };
        if (data->nativeReleaseAttempted)
            return refuse();
        // Permanently consume this original scene's chance BEFORE a possible
        // Root/Unix send, even when the FD or independent sample is missing.
        data->nativeReleaseAttempted = true;
        if (!data->terminalBound ||
            !OriginalNativeReleaseGrantCodec::continues(*data->terminalBound, terminal))
            return refuse();
        if (!data->originalRestoration || !data->mutation)
            return refuse();
        if (!data->terminalActive || !data->terminalConsumed)
            return refuse();
        if (!data->terminalQuiescenceAttempted || !data->terminalGrant)
            return refuse();
        if (!sampledBootMs || sampledBootMs > std::numeric_limits<std::uint64_t>::max() -
                                                  NativeFirstFrameGate::MaxProofWindowMs)
            return refuse();
        const ClockSample end{terminal.deadlineUnixMs,
                              sampledBootMs + NativeFirstFrameGate::MaxProofWindowMs};
        if (!verifyTerminalUntil(*data->terminalGrant, end) || data->writing)
            return refuse();
        if (data->ownerLost || data->mutationFault || heldInput().any)
            return refuse();
        // A refresh can latch mutationFault while returning a sampled result;
        // never let that sampled result authorize an irreversible grant spend.
        if (!data->refresh() || data->ownerLost || data->mutationFault ||
            !originalRestorationPresented(data->bound, end))
            return refuse();
        const auto held = data->stableInventory;
        auto gate = nativeFirstFrameArm(data->bound, held, end);
        if (!gate || !gate->narrowWindow({terminal.deadlineUnixMs, sampledBootMs}))
            return refuse();
        if (!data->refresh() || data->ownerLost || data->mutationFault ||
            !verifyTerminalUntil(*data->terminalGrant, gate->deadline()) || heldInput().any)
            return refuse();
        // Root authenticates the current original compositor peer and writes
        // LNRX:1 durably BEFORE returning this one-use ACK. There is no
        // recovery-by-retrying after a missing or refused ACK.
        const auto parent = consumeOriginalNativeReleaseGrant(
            std::move(descriptor), terminal, data->terminalMaterial, sampledBootMs, controlVersion,
            controlBinding, controlObservation);
        if (!parent)
            return refuse();
        data->nativeReleaseParent = *parent;
        const auto current = nativeBackend()->snapshot();
        const auto clock = compositorClock();
        const auto sources = nativeHandoffSources(data->bound, held, FrameSourceOrder::CommitsFirst,
                                                  gate->deadline(), false);
        if (!current || !clock || !sources ||
            !gate->spend(*current, *clock, sources->commits, sources->kernel) || !data->refresh() ||
            data->ownerLost || data->mutationFault || heldInput().any ||
            !verifyTerminalUntil(*data->terminalGrant, gate->deadline()))
            return refuse();
        data->nativeReleaseGate.emplace(std::move(*gate));
        data->nativeReleaseSpent = true;
        // The live one-use grant, prepared Control lineage, same retained
        // terminal scene and fresh native/KMS checks authorize only this
        // initial presentation handoff. LNRX history by itself cannot enter
        // this branch. Input, S17, power and Root admission remain held.
        data->nativeHandoffActive = true;
        data->invalidateFrames();
        for (auto &[key, surface] : data->surfaces) {
            const auto monitor = surface.monitor.lock();
            if (!monitor || !monitor->m_output || !data->refresh() || data->mutationFault ||
                data->ownerLost || heldInput().any)
                return refuse();
            surface.disableCommit = 0;
            surface.disableSubmitted = false;
            if (monitor->m_enabled)
                continue;
            // Already-disabled outputs need a NEW, narrowly enabled-only
            // native commit after the spend watermark. Never submit unrelated
            // pending native state or recycle the restoration's old disable.
            const auto &pending = monitor->m_output->state->state();
            if (pending.enabled ||
                (pending.committed & ~static_cast<std::uint32_t>(
                                         Aquamarine::COutputState::AQ_OUTPUT_STATE_ENABLED)) != 0)
                return refuse();
            monitor->m_output->state->setEnabled(false);
            if (commitProtectedDisplay(monitor.get()) != std::optional{true})
                return refuse();
        }
        data->damage();
        return true;
    }
    bool awaitCurrentPresentation(NativeOriginalRestorationPort::PresentationWake wake) override
    {
        return data == mutationFence && awaitNativeCurrentPresentation(std::move(wake));
    }
    bool commitCurrent(OwnedNativeFd descriptor, std::string_view digest) override
    {
        const auto refuse = [&](const char *stage) {
            if (data->ordinaryRelease)
                data->reportFailure(stage);
            data->mutationFault = true;
            data->damage();
            return false;
        };
        if (data->currentCommitAttempted)
            return refuse("compositor-ordinary-commit-repeated");
        data->currentCommitAttempted = true;
        const auto bytes = SealedNativeMaterial::read<OriginalCurrentCommitCodec::MaxPreparation>(
            std::move(descriptor));
        if (!bytes || nativeSha256(*bytes) != std::optional{std::string(digest)})
            return refuse("compositor-ordinary-commit-material");
        if (!data->refreshCurrent() || !data->nativePowerRetired || data->committedCurrent ||
            inputRetirement.phase() != ProtectedInputRetirement::Phase::Open || heldInput().any)
            return refuse("compositor-ordinary-commit-precondition");
        const auto current = [&](const char *invalid, const char *expired) {
            const auto frame = readNativeCurrentComparison();
            const auto now = compositorClock();
            if (!frame || !now)
                return refuse("compositor-ordinary-commit-sample");
            using OriginalCurrentCommitCodec::Refusal;
            Refusal reason = Refusal::Evidence;
            if (!OriginalCurrentCommitCodec::matches(*bytes,
                                                     data->completionGrant->comparisonDigest(),
                                                     *frame, *now, data->ordinaryRelease, &reason))
                return refuse(reason == Refusal::Expired ? expired : invalid);
            return true;
        };
        if (!current("compositor-ordinary-commit-evidence", "compositor-ordinary-commit-expired"))
            return false;
        auto committed = data->completionGrant->commitCurrent(digest);
        if (!committed || !committed->live())
            return refuse("compositor-ordinary-commit-root-spend");
        if (!data->refreshCurrent() || heldInput().any)
            return refuse("compositor-ordinary-commit-revalidation");
        if (!current("compositor-ordinary-commit-post-evidence",
                     "compositor-ordinary-commit-post-expired"))
            return false;
        data->committedCurrent = std::move(committed);
        return data->refreshCurrent() || refuse("compositor-ordinary-commit-readback");
    }
    bool retireCurrent(OwnedNativeFd descriptor, std::string_view digest) override
    {
        const auto refuse = [&] {
            data->mutationFault = true;
            data->damage();
            return false;
        };
        if (data->finalRetirementAttempted)
            return refuse();
        data->finalRetirementAttempted = true;
        const auto bytes = SealedNativeMaterial::read<OriginalFinalRetirementCodec::MaxPreparation>(
            std::move(descriptor));
        if (!bytes || nativeSha256(*bytes) != std::optional{std::string(digest)} ||
            !data->refreshCurrent() || !data->nativePowerRetired || !data->committedCurrent ||
            data->retiredCurrent ||
            inputRetirement.phase() != ProtectedInputRetirement::Phase::Open || heldInput().any)
            return refuse();
        const auto current = [&] {
            const auto frame = readNativeCurrentComparison();
            const auto now = compositorClock();
            return frame && now &&
                   OriginalFinalRetirementCodec::matches(*bytes,
                                                         data->committedCurrent->comparisonDigest(),
                                                         *frame, *now, data->ordinaryRelease)
                       .has_value();
        };
        if (!current())
            return refuse();
        auto retired = data->completionGrant->retireCurrent(digest);
        if (!retired || !retired->live() || !data->refreshCurrent() || heldInput().any ||
            !current())
            return refuse();
        data->retiredCurrent = std::move(retired);
        // Retire only the obsolete physical input/review dependency. The live
        // original Root, source ownership, frame tracking and provenance remain.
        for (auto &[key, surface] : data->surfaces) {
            (void)key;
            surface.commit.reset();
            surface.destroy.reset();
        }
        data->keyboards.clear();
        data->pointers.clear();
        return data->refreshCurrent() ? true : refuse();
    }
    bool retirePower(OwnedNativeFd descriptor, std::string_view digest) override
    {
        const auto refuse = [&](const char *stage) {
            if (data->ordinaryRelease)
                data->reportFailure(stage);
            data->mutationFault = true;
            data->damage();
            return false;
        };
        if (data->powerRetirementAttempted)
            return refuse("compositor-ordinary-power-precondition");
        data->powerRetirementAttempted = true;
        const auto bytes = SealedNativeMaterial::read<OriginalPowerRetirementCodec::MaxPreparation>(
            std::move(descriptor));
        if (!bytes || nativeSha256(*bytes) != std::optional{std::string(digest)} ||
            !data->refreshCurrent() || data->nativePowerRetired ||
            inputRetirement.phase() != ProtectedInputRetirement::Phase::Open || heldInput().any)
            return refuse("compositor-ordinary-power-precondition");
        const auto current = [&]() {
            const auto frame = readNativeCurrentComparison();
            const auto now = compositorClock();
            return frame && now &&
                   OriginalPowerRetirementCodec::matches(*bytes,
                                                         data->completionGrant->comparisonDigest(),
                                                         *frame, *now, data->ordinaryRelease)
                       .has_value();
        };
        if (!current())
            return refuse("compositor-ordinary-power-physical");
        if (!data->completionGrant->retirePower(digest))
            return refuse("compositor-ordinary-power-root-spend");
        if (!data->refreshCurrent() || heldInput().any || !current() || !retireNativePowerFence())
            return refuse("compositor-ordinary-power-post-spend");
        data->nativePowerRetired = true;
        data->damage();
        return data->refreshCurrent() || refuse("compositor-ordinary-power-readback");
    }
    bool transferCompletion(OwnedNativeFd descriptor, std::string_view digest) override
    {
        const auto progress = [&](const char *step) {
            if (!data->ordinaryRelease)
                std::fprintf(stderr, "linura-s21-display: %s\n", step);
        };
        const auto refuse = [&](const char *ordinary, const char *original) {
            data->reportFailure(data->ordinaryRelease ? ordinary : original);
            data->mutationFault = true;
            data->damage();
            return false;
        };
        if (data->completionAttempted)
            return refuse("compositor-ordinary-transfer-precondition",
                          "compositor-original-transfer-precondition");
        data->completionAttempted = true; // Consume before reading or sending.
        if (!data->terminalBound ||
            (data->ordinaryRelease ? !data->ordinaryGrant : !data->terminalGrant) ||
            data->completionGrant || !data->nativeReleaseSpent ||
            data->nativeReleaseParent.empty() || !OriginalGrantCodec::digest(digest) ||
            data->writing || heldInput().any)
            return refuse("compositor-ordinary-transfer-precondition",
                          "compositor-original-transfer-precondition");
        progress("compositor-original-transfer-entered");
        const auto physical = readHandoffComparison(*data->terminalBound, data->ordinaryRelease);
        if (!physical || !data->refresh() || data->mutationFault || data->ownerLost)
            return refuse("compositor-ordinary-transfer-physical",
                          "compositor-original-transfer-physical");
        progress("compositor-original-transfer-compared");
        auto grant = data->ordinaryRelease
                         ? receiveOrdinaryCompletionGrant(std::move(descriptor), digest,
                                                          data->nativeReleaseParent, data->bound,
                                                          physical->receipt)
                         : receiveOriginalCompletionGrant(std::move(descriptor), digest,
                                                          data->nativeReleaseParent, data->bound,
                                                          physical->receipt);
        if (!grant)
            return refuse("compositor-ordinary-transfer-grant",
                          "compositor-original-transfer-grant");
        progress("compositor-original-transfer-received");
        const auto before = readHandoffComparison(*data->terminalBound, data->ordinaryRelease,
                                                  grant->handoffDeadline());
        const auto clock = compositorClock();
        // Arm from the complete native samples just compared on this stack.
        // Both sources are independently sampled again after the Root spend.
        auto current = before && clock
                           ? NativeCurrentFrameGate::arm({data->stableInventory, before->receipt,
                                                          *clock, before->commits, before->kernel})
                           : std::nullopt;
        if (!current || inputRetirement.phase() != ProtectedInputRetirement::Phase::Private ||
            !data->refresh() || data->mutationFault || data->ownerLost || heldInput().any)
            return refuse("compositor-ordinary-transfer-revalidation",
                          "compositor-original-transfer-revalidation");
        progress("compositor-original-transfer-rechecked");
        if (!grant->transferLifetime())
            return refuse("compositor-ordinary-transfer-lifetime",
                          "compositor-original-transfer-lifetime");
        // The original Root moves, rather than reconstructs, its live anchor
        // before ACK. Replace the local watcher atomically on the compositor
        // thread before the old channel's expected EOF is observed.
        progress("compositor-original-transfer-ack");
        data->completionGrant = std::move(grant);
        data->terminalGrant.reset();
        data->ordinaryGrant.reset();
        const auto activated = compositorClock();
        const auto after =
            nativeHandoffSources(data->bound, data->stableInventory, FrameSourceOrder::CommitsFirst,
                                 data->completionGrant->handoffDeadline(), data->ordinaryRelease);
        if (!activated || !after || heldInput().any ||
            !data->completionGrant->handoffWindowCurrent() ||
            !current->activate(data->stableInventory, *activated, after->commits, after->kernel))
            return refuse("compositor-ordinary-transfer-activate",
                          "compositor-original-transfer-activate");
        progress("compositor-original-transfer-activated");
        data->currentFrames.emplace(std::move(*current));
        data->currentMode = true;
        // No synthetic "physical exit" boolean: pending and newly queued
        // typing remains quarantined until a fresh native Escape/drain edge.
        inputRetirement.close(false, heldInput());
        std::weak_ptr<NativeData> retained = data;
        if (!data->completionGrant->admitCurrent(
                [retained] {
                    const auto live = retained.lock();
                    return live && live->refreshCurrent();
                },
                data->successorCurrent.get()))
            return refuse("compositor-ordinary-transfer-current",
                          "compositor-original-transfer-current");
        if (activeNative != data.get() || active.lock() != data)
            return refuse("compositor-ordinary-transfer-current",
                          "compositor-original-transfer-current");
        activeNative = nullptr;
        active.reset();
        // Native output observers and the original Root lifetime remain in
        // mutationFence; this is intentional handoff, never owner-loss close.
        startupAdmissionChanged();
        data->damage();
        return data->refreshCurrent() || refuse("compositor-ordinary-transfer-current",
                                                "compositor-original-transfer-current");
    }
    bool reconfigureReview()
    {
        // Retain roles, physical input bindings and native commit high-water
        // marks. Every enabled head receives a fresh logical-size configure.
        for (auto &[key, surface] : data->surfaces) {
            const auto monitor = surface.monitor.lock();
            if (!monitor || !monitor->m_output || !surface.resource.lock())
                return false;
            if (!monitor->m_enabled)
                continue;
            if (monitor->m_size.x < 1 || monitor->m_size.x > 32768 || monitor->m_size.y < 1 ||
                monitor->m_size.y > 32768 || monitor->m_size.x != std::floor(monitor->m_size.x) ||
                monitor->m_size.y != std::floor(monitor->m_size.y))
                return false;
            surface.serial = wl_display_next_serial(g_pCompositor->m_wlDisplay);
            if (!data->interaction.configure(key, surface.serial))
                return false;
        }
        for (auto &[key, surface] : data->surfaces) {
            (void)key;
            const auto monitor = surface.monitor.lock();
            if (!monitor->m_enabled)
                continue;
            surface.resource.lock()->enter(monitor->m_self.lock());
            surface.configure(surface.serial, static_cast<std::uint32_t>(monitor->m_size.x),
                              static_cast<std::uint32_t>(monitor->m_size.y));
        }
        data->damage();
        return true;
    }
    bool attach(OutputKey key, wl_resource *wire, Configure configure) override
    {
        if (!data->refresh() || !configure || data->surfaces.contains(key))
            return false;
        const auto resource = CWLSurfaceResource::fromResource(wire);
        const auto monitor = nativeOutputMonitor(key);
        if (!resource || !monitor || !monitor->m_output ||
            (resource->m_role && resource->m_role->role() != SURFACE_ROLE_UNASSIGNED) ||
            resource->m_current.buffer || resource->m_pending.buffer || resource->m_mapped ||
            !resource->m_subsurfaces.empty() ||
            (monitor->m_enabled &&
             (monitor->m_size.x < 1 || monitor->m_size.y < 1 || monitor->m_size.x > 32768 ||
              monitor->m_size.y > 32768 || monitor->m_size.x != std::floor(monitor->m_size.x) ||
              monitor->m_size.y != std::floor(monitor->m_size.y))) ||
            !(monitor->m_output->commitCapabilities() &
              Aquamarine::IOutput::AQ_OUTPUT_COMMIT_CAPABILITY_QUEUED))
            return false;
        auto [at, inserted] = data->surfaces.try_emplace(key);
        if (!inserted)
            return false;
        auto &surface = at->second;
        surface.output = key;
        surface.monitor = monitor->m_self;
        surface.initialDrmFormat = monitor->m_output->state->state().drmFormat;
        surface.resource = resource;
        surface.role = makeShared<PrivateRole>();
        resource->m_role = surface.role;
        surface.configure = std::move(configure);
        surface.serial = wl_display_next_serial(g_pCompositor->m_wlDisplay);
        if (monitor->m_enabled && !data->interaction.configure(key, surface.serial))
            return false;
        const auto weak = std::weak_ptr<NativeData>(data);
        surface.destroy = resource->m_events.destroy.listen([weak] {
            if (const auto live = weak.lock())
                live->close();
        });
        surface.commit = resource->m_events.commit.listen([weak, key] {
            const auto live = weak.lock();
            if (!live || !live->refresh())
                return;
            auto &surface = live->surfaces.at(key);
            const auto resource = surface.resource.lock();
            const auto monitor = surface.monitor.lock();
            using Commit = ProtectedSurfaceContent::Commit;
            const auto disposition = surface.content.commit(
                live->interactiveContent(), monitor && !monitor->m_enabled,
                resource && monitor && resource->m_current.buffer && resource->m_current.texture &&
                    resource->m_current.size == monitor->m_size && resource->m_subsurfaces.empty());
            if (disposition == Commit::Retired)
                return;
            if (disposition == Commit::Invalid) {
                live->reportFailure("compositor-content-commit");
                live->cancelInput();
                return;
            }
            if (!resource->m_mapped)
                resource->map();
            if (disposition == Commit::First)
                std::fputs("linura-s21-display: compositor-content-bound\n", stderr);
            live->damage();
        });
        surface.result = monitor->m_output->events.commitResult.listen(
            [weak, key](const Aquamarine::IOutput::SCommitResult &event) {
                const auto live = weak.lock();
                if (!live || live->closed)
                    return;
                auto &surface = live->surfaces.at(key);
                if (!surface.frame.submitted(
                        event.id, event.status == Aquamarine::IOutput::AQ_OUTPUT_COMMIT_SUBMITTED &&
                                      event.error == 0)) {
                    live->reportFailure("compositor-frame-submit");
                    live->cancelInput();
                    live->damage();
                    return;
                }
            });
        surface.present = monitor->m_output->events.present.listen(
            [weak, key](const Aquamarine::IOutput::SPresentEvent &event) {
                const auto live = weak.lock();
                if (!live)
                    return;
                const bool hardwareCompleted =
                    event.presented &&
                    (event.flags & Aquamarine::IOutput::AQ_OUTPUT_PRESENT_HW_COMPLETION);
                const auto wakeRecovery = [&] {
                    if (live == mutationFence)
                        if (auto *service = nativeTransactions())
                            service->nativePresentationChanged();
                };
                // A drained pre-write flip has deliberately retired its frame
                // identity. Wake the reserved comparison, never adopt that frame.
                if (hardwareCompleted && live->drainingRestore)
                    wakeRecovery();
                if (!live->refresh())
                    return;
                auto &surface = live->surfaces.at(key);
                const auto presentation =
                    surface.frame.presented(event.commitID, hardwareCompleted);
                if (presentation == ProtectedFrame::Presentation::Failed) {
                    live->reportFailure("compositor-frame-present");
                    live->cancelInput();
                    live->damage();
                    return;
                }
                if (presentation == ProtectedFrame::Presentation::Ordinary &&
                    live == mutationFence && live->currentMode && !live->currentWaiters.empty() &&
                    std::ranges::all_of(live->stableInventory.heads, [&](const Head &head) {
                        const auto found = live->surfaces.find(head.key);
                        return !head.current.enabled ||
                               (found != live->surfaces.end() && found->second.frame.completed());
                    })) {
                    // After hardware completion, before another render can
                    // replace this frame on the compositor event loop.
                    auto waiters = std::move(live->currentWaiters);
                    live->currentWaiters.clear();
                    for (const auto &waiter : waiters)
                        if (const auto wake = waiter.lock())
                            (*wake)();
                }
                if (presentation == ProtectedFrame::Presentation::Safety)
                    wakeRecovery();
                if (presentation == ProtectedFrame::Presentation::ReplacementLock)
                    live->acknowledgeReplacement();
                if (presentation != ProtectedFrame::Presentation::Content)
                    return;
                if (!live->interactiveContent())
                    return;
                const auto before = live->interaction.phase();
                live->interaction.presented(key, event.commitID, true);
                const auto focus = live->preferredKeyboardSurface();
                if (focus && g_pSeatManager)
                    g_pSeatManager->setKeyboardFocus(focus);
                if (before == ProtectedInteraction::Phase::Arming &&
                    live->interaction.phase() == ProtectedInteraction::Phase::Ready)
                    std::fputs("linura-s21-display: compositor-review-ready\n", stderr);
            });
        if (monitor->m_enabled) {
            resource->enter(monitor->m_self.lock());
            surface.configure(surface.serial, static_cast<std::uint32_t>(monitor->m_size.x),
                              static_cast<std::uint32_t>(monitor->m_size.y));
        }
        return true;
    }
    bool acknowledge(OutputKey key, std::uint32_t serial) override
    {
        if (!data->refresh())
            return false;
        const auto at = data->surfaces.find(key);
        return at != data->surfaces.end() && serial == at->second.serial &&
               at->second.content.acknowledge();
    }
    bool refreshPresentation() override
    {
        if (!data->refresh() || data->interaction.phase() != ProtectedInteraction::Phase::Ready ||
            data->surfaces.empty())
            return false;
        // Change every configure/input epoch before any callback can publish a
        // revision. No original Ready frame can attest the replacement content.
        for (auto &[key, surface] : data->surfaces) {
            const auto monitor = surface.monitor.lock();
            if (!monitor)
                return false;
            if (!monitor->m_enabled)
                continue;
            surface.serial = wl_display_next_serial(g_pCompositor->m_wlDisplay);
            surface.content.invalidate();
            surface.selected = ProtectedFrame::Kind::Safety;
            surface.frame.invalidate();
            surface.renderedBuffer.reset();
            if (!data->interaction.configure(key, surface.serial))
                return false;
        }
        for (auto &[key, surface] : data->surfaces) {
            const auto monitor = surface.monitor.lock();
            if (!monitor || !surface.configure)
                return false;
            if (!monitor->m_enabled)
                continue;
            surface.configure(surface.serial, static_cast<std::uint32_t>(monitor->m_size.x),
                              static_cast<std::uint32_t>(monitor->m_size.y));
        }
        data->damage();
        return true;
    }
    std::optional<ProtectedSceneStatus> status() override
    {
        if (!data->refresh()) {
            data->reportFailure("compositor-status-refresh");
            return std::nullopt;
        }
        if (data->terminalActive && (data->ownerLost || data->mutationFault))
            return std::nullopt;
        const auto facts = nativeBackend()->snapshot();
        if (facts && data->terminalActive && data->terminalConsumed)
            return ProtectedSceneStatus{compositorInstance(), facts->generation,
                                        data->terminalEpoch, ProtectedInteraction::Phase::Consumed};
        return facts ? std::optional(ProtectedSceneStatus{
                           compositorInstance(), facts->generation,
                           data->mutation && !data->decisionActive && !data->terminalActive
                               ? data->retainedReviewEpoch
                               : data->interaction.epoch(),
                           data->mutation && !data->decisionActive && !data->terminalActive
                               ? ProtectedInteraction::Phase::Consumed
                               : data->interaction.phase()})
                     : std::nullopt;
    }
    bool consume(const std::string &digest, std::uint64_t epoch) override
    {
        if (!data->inputReady())
            return false;
        const auto facts = nativeBackend()->snapshot();
        const auto clock = compositorClock();
        auto scope = data->interaction.scope();
        scope.digest = digest;
        if (!facts || !clock || !data->interaction.consume(scope, epoch, *facts, *clock))
            return false;
        if (data->terminalActive) {
            if (data->keptAdoptionGrant &&
                (!data->ownsKeyboardFocus() || !data->interaction.retireKeptFocus(epoch))) {
                data->reportFailure("compositor-kept-retirement-focus");
                data->cancelInput();
                return false;
            }
            data->terminalConsumed = true;
            data->terminalEpoch = epoch;
            data->invalidateFrames(); // Fresh opaque frames for Control's post-review proof.
        }
        return true;
    }
};
} // namespace
void initializeProtectedDisplay(wl_display &display)
{
    if (endpoint)
        return;
    drainTimer = wl_event_loop_add_timer(
        g_pCompositor->m_wlEventLoop,
        [](void *) {
            if (!g_pInputManager)
                return 0;
            std::erase_if(heldButtons, [](const auto &button) {
                const auto original = button.second.lock();
                return !original ||
                       !std::ranges::any_of(g_pInputManager->m_pointers, [&](const auto &pointer) {
                           return pointer == original;
                       });
            });
            inputRetirement.poll(heldInput());
            if (draining() && drainTimer)
                wl_event_source_timer_update(drainTimer, 100);
            else
                scheduleRefocus();
            return 0;
        },
        nullptr);
    if (!drainTimer)
        return;
    endpoint = std::make_unique<ProtectedWireEndpoint>(
        display, attestDisplayOwner,
        [](const ProtectedInteraction::Scope &scope) -> std::unique_ptr<ProtectedScene> {
            const auto refuse = [](const char *stage) -> std::unique_ptr<ProtectedScene> {
                std::fprintf(stderr, "linura-s21-display: %s\n", stage);
                return nullptr;
            };
            if (!protectionAllowsScene(scope, false) || !supportedPresentation() ||
                !active.expired() || draining() || !nativeBackend())
                return refuse("compositor-begin-protection");
            if (!g_pInputManager || !g_pSeatManager || !Pointer::mgr() ||
                g_pInputManager->m_keyboards.empty() || g_pInputManager->m_keyboards.size() > 16 ||
                g_pInputManager->m_pointers.size() > 16 ||
                !std::ranges::any_of(g_pInputManager->m_keyboards, [](const auto &keyboard) {
                    return nativeKeyboardDevice(keyboard) && keyboard->m_xkbKeymap &&
                           keyboard->m_enabled && keyboard->m_allowed;
                }))
                return refuse("compositor-begin-input");
            if (keysHeld() || !g_pInputManager->getKeysFromAllKBs().empty() ||
                g_pInputManager->hasHeldButtons())
                return refuse("compositor-begin-held-input");
            if (nextEpoch >= std::numeric_limits<std::uint64_t>::max() - 1)
                return refuse("compositor-begin-scope");
            if (scope.purpose == ProtectedInteraction::Purpose::Apply && mutationFence &&
                (!mutationFence->currentMode || !mutationFence->retiredCurrent ||
                 !mutationFence->retiredCurrent->live() || !mutationFence->refreshCurrent()))
                return refuse("compositor-begin-protection");
            const auto facts = nativeBackend()->snapshot();
            const auto clock = compositorClock();
            if (!facts || !clock)
                return refuse("compositor-begin-inventory");
            auto interaction = ProtectedInteraction::start(scope, *facts, *clock, nextEpoch++);
            if (!interaction)
                return refuse("compositor-begin-scope");
            if (!scopes.reserve(scope, *clock))
                return refuse("compositor-begin-replay");
            auto data = std::make_shared<NativeData>(std::move(*interaction));
            for (auto &keyboard : data->keyboards) {
                const auto device = keyboard.device.lock();
                if (!device)
                    return refuse("compositor-begin-input");
                keyboard.changed = device->m_keyboardEvents.keymap.listen(
                    [weak = std::weak_ptr<NativeData>(data)](const IKeyboard::SKeymapEvent &) {
                        if (const auto live = weak.lock())
                            live->cancelInput();
                    });
            }
            auto scene = std::make_unique<PinnedScene>(data);
            if (!inputRetirement.begin(heldInput()))
                return refuse("compositor-begin-retirement");
            activeNative = data.get();
            active = data;
            Pointer::mgr()->refreshProtectedCursorFence();
            if (!Pointer::mgr()->protectedCursorFenceReady()) {
                data->reportFailure("compositor-cursor-fence");
                data->close();
                return nullptr;
            }
            data->timer = wl_event_loop_add_timer(
                g_pCompositor->m_wlEventLoop,
                [](void *context) {
                    auto &native = *static_cast<NativeData *>(context);
                    if (!native.refresh()) {
                        native.close();
                        return 0;
                    }
                    if (native.timer)
                        wl_event_source_timer_update(native.timer, 100);
                    return 0;
                },
                data.get());
            if (!data->timer || wl_event_source_timer_update(data->timer, 100) != 0) {
                data->close();
                return nullptr;
            }
            g_pSeatManager->setKeyboardFocus(nullptr);
            g_pSeatManager->setPointerFocus(nullptr, {});
            data->damage();
            return scene;
        });
}
void shutdownProtectedDisplay()
{
    endpoint.reset();
    if (const auto data = active.lock()) {
        data->mutation = false; // Compositor teardown, after its compensation.
        data->close();
    }
    mutationFence.reset();
    active.reset();
    if (drainTimer) {
        wl_event_source_remove(drainTimer);
        drainTimer = nullptr;
    }
}
namespace {
bool startupBlocksProtectedScene()
{
    const auto data = active.lock();
    if (data && (data->interaction.scope().purpose == ProtectedInteraction::Purpose::KeptAdoption ||
                 data->interaction.scope().purpose ==
                     ProtectedInteraction::Purpose::KeptPredecessorRetirement))
        return !protectionAllowsScene(data->interaction.scope(), false);
    return startupBlocked() &&
           !(data && protectionAllowsScene(data->interaction.scope(), data->originalRestoration));
}
} // namespace
bool protectedDisplayActive()
{
    return startupBlocked() || !active.expired() || (mutationFence && mutationFence->currentMode);
}
void startupAdmissionChanged()
{
    if (g_pSeatManager) {
        g_pSeatManager->setKeyboardFocus(nullptr);
        g_pSeatManager->setPointerFocus(nullptr, {});
    }
    if (!startupBlocked())
        inputRetirement.drainStartup(heldInput());
    if (Pointer::mgr())
        Pointer::mgr()->refreshProtectedCursorFence();
    if (draining() && drainTimer)
        wl_event_source_timer_update(drainTimer, 100);
    scheduleRefocus();
}
bool protectedInputExclusive()
{
    return startupBlocked() || !active.expired() || draining();
}
bool holdProtectedScanout(Monitor::CMonitor *monitor)
{
    const auto data = active.lock();
    if (!data || !data->mutation || data->writing || data->nativeHandoffActive ||
        data->currentMode || data->interactiveContent())
        return false;
    const auto *surface = data->forMonitor(monitor);
    if (!surface)
        return false;
    if (data->drainingRestore)
        return true;
    // Keep the post-Apply opaque frame stable until a new configure or
    // write invalidates it. A queued frame cannot prove presentation.
    return data->lastWrite == MutationProtection::Write::Apply && data->postWriteEpoch != 0 &&
           !data->terminalActive && !data->ownerLost && !data->mutationFault &&
           surface->submittedBuffer &&
           surface->frame.holdsSafetyBuffer(surface->submittedBuffer->buffer.get()) &&
           data->refresh() && !data->mutationFault;
}
bool renderProtectedDisplay(Monitor::CMonitor *monitor, const Time::steady_tp &now)
{
    const auto data = active.lock();
    if (!data && !startupBlocked())
        return false;
    if (!monitor || !g_pHyprRenderer)
        return true; // An unavailable safety renderer never admits the scene.
    CRectPassElement::SRectData black;
    black.box = {0, 0, monitor->m_transformedSize.x, monitor->m_transformedSize.y};
    black.color = CHyprColor(0, 0, 0, 1);
    g_pHyprRenderer->m_renderPass.add(makeUnique<CRectPassElement>(black));
    if (startupBlocksProtectedScene())
        return true;
    auto *surface = data->forMonitor(monitor);
    if (surface) {
        surface->selected = ProtectedFrame::Kind::Safety;
        surface->pendingLock.reset();
        // A previous rendered-but-unsubmitted buffer cannot be adopted by
        // this pass. The actual completion callback supplies its own identity.
        surface->renderedBuffer.reset();
    }
    if (surface && data->nativeHandoffActive && data->refresh() && !data->mutationFault &&
        !data->ownerLost) {
        // Keep all focus/input/Root/power fences, direct-scanout exclusion and
        // source ownership while the native renderer supplies ordinary pixels.
        surface->selected = ProtectedFrame::Kind::Ordinary;
        return false;
    }
    if (!data->refresh() || !surface)
        return true;
    // Aquamarine stages cursor removal for a synchronous commit. Paint only
    // black until that transaction has consumed the pending cursor property.
    if (!monitor->m_output || (monitor->m_output->state->state().committed & CursorShape))
        return true;
    const bool replacing = data->replacementWindow();
    const auto resource = replacing ? NativeData::mappedLock(monitor) : surface->resource.lock();
    if (!resource || !resource->m_mapped || !resource->m_current.texture)
        return true;
    if (replacing) {
        if (!isReplacementLockOwner(resource->client()))
            return true;
        surface->pendingLock = resource;
    } else if (!data->interactiveContent() || !surface->content.committed())
        return true;
    CSurfacePassElement::SRenderData frame{monitor->m_self, now, monitor->m_position, {}};
    frame.surface = resource;
    frame.texture = resource->m_current.texture;
    frame.decorate = false;
    frame.w = monitor->m_size.x;
    frame.h = monitor->m_size.y;
    g_pHyprRenderer->m_renderPass.add(makeUnique<CSurfacePassElement>(frame));
    surface->selected =
        replacing ? ProtectedFrame::Kind::ReplacementLock : ProtectedFrame::Kind::Content;
    resource->frame(now);
    return true;
}
void protectedFrameRendered(Monitor::CMonitor *monitor, Aquamarine::IBuffer *buffer)
{
    const auto activeData = active.lock();
    const auto data = activeData                                    ? activeData
                      : mutationFence && mutationFence->currentMode ? mutationFence
                                                                    : nullptr;
    if (!data || !monitor || !monitor->m_output || !buffer || !data->refresh())
        return;
    auto *surface = data->forMonitor(monitor);
    const auto current = monitor->m_output->state->state().buffer;
    if (!surface || !current || current.get() != buffer)
        return;
    if (data->nativeHandoffActive && !data->currentMode && surface->frame.queuedCommit() != 0)
        return; // A later render cannot replace the retained first-frame tracker.
    const auto kind = data->currentMode ? ProtectedFrame::Kind::Ordinary : surface->selected;
    if (!surface->frame.rendered(buffer, kind)) {
        data->cancelInput();
        return;
    }
    surface->selected = ProtectedFrame::Kind::Safety;
    surface->renderedBuffer = current;
}
#ifdef LINURA_S21_NATIVE_WRITE_FAULTS
namespace {
void stopAfterQualifiedWrite(MutationProtection::Write kind, bool original)
{
    using Qualification::NativeWritePhase;
    const auto phase = original ? NativeWritePhase::OriginalRestore
                       : kind == MutationProtection::Write::Apply ? NativeWritePhase::Apply
                                                                  : NativeWritePhase::Restore;
    Qualification::stopNativeWriter(phase);
}
} // namespace
#endif

std::optional<bool> commitProtectedDisplay(Monitor::CMonitor *monitor, bool initialConnect)
{
    if (startupBlocksProtectedScene()) {
        if (!monitor || !monitor->m_output)
            return false;
        const auto output = monitor->m_output;
        const auto &state = output->state->state();
        const auto buffer = state.buffer;
        const auto mode = monitor->m_currentMode;
        const auto format = monitor->m_drmFormat;
        auto *drm = initialConnect ? dynamic_cast<Aquamarine::CDRMOutput *>(output.get()) : nullptr;
        const bool initializing = initialConnect && drm && active.expired() && !mutationFence &&
                                  startupInitializationPending() && state.enabled;
        if (state.enabled && (!buffer || !renderOpaqueBuffer(monitor, buffer))) {
            if (initializing)
                std::fputs("linura-s21-display: compositor-startup-reject\n", stderr);
            return false;
        }
        if (initializing) {
            // The very first KMS framebuffer needs a blocking native modeset.
            // Revalidate the exact mode, owned buffer and startup before the
            // write. No startup or interaction proof comes from this commit.
            const auto stillInitializing = [&] {
                return startupInitializationPending() && active.expired() && !mutationFence &&
                       monitor->m_output == output && output->state->state().buffer == buffer &&
                       monitor->m_currentMode == mode && monitor->m_drmFormat == format &&
                       initialOpaqueModeset(*output, mode.get(), format) && ownedCommitAllowed();
            };
            if (!stillInitializing() ||
                (drm->hasCursorPlane() && (!drm->setCursor(nullptr, {}) || drm->cursorVisible)) ||
                !stillInitializing() || !output->commit()) {
                std::fputs("linura-s21-display: compositor-startup-reject\n", stderr);
                return false;
            }
            std::fputs("linura-s21-display: compositor-startup-opaque\n", stderr);
            return true;
        }
        // Every startup submission is independently initialized opaque. No
        // ordinary/stale/uninitialized buffer reaches KMS, even during initial
        // modeset before a renderer-produced frame. This is not terminal proof.
        const auto submitted = output->commitAsync({});
        return submitted.id != 0 && submitted.error == 0;
    }
    const auto activeData = active.lock();
    const auto data = activeData                                    ? activeData
                      : mutationFence && mutationFence->currentMode ? mutationFence
                                                                    : nullptr;
    if (!data)
        return std::nullopt;
    if (data->drainingRestore)
        return false; // Includes any previously scheduled renderer commit.
    auto *surface = data->forMonitor(monitor);
    if (data->nativeHandoffActive && (data->ownerLost || data->mutationFault || !data->refresh())) {
        // Loss during a physical handoff must be able to paint opaque safety
        // pixels. This native-owned initialization never submits an ordinary
        // buffer, changes layout, renews proof, or releases another fence.
        if (!monitor || !monitor->m_output)
            return false;
        const auto &pending = monitor->m_output->state->state();
        constexpr std::uint32_t pixels =
            Aquamarine::COutputState::AQ_OUTPUT_STATE_BUFFER |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_DAMAGE |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_EXPLICIT_IN_FENCE |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_EXPLICIT_OUT_FENCE;
        if (!pending.enabled || !pending.buffer || (pending.committed & ~pixels) != 0 ||
            !renderOpaqueBuffer(monitor, pending.buffer))
            return false;
        const auto submission = monitor->m_output->commitAsync({});
        return submission.id != 0 && submission.error == 0;
    }
    if (!data->refresh() || !surface || !monitor || !monitor->m_output)
        return false;
    if (data->nativeHandoffActive) {
        const auto &pending = monitor->m_output->state->state();
        constexpr std::uint32_t pixels =
            Aquamarine::COutputState::AQ_OUTPUT_STATE_BUFFER |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_DAMAGE |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_EXPLICIT_IN_FENCE |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_EXPLICIT_OUT_FENCE;
        const std::uint32_t allowed =
            pending.enabled
                ? pixels
                : static_cast<std::uint32_t>(Aquamarine::COutputState::AQ_OUTPUT_STATE_ENABLED);
        if ((pending.committed & ~allowed) != 0) {
            if (data->ordinaryRelease && data->currentMode)
                data->reportFailure("compositor-ordinary-current-output-state");
            data->mutationFault = true;
            data->damage();
            return false; // Presentation handoff cannot smuggle a modeset or color write.
        }
    }
    if (!monitor->m_output->state->state().enabled) {
        const bool physicalDisable = data->nativeHandoffActive && data->nativeReleaseSpent &&
                                     !data->writing && surface->disableCommit == 0 &&
                                     !data->ownerLost && !data->mutationFault;
        const auto output = monitor->m_output;
        const auto &targets =
            data->lastWrite == MutationProtection::Write::Apply ? data->desired : data->baseline;
        const auto target = std::ranges::find(targets, surface->output, &Target::output);
        const auto held =
            std::ranges::find(data->stableInventory.heads, surface->output, &Head::key);
        const bool authorized =
            physicalDisable ? held != data->stableInventory.heads.end() && !held->current.enabled
                            : data->mutation && data->writing && ownedModesetInProgress() &&
                                  target != targets.end() && !target->enabled;
        const auto current = [&] {
            if (!data->refresh() || !ownedCommitAllowed())
                return false;
            if (physicalDisable)
                return !data->ownerLost && !data->mutationFault && !heldInput().any;
            return data->lastWrite != MutationProtection::Write::Apply ||
                   (!data->mutationFault && !data->ownerLost &&
                    data->mutationClock.unixMs < data->bound.deadlineUnixMs &&
                    data->mutationClock.bootMs < data->mutationDeadlineBootMs);
        };
        const auto refuse = [&] {
            data->reportFailure("compositor-disable-refused");
            data->mutationFault = true;
            return false;
        };
        if (!authorized || !stagedProtectedDisable(*output, physicalDisable))
            return refuse();
        auto *native = dynamic_cast<Aquamarine::CDRMOutput *>(output.get());
        const auto implementation = native ? native->getBackend() : nullptr;
        auto *drm = dynamic_cast<Aquamarine::CDRMBackend *>(implementation.get());
        const auto start = compositorClock();
        const auto before = nativeOutputCommitNotices(surface->output, monitor);
        const auto budget = [&] {
            const auto now = compositorClock();
            return start && now && now->unixMs >= start->unixMs && now->bootMs >= start->bootMs &&
                   now->unixMs - start->unixMs < NativeFirstFrameGate::MaxProofWindowMs &&
                   now->bootMs - start->bootMs < NativeFirstFrameGate::MaxProofWindowMs;
        };
        if (!drm || native->getConnectorID() <= 0 || !before || !current() || !budget() ||
            !output->commit())
            return refuse();
#ifdef LINURA_S21_NATIVE_WRITE_FAULTS
        if (!physicalDisable)
            stopAfterQualifiedWrite(data->lastWrite, data->originalRestoration);
#endif
        const auto scanout = readNativeKernelScanout(
            drm->drmFD(), static_cast<std::uint32_t>(native->getConnectorID()), budget);
        const auto after = nativeOutputCommitNotices(surface->output, monitor);
        // The blocking native call has no queued ID. Bind its single actual
        // notification to a separately read, physically detached connector.
        if (!scanout || scanout->active || scanout->crtc || scanout->plane ||
            scanout->framebuffer || after != std::optional{*before + 1} || !current() || !budget())
            return refuse();
        surface->disableCommit = *after;
        surface->disableSubmitted = true;
        std::fputs("linura-s21-display: compositor-disable-committed\n", stderr);
        return true;
    }
    const auto buffer = monitor->m_output->state->state().buffer;
    if (!buffer)
        return false;
    const auto &pending = monitor->m_output->state->state();
    const auto committed = pending.committed;
    if (committed & CursorShape) {
        constexpr std::uint32_t cursorClear =
            CursorShape | Aquamarine::COutputState::AQ_OUTPUT_STATE_CURSOR_POS |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_BUFFER |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_DAMAGE |
            Aquamarine::COutputState::AQ_OUTPUT_STATE_EXPLICIT_IN_FENCE;
        // The pinned backend refuses cursor-shape changes in commitAsync. A
        // separate opaque transaction can consume only the staged hide and
        // renderer-owned pixels. It provides no Ready frame or write proof.
        if (data->mutation || (committed & ~cursorClear) != 0 ||
            surface->renderedBuffer != buffer || !surface->frame.preparedOpaque(buffer.get()) ||
            !data->interaction.safetyFrame(surface->output) || !data->refresh() ||
            !ownedCommitAllowed() || !monitor->m_output->commit() ||
            (monitor->m_output->state->state().committed & CursorShape)) {
            data->reportFailure("compositor-cursor-commit");
            data->cancelInput();
            return false;
        }
        surface->frame.invalidate();
        surface->renderedBuffer.reset();
        data->damage();
        // The current requested frame was used for the opaque cursor clear.
        // Request a native frame for the still-pending protected content.
        monitor->scheduleFrame(Aquamarine::IOutput::AQ_SCHEDULE_NEEDS_FRAME);
        std::fputs("linura-s21-display: compositor-cursor-applied\n", stderr);
        return true;
    }
    using OutputState = Aquamarine::COutputState;
    if (committed & (OutputState::AQ_OUTPUT_STATE_MODE | OutputState::AQ_OUTPUT_STATE_ENABLED)) {
        // Queued framebuffer commits cannot change a mode in the pinned
        // backend. The already-prepared native write alone can issue a
        // synchronous modeset, with an opaque buffer and no frame receipt.
        constexpr std::uint32_t modeWrite =
            OutputState::AQ_OUTPUT_STATE_MODE | OutputState::AQ_OUTPUT_STATE_ENABLED |
            OutputState::AQ_OUTPUT_STATE_FORMAT | OutputState::AQ_OUTPUT_STATE_BUFFER |
            OutputState::AQ_OUTPUT_STATE_DAMAGE | OutputState::AQ_OUTPUT_STATE_EXPLICIT_IN_FENCE;
        const auto &targets =
            data->lastWrite == MutationProtection::Write::Apply ? data->desired : data->baseline;
        const auto final = std::ranges::find(targets, surface->output, &Target::output);
        const Target *target = final == targets.end() ? nullptr : &*final;
        // Establish independent roots before attaching mirrors or disabling
        // heads. The staged overlay can carry their exact original scanout.
        if (target) {
            const auto prior =
                std::ranges::find(data->stableInventory.heads, surface->output, &Head::key);
            if (prior != data->stableInventory.heads.end() &&
                retainsStagedScanout(*target, prior->current, nativeOwnedTarget(monitor)))
                target = &prior->current;
        }
        const auto mode = pending.mode.lock();
        if (!data->mutation || !data->writing || !ownedModesetInProgress() ||
            (committed & ~modeWrite) != 0 || !target || !target->enabled || !mode ||
            pending.customMode || target->mode.refreshMilliHz <= 0 ||
            mode->pixelSize.x != target->mode.width || mode->pixelSize.y != target->mode.height ||
            mode->refreshRate != static_cast<std::uint32_t>(target->mode.refreshMilliHz) ||
            std::ranges::find(monitor->m_output->modes, mode) == monitor->m_output->modes.end() ||
            pending.drmFormat == DRM_FORMAT_INVALID ||
            pending.drmFormat != surface->initialDrmFormat) {
            data->reportFailure("compositor-modeset-target-refused");
            return false;
        }
        if (!renderOpaqueBuffer(monitor, buffer, true)) {
            data->reportFailure("compositor-modeset-opaque-refused");
            return false;
        }
        if (!data->refresh() || !ownedCommitAllowed()) {
            data->reportFailure("compositor-modeset-protection-refused");
            return false;
        }
        if (data->lastWrite == MutationProtection::Write::Apply &&
            (data->mutationFault || data->ownerLost ||
             data->mutationClock.unixMs >= data->bound.deadlineUnixMs ||
             data->mutationClock.bootMs >= data->mutationDeadlineBootMs))
            return false;
        surface->frame.invalidate();
        surface->renderedBuffer.reset();
        // endWrite schedules the subsequent per-output hardware evidence.
        if (!monitor->m_output->commit()) {
            data->reportFailure("compositor-modeset-commit-refused");
            return false;
        }
#ifdef LINURA_S21_NATIVE_WRITE_FAULTS
        stopAfterQualifiedWrite(data->lastWrite, data->originalRestoration);
#endif
        std::fputs("linura-s21-display: compositor-modeset-committed\n", stderr);
        return true;
    }
    if (data->nativeHandoffActive && !data->currentMode && surface->frame.queuedCommit() != 0)
        return false; // Freeze the immutable first buffer until durable completion.
    if (surface->renderedBuffer != buffer || !surface->frame.prepared(buffer.get())) {
        // Native-owned opaque initialization replaces the former unrendered
        // placeholder refusal. Inventory/lease checks above stay mandatory;
        // this does not make an unbound layout mutation eligible.
        if (!ownedModesetInProgress() || !data->mutation || !data->writing ||
            !renderOpaqueBuffer(monitor, buffer) ||
            !surface->frame.rendered(buffer.get(), ProtectedFrame::Kind::Safety))
            return false;
        surface->renderedBuffer = buffer;
    }
    // Revoke old interaction evidence BEFORE a black frame can replace it.
    // The opaque frame's own hardware event will remain safety-only.
    if (data->interactiveContent() &&
        surface->frame.pendingKind() == ProtectedFrame::Kind::Safety &&
        !data->interaction.safetyFrame(surface->output))
        return false;
    // Rendering/importing the buffer can take time. Neither the original
    // protection window nor the native power fence may expire during that work.
    if (!data->refresh() || !ownedCommitAllowed())
        return false;
    if (surface->frame.pendingKind() == ProtectedFrame::Kind::ReplacementLock &&
        (!data->replacementWindow() || !surface->pendingLock ||
         NativeData::mappedLock(monitor) != surface->pendingLock.lock()))
        return false;
    const auto submission = monitor->m_output->commitAsync({});
    surface->renderedBuffer.reset();
    if (submission.id == 0 || submission.error != 0 ||
        !surface->frame.queued(buffer.get(), submission.id) ||
        (data->interactiveContent() &&
         surface->frame.queuedKind() == ProtectedFrame::Kind::Content &&
         !data->interaction.commit(surface->output, surface->serial, submission.id))) {
        data->reportFailure("compositor-frame-queue");
        data->cancelInput();
        return false;
    }
    surface->queuedLock = surface->pendingLock;
    if (data->originalRestoration || data->ordinaryRelease || data->keptAdoptionGrant ||
        (data->mutation && !data->writing && !data->interactiveContent() &&
         data->lastWrite == MutationProtection::Write::Apply &&
         surface->frame.queuedKind() == ProtectedFrame::Kind::Safety))
        surface->submittedBuffer = std::make_shared<ImmutablePresentationBuffer>(buffer);
    return true;
}
bool hasRestorationSafetyFrame(const Correlation &bound)
{
    const auto data = mutationFence;
    // The full snapshot also probes handoff and current presentation. Once
    // spend invalidates the last opaque frame, restoration cannot produce
    // evidence. Never suppress a conflicting live safety frame by phase.
    return data && data->bound == bound &&
           std::any_of(data->surfaces.begin(), data->surfaces.end(), [](const auto &item) {
               const auto &surface = item.second;
               return surface.submittedBuffer &&
                      surface.frame.queuedKind() == ProtectedFrame::Kind::Safety &&
                      surface.frame.completedCommit() != 0;
           });
}
std::optional<OriginalRestorationFrame> originalRestorationFrame(Monitor::CMonitor *monitor,
                                                                 const Correlation &bound)
{
    const auto data = mutationFence;
    if (!data || !data->originalRestoration || !data->mutation || data->writing ||
        data->bound != bound || data->postWriteEpoch == 0 || data->mutationFault ||
        data->ownerLost || data->lastWrite != MutationProtection::Write::Restore ||
        !data->refresh())
        return std::nullopt;
    const auto *surface = data->forMonitor(monitor);
    if (!surface || !surface->submittedBuffer ||
        surface->frame.queuedKind() != ProtectedFrame::Kind::Safety ||
        surface->frame.completedBuffer() != surface->submittedBuffer->buffer.get() ||
        surface->frame.completedCommit() == 0)
        return std::nullopt;
    return OriginalRestorationFrame{surface->submittedBuffer->buffer,
                                    surface->frame.completedCommit(), data->postWriteEpoch};
}
namespace {
std::optional<NativeHandoffComparison> readHandoffComparison(const Correlation &terminal,
                                                             bool ordinary,
                                                             std::optional<ClockSample> preparation)
{
    const auto data = mutationFence;
    auto *backend = nativeBackend();
    if (!data || !data->nativeReleaseGate)
        return std::nullopt;
    const auto end = intersectFrameWindow(data->nativeReleaseGate->deadline(), preparation);
    const auto grantLive = [&] {
        if (data->ordinaryRelease != ordinary)
            return false;
        return ordinary ? data->ordinaryGrant && data->ordinaryGrant->live()
               : data->completionGrant
                   ? data->completionGrant->verify()
                   : data->terminalGrant && verifyTerminalUntil(*data->terminalGrant, end);
    };
    if (data->currentMode || !backend || !data->nativeHandoffActive || !data->nativeReleaseSpent ||
        !data->terminalBound || *data->terminalBound != terminal || data->writing ||
        data->ownerLost || data->mutationFault || heldInput().any || !data->refresh() ||
        data->ownerLost || data->mutationFault || !grantLive())
        return std::nullopt;
    const auto refuse = [&](const char *stage) -> std::optional<NativeHandoffComparison> {
        data->mutationFault = true;
        data->nativeReleaseGate->fault();
        if (!ordinary) {
            if (data->nativeReleaseGate->sampleFailure() !=
                NativeFirstFrameGate::SampleFailure::None)
                data->reportOriginalFrameFailure();
            else
                data->reportFailure(stage);
        }
        data->damage();
        return std::nullopt;
    };
    const auto held = data->stableInventory;
    const auto before = backend->snapshot();
    if (!before || *before != held)
        return refuse("compositor-original-compare-before");
    auto sources =
        nativeHandoffSources(data->bound, held, FrameSourceOrder::KernelFirst, end, ordinary);
    if (!sources || held.heads.size() != data->surfaces.size())
        return refuse("compositor-original-compare-sources");
    std::vector<NativeFirstFrameGate::NativeFrame> frames;
    frames.reserve(held.heads.size());
    for (const auto &head : held.heads) {
        const auto found = data->surfaces.find(head.key);
        if (found == data->surfaces.end() ||
            found->second.monitor.lock().get() != nativeOutputMonitor(head.key))
            return refuse("compositor-original-compare-surface");
        const auto &surface = found->second;
        if (!head.current.enabled) {
            frames.push_back(
                {head.key, nullptr, nullptr, surface.disableCommit, surface.disableSubmitted, 0});
            continue;
        }
        if (!surface.submittedBuffer) {
            frames.push_back({head.key, nullptr, nullptr, 0, false, 0});
            continue;
        }
        const auto &buffer = surface.submittedBuffer->buffer;
        const auto framebuffer = nativeHandoffFramebuffer(head.key, buffer);
        if (!framebuffer && surface.frame.completed())
            return refuse("compositor-original-compare-framebuffer");
        frames.push_back(
            {head.key, &surface.frame, buffer.get(), 0, false, framebuffer.value_or(0)});
    }
    const auto after = backend->snapshot();
    if (!after || *after != held || !data->refresh() || data->ownerLost || data->mutationFault ||
        heldInput().any || !grantLive())
        return refuse("compositor-original-compare-after");
    const auto clock = compositorClock();
    if (!clock)
        return refuse("compositor-original-compare-clock");
    const NativeFirstFrameGate::ObservationRequest sample{held, *clock, frames, sources->kernel,
                                                          sources->commits};
    auto &gate = *data->nativeReleaseGate;
    const auto result = gate.phase() == NativeFirstFrameGate::Phase::Verified
                            ? gate.reconcile(sample)
                            : gate.observe(sample);
    const auto finished = compositorClock();
    if (!finished || !gate.retain(held, *finished))
        return refuse("compositor-original-compare-retention");
    if (!result)
        return std::nullopt;
    return NativeHandoffComparison{*result, std::move(sources->commits),
                                   std::move(sources->kernel)};
}
std::optional<NativeFirstFrameGate::Receipt> readHandoffReceipt(const Correlation &terminal,
                                                                bool ordinary)
{
    const auto comparison = readHandoffComparison(terminal, ordinary);
    return comparison ? std::optional{comparison->receipt} : std::nullopt;
}
} // namespace

std::optional<NativeFirstFrameGate::Receipt>
readNativeHandoffComparison(const Correlation &terminal)
{
    return readHandoffReceipt(terminal, false);
}

namespace {
std::optional<NativeCurrentFrameGate::Receipt> readNativeCurrentComparison();
std::optional<std::string> ordinaryPresentation(bool current)
{
    const auto data = mutationFence;
    if (!data || !data->ordinaryRelease || !data->terminalBound || data->currentMode != current ||
        (current ? !data->completionGrant : !data->ordinaryGrant))
        return {};
    const auto intent = OrdinaryReleaseCodec::decode(data->terminalMaterial);
    if (!intent)
        return {};
    const auto review = active.lock();
    if (current && review && review != data)
        return {};
    const auto receipt =
        current ? readNativeCurrentComparison() : readHandoffReceipt(*data->terminalBound, true);
    if (!receipt || receipt->postWriteEpoch != data->postWriteEpoch ||
        receipt->completedCount != data->stableInventory.heads.size() ||
        (current ? !data->completionGrant->live() : !data->ordinaryGrant->live()))
        return {};
    // Every free-form historical field remains in the complete Root record;
    // only bounded canonical native identifiers/digests reach this JSON DTO.
    const auto atom = [](std::string_view value) {
        return !value.empty() && value.size() <= 256 &&
               std::all_of(value.begin(), value.end(), [](char c) {
                   return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ':' || c == '-';
               });
    };
    if (!atom(intent->layout.topology) || !atom(data->bound.transaction) ||
        !atom(data->terminalBound->transaction) ||
        !OriginalGrantCodec::digest(data->bound.effectDigest) ||
        !OriginalGrantCodec::digest(data->terminalBound->effectDigest) ||
        !OriginalGrantCodec::digest(data->terminalBound->dispatchDigest))
        return {};
    std::string proof = "{\"schema\":1";
    const auto text = [&](std::string_view key, std::string_view value) {
        proof += ",\"" + std::string(key) + "\":\"" + std::string(value) + "\"";
    };
    const auto number = [&](std::string_view key, std::uint64_t value) {
        text(key, std::to_string(value));
    };
    text("topology", intent->layout.topology);
    text("original_transaction", data->bound.transaction);
    text("original_effect", data->bound.effectDigest);
    text("original_dispatch", data->bound.dispatchDigest);
    text("release_transaction", data->terminalBound->transaction);
    text("release_effect", data->terminalBound->effectDigest);
    text("release_dispatch", data->terminalBound->dispatchDigest);
    const auto parentDigest =
        current ? data->ordinaryReleasePreparationDigest : data->ordinaryGrant->comparisonDigest();
    text("preparation_digest", parentDigest);
    text("terminal_record", intent->terminal);
    text("checkpoint", intent->checkpoint);
    text("signed_binding", intent->signedBinding);
    text("source_guard", intent->source);
    text("outcome", intent->outcome == OrdinaryReleaseCodec::Outcome::Keep     ? "keep"
                    : intent->outcome == OrdinaryReleaseCodec::Outcome::Revert ? "revert"
                                                                               : "expired");
    number("sampled_unix_ms", receipt->observedUnixMs);
    number("sampled_boot_ms", receipt->observedBootMs);
    number("deadline_unix_ms", receipt->deadlineUnixMs);
    number("deadline_boot_ms", receipt->deadlineBootMs);
    number("post_write_epoch", receipt->postWriteEpoch);
    number("security_epoch", receipt->securityEpoch);
    if (current) {
        text("completion_digest", data->completionGrant->comparisonDigest());
        text("current_commit_digest", data->committedCurrent
                                          ? data->committedCurrent->comparisonDigest()
                                          : std::string(64, '0'));
        text("final_retirement_digest", data->retiredCurrent
                                            ? data->retiredCurrent->comparisonDigest()
                                            : std::string(64, '0'));
        proof += ",\"input_retired\":" +
                 std::string(inputRetirement.phase() == ProtectedInputRetirement::Phase::Open &&
                                     !heldInput().any
                                 ? "true"
                                 : "false");
        proof += ",\"power_fence_held\":" + std::string(nativePowerFenceHeld() ? "true" : "false");
    }
    proof += ",\"heads\":[";
    for (std::size_t i = 0; i < receipt->completedCount; ++i) {
        if (i)
            proof += ',';
        const auto &row = receipt->completed[i];
        const auto &kernel = row.kernel;
        proof += "{\"handle\":\"" + std::to_string(kernel.key.handle) + "\",\"generation\":\"" +
                 std::to_string(kernel.key.generation) +
                 "\",\"enabled\":" + (kernel.active ? "true" : "false") +
                 ",\"connector\":" + std::to_string(kernel.connector) +
                 ",\"crtc\":" + std::to_string(kernel.crtc) +
                 ",\"plane\":" + std::to_string(kernel.plane) +
                 ",\"framebuffer\":" + std::to_string(kernel.framebuffer) +
                 (current ? ",\"handoff_commit\":\"" : ",\"spend_high_water\":\"") +
                 std::to_string(row.spendHighWater) + "\",\"completed_commit\":\"" +
                 std::to_string(row.completedCommit) + "\"}";
    }
    proof += "]}";
    return proof.size() <= 16 * 1024 ? std::optional{std::move(proof)} : std::nullopt;
}
} // namespace
std::optional<std::string> readOrdinaryHandoffPresentation()
{
    return ordinaryPresentation(false);
}
bool awaitNativeCurrentPresentation(std::weak_ptr<const std::function<void()>> wake)
{
    const auto data = mutationFence;
    if (!data || !data->currentMode || data->mutationFault || data->ownerLost || data->closed ||
        !active.expired() || !data->currentFrames ||
        data->currentFrames->phase() != NativeCurrentFrameGate::Phase::Active ||
        !std::ranges::any_of(data->surfaces, [](const auto &entry) {
            const auto &frame = entry.second.frame;
            return frame.queuedCommit() && frame.queuedKind() == ProtectedFrame::Kind::Ordinary &&
                   !frame.completed();
        }))
        return false;
    // Live waiters occupy existing bounded snapshot slots. Disconnect and
    // request destruction cancel them without retaining the owner or grant.
    data->waitForCurrent(std::move(wake));
    return true;
}
std::optional<std::string> readOrdinaryCurrentPresentation()
{
    return ordinaryPresentation(true);
}

std::optional<std::string> readKeptAdoptionPresentation()
{
    const auto data = mutationFence;
    const auto refuse = [&data](const char *stage) -> std::optional<std::string> {
        if (data)
            data->reportFailure(stage);
        return std::nullopt;
    };
    auto *backend = nativeBackend();
    const auto started = compositorClock();
    if (!data || !backend || !started || !data->keptAdoptionGrant || data->ownerLost ||
        data->mutationFault || data->writing || data->postWriteEpoch == 0 ||
        data->lastWrite != MutationProtection::Write::Apply ||
        data->keptAdoptionConfirmed != data->keptAdoptionGrant->finished())
        return refuse("compositor-kept-lifetime");
    const auto consumed = data->terminalActive ? data->terminalEpoch : data->retainedReviewEpoch;
    if (!consumed || data->interaction.phase() != ProtectedInteraction::Phase::Consumed ||
        data->interaction.epoch() != consumed + 1 || !g_pSeatManager ||
        g_pSeatManager->m_state.keyboardFocus.lock())
        return refuse("compositor-kept-focus");
    if (!data->refresh())
        return refuse("compositor-kept-scene");
    if (!data->keptAdoptionGrant->verify())
        return refuse("compositor-kept-grant-verification");
    const auto held = data->stableInventory;
    const auto kernel = nativeKeptAdoptionFrameKernel(data->bound, held);
    if (!kernel || kernel->size() != held.heads.size() ||
        data->desired.size() != held.heads.size() || data->surfaces.size() != held.heads.size())
        return refuse("compositor-kept-kernel");
    std::string heads = "[";
    for (std::size_t i = 0; i < held.heads.size(); ++i) {
        const auto &head = held.heads[i];
        const auto &scanout = (*kernel)[i];
        const auto found = data->surfaces.find(head.key);
        if (found == data->surfaces.end() || head.current != data->desired[i] ||
            head.key != scanout.key || head.current.enabled != scanout.active ||
            found->second.monitor.lock().get() != nativeOutputMonitor(head.key))
            return refuse("compositor-kept-head");
        const auto &surface = found->second;
        std::uint64_t commit = surface.disableCommit;
        if (scanout.active) {
            if (!surface.submittedBuffer || !surface.frame.completed())
                return refuse("compositor-kept-presentation");
            const auto &buffer = surface.submittedBuffer->buffer;
            if (surface.frame.completedBuffer() != buffer.get() ||
                nativeHandoffFramebuffer(head.key, buffer) != std::optional{scanout.framebuffer})
                return refuse("compositor-kept-framebuffer");
            commit = surface.frame.completedCommit();
        } else if (!surface.disableSubmitted || (commit == 0 && data->baseline[i].enabled)) {
            return refuse("compositor-kept-disable");
        }
        if (scanout.active && commit == 0)
            return refuse("compositor-kept-commit");
        if (i != 0)
            heads += ',';
        heads += "[" + std::to_string(head.key.handle) + ',' + std::to_string(head.key.generation) +
                 ',' + std::to_string(scanout.connector) + ',' + std::to_string(scanout.crtc) +
                 ',' + std::to_string(scanout.plane) + ',' + std::to_string(scanout.framebuffer) +
                 ',' + std::to_string(commit) + ']';
    }
    if (backend->snapshot() != std::optional{held} || !data->refresh() ||
        !data->keptAdoptionGrant->verify())
        return refuse("compositor-kept-recheck");
    const auto finished = compositorClock();
    if (!finished || finished->unixMs < started->unixMs || finished->bootMs < started->bootMs ||
        finished->unixMs - started->unixMs >= 2000 || finished->bootMs - started->bootMs >= 2000 ||
        (!data->keptAdoptionConfirmed && (finished->unixMs >= data->bound.deadlineUnixMs ||
                                          finished->bootMs >= data->mutationDeadlineBootMs)))
        return refuse("compositor-kept-window");
    const auto &prior = data->predecessor;
    if (prior && (!prior->ordinaryRelease || !prior->terminalBound ||
                  !OriginalGrantCodec::digest(prior->bound.dispatchDigest)))
        return refuse("compositor-kept-lineage");
    return "{\"schema\":1,\"dispatch\":\"" + data->bound.dispatchDigest + "\",\"reservation\":\"" +
           data->keptAdoptionGrant->reservationDigest() + "\",\"retained_predecessor\":\"" +
           (prior ? prior->bound.dispatchDigest : "none") + "\",\"predecessor_retirement\":\"" +
           (data->keptPredecessorRetirement.empty() ? "none" : data->keptPredecessorRetirement) +
           "\",\"finished\":" + (data->keptAdoptionConfirmed ? "true" : "false") +
           ",\"sampled_unix_ms\":" + std::to_string(started->unixMs) +
           ",\"sampled_boot_ms\":" + std::to_string(started->bootMs) +
           ",\"security_epoch\":" + std::to_string(held.securityEpoch) +
           ",\"post_write_epoch\":" + std::to_string(data->postWriteEpoch) + ",\"heads\":" + heads +
           "]}";
}

namespace {
std::optional<NativeCurrentFrameGate::Receipt> readNativeCurrentComparison()
{
    const auto data = mutationFence;
    auto *backend = nativeBackend();
    if (!data || !data->currentMode || !backend || !data->terminalBound || !data->currentFrames ||
        !data->completionGrant || !data->refreshCurrent())
        return std::nullopt;
    const auto refuse = [&](const char *stage) -> std::optional<NativeCurrentFrameGate::Receipt> {
        if (data->ordinaryRelease)
            data->reportFailure(stage);
        data->mutationFault = true;
        data->completionGrant->invalidate();
        data->damage();
        return std::nullopt;
    };
    if (data->retiredCurrent) {
        const auto now = backend->snapshot();
        if (now && data->sameReleasedSource(*now) && *now != data->stableInventory)
            return std::nullopt; // Obsolete S17 scope: no current proof or authority.
    }
    const auto started = compositorClock();
    const auto held = data->stableInventory;
    if (!started || !data->completionGrant->verify())
        return refuse("compositor-ordinary-current-verify");
    const auto kernel = nativeCurrentFrameKernel(data->bound, held);
    const auto commits = nativeCurrentOutputHighWater(data->bound, held);
    if (!kernel || !commits || data->surfaces.size() != held.heads.size())
        return refuse("compositor-ordinary-current-outputs");
    std::vector<NativeCurrentFrameGate::Frame> frames;
    frames.reserve(held.heads.size());
    for (const auto &head : held.heads) {
        const auto found = data->surfaces.find(head.key);
        if (found == data->surfaces.end() ||
            found->second.monitor.lock().get() != nativeOutputMonitor(head.key))
            return refuse("compositor-ordinary-current-monitor");
        const auto &surface = found->second;
        if (!head.current.enabled) {
            frames.push_back(
                {head.key, nullptr, nullptr, surface.disableCommit, surface.disableSubmitted, 0});
        } else if (!surface.submittedBuffer) {
            frames.push_back({head.key, nullptr, nullptr, 0, false, 0});
        } else {
            const auto &buffer = surface.submittedBuffer->buffer;
            const auto framebuffer = nativeHandoffFramebuffer(head.key, buffer);
            if (!framebuffer && surface.frame.completed())
                return refuse("compositor-ordinary-current-framebuffer");
            frames.push_back(
                {head.key, &surface.frame, buffer.get(), 0, false, framebuffer.value_or(0)});
        }
    }
    const auto after = backend->snapshot();
    const auto finished = compositorClock();
    if (!after || !finished || *after != held || !data->refreshCurrent() ||
        !data->completionGrant->verify())
        return refuse("compositor-ordinary-current-recheck");
    const auto previous = data->currentFrames->pending();
    const auto result =
        data->currentFrames->observe({held, *started, *finished, frames, *kernel, *commits});
    if (data->currentFrames->phase() != NativeCurrentFrameGate::Phase::Active)
        return refuse("compositor-ordinary-current-frame-fault");
    const auto end = compositorClock();
    if (!end || end->unixMs < finished->unixMs || end->bootMs < finished->bootMs ||
        end->unixMs - started->unixMs >= 2000 || end->bootMs - started->bootMs >= 2000 ||
        !data->refreshCurrent())
        return refuse("compositor-ordinary-current-finish");
    // A full snapshot can legitimately precede presentation. Report only
    // transitions and never consume the first permanent failure diagnostic.
    if (data->ordinaryRelease && previous != data->currentFrames->pending()) {
        using Pending = NativeCurrentFrameGate::Pending;
        switch (data->currentFrames->pending()) {
        case Pending::NoSuccessor:
            std::fputs("linura-s21-display: compositor-ordinary-current-no-successor\n", stderr);
            break;
        case Pending::NoBuffer:
            std::fputs("linura-s21-display: compositor-ordinary-current-no-buffer\n", stderr);
            break;
        case Pending::AwaitingPresentation:
            std::fputs("linura-s21-display: compositor-ordinary-current-present-pending\n", stderr);
            break;
        case Pending::None:
            std::fputs("linura-s21-display: compositor-ordinary-current-presented\n", stderr);
            break;
        }
    }
    return result;
}

std::optional<std::string> framePresentation(bool current)
{
    const auto data = mutationFence;
    if (!data || data->currentMode != current || !data->terminalBound || !data->nativeHandoffActive)
        return std::nullopt;
    // A separately protected successor review deliberately covers ordinary
    // frames. Do not report that coverage as the predecessor's ordinary proof
    // or fault its still-held Root lifetime by sampling a different scene.
    if (current) {
        const auto review = active.lock();
        if (review && review != data)
            return std::nullopt;
    }
    const auto terminal = OriginalFinalizationCodec::decode(data->terminalMaterial);
    const auto original = OriginalGrantCodec::materialFields(data->originalMaterial);
    const auto restored = original ? OriginalGrantCodec::intent((*original)[5]) : std::nullopt;
    const auto atom = [](std::string_view text, std::size_t bound) {
        return !text.empty() && text.size() <= bound &&
               std::all_of(text.begin(), text.end(), [](char c) {
                   return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ':' || c == '-';
               });
    };
    if (!terminal || !original || !restored || !atom(restored->topology, 256) ||
        !atom(data->bound.transaction, 256) || !atom(data->terminalBound->transaction, 256) ||
        !OriginalGrantCodec::digest(data->bound.effectDigest) ||
        !OriginalGrantCodec::digest(data->bound.dispatchDigest) ||
        !OriginalGrantCodec::digest(data->terminalBound->effectDigest) ||
        !OriginalGrantCodec::digest(data->terminalBound->dispatchDigest))
        return std::nullopt;
    const auto receipt =
        current ? readNativeCurrentComparison() : readNativeHandoffComparison(*data->terminalBound);
    if (!receipt || receipt->postWriteEpoch != terminal->postWriteEpoch ||
        receipt->completedCount != data->stableInventory.heads.size())
        return std::nullopt;
    std::string heads;
    for (std::size_t i = 0; i < receipt->completedCount; ++i) {
        const auto &row = receipt->completed[i];
        const auto &kernel = row.kernel;
        if (!heads.empty())
            heads += ',';
        heads += "{\"handle\":\"" + std::to_string(kernel.key.handle) + "\",\"generation\":\"" +
                 std::to_string(kernel.key.generation) +
                 "\",\"enabled\":" + (kernel.active ? "true" : "false") +
                 ",\"connector\":" + std::to_string(kernel.connector) +
                 ",\"crtc\":" + std::to_string(kernel.crtc) +
                 ",\"plane\":" + std::to_string(kernel.plane) +
                 ",\"framebuffer\":" + std::to_string(kernel.framebuffer) +
                 (current ? ",\"handoff_commit\":\"" : ",\"spend_high_water\":\"") +
                 std::to_string(row.spendHighWater) + "\",\"completed_commit\":\"" +
                 std::to_string(row.completedCommit) + "\"}";
    }
    std::string proof =
        std::string(current ? "{\"schema\":3,\"topology\":\"" : "{\"schema\":1,\"topology\":\"") +
        std::string(restored->topology) + "\",\"original_dispatch\":\"" +
        std::string((*original)[1]) + "\",\"checkpoint\":\"" + std::string((*original)[2]) +
        "\",\"restoration_transaction\":\"" + data->bound.transaction +
        "\",\"restoration_effect\":\"" + data->bound.effectDigest +
        "\",\"restoration_dispatch\":\"" + data->bound.dispatchDigest +
        "\",\"terminal_transaction\":\"" + data->terminalBound->transaction +
        "\",\"terminal_effect\":\"" + data->terminalBound->effectDigest +
        "\",\"terminal_dispatch\":\"" + data->terminalBound->dispatchDigest +
        "\",\"terminal_link\":\"" + std::string(terminal->terminalLink) + "\",\"source_guard\":\"" +
        std::string(terminal->sourceGuard) + "\",\"sampled_unix_ms\":\"" +
        std::to_string(receipt->observedUnixMs) + "\",\"sampled_boot_ms\":\"" +
        std::to_string(receipt->observedBootMs) + "\",\"deadline_unix_ms\":\"" +
        std::to_string(receipt->deadlineUnixMs) + "\",\"deadline_boot_ms\":\"" +
        std::to_string(receipt->deadlineBootMs) + "\",\"post_write_epoch\":\"" +
        std::to_string(receipt->postWriteEpoch) + "\",\"security_epoch\":\"" +
        std::to_string(receipt->securityEpoch) + "\"";
    if (current) {
        if (!data->completionGrant || !data->completionGrant->live())
            return std::nullopt;
        // Frame sampling above independently observed the held native power
        // fence. Input state comes only from native physical retirement.
        proof +=
            ",\"current_commit_digest\":\"" +
            (data->committedCurrent ? data->committedCurrent->comparisonDigest()
                                    : std::string(64, '0')) +
            "\",\"final_retirement_digest\":\"" +
            (data->retiredCurrent ? data->retiredCurrent->comparisonDigest()
                                  : std::string(64, '0')) +
            "\",\"completion_digest\":\"" + data->completionGrant->comparisonDigest() +
            "\",\"input_retired\":" +
            (inputRetirement.phase() == ProtectedInputRetirement::Phase::Open && !heldInput().any
                 ? "true"
                 : "false") +
            ",\"power_fence_held\":" + (nativePowerFenceHeld() ? "true" : "false");
    }
    proof += ",\"heads\":[" + heads + "]}";
    return proof.size() <= 16 * 1024 ? std::optional{std::move(proof)} : std::nullopt;
}
} // namespace

std::optional<std::string> readNativeHandoffPresentation()
{
    return framePresentation(false);
}
std::optional<std::string> readNativeCurrentPresentation()
{
    return framePresentation(true);
}

NativeProtectedBaseline readProtectedBaseline(const Correlation &bound, const Snapshot &expected,
                                              ClockSample end)
{
    const auto data = mutationFence;
    auto *backend = nativeBackend();
    if (!data || !backend)
        return std::nullopt;
    if (!data->mutation || !data->originalRestoration)
        return std::nullopt;
    if (data->closed || data->writing || data->ownerLost || data->mutationFault)
        return std::nullopt;
    if (data->bound != bound || !data->terminalActive || !data->terminalConsumed)
        return std::nullopt;
    if (!data->terminalQuiescenceAttempted || !data->terminalGrant)
        return std::nullopt;
    if (data->postWriteEpoch == 0 || heldInput().any)
        return std::nullopt;
    if (expected.heads.empty() || expected.heads.size() > DisplayTransaction::MaxHeads)
        return std::nullopt;
    if (expected.heads.size() != data->surfaces.size())
        return std::nullopt;
    const auto first = backend->snapshot();
    if (!first || *first != expected)
        return std::nullopt;
    if (expected != data->stableInventory)
        return std::nullopt;
    if (!data->refresh())
        return std::nullopt;
    if (!verifyTerminalUntil(*data->terminalGrant, end))
        return std::nullopt;
    if (!originalRestorationPresented(bound, end))
        return std::nullopt;
    NativeProtectedFrameBaseline result;
    result.postWriteEpoch = data->postWriteEpoch;
    result.before.reserve(expected.heads.size());
    for (const auto &head : expected.heads) {
        const auto surface = data->surfaces.find(head.key);
        if (surface == data->surfaces.end())
            return std::nullopt;
        if (surface->second.output != head.key)
            return std::nullopt;
        if (surface->second.monitor.lock().get() != nativeOutputMonitor(head.key))
            return std::nullopt;
        const auto &held = surface->second;
        const auto highWater = held.frame.highWater();
        if (!highWater)
            return std::nullopt;
        if (*highWater == std::numeric_limits<std::uint64_t>::max())
            return std::nullopt;
        if (held.disableCommit == std::numeric_limits<std::uint64_t>::max())
            return std::nullopt;
        if (head.current.enabled) {
            if (!held.submittedBuffer)
                return std::nullopt;
            if (held.frame.queuedKind() != ProtectedFrame::Kind::Safety)
                return std::nullopt;
            if (held.frame.completedBuffer() != held.submittedBuffer->buffer.get())
                return std::nullopt;
            if (held.frame.completedCommit() != *highWater || !*highWater)
                return std::nullopt;
        } else if (!held.disableSubmitted) {
            return std::nullopt;
        }
        result.before.push_back({head.key, head.current.enabled ? *highWater : held.disableCommit});
    }
    const auto last = backend->snapshot();
    if (!last || *last != expected)
        return std::nullopt;
    if (!data->refresh())
        return std::nullopt;
    if (!verifyTerminalUntil(*data->terminalGrant, end))
        return std::nullopt;
    if (data->postWriteEpoch != result.postWriteEpoch)
        return std::nullopt;
    if (data->ownerLost || data->mutationFault || heldInput().any)
        return std::nullopt;
    return result;
}
NativeProtectedBaseline readOrdinaryProtectedBaseline(const Correlation &bound,
                                                      const Snapshot &expected)
{
    const auto data = mutationFence;
    auto *backend = nativeBackend();
    if (!data || !backend || !data->mutation || !data->ordinaryRelease ||
        data->originalRestoration || data->currentMode || data->closed || data->writing ||
        data->ownerLost || data->mutationFault || data->bound != bound || !data->terminalActive ||
        !data->terminalConsumed || !data->ordinaryGrant || !data->postWriteEpoch ||
        heldInput().any || expected.heads.empty() ||
        expected.heads.size() > DisplayTransaction::MaxHeads ||
        expected.heads.size() != data->surfaces.size() || expected != data->stableInventory ||
        !data->refresh())
        return {};
    const auto first = backend->snapshot();
    const auto intent = OrdinaryReleaseCodec::decode(data->terminalMaterial);
    const auto phase = nativeTransactions() ? nativeTransactions()->status(bound) : std::nullopt;
    const auto wanted = intent && intent->outcome == OrdinaryReleaseCodec::Outcome::Keep
                            ? CompositorDisplayService::Phase::Confirmed
                            : CompositorDisplayService::Phase::Restored;
    if (!first || *first != expected || !intent || phase != std::optional{wanted} ||
        !OrdinaryReleaseCodec::matchesHeld(*intent, bound, data->baseline, data->desired, expected))
        return {};
    NativeProtectedFrameBaseline result;
    result.postWriteEpoch = data->postWriteEpoch;
    result.before.reserve(expected.heads.size());
    for (const auto &head : expected.heads) {
        const auto surface = data->surfaces.find(head.key);
        if (surface == data->surfaces.end() || surface->second.output != head.key ||
            surface->second.monitor.lock().get() != nativeOutputMonitor(head.key))
            return {};
        const auto &held = surface->second;
        const auto high = held.frame.highWater();
        if (!high || *high == std::numeric_limits<std::uint64_t>::max() ||
            held.disableCommit == std::numeric_limits<std::uint64_t>::max())
            return {};
        if (head.current.enabled) {
            if (!held.submittedBuffer || held.frame.queuedKind() != ProtectedFrame::Kind::Safety ||
                held.frame.completedBuffer() != held.submittedBuffer->buffer.get() ||
                held.frame.completedCommit() != *high || !*high)
                return {};
        } else if (!held.disableSubmitted)
            return {};
        result.before.push_back({head.key, head.current.enabled ? *high : held.disableCommit});
    }
    const auto after = backend->snapshot();
    if (!after || *after != expected || !data->refresh() || data->ownerLost ||
        data->mutationFault || heldInput().any || result.postWriteEpoch != data->postWriteEpoch)
        return {};
    return result;
}

bool focusAllowed(const SP<CWLSurfaceResource> &resource, bool keyboard)
{
    if (startupBlocksProtectedScene())
        return !resource;
    const auto data = active.lock();
    if (!resource)
        return !data || data->interaction.routeFocus(keyboard, false, std::nullopt);
    if (!data)
        return !draining();
    for (const auto &[key, surface] : data->surfaces) {
        (void)key;
        if (surface.resource.lock() == resource)
            return data->interaction.routeFocus(keyboard, true, key);
    }
    return data->interaction.routeFocus(keyboard, true, std::nullopt);
}
bool protectedKeyboardFocusAllowed(const SP<CWLSurfaceResource> &surface)
{
    return focusAllowed(surface, true);
}
bool protectedPointerFocusAllowed(const SP<CWLSurfaceResource> &surface)
{
    return focusAllowed(surface, false);
}
bool protectedKeyboardKey(const IKeyboard::SKeyEvent &event, const SP<IKeyboard> &keyboard)
{
    if (startupBlocksProtectedScene())
        return true;
    const auto data = active.lock();
    if (!data) {
        if (!inputRetirement.blocked())
            return false;
        if (event.state != WL_KEYBOARD_KEY_STATE_PRESSED &&
            event.state != WL_KEYBOARD_KEY_STATE_RELEASED)
            return true;
        const bool physical =
            nativeKeyboardDevice(keyboard) && keyboard->m_enabled && keyboard->m_allowed;
        if (!inputRetirement.key(physical, event.keycode == KEY_ESC,
                                 event.state == WL_KEYBOARD_KEY_STATE_PRESSED, heldInput()))
            return false;
        if (!draining())
            scheduleRefocus();
        return true;
    }
    if (event.state != WL_KEYBOARD_KEY_STATE_PRESSED &&
        event.state != WL_KEYBOARD_KEY_STATE_RELEASED) {
        data->close();
        return true;
    }
    if (!nativeKeyboardDevice(keyboard) || !keyboard->m_enabled || !keyboard->m_allowed) {
        data->cancelInput();
        return true;
    }
    const bool ready = data->inputReady();
    const auto held = heldInput();
    if (event.keycode == KEY_ESC) {
        if (event.state == WL_KEYBOARD_KEY_STATE_PRESSED) {
            const auto clock = compositorClock();
            if (!data->escapeDown && !held.other && clock) {
                data->exitBootMs = clock->bootMs;
                data->exitEpoch = data->interaction.epoch();
            }
            data->escapeDown = true;
        } else if (!held.escape)
            data->escapeDown = false;
    } else if (event.state == WL_KEYBOARD_KEY_STATE_PRESSED)
        data->exitBootMs = 0;
    const auto source = std::ranges::find_if(
        data->keyboards, [&](const auto &bound) { return bound.device.lock() == keyboard; });
    if (source == data->keyboards.end()) {
        data->close();
        return true;
    }
    const auto delivery =
        data->keys.edge(static_cast<std::size_t>(std::distance(data->keyboards.begin(), source)),
                        event.keycode, event.state == WL_KEYBOARD_KEY_STATE_PRESSED, ready);
    if (delivery != ProtectedKeyDelivery::Edge::Ignore && data->ownsKeyboardFocus() &&
        !data->closed && data->interaction.phase() != ProtectedInteraction::Phase::Cancelled) {
        g_pSeatManager->setKeyboard(keyboard);
        g_pSeatManager->sendKeyboardKey(event.timeMs, event.keycode, event.state);
    } else if (!ready && event.keycode == KEY_ESC && event.state == WL_KEYBOARD_KEY_STATE_PRESSED &&
               data->exitBootMs != 0) {
        data->close(); // Physical cancellation can abandon an unready prompt.
    }
    return true;
}
bool protectedKeyboardModifiers(const SP<IKeyboard> &keyboard)
{
    if (startupBlocksProtectedScene())
        return true;
    const auto data = active.lock();
    if (!data)
        return draining();
    if (!nativeKeyboardDevice(keyboard) || !keyboard->m_enabled || !keyboard->m_allowed) {
        data->cancelInput();
        return true;
    }
    const bool bound = std::ranges::any_of(
        data->keyboards, [&](const auto &original) { return original.device.lock() == keyboard; });
    if (!bound) {
        data->close();
        return true;
    }
    // Modifier snapshots do not admit a key or a proof. Keep the same private
    // owner's XKB state current while new presses wait for a replacement frame;
    // otherwise a dropped Shift release could contaminate the next PAM prompt.
    if (data->refresh() && data->ownsKeyboardFocus() && !data->closed &&
        data->interaction.phase() != ProtectedInteraction::Phase::Cancelled) {
        const auto &mods = keyboard->m_modifiersState;
        g_pSeatManager->setKeyboard(keyboard);
        g_pSeatManager->sendKeyboardMods(mods.depressed, mods.latched, mods.locked, mods.group);
    }
    return true;
}
bool protectedPointerRefocus(std::uint32_t time)
{
    if (startupBlocksProtectedScene())
        return true;
    const auto data = active.lock();
    if (!data)
        return draining();
    if (!data->inputReady()) {
        g_pSeatManager->setPointerFocus(nullptr, {});
        return true;
    }
    const auto position = g_pInputManager->getMouseCoordsInternal();
    for (auto &[key, surface] : data->surfaces) {
        (void)key;
        const auto monitor = surface.monitor.lock();
        const auto resource = surface.resource.lock();
        if (monitor && resource &&
            CBox{monitor->m_position, monitor->m_size}.containsPoint(position)) {
            const auto local = position - monitor->m_position;
            g_pSeatManager->setPointerFocus(resource, local);
            g_pSeatManager->sendPointerMotion(time, local);
            g_pSeatManager->sendPointerFrame();
            return true;
        }
    }
    g_pSeatManager->setPointerFocus(nullptr, {});
    return true;
}
bool protectedPointerMove(const IPointer::SMotionEvent &event)
{
    if (startupBlocksProtectedScene())
        return true;
    const auto data = active.lock();
    if (!data)
        return draining();
    if (!nativePointerDevice(event.device) || !event.device->m_connected) {
        data->cancelInput();
        return true;
    }
    Pointer::mgr()->move(event.delta);
    (void)protectedPointerRefocus(event.timeMs);
    return true;
}
bool protectedPointerWarp(const IPointer::SMotionAbsoluteEvent &event)
{
    if (startupBlocksProtectedScene())
        return true;
    const auto data = active.lock();
    if (!data)
        return draining();
    // Absolute physical pointers/touch/tablets have distinct device semantics;
    // they cannot be relabelled as an authenticated physical relative pointer.
    (void)event;
    data->cancelInput();
    return true;
}
bool protectedPointerButton(const IPointer::SButtonEvent &event, const SP<IPointer> &pointer)
{
    const auto data = active.lock();
    if (!data && !draining() && !startupBlocked())
        return false;
    if (event.button > KEY_MAX) {
        if (data)
            data->cancelInput();
        return true;
    }
    if (!nativePointerDevice(pointer)) {
        if (data)
            data->cancelInput();
        return true;
    }
    const auto key = std::pair{pointer.get(), event.button};
    if (event.state == WL_POINTER_BUTTON_STATE_PRESSED) {
        heldButtons.insert_or_assign(key, pointer);
        if (data)
            data->exitBootMs = 0;
    } else
        heldButtons.erase(key);
    inputRetirement.poll(heldInput());
    if (startupBlocksProtectedScene())
        return true;
    if (!data) {
        if (!draining())
            scheduleRefocus();
        return true;
    }
    if (!pointer->m_connected) {
        data->cancelInput();
        return true;
    }
    (void)protectedPointerRefocus(event.timeMs);
    if (data->inputReady()) {
        g_pSeatManager->sendPointerButton(event.timeMs, event.button, event.state);
        g_pSeatManager->sendPointerFrame();
    }
    return true;
}
} // namespace Linura::HyprlandDisplay
