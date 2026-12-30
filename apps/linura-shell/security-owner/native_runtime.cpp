#include "native_runtime.h"
#include "native_display_restoration.h"
#include "native_display_startup.h"
#include "native_replacement_protection.h"
#include "authentication_agent.h"
#include "native_deadline.h"
#include "native_endpoint.h"
#include "native_network_agent.h"
#include "native_network_login.h"
#include "native_lock_protocol.h"
#include "native_presentation.h"
#include "native_wayland_lock.h"
#include "native_wayland_readiness.h"
#include "native_unlock_status.h"
#include "native_assistive.h"
#include "native_transition_fence.h"
#include "native_display_watchdog.h"
#include "native_display_connection.h"
#include "native_display_flow.h"
#include "native_display_kept_adoption.h"
#include "native_display_finalization.h"
#include "native_display_ordinary_release.h"
#include "peer_guard.h"
#include "session_bootstrap.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QtEndian>
#include <QGuiApplication>
#include <QDBusPendingCallWatcher>
#include <QThread>
#include <QTimer>
#include <QUuid>
#include <QJsonDocument>
#include <QJsonObject>
#include <QScopedValueRollback>
#include <wayland-client.h>
#include <chrono>
#include <cstddef>
#include <limits>
#include <utility>
#include <limits>
#include <sys/prctl.h>
#include <unistd.h>

namespace Linura::SecurityOwner {
namespace {
template <std::size_t N> void runtimeStage(const char (&reason)[N]) noexcept
{
    // Fixed, nonsecret stage only; no session identifiers or authentication input.
    const ssize_t written = ::write(STDERR_FILENO, reason, N - 1);
    (void)written;
}

template <std::size_t N> bool runtimeUnavailable(const char (&reason)[N]) noexcept
{
    runtimeStage(reason);
    return false;
}

[[noreturn]] void failClosed()
{
    _exit(NativeLockProtocol::NativeLockFaultExit);
}
} // namespace

class NativeRuntime::Impl final
{
  public:
    struct NetworkProof final
    {
        NativeApprovalScope approval;
        NativePeerIdentity control;
        quint64 spentAtBootMs = 0;
        NetworkInputLifetime input;
    };
    struct RadioProof final
    {
        NativeApprovalScope approval;
        NativePeerIdentity control;
        NativePeerIdentity networkManager;
        quint64 spentAtBootMs = 0;
        NetworkInputLifetime input;
    };

    NativeRuntime &owner;
    std::optional<PeerGuard> peers;
    std::optional<NativeSessionBinding> binding;
    NativeProbeProgress probeProgress;
    QString compositorSocket;
    std::unique_ptr<NativePresentation> presentation;
    std::unique_ptr<NativeAssistiveBridge> assistive;
    std::unique_ptr<NativeWaylandLock> backend;
    std::unique_ptr<NativeLockProtocol> protocol;
    std::unique_ptr<AuthenticationAgent> authentication;
    std::unique_ptr<NativeDisplayFlow> display;
    bool displayRetiring = false;
    // Presentation only: never a native-success flag or permission to replay.
    bool displayRecoveryNotice = false;
    std::unique_ptr<NativeNetworkLoginWatch> networkLogin;
    std::unique_ptr<NativeNetworkSecretAgent> networkAgent;
    std::optional<NetworkProof> networkProof;
    // A consumed original-session *human consent*, not Control's durable
    // DispatchPermit. Nothing can dispatch from this proof by itself.
    std::optional<RadioProof> radioProof;
    std::optional<NativePeerIdentity> networkControlPeer;
    NetworkInputLifetime networkInput;

    void retireNetwork()
    {
        networkProof.reset();
        if (networkAgent)
            networkAgent->cancel();
        networkControlPeer.reset();
        networkInput = {};
    }

    bool networkInputCurrent(const NetworkInputLifetime &input) const
    {
        return networkLogin && networkLogin->current() && backend && !displayRetiring &&
               !(display && display->fenced()) && !transitionFence.active() &&
               !sleepFence.active() && !approvalScope &&
               input.current(backend->protectedInputGeneration(),
                             backend->protectedInteractionGeneration(),
                             backend->protectedInputFocused());
    }
    std::optional<NativePeerIdentity> approvalPeer;
    std::optional<NativeApprovalScope> approvalScope;
    // Comparison captured only by an actual original startup lease transfer.
    // It is never reloaded from retained history or rebuilt after reconnect.
    std::optional<NativePeerIdentity> startupDisplayRoot;
    NativeReplacementProtectionAttempts replacementProtectionAttempts;
    quint64 approvalInputGeneration = 0;
    quint64 approvalProofGeneration = 0;
    NativeTransitionFence transitionFence;
    NativeSleepFence sleepFence;
    bool sleepNotVerified = false;
    // Correlation only, captured from the consumed exact native challenge. Not
    // durable intent, approval or prepared authority. Used solely to ask Control
    // for historical status/observe-only recovery while the shell is covered.
    std::optional<std::pair<NativeTransitionIdentity, QString>> transitionRequest;
    bool transitionRecoveryPending = false;
    unsigned transitionRecoveryAttempts = 0;
    QTimer maintenance;
    bool initialized = false;
    bool inCall = false;
    bool unlockRequestPending = false;
    std::optional<NativeLockIdentity> unlockRequestLock;
    QString unlockOperation;
    // Set only after actual consumption of this operation's native proof.
    // An error after that point can hide execution and must remain fenced.
    bool unlockProofConsumed = false;
    unsigned unlockRecoveryAttempts = 0;
    NativeEndpoint *endpoint = nullptr;

    explicit Impl(NativeRuntime &instance) : owner(instance) {}
    ~Impl()
    {
        // Never unwind QObject/Wayland objects while coverage or a release is
        // active. Exit without any cleanup opcode, leaving compositor recovery
        // responsible for retaining its native blank lock.
        if (backend && (backend->requestedSecure() || backend->secureCoverage()))
            failClosed();
        maintenance.stop();
        if (endpoint && peers) {
            auto connection = peers->nativeConnection();
            connection.unregisterObject(NativeEndpoint::objectPath());
            delete endpoint;
            endpoint = nullptr;
        }
        display.reset();
        if (networkAgent)
            networkAgent->cancel();
        networkAgent.reset();
        authentication.reset();
        assistive.reset();
        protocol.reset();
        backend.reset();
        presentation.reset();
    }
    void correctThread() const
    {
        if (owner.thread() != QThread::currentThread())
            failClosed();
    }
    bool currentSession() const
    {
        if (!peers || !binding || !backend || prctl(PR_GET_DUMPABLE) != 0 ||
            (initialized && (!presentation || !presentation->ready())))
            return false;
        return inspectNativeSession(peers->nativeConnection(), backend->actualDisplayFd(),
                                    probeProgress) == binding;
    }
    std::optional<NativePeerIdentity> caller(const QDBusMessage &received,
                                             NativePeerPurpose purpose)
    {
        correctThread();
        if (!initialized || inCall || received.type() != QDBusMessage::MethodCallMessage ||
            !peers || !currentSession())
            return std::nullopt;
        return peers->attest(purpose, received.service());
    }
    std::optional<NativeCompositorLockState> independentState() const
    {
        if (!currentSession())
            return std::nullopt;
        const auto result = observeNativeHyprlandLock(compositorSocket, *binding);
        if (!result || !currentSession())
            return std::nullopt;
        return result;
    }
    void clearApproval()
    {
        // Clear before invoking callbacks, which can emit presentation signals.
        approvalScope.reset();
        approvalPeer.reset();
        approvalInputGeneration = 0;
        approvalProofGeneration = 0;
        auto retiredDisplay = std::move(display);
        if (retiredDisplay)
            retiredDisplay->cancel();
        if (backend)
            backend->cancelLockConfirmation();
        if (authentication)
            authentication->cancelInteraction();
    }
    void refreshPresentation()
    {
        if (!initialized || !authentication || !presentation || !backend)
            return;
        if (display && display->fenced())
            return; // Display composition owns only its fixed protected view.
        if (displayRetiring || transitionFence.active() || sleepFence.active())
            presentation->present(NativePresentation::State::Recovering);
        else if (displayRecoveryNotice)
            presentation->present(NativePresentation::State::DisplayRecoveryRequired);
        else if (networkAgent && networkAgent->active() &&
                 presentation->protectedEntry().acceptsInput())
            presentation->presentNetworkPassword();
        else if (approvalScope && approvalScope->purpose != ApprovalPurpose::ConfirmLock)
            presentation->presentAuthentication(approvalScope->purpose);
        else if (authentication->confirmationPending())
            presentation->present(NativePresentation::State::ConfirmingLock);
        else if (sleepNotVerified)
            presentation->present(NativePresentation::State::SleepNotVerified);
        else
            presentation->present(NativePresentation::State::Locked);
    }
    void publishAssistiveMetadata()
    {
        if (assistive && presentation && backend) {
            const bool protectedFocus =
                display && display->fenced() && backend->protectedInputFocused();
            assistive->publish(presentation->assistiveProjection(
                backend->secureCoverage() || backend->lockConfirmationVisible() || protectedFocus,
                protectedFocus && display->reviewAcceptsInput()));
        }
    }
    void maintainReplacementProtection()
    {
        correctThread();
        // Internal transport bootstrap only. Never run inside an approval,
        // pending dispatch, unlock or power transition, and never invoke it
        // from an observation endpoint. It neither changes a layout nor
        // acquires current/ordinary presentation ownership.
        if (!initialized || inCall || !backend || !peers || !binding || !protocol ||
            approvalScope || approvalPeer || unlockRequestPending || unlockRequestLock ||
            transitionRequest || transitionFence.active() || sleepFence.active() ||
            displayRetiring || (display && display->fenced()) || !authentication ||
            authentication->authenticationPending() || authentication->confirmationPending() ||
            backend->lockConfirmationVisible() ||
            backend->requestedSecure() != backend->secureCoverage() ||
            !backend->displayStartupRequired())
            return;
        const auto lockPhase = protocol->inspect();
        if (lockPhase != LockMechanism::State::Ready && lockPhase != LockMechanism::State::Secure)
            return;
        QScopedValueRollback<bool> callGuard(inCall, true);
        NativeDeadline deadline(std::chrono::milliseconds(2000),
                                NativeDeadline::Stage::DisplayDispatch);
        // A pending current flip must not block lease maintenance or exhaust
        // the connection's frame budget. Admission takes its own full sample.
        if (!backend->hasLostDisplayStartup())
            return;
        const auto replacement = backend->replacementDisplayProtection();
        if (!replacement || replacement->phase == 1 || !currentSession())
            return;
        // Reserve even on refusal/uncertainty; no automatic retry or capacity
        // eviction. Admission binds reservation/contact to one freshly attested
        // Root and independently revalidates after receipt and native transfer.
        // The compositor keeps the original startup phase lost on every path.
        const auto admission = admitNativeReplacementDisplayProtection(
            *peers, *binding, *backend, replacementProtectionAttempts,
            startupDisplayRoot ? &*startupDisplayRoot : nullptr);
        if (admission == NativeDisplayStartupAdmission::Ready)
            runtimeStage("linura-s21-display: owner-replacement-protected\n");
    }
};

NativeRuntime::NativeRuntime() : impl_(std::make_unique<Impl>(*this)) {}
NativeRuntime::~NativeRuntime() = default;

std::unique_ptr<NativeRuntime> NativeRuntime::create(NativeStartup startup)
{
    auto runtime = std::unique_ptr<NativeRuntime>(new NativeRuntime());
    if (!runtime->initialize(std::move(startup)))
        return {};
    return runtime;
}

bool NativeRuntime::initialize(NativeStartup startup)
{
    impl_->correctThread();
    if (startup.uid_ == 0 || startup.uid_ != getuid() || geteuid() != getuid() ||
        !qobject_cast<QGuiApplication *>(QCoreApplication::instance()) ||
        prctl(PR_GET_DUMPABLE) != 0)
        return runtimeUnavailable("linura-security-owner: runtime/process-state\n");
    NativeDeadline deadline(std::chrono::milliseconds(8'000),
                            NativeDeadline::Stage::RuntimeInitialization);
    impl_->peers = PeerGuard::connect();
    if (!impl_->peers)
        return runtimeUnavailable("linura-security-owner: runtime/system-bus\n");
    wl_display *display = nullptr;
    for (const auto &candidate : startup.routes_.wayland) {
        auto *connected = wl_display_connect(candidate.toLocal8Bit().constData());
        if (!connected)
            continue;
        const auto binding =
            inspectNativeSession(impl_->peers->nativeConnection(), wl_display_get_fd(connected));
        if (!binding) {
            wl_display_disconnect(connected);
            continue;
        }
        if (display) {
            wl_display_disconnect(connected);
            wl_display_disconnect(display);
            return runtimeUnavailable("linura-security-owner: runtime/ambiguous-session\n");
        }
        display = connected;
        impl_->binding = binding;
    }
    if (!display || !impl_->binding)
        return runtimeUnavailable("linura-security-owner: runtime/session-attestation\n");
    // The exact owned connection is adopted before any protocol binding. Never
    // probe one socket and let Qt/a later pathname connect to another server.
    impl_->backend = std::make_unique<NativeWaylandLock>(display, [this](quint32, QImage &frame) {
        return impl_->presentation && impl_->presentation->paint(frame);
    });
    // A published/listening socket can precede the compositor event loop.
    // Require a reply on the SAME attested Wayland connection before probing
    // the independent control socket. This emits no lock or input opcode.
    if (!waitForNativeWaylandReady(display, NativeCompositorReadinessContract::maximumWait))
        return runtimeUnavailable("linura-security-owner: runtime/compositor-readiness\n");
    for (const auto &candidate : startup.routes_.compositor) {
        NativeCompositorProbeFailure failure;
        if (!observeNativeHyprlandLock(candidate, *impl_->binding, &failure)) {
            switch (failure) {
            case NativeCompositorProbeFailure::Binding:
                runtimeUnavailable("linura-security-owner: compositor/binding\n");
                break;
            case NativeCompositorProbeFailure::Route:
                runtimeUnavailable("linura-security-owner: compositor/route\n");
                break;
            case NativeCompositorProbeFailure::Socket:
                runtimeUnavailable("linura-security-owner: compositor/socket\n");
                break;
            case NativeCompositorProbeFailure::Connect:
                runtimeUnavailable("linura-security-owner: compositor/connect\n");
                break;
            case NativeCompositorProbeFailure::Peer:
                runtimeUnavailable("linura-security-owner: compositor/peer\n");
                break;
            case NativeCompositorProbeFailure::Send:
                runtimeUnavailable("linura-security-owner: compositor/send\n");
                break;
            case NativeCompositorProbeFailure::Receive:
                runtimeUnavailable("linura-security-owner: compositor/receive\n");
                break;
            case NativeCompositorProbeFailure::Deadline:
                runtimeUnavailable("linura-security-owner: compositor/deadline\n");
                break;
            case NativeCompositorProbeFailure::Reply:
                runtimeUnavailable("linura-security-owner: compositor/reply\n");
                break;
            case NativeCompositorProbeFailure::ReplyLimit:
                runtimeUnavailable("linura-security-owner: compositor/reply-limit\n");
                break;
            case NativeCompositorProbeFailure::None:
                runtimeUnavailable("linura-security-owner: compositor/unavailable\n");
                break;
            }
            continue;
        }
        if (!impl_->compositorSocket.isEmpty())
            return runtimeUnavailable("linura-security-owner: runtime/ambiguous-compositor\n");
        impl_->compositorSocket = candidate;
    }
    if (impl_->compositorSocket.isEmpty())
        return runtimeUnavailable("linura-security-owner: runtime/compositor-attestation\n");
    if (!impl_->currentSession())
        return runtimeUnavailable("linura-security-owner: runtime/session-revalidation\n");
    impl_->presentation = std::make_unique<NativePresentation>();
    if (!impl_->presentation->initialize())
        return runtimeUnavailable("linura-security-owner: runtime/presentation\n");
    if (!impl_->backend->bindProtectedInput(
            impl_->presentation->protectedEntry(),
            [this] { QTimer::singleShot(0, this, &NativeRuntime::requestNativeUnlock); },
            [this] { return impl_->presentation->primaryRequestAvailable(); },
            [this](QSize viewport, const QPointF &position) {
                return impl_->presentation->pointerTarget(viewport, position);
            }))
        return runtimeUnavailable("linura-security-owner: runtime/protected-input\n");
    if (!impl_->backend->initialize())
        return runtimeUnavailable("linura-security-owner: runtime/wayland-initialization\n");
    NativePeerIdentity admittedDisplayRoot;
    switch (admitNativeDisplayStartup(*impl_->peers, *impl_->binding, *impl_->backend,
                                      &admittedDisplayRoot)) {
    case NativeDisplayStartupAdmission::Ready:
        break;
    case NativeDisplayStartupAdmission::NativeSample:
        return runtimeUnavailable("linura-security-owner: startup/native-sample\n");
    case NativeDisplayStartupAdmission::Session:
        return runtimeUnavailable("linura-security-owner: startup/session\n");
    case NativeDisplayStartupAdmission::NativeImage:
        return runtimeUnavailable("linura-security-owner: startup/native-image\n");
    case NativeDisplayStartupAdmission::OriginalGuard:
        return runtimeUnavailable("linura-security-owner: startup/original-guard\n");
    case NativeDisplayStartupAdmission::GuardReply:
        return runtimeUnavailable("linura-security-owner: startup/guard-reply\n");
    case NativeDisplayStartupAdmission::GuardChanged:
        return runtimeUnavailable("linura-security-owner: startup/guard-changed\n");
    case NativeDisplayStartupAdmission::SessionChanged:
        return runtimeUnavailable("linura-security-owner: startup/session-changed\n");
    case NativeDisplayStartupAdmission::KernelPeer:
        return runtimeUnavailable("linura-security-owner: startup/kernel-peer\n");
    case NativeDisplayStartupAdmission::NativeTransfer:
        return runtimeUnavailable("linura-security-owner: startup/native-transfer\n");
    default:
        return runtimeUnavailable("linura-security-owner: startup/unknown\n");
    }
    if (!admittedDisplayRoot.serviceInvocation.isEmpty())
        impl_->startupDisplayRoot = admittedDisplayRoot;
    impl_->protocol = std::make_unique<NativeLockProtocol>(*impl_->backend, impl_->binding->lock);
    if (!impl_->protocol->bound())
        return runtimeUnavailable("linura-security-owner: runtime/protocol-identity\n");
    // An admitted lock can receive its compositor acknowledgement while a
    // synchronous peer/session audit is still running. Progress only the owned
    // Wayland fd between bounded reads, never a nested Qt event loop. All probe
    // clocks and post-progress identity/scope/coverage checks remain in force.
    impl_->probeProgress = [this] { impl_->backend->progressNativeState(); };
    impl_->peers->setNativeProgress(impl_->probeProgress);
    if (!impl_->currentSession())
        return runtimeUnavailable("linura-security-owner: runtime/protocol-identity\n");
    impl_->authentication = std::make_unique<AuthenticationAgent>(
        impl_->binding->lock, &impl_->presentation->protectedEntry());
    if (!impl_->authentication->registerNativeSession(impl_->binding->compositorPid))
        return runtimeUnavailable("linura-security-owner: runtime/auth-registration\n");
    if (!impl_->authentication->setNativeProgress(impl_->probeProgress))
        return runtimeUnavailable("linura-security-owner: runtime/auth-progress\n");
    if (!impl_->authentication->bindDisplayPromptPresentation(
            [this](const NativeApprovalScope &scope, quint64 token,
                   std::function<void(bool)> completed) {
                if (!impl_->display || !impl_->display->matches(scope)) {
                    if (completed)
                        completed(false);
                    return;
                }
                impl_->display->presentPrompt(scope, token, std::move(completed));
            }))
        return runtimeUnavailable("linura-security-owner: runtime/display-presentation-binding\n");
    NativeNetworkSecretAgent::registerWireTypes();
    const auto witness = [this](const NativeNetworkCredentialScope &scope)
        -> std::optional<NativeNetworkCredentialWitness> {
        if (!impl_->initialized || !impl_->networkControlPeer)
            return std::nullopt;
        if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval,
                                        *impl_->networkControlPeer))
            return std::nullopt;
        if (impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active())
            return std::nullopt;
        if (!impl_->currentSession() ||
            impl_->protocol->inspect() != LockMechanism::State::Secure ||
            impl_->independentState() != NativeCompositorLockState::Locked)
            return std::nullopt;
        if (!impl_->networkControlPeer || !impl_->networkInputCurrent(impl_->networkInput))
            return std::nullopt;
        NativeNetworkCredentialWitness observed;
        observed.lock = identity();
        observed.operation = QStringLiteral("operation:network.wifi.join");
        observed.request = scope.request;
        observed.controlSender = impl_->networkControlPeer->uniqueOwner;
        // The agent additionally checks the broker ProcessFD, logind session
        // and exact activation on both sides of the protected input interval.
        observed.loginSender = scope.loginSender;
        observed.loginPid = scope.loginPid;
        observed.logindOwner = scope.logindOwner;
        observed.accessPoint = scope.accessPoint;
        observed.systemBusId = scope.systemBusId;
        observed.networkManagerOwner = scope.networkManagerOwner;
        observed.deviceObject = scope.deviceObject;
        observed.deviceInterface = scope.deviceInterface;
        observed.deviceIfindex = scope.deviceIfindex;
        observed.networkNamespace = scope.networkNamespace;
        observed.deviceGeneration = scope.deviceGeneration;
        observed.profileObject = scope.profileObject;
        observed.profileUuid = scope.profileUuid;
        observed.profileFingerprint = scope.profileFingerprint;
        observed.settingsVersion = scope.settingsVersion;
        observed.seat = scope.seat;
        // Fresh session/seat, spent original Polkit proof and independent
        // compositor lock are checked above, not copied from the caller.
        observed.activeLogindSession = true;
        observed.exactPolkitSubject = true;
        observed.protectedHumanConsent = true;
        observed.secureCompositor = true;
        return observed;
    };
    const auto presentNetwork = [this](bool input) {
        if (!impl_->presentation)
            return;
        if (input)
            impl_->presentation->presentNetworkPassword();
        else
            impl_->refreshPresentation();
    };
    impl_->networkAgent = std::make_unique<NativeNetworkSecretAgent>(
        *impl_->peers, impl_->presentation->protectedEntry(), witness, presentNetwork, this);
    impl_->assistive = std::make_unique<NativeAssistiveBridge>(startup.uid_);
    impl_->publishAssistiveMetadata();
    connect(impl_->presentation.get(), &NativePresentation::repaintRequested, this,
            [this] { impl_->publishAssistiveMetadata(); });
    connect(impl_->backend.get(), &NativeManagedLockBackend::nativeStateChanged, this,
            [this] { impl_->publishAssistiveMetadata(); });

    connect(impl_->presentation.get(), &NativePresentation::repaintRequested, impl_->backend.get(),
            &NativeWaylandLock::repaint, Qt::QueuedConnection);
    connect(impl_->authentication.get(), &AuthenticationAgent::presentationChanged, this,
            [this] { impl_->refreshPresentation(); });
    connect(impl_->authentication.get(), &AuthenticationAgent::confirmationAvailable, this, [this] {
        // Capture the actual input lifetime when the native proof is
        // produced, after the first dialog/lock focus. Later enter,
        // leave, keymap or capability changes cannot migrate that proof.
        impl_->approvalProofGeneration = impl_->backend->protectedInteractionGeneration();
        Q_EMIT approvalInteractionCompleted();
    });
    connect(impl_->authentication.get(), &AuthenticationAgent::scopeRetired, this,
            [this](const NativeApprovalScope &retired) {
                if (!impl_->approvalScope || *impl_->approvalScope != retired)
                    return;
                impl_->approvalScope.reset();
                impl_->approvalPeer.reset();
                impl_->backend->cancelLockConfirmation();
                // A retired, never-consumed native unlock proof cannot have
                // authorized dispatch for this exact operation. A transport
                // error alone is NOT evidence of absence and never clears it.
                const auto prefix = QStringLiteral("request:v010:session-lock:");
                const auto request = prefix + impl_->unlockOperation;
                if (retired.purpose == ApprovalPurpose::AuthenticateUnlock &&
                    !impl_->unlockProofConsumed && impl_->unlockRequestLock == retired.lock &&
                    retired.request == request) {
                    impl_->unlockRequestLock.reset();
                    impl_->unlockOperation.clear();
                    impl_->unlockRecoveryAttempts = 0;
                }
                impl_->refreshPresentation();
            });
    connect(impl_->authentication.get(), &AuthenticationAgent::denied, this, [this] {
        if (impl_->display && impl_->display->fenced())
            return; // Its scope-retirement callback owns display cancellation.
        impl_->approvalScope.reset();
        impl_->approvalPeer.reset();
        impl_->backend->cancelLockConfirmation();
        impl_->presentation->present(NativePresentation::State::Denied);
    });
    impl_->maintenance.setInterval(2'000);
    connect(&impl_->maintenance, &QTimer::timeout, this, [this] {
        if (!impl_->currentSession())
            failClosed();
        if (impl_->approvalPeer &&
            !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *impl_->approvalPeer))
            impl_->clearApproval();
        const quint64 now = NativeApproval::nativeBootTimeClock()();
        if (impl_->networkProof) {
            const bool rollback = now < impl_->networkProof->spentAtBootMs;
            const bool expired = !rollback && now - impl_->networkProof->spentAtBootMs >= 10'000;
            if (rollback || expired || !impl_->networkInputCurrent(impl_->networkProof->input))
                impl_->networkProof.reset();
        }
        if (impl_->radioProof) {
            const bool rollback = now < impl_->radioProof->spentAtBootMs;
            const bool expired = !rollback && now - impl_->radioProof->spentAtBootMs >= 10'000;
            const bool replaced =
                !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval,
                                            impl_->radioProof->control) ||
                !impl_->peers->stillCurrent(NativePeerPurpose::NetworkManagerDaemon,
                                            impl_->radioProof->networkManager);
            if (rollback || expired || replaced ||
                !impl_->networkInputCurrent(impl_->radioProof->input) ||
                impl_->independentState() != NativeCompositorLockState::Locked ||
                impl_->protocol->inspect() != LockMechanism::State::Secure)
                impl_->radioProof.reset();
        }
        if (impl_->networkControlPeer &&
            (!impl_->networkAgent->active() || !impl_->networkInputCurrent(impl_->networkInput) ||
             !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval,
                                         *impl_->networkControlPeer))) {
            impl_->networkAgent->cancel();
            impl_->networkControlPeer.reset();
        }
        if (impl_->protocol->inspect() == LockMechanism::State::Faulted)
            failClosed();
        if (impl_->display)
            impl_->display->revalidateOrigin();
        impl_->maintainReplacementProtection();
        if (impl_->sleepFence.active())
            recoverNativeSleepEntry();
        impl_->publishAssistiveMetadata();
    });
    if (impl_->backend->displayStartupRequired()) {
        const auto state = impl_->independentState();
        if (!state || (*state == NativeCompositorLockState::Locked &&
                       !impl_->protocol->recoverLockSurfaces(impl_->binding->lock)))
            return runtimeUnavailable("linura-security-owner: runtime/lock-recovery\n");
    }
    impl_->initialized = true;
    impl_->maintenance.start();
    return true;
}

const NativeLockIdentity &NativeRuntime::identity() const noexcept
{
    return impl_->protocol->identity();
}

void NativeRuntime::requestNativeUnlock()
{
    impl_->correctThread();
    if (impl_->sleepFence.active()) {
        recoverNativeSleepEntry(); // Observation only; this input never unlocks.
        return;
    }
    if (impl_->transitionFence.active()) {
        // Explicit native input can recheck recovery, never bypass the fence or
        // turn an uncertain power operation into a fresh unlock/effect request.
        impl_->transitionRecoveryAttempts = 0;
        recoverNativeTransition();
        return;
    }
    if (!impl_->initialized || impl_->unlockRequestPending || impl_->approvalScope ||
        impl_->displayRetiring || (impl_->display && impl_->display->fenced()) ||
        impl_->transitionFence.active() || !impl_->currentSession() ||
        impl_->protocol->inspect() != LockMechanism::State::Secure ||
        impl_->independentState() != NativeCompositorLockState::Locked)
        return;
    // A canceled display approval is not evidence that its native mutation
    // completed or restored. Refuse a new unlock conversation until the
    // compositor independently reports no retained display safety fence.
    if (!impl_->backend->displayAllowsSecurityTransition()) {
        impl_->displayRecoveryNotice = true;
        impl_->refreshPresentation();
        return;
    }
    if (impl_->displayRecoveryNotice) {
        // "Check display recovery" is an observation-only action. Even when
        // the compositor has cleared its fence, the same physical input may
        // not be promoted into a new unlock request or PAM interaction.
        // Render the ordinary unlock prompt and require a separate gesture.
        impl_->displayRecoveryNotice = false;
        impl_->refreshPresentation();
        return;
    }
    const auto control = impl_->peers->namedPeer(NativePeerPurpose::ControlApproval);
    if (!control) {
        impl_->presentation->present(NativePresentation::State::Unavailable);
        return;
    }
    const auto lock = identity();
    impl_->sleepNotVerified =
        false; // Explicit native unlock interaction, not a sleep success claim.
    // Never submit a second ConvergeSessionLock for unresolved correlation,
    // even with an identical idempotency key. Historical recovery is read-only
    // with respect to effect dispatch.
    if (impl_->unlockRequestLock == lock) {
        impl_->unlockRecoveryAttempts = 0;
        recoverNativeUnlock();
        return;
    }
    impl_->unlockRequestLock = lock;
    impl_->unlockProofConsumed = false;
    impl_->unlockOperation =
        QStringLiteral("unlock-") + QUuid::createUuid().toString(QUuid::WithoutBraces);
    const auto operation = impl_->unlockOperation;
    auto message = QDBusMessage::createMethodCall(
        control->uniqueOwner, QStringLiteral("/org/linura/Authority1"),
        QStringLiteral("org.linura.Authority1"), QStringLiteral("ConvergeSessionLock"));
    message.setArguments({operation, lock.resource, false,
                          QStringLiteral("Unlock my current native graphical session")});
    impl_->unlockRequestPending = true;
    impl_->unlockRecoveryAttempts = 0;
    auto *watcher = new QDBusPendingCallWatcher(
        impl_->peers->nativeConnection().asyncCall(message, 90'000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, control = *control, lock, operation](QDBusPendingCallWatcher *reply) {
                reply->deleteLater();
                if (impl_->unlockRequestLock != lock || impl_->unlockOperation != operation) {
                    impl_->unlockRequestPending = false;
                    return;
                }
                // The receipt is NOT native post-state or authentication success. Only
                // Control's already-separated native dispatch/verify/commit calls can
                // release coverage and rotate this generation. No effect is retried.
                const bool peerCurrent =
                    impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, control);
                const bool definitive =
                    peerCurrent &&
                    definitiveNativeUnlockReject(reply->reply(), impl_->unlockProofConsumed,
                                                 impl_->approvalScope.has_value()) &&
                    impl_->protocol->inspect() == LockMechanism::State::Secure &&
                    impl_->independentState() == NativeCompositorLockState::Locked;
                if (definitive) {
                    // The authenticated Control reply is complete, and this
                    // operation never obtained a consumed native proof. No
                    // prepared executor dispatch could have been authorized.
                    impl_->unlockRequestLock.reset();
                    impl_->unlockOperation.clear();
                    impl_->unlockRecoveryAttempts = 0;
                } else if (!peerCurrent || reply->isError()) {
                    impl_->presentation->present(NativePresentation::State::Recovering);
                    QTimer::singleShot(2'000, this, &NativeRuntime::recoverNativeUnlock);
                } else if (lock.wasRetiredBy(identity())) {
                    impl_->unlockRequestLock.reset();
                    impl_->unlockOperation.clear();
                }
                impl_->unlockRequestPending = false;
            });
}

void NativeRuntime::recoverNativeTransition()
{
    impl_->correctThread();
    if (!impl_->initialized || !impl_->transitionRequest || !impl_->transitionFence.active() ||
        impl_->transitionRecoveryPending || impl_->transitionRecoveryAttempts >= 3 ||
        !impl_->currentSession())
        return;
    const auto [target, request] = *impl_->transitionRequest;
    if (target.transition != NativeSessionTransition::Suspend || target.lock != identity())
        return;
    ++impl_->transitionRecoveryAttempts;
    const auto retry = [this] {
        QTimer::singleShot(2'000, this, &NativeRuntime::recoverNativeTransition);
    };
    const auto control = impl_->peers->namedPeer(NativePeerPurpose::ControlApproval);
    if (!control) {
        retry();
        return;
    }
    auto message = QDBusMessage::createMethodCall(
        control->uniqueOwner, QStringLiteral("/org/linura/Authority1"),
        QStringLiteral("org.linura.Authority1"),
        QStringLiteral("GetSessionTransitionRequestStatus"));
    message.setArguments({request});
    impl_->transitionRecoveryPending = true;
    auto *status = new QDBusPendingCallWatcher(
        impl_->peers->nativeConnection().asyncCall(message, 2'000), this);
    connect(status, &QDBusPendingCallWatcher::finished, this,
            [this, control = *control, target, request, retry](QDBusPendingCallWatcher *result) {
                result->deleteLater();
                if (!impl_->transitionRequest ||
                    *impl_->transitionRequest != std::pair{target, request} ||
                    !impl_->transitionFence.active())
                    return;
                impl_->transitionRecoveryPending = false;
                if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, control)) {
                    retry();
                    return;
                }
                const auto step = decodeNativeTransitionStatus(result->reply(), request, target);
                if (!step) {
                    retry();
                    return;
                }
                if (*step == NativeTransitionRecoveryStep::Stop)
                    return;
                auto recovery = QDBusMessage::createMethodCall(
                    control.uniqueOwner, QStringLiteral("/org/linura/Authority1"),
                    QStringLiteral("org.linura.Authority1"),
                    *step == NativeTransitionRecoveryStep::AcknowledgeCommitted
                        ? QStringLiteral("AcknowledgeSessionTransition")
                        : QStringLiteral("RecoverSessionTransition"));
                recovery.setArguments({request});
                impl_->transitionRecoveryPending = true;
                auto *completion = new QDBusPendingCallWatcher(
                    impl_->peers->nativeConnection().asyncCall(recovery, 10'000), this);
                connect(completion, &QDBusPendingCallWatcher::finished, this,
                        [this, target, request, retry](QDBusPendingCallWatcher *reply) {
                            reply->deleteLater();
                            if (impl_->transitionRequest != std::pair{target, request})
                                return;
                            impl_->transitionRecoveryPending = false;
                            // No receipt/boolean releases coverage. Only the separately
                            // gated commit endpoint's own native cycle/coverage check.
                            if (impl_->transitionRequest == std::pair{target, request} &&
                                impl_->transitionFence.active())
                                retry();
                        });
            });
}

void NativeRuntime::recoverNativeUnlock()
{
    impl_->correctThread();
    if (!impl_->unlockRequestLock || impl_->unlockRequestPending || !impl_->currentSession())
        return;
    const auto lock = *impl_->unlockRequestLock;
    if (lock.wasRetiredBy(identity())) {
        impl_->unlockRequestLock.reset();
        impl_->unlockOperation.clear();
        return;
    }
    if (lock != identity() || impl_->unlockRecoveryAttempts >= 3)
        return;
    ++impl_->unlockRecoveryAttempts;
    const auto control = impl_->peers->namedPeer(NativePeerPurpose::ControlApproval);
    if (!control) {
        QTimer::singleShot(2'000, this, &NativeRuntime::recoverNativeUnlock);
        return;
    }
    const auto request = QStringLiteral("request:v010:session-lock:") + impl_->unlockOperation;
    auto message = QDBusMessage::createMethodCall(
        control->uniqueOwner, QStringLiteral("/org/linura/Authority1"),
        QStringLiteral("org.linura.Authority1"), QStringLiteral("GetSessionLockRequestStatus"));
    message.setArguments({request});
    impl_->unlockRequestPending = true;
    auto *watcher = new QDBusPendingCallWatcher(
        impl_->peers->nativeConnection().asyncCall(message, 2'000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this,
            [this, control = *control, lock, request](QDBusPendingCallWatcher *reply) {
                reply->deleteLater();
                if (!impl_->unlockRequestLock || *impl_->unlockRequestLock != lock) {
                    impl_->unlockRequestPending = false;
                    return;
                }
                if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, control) ||
                    reply->isError()) {
                    impl_->unlockRequestPending = false;
                    QTimer::singleShot(2'000, this, &NativeRuntime::recoverNativeUnlock);
                    return;
                }
                const auto step = decodeNativeUnlockStatus(reply->reply(), request, lock);
                if (!step || *step == NativeUnlockRecoveryStep::Stop) {
                    impl_->unlockRequestPending = false;
                    return;
                }
                if (*step == NativeUnlockRecoveryStep::Aborted) {
                    // Authenticated terminal transaction state is not a new
                    // approval; confirm native coverage is still secure before
                    // abandoning its correlation. Never dispatch or unlock here.
                    if (impl_->protocol->inspect() == LockMechanism::State::Secure &&
                        impl_->independentState() == NativeCompositorLockState::Locked &&
                        !impl_->transitionFence.active() && !impl_->sleepFence.active()) {
                        impl_->unlockRequestLock.reset();
                        impl_->unlockOperation.clear();
                        impl_->unlockRecoveryAttempts = 0;
                    }
                    impl_->unlockRequestPending = false;
                    return;
                }
                const bool acknowledge = *step == NativeUnlockRecoveryStep::AcknowledgeCommitted;
                auto recovery = QDBusMessage::createMethodCall(
                    control.uniqueOwner, QStringLiteral("/org/linura/Authority1"),
                    QStringLiteral("org.linura.Authority1"),
                    acknowledge ? QStringLiteral("AcknowledgeSessionLockRelease")
                                : QStringLiteral("RecoverSessionLock"));
                recovery.setArguments({request});
                impl_->unlockRequestPending = true;
                // Neither method accepts an executor or approval. A timeout cannot
                // generate a new effect/request; only status is observed again.
                auto *completion = new QDBusPendingCallWatcher(
                    impl_->peers->nativeConnection().asyncCall(recovery, 10'000), this);
                connect(completion, &QDBusPendingCallWatcher::finished, this,
                        [this, lock](QDBusPendingCallWatcher *result) {
                            result->deleteLater();
                            impl_->unlockRequestPending = false;
                            // Receipt/boolean is not evidence. Only our separately gated
                            // private commit call can actually rotate the native generation.
                            if (lock.wasRetiredBy(identity())) {
                                impl_->unlockRequestLock.reset();
                                impl_->unlockOperation.clear();
                            } else
                                QTimer::singleShot(2'000, this,
                                                   &NativeRuntime::recoverNativeUnlock);
                        });
            });
}

bool NativeRuntime::armDisplayApproval(const QDBusMessage &received,
                                       const NativeApprovalScope &scope)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || impl_->radioProof || impl_->networkProof || impl_->networkControlPeer ||
        (scope.purpose != ApprovalPurpose::ApplyDisplay &&
         scope.purpose != ApprovalPurpose::SetBacklight &&
         scope.purpose != ApprovalPurpose::RestoreOriginalDisplay &&
         scope.purpose != ApprovalPurpose::FinalizeOriginalDisplay &&
         scope.purpose != ApprovalPurpose::ReleaseOrdinaryDisplay &&
         scope.purpose != ApprovalPurpose::RetireKeptPredecessor &&
         scope.purpose != ApprovalPurpose::AdoptKeptDisplay) ||
        !scope.valid() || scope.lock != identity() || impl_->approvalScope ||
        impl_->displayRetiring ||
        (scope.purpose != ApprovalPurpose::FinalizeOriginalDisplay &&
         scope.purpose != ApprovalPurpose::ReleaseOrdinaryDisplay &&
         scope.purpose != ApprovalPurpose::RetireKeptPredecessor && impl_->display &&
         impl_->display->fenced()) ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest)
        return false;
    NativeDeadline deadline(std::chrono::milliseconds(5'000), NativeDeadline::Stage::ApprovalArm);
    const auto independent = impl_->independentState();
    if (!independent)
        return false;
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!settled || (*settled != NativeObservedLockState::Secure &&
                     *settled != NativeObservedLockState::Unlocked))
        return false;
    if (scope.purpose == ApprovalPurpose::SetBacklight) {
        const auto review = NativeBacklightReview::parse(scope.display->material, scope.lock);
        if (!review || !impl_->binding || review->seat != impl_->binding->seat ||
            *settled != NativeObservedLockState::Unlocked || impl_->unlockRequestPending ||
            impl_->displayRecoveryNotice)
            return false;
    }
    if (scope.purpose == ApprovalPurpose::FinalizeOriginalDisplay)
        return impl_->display && impl_->display->fenced() &&
               impl_->display->beginFinalization(scope, *peer);
    if (scope.purpose == ApprovalPurpose::ReleaseOrdinaryDisplay)
        return impl_->display && impl_->display->fenced() &&
               impl_->display->beginOrdinaryRelease(scope, *peer);
    if (scope.purpose == ApprovalPurpose::RetireKeptPredecessor)
        return impl_->display && impl_->display->fenced() &&
               impl_->display->beginKeptPredecessorRetirement(scope, *peer);
    // An earlier display conversation can be canceled or lose its native owner
    // while the compositor still holds a pending/recovery-failed mutation. Do
    // not present another protected approval over that unresolved native fence.
    // This is a refusal-only current-state check, never new mutation authority.
    const bool recovery = scope.purpose == ApprovalPurpose::RestoreOriginalDisplay;
    const bool kept = scope.purpose == ApprovalPurpose::AdoptKeptDisplay;
    std::optional<NativePeerIdentity> keptRoot;
    if (kept) {
        const auto intent = NativeDisplayKeptAdoptionIntent::parse(scope.display->material);
        keptRoot = impl_->peers->namedPeer(NativePeerPurpose::DisplayProtection);
        if (!intent || !keptRoot || keptRoot->serviceInvocation != intent->protectionInvocation())
            return false;
    } else if (recovery ? !impl_->backend->displayRecoveryApprovalAvailable()
                        : !impl_->backend->displayAllowsSecurityTransition()) {
        // Only the settled locked session exposes the recheck input. In an
        // unlocked session the caller receives an unsupported/blocked result,
        // without a fake interactive confirmation surface.
        if (*settled == NativeObservedLockState::Secure) {
            impl_->displayRecoveryNotice = true;
            impl_->refreshPresentation();
        }
        return false;
    }
    impl_->displayRecoveryNotice = false;
    impl_->display.reset();
    const auto lock = identity();
    auto display = NativeDisplayFlow::create(
        scope, *impl_->backend, *impl_->presentation, *impl_->authentication, *peer,
        [this, peer = *peer, lock, keptRoot] {
            using Status = NativeDisplayOrigin::Status;
            if (!impl_->initialized || identity() != lock || !impl_->currentSession() ||
                impl_->transitionFence.active() || impl_->sleepFence.active() ||
                impl_->unlockRequestLock || impl_->transitionRequest)
                return Status::Invalid;
            if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, peer))
                return Status::ControlUnavailable;
            if (keptRoot &&
                !impl_->peers->stillCurrent(NativePeerPurpose::DisplayProtection, *keptRoot))
                return Status::Invalid;
            return Status::Current;
        });
    if (!display) {
        impl_->refreshPresentation();
        return false;
    }
    connect(
        display.get(), &NativeDisplayFlow::closed, this,
        [this] {
            impl_->refreshPresentation();
            impl_->publishAssistiveMetadata();
        },
        Qt::QueuedConnection);
    connect(display.get(), &NativeDisplayFlow::reviewInputAvailabilityChanged, this,
            [this] { impl_->publishAssistiveMetadata(); });
    impl_->display = std::move(display);
    return true;
}

std::optional<bool> NativeRuntime::displayApprovalReady(const QDBusMessage &received,
                                                        const NativeApprovalScope &scope)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) || !impl_->display ||
        !impl_->display->matches(scope) || !impl_->display->fenced() || scope.lock != identity())
        return std::nullopt;
    const bool ready = impl_->display->readyForPolkit(scope);
    return impl_->display->fenced() ? std::optional(ready) : std::nullopt;
}

bool NativeRuntime::consumeDisplayApproval(const QDBusMessage &received,
                                           const NativeApprovalScope &scope)
{
    return impl_->caller(received, NativePeerPurpose::ControlApproval) && impl_->display &&
           scope.lock == identity() && impl_->display->matches(scope) &&
           impl_->display->consume(scope);
}

bool NativeRuntime::cancelDisplayApproval(const QDBusMessage &received,
                                          const NativeApprovalScope &scope)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) || !impl_->display ||
        scope.lock != identity() || !impl_->display->matches(scope))
        return false;
    impl_->display->cancel();
    return true;
}

bool NativeRuntime::armDisplayDecision(const QDBusMessage &received,
                                       const NativeDisplayChoiceChallenge &challenge)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) || !impl_->display ||
        !impl_->display->fenced() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active() || impl_->unlockRequestLock || impl_->transitionRequest)
        return false;
    const auto intent = NativeDisplayIntent::parse(challenge.material);
    return intent && intent->lock == identity() && impl_->display->beginDecision(challenge);
}
std::optional<bool>
NativeRuntime::displayDecisionReady(const QDBusMessage &received,
                                    const NativeDisplayChoiceChallenge &challenge)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) || !impl_->display ||
        !impl_->display->fenced() || !impl_->display->matchesDecision(challenge))
        return std::nullopt;
    const bool ready = impl_->display->decisionReady(challenge);
    return impl_->display->fenced() ? std::optional(ready) : std::nullopt;
}
bool NativeRuntime::consumeDisplayDecision(const QDBusMessage &received,
                                           const NativeDisplayChoiceChallenge &challenge)
{
    return impl_->caller(received, NativePeerPurpose::ControlApproval) && impl_->display &&
           impl_->display->fenced() && impl_->display->consumeDecision(challenge);
}
bool NativeRuntime::cancelDisplayDecision(const QDBusMessage &received,
                                          const NativeDisplayChoiceChallenge &challenge)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) || !impl_->display ||
        !impl_->display->matchesDecision(challenge))
        return false;
    impl_->display->cancel();
    return true;
}

bool NativeRuntime::retireDisplayForSecurity(const QDBusMessage &received,
                                             const NativeLockIdentity &lock)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || lock != identity())
        return false;
    if (impl_->display && impl_->display->fenced()) {
        // Retire human authority before touching its wire resources. The
        // compositor retains its opaque/input fence and original compensation;
        // no key can become lock confirmation or unlock authentication here.
        impl_->displayRetiring = true;
        impl_->display->cancel();
        impl_->refreshPresentation();
    }
    const bool ready = impl_->backend->displayAllowsSecurityTransition();
    if (!impl_->currentSession() || identity() != lock ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return false;
    if (!ready && impl_->display) {
        impl_->displayRetiring = true;
        impl_->refreshPresentation();
    }
    if (ready && impl_->displayRetiring) {
        impl_->display.reset();
        impl_->displayRetiring = false;
        impl_->displayRecoveryNotice = false;
        impl_->refreshPresentation();
    }
    return ready;
}

bool NativeRuntime::armApproval(const QDBusMessage &received, const NativeApprovalScope &scope)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer)
        return runtimeUnavailable("native-owner-arm-denied reason=peer\n");
    if (impl_->approvalScope || impl_->radioProof || impl_->networkProof ||
        impl_->networkControlPeer)
        return runtimeUnavailable("native-owner-arm-denied reason=pending\n");
    if (impl_->displayRetiring || (impl_->display && impl_->display->fenced()))
        return runtimeUnavailable("native-owner-arm-denied reason=display\n");
    if (impl_->transitionFence.active())
        return runtimeUnavailable("native-owner-arm-denied reason=transition\n");
    if (impl_->sleepFence.active())
        return runtimeUnavailable("native-owner-arm-denied reason=sleep\n");
    if (!scope.valid() || scope.lock != identity())
        return runtimeUnavailable("native-owner-arm-denied reason=scope\n");
    NativeDeadline deadline(std::chrono::milliseconds(5'000), NativeDeadline::Stage::ApprovalArm);
    const auto state = impl_->independentState();
    if (!state)
        return runtimeUnavailable("native-owner-arm-denied reason=compositor\n");
    if (scope.purpose != ApprovalPurpose::ConfirmLock &&
        !impl_->backend->displayAllowsSecurityTransition())
        return runtimeUnavailable("native-owner-arm-denied reason=display-state\n");
    if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return runtimeUnavailable("native-owner-arm-denied reason=peer-generation\n");
    const auto mechanism = impl_->protocol->inspect();
    const bool secure = *state == NativeCompositorLockState::Locked;
    if ((scope.purpose == ApprovalPurpose::ConfirmLock &&
         (secure || mechanism != LockMechanism::State::Ready)) ||
        (scope.purpose != ApprovalPurpose::ConfirmLock &&
         (!secure || mechanism != LockMechanism::State::Secure)))
        return runtimeUnavailable("native-owner-arm-denied reason=coverage\n");
    if (scope.purpose == ApprovalPurpose::AuthenticateNetworkCredential) {
        auto login = std::make_unique<NativeNetworkLoginWatch>();
        if (!login->bind(impl_->peers->nativeConnection(), scope.lock.session))
            return false;
        connect(login.get(), &NativeNetworkLoginWatch::revoked, this, [this] {
            if (impl_->approvalScope &&
                impl_->approvalScope->purpose == ApprovalPurpose::AuthenticateNetworkCredential)
                impl_->clearApproval();
            impl_->retireNetwork();
        });
        impl_->networkLogin = std::move(login);
    }
    impl_->approvalScope = scope;
    impl_->approvalPeer = *peer;
    impl_->approvalInputGeneration = impl_->backend->protectedInputGeneration();
    impl_->approvalProofGeneration = 0;
    impl_->inCall = true;
    const bool armed = impl_->authentication->arm(scope, secure, *peer);
    impl_->inCall = false;
    if (!armed) {
        impl_->approvalScope.reset();
        impl_->approvalPeer.reset();
        return runtimeUnavailable("native-owner-arm-denied reason=authentication\n");
    }
    if (scope.purpose == ApprovalPurpose::ConfirmLock) {
        if (!impl_->backend->showLockConfirmation([this, scope, peer = *peer](bool confirmed) {
                // Do native attestation outside the Wayland callback/500ms pump.
                QTimer::singleShot(0, this, [this, scope, peer, confirmed] {
                    if (!impl_->approvalScope || *impl_->approvalScope != scope ||
                        impl_->approvalPeer != peer)
                        return;
                    if (!confirmed || !impl_->currentSession() ||
                        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, peer) ||
                        impl_->independentState() != NativeCompositorLockState::Unlocked) {
                        impl_->clearApproval();
                        return;
                    }
                    impl_->authentication->confirmLock();
                });
            })) {
            impl_->clearApproval();
            return runtimeUnavailable("native-owner-arm-denied reason=confirmation\n");
        }
    }
    return true;
}

bool NativeRuntime::consumeApproval(const QDBusMessage &received, const NativeApprovalScope &scope)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || impl_->approvalPeer != peer || !impl_->approvalScope ||
        *impl_->approvalScope != scope || scope.lock != identity())
        return false;
    const auto state = impl_->independentState();
    const auto expected = scope.purpose == ApprovalPurpose::ConfirmLock
                              ? NativeCompositorLockState::Unlocked
                              : NativeCompositorLockState::Locked;
    // This probe drains the owned Wayland connection and may deliver hotplug,
    // configure or protected-input events. It must precede the final proof/input
    // generation checks; no pre-probe eligibility survives those callbacks.
    if (scope.purpose != ApprovalPurpose::ConfirmLock &&
        !impl_->backend->displayAllowsSecurityTransition()) {
        impl_->clearApproval();
        return false;
    }
    if (impl_->approvalInputGeneration != impl_->backend->protectedInputGeneration()) {
        impl_->clearApproval();
        return false;
    }
    if (impl_->approvalProofGeneration == 0)
        return false; // Polling an in-progress interaction does not cancel it.
    if (impl_->approvalProofGeneration != impl_->backend->protectedInteractionGeneration() ||
        (scope.purpose != ApprovalPurpose::ConfirmLock &&
         !impl_->backend->protectedInputFocused())) {
        impl_->clearApproval();
        return false;
    }
    if (scope.purpose == ApprovalPurpose::AuthenticateNetworkCredential &&
        (!impl_->networkLogin || !impl_->networkLogin->current()))
        return false;
    if (state != expected || !impl_->authentication->consume(scope))
        return false;
    if (scope.transition)
        impl_->transitionRequest = std::pair{*scope.transition, scope.request};
    if (scope.purpose == ApprovalPurpose::AuthenticateUnlock &&
        impl_->unlockRequestLock == scope.lock)
        impl_->unlockProofConsumed = true;
    if (scope.purpose == ApprovalPurpose::AuthenticateNetworkCredential) {
        const quint64 now = NativeApproval::nativeBootTimeClock()();
        if (now == std::numeric_limits<quint64>::max())
            return false;
        impl_->networkProof = Impl::NetworkProof{
            scope, *peer, now, {impl_->approvalInputGeneration, impl_->approvalProofGeneration}};
    } else if (scope.purpose == ApprovalPurpose::AuthenticateNetworkRadio) {
        // Bind native consent to the same authenticated Control and the live
        // *supervised* NM daemon. The eventual radio sender must separately
        // consume Control's spent durable grant, fresh native policy and
        // independent offline-recovery proof; this consent grants none.
        const auto manager = impl_->peers->namedPeer(NativePeerPurpose::NetworkManagerDaemon);
        const quint64 now = NativeApproval::nativeBootTimeClock()();
        if (!manager || now == std::numeric_limits<quint64>::max() || impl_->radioProof ||
            impl_->networkProof ||
            !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer) ||
            impl_->independentState() != NativeCompositorLockState::Locked ||
            impl_->protocol->inspect() != LockMechanism::State::Secure)
            return false;
        const NetworkInputLifetime input{impl_->approvalInputGeneration,
                                         impl_->approvalProofGeneration};
        if (!input.current(impl_->backend->protectedInputGeneration(),
                           impl_->backend->protectedInteractionGeneration(),
                           impl_->backend->protectedInputFocused()))
            return false;
        impl_->radioProof = Impl::RadioProof{scope, *peer, *manager, now, input};
    }
    impl_->approvalScope.reset();
    impl_->approvalPeer.reset();
    if (scope.purpose == ApprovalPurpose::EnableProtectiveLock ||
        scope.purpose == ApprovalPurpose::RevokeProtectiveLock ||
        scope.purpose == ApprovalPurpose::AuthenticateNetworkCredential ||
        scope.purpose == ApprovalPurpose::AuthenticateNetworkRadio)
        impl_->refreshPresentation(); // Authentication emitted before runtime scope retirement.
    return true;
}

bool NativeRuntime::armNetworkCredential(const QDBusMessage &received,
                                         const NativeNetworkCredentialScope &scope)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->networkProof || impl_->networkProof->control != *peer)
        return false; // A foreign caller cannot spend someone else's proof.
    // The actual Control caller spends BEFORE all subsequent checks.
    // Uncertainty never permits a second attempt for the same review.
    const auto proof = std::exchange(impl_->networkProof, std::nullopt);
    if (!proof || !impl_->networkAgent || impl_->networkAgent->active() ||
        impl_->networkControlPeer || impl_->displayRetiring ||
        (impl_->display && impl_->display->fenced()) || !scope.matchesApproval(proof->approval) ||
        scope.controlSender != peer->uniqueOwner || *peer != proof->control ||
        scope.lock != identity() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active())
        return false;
    const quint64 now = NativeApproval::nativeBootTimeClock()();
    if (now < proof->spentAtBootMs || now - proof->spentAtBootMs >= 10'000 ||
        impl_->protocol->inspect() != LockMechanism::State::Secure ||
        impl_->independentState() != NativeCompositorLockState::Locked ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return false;
    const auto networkManager = impl_->peers->namedPeer(NativePeerPurpose::NetworkManagerDaemon);
    if (!networkManager || networkManager->uniqueOwner != scope.networkManagerOwner)
        return false;
    if (!impl_->networkInputCurrent(proof->input) ||
        !impl_->networkLogin->matches(scope.logindOwner))
        return false;
    impl_->networkInput = proof->input;
    impl_->networkControlPeer = *peer;
    if (!impl_->networkAgent->arm(scope, *networkManager)) {
        impl_->networkControlPeer.reset();
        return false;
    }
    return true;
}

void NativeRuntime::cancelNetworkCredential(const QDBusMessage &received,
                                            const NativeNetworkCredentialScope &scope)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || scope.controlSender != peer->uniqueOwner || scope.lock != identity())
        return;
    // A delayed cancellation may never retire a newer challenge or another
    // authentication purpose sharing this long-lived Control connection.
    if (impl_->approvalPeer == peer && impl_->approvalScope &&
        scope.matchesApproval(*impl_->approvalScope))
        impl_->clearApproval();
    if (impl_->networkProof && impl_->networkProof->control == *peer &&
        scope.matchesApproval(impl_->networkProof->approval))
        impl_->networkProof.reset();
    if (impl_->networkControlPeer == peer && impl_->networkAgent &&
        impl_->networkAgent->cancelIfCurrent(scope))
        impl_->networkControlPeer.reset();
}

bool NativeRuntime::dispatchPrepared(const QDBusMessage &received, const NativeLockIdentity &lock,
                                     bool secure)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!peer || lock != identity() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active() || impl_->displayRetiring ||
        !impl_->backend->displayAllowsSecurityTransition())
        return false;
    impl_->retireNetwork();
    // Only the separately attested root session executor can call this. A human
    // approval or its identifiers never reach dispatch as reusable authority.
    return impl_->protocol->dispatch(lock, secure);
}

std::optional<NativeObservedLockState> nativeObservedLockState(NativeCompositorLockState compositor,
                                                               LockMechanism::State mechanism,
                                                               bool requested, bool coverage)
{
    if (compositor != NativeCompositorLockState::Locked &&
        compositor != NativeCompositorLockState::Unlocked)
        return std::nullopt;
    if (mechanism == LockMechanism::State::Acquiring && requested && !coverage)
        return NativeObservedLockState::Acquiring;
    if (mechanism == LockMechanism::State::Releasing) {
        if (!requested && !coverage && compositor == NativeCompositorLockState::Unlocked)
            return NativeObservedLockState::Unlocked;
        if (requested || !coverage)
            return NativeObservedLockState::Releasing;
        return std::nullopt;
    }
    if (mechanism == LockMechanism::State::Secure && requested && coverage &&
        compositor == NativeCompositorLockState::Locked)
        return NativeObservedLockState::Secure;
    if ((mechanism == LockMechanism::State::Ready || mechanism == LockMechanism::State::Released) &&
        !requested && !coverage && compositor == NativeCompositorLockState::Unlocked)
        return NativeObservedLockState::Unlocked;
    return std::nullopt;
}

std::optional<NativeObservedLockState> NativeRuntime::observe(const QDBusMessage &received)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval)) {
        runtimeUnavailable("linura-s21-display: owner-lock-peer-unavailable\n");
        return std::nullopt;
    }
    impl_->backend->refreshNativeState();
    const auto independent = impl_->independentState();
    if (!independent) {
        runtimeUnavailable("linura-s21-display: owner-lock-compositor-unavailable\n");
        return std::nullopt;
    }
    const auto mechanism = impl_->protocol->inspect();
    const auto state =
        nativeObservedLockState(*independent, mechanism, impl_->backend->requestedSecure(),
                                impl_->backend->secureCoverage());
    if (!state)
        runtimeUnavailable("linura-s21-display: owner-lock-coverage-disagrees\n");
    return state;
}

std::optional<NativeDisplaySample> NativeRuntime::observeDisplay(const QDBusMessage &received)
{
    return displaySample(received, NativePeerPurpose::ControlApproval);
}

std::optional<QString> NativeRuntime::observeKeptDisplayProtection(const QDBusMessage &received)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto clock = NativeDisplayClock::sample();
    const auto caller = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!clock || !caller || !impl_->binding)
        return std::nullopt;
    const auto root = impl_->peers->namedPeer(NativePeerPurpose::DisplayProtection);
    if (!root)
        return std::nullopt;
    const auto &invocation = root->serviceInvocation;
    const auto native = impl_->backend->displayStartupSample();
    if (!native || !native->fenced || native->securityEpoch == 0 ||
        native->securityEpoch == std::numeric_limits<quint64>::max() ||
        native->sampledUnixMs < clock->unixMs || native->sampledBootMs < clock->bootMs ||
        native->compositor != impl_->backend->displayInvocation())
        return std::nullopt;
    QString basis;
    if (native->startupPhase == 2 && impl_->startupDisplayRoot &&
        *impl_->startupDisplayRoot == *root) {
        basis = QStringLiteral("startup-recovery");
    } else if (native->startupPhase == 3) {
        const auto replacement = impl_->backend->replacementDisplayProtection();
        if (!replacement || replacement->phase != 1 || replacement->rootInvocation != invocation ||
            replacement->sampledUnixMs < clock->unixMs ||
            replacement->sampledBootMs < clock->bootMs)
            return std::nullopt;
        basis = QStringLiteral("replacement-recovery");
    } else {
        return std::nullopt; // Ordinary/current/lost admission is not protective proof.
    }
    const auto independent = impl_->backend->observeDisplayTopology();
    const auto current = impl_->backend->displayStartupSample();
    if (!independent || !current || !current->fenced ||
        current->startupPhase != native->startupPhase ||
        current->securityEpoch != native->securityEpoch ||
        current->compositor != native->compositor ||
        current->sampledUnixMs < native->sampledUnixMs ||
        current->sampledBootMs < native->sampledBootMs ||
        current->topology.generation != native->topology.generation || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *caller) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::DisplayProtection, *root))
        return std::nullopt;
    const auto &lock = identity();
    auto layout = native->current;
    layout.topology = QStringLiteral("display:topology:%1:%2:%3:%4:%5:%6:%7")
                          .arg(lock.boot)
                          .arg(lock.uid)
                          .arg(lock.session)
                          .arg(lock.createdMonotonicUs)
                          .arg(impl_->binding->seat)
                          .arg(native->compositor)
                          .arg(native->topology.generation);
    const auto guard = native->topology.baselineGuard(layout.encode());
    if (!guard || independent->baselineGuard(layout.encode()) != guard ||
        current->topology.baselineGuard(layout.encode()) != guard ||
        !layout.matchesGeometry(*independent) || !layout.matchesGeometry(current->topology))
        return std::nullopt;
    if (basis == QLatin1String("replacement-recovery")) {
        const auto finalProtection = impl_->backend->replacementDisplayProtection();
        if (!finalProtection || finalProtection->phase != 1 ||
            finalProtection->rootInvocation != invocation ||
            finalProtection->sampledUnixMs < current->sampledUnixMs ||
            finalProtection->sampledBootMs < current->sampledBootMs)
            return std::nullopt;
    }
    const auto completed = NativeDisplayClock::sample();
    if (!completed || completed->unixMs < clock->unixMs || completed->bootMs < clock->bootMs ||
        completed->unixMs - clock->unixMs >= 2000 || completed->bootMs - clock->bootMs >= 2000)
        return std::nullopt;
    // The first producer clocks bound this entire read; serializing a reply
    // does not renew them. No admission, review, effect or retry occurs here.
    const QJsonObject facts{
        {QStringLiteral("schema"), 1},
        {QStringLiteral("topology"), layout.topology},
        {QStringLiteral("lock"), lock.resource},
        {QStringLiteral("root_invocation"), invocation},
        {QStringLiteral("basis"), basis},
        {QStringLiteral("source_guard"), *guard},
        {QStringLiteral("security_epoch"), QString::number(native->securityEpoch)},
        {QStringLiteral("sampled_unix_ms"), QString::number(clock->unixMs)},
        {QStringLiteral("sampled_boot_ms"), QString::number(clock->bootMs)},
    };
    const auto encoded = QJsonDocument(facts).toJson(QJsonDocument::Compact);
    return encoded.size() <= 2048 ? std::optional{QString::fromUtf8(encoded)} : std::nullopt;
}

std::optional<QString> NativeRuntime::observeKeptAdoptionPresentation(const QDBusMessage &received)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto started = NativeDisplayClock::sample();
    if (!peer || !started || !impl_->currentSession())
        return std::nullopt;
    const auto facts = impl_->backend->keptAdoptionPresentation();
    if (!facts || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    const auto end = NativeDisplayClock::sample();
    if (!end || end->unixMs < started->unixMs || end->bootMs < started->bootMs ||
        end->unixMs - started->unixMs >= 2000 || end->bootMs - started->bootMs >= 2000)
        return std::nullopt;
    return facts;
}

std::optional<NativeDisplaySample>
NativeRuntime::observePreparedDisplay(const QDBusMessage &received)
{
    return displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
}

std::optional<QString>
NativeRuntime::observeOriginalDisplayPresentation(const QDBusMessage &received)
{
    return observeDisplayPresentation(received, DisplayPresentation::Restoration);
}

std::optional<QString> NativeRuntime::observeNativeDisplayHandoff(const QDBusMessage &received)
{
    return observeDisplayPresentation(received, DisplayPresentation::First);
}
std::optional<QString> NativeRuntime::observeOrdinaryDisplayHandoff(const QDBusMessage &received)
{
    return observeDisplayPresentation(received, DisplayPresentation::Ordinary);
}

std::optional<QString> NativeRuntime::observeOrdinaryDisplayCurrent(const QDBusMessage &received)
{
    return observeDisplayPresentation(received, DisplayPresentation::OrdinaryCurrent);
}

std::optional<QString> NativeRuntime::observeNativeDisplayCurrent(const QDBusMessage &received)
{
    return observeDisplayPresentation(received, DisplayPresentation::Current);
}

std::optional<QString> NativeRuntime::observeDisplayPresentation(const QDBusMessage &received,
                                                                 DisplayPresentation kind)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->binding || impl_->binding->seat.isEmpty()) {
        if (kind == DisplayPresentation::OrdinaryCurrent)
            runtimeStage("linura-s21-display: owner-ordinary-current-admission\n");
        return std::nullopt;
    }
    if (kind == DisplayPresentation::First)
        runtimeStage("linura-s21-display: owner-original-frame-sampling\n");
    else if (kind == DisplayPresentation::Restoration)
        runtimeStage("linura-s21-display: owner-original-frame-restoration-sampling\n");
    const auto sample = impl_->backend->displayStartupSample();
    if (kind == DisplayPresentation::First)
        runtimeStage("linura-s21-display: owner-original-frame-returned\n");
    else if (kind == DisplayPresentation::Restoration)
        runtimeStage("linura-s21-display: owner-original-frame-restoration-returned\n");
    if (!sample) {
        if (kind == DisplayPresentation::Restoration)
            runtimeStage("linura-s21-display: owner-original-frame-sample-unavailable\n");
        else if (kind == DisplayPresentation::OrdinaryCurrent)
            runtimeStage("linura-s21-display: owner-ordinary-current-sample-unavailable\n");
        return std::nullopt;
    }
    // independentState brackets its compositor probe with fresh session
    // checks. The rest of the comparison before peer revalidation is local.
    const auto independent = impl_->independentState();
    const auto &presentation =
        kind == DisplayPresentation::Restoration       ? sample->originalRestorationPresentation
        : kind == DisplayPresentation::First           ? sample->nativeHandoffPresentation
        : kind == DisplayPresentation::Ordinary        ? sample->ordinaryHandoffPresentation
        : kind == DisplayPresentation::OrdinaryCurrent ? sample->ordinaryCurrentPresentation
                                                       : sample->nativeCurrentPresentation;
    const bool current =
        kind == DisplayPresentation::Current || kind == DisplayPresentation::OrdinaryCurrent;
    const auto expectedPhase = current ? 4U : 2U;
    const auto presentationCount =
        static_cast<unsigned>(!sample->originalRestorationPresentation.isEmpty()) +
        static_cast<unsigned>(!sample->nativeHandoffPresentation.isEmpty()) +
        static_cast<unsigned>(!sample->nativeCurrentPresentation.isEmpty()) +
        static_cast<unsigned>(!sample->ordinaryHandoffPresentation.isEmpty()) +
        static_cast<unsigned>(!sample->ordinaryCurrentPresentation.isEmpty());
    const bool expectedStartup =
        kind == DisplayPresentation::Ordinary
            ? (sample->startupPhase == 1 || sample->startupPhase == 4)
            : (sample->startupPhase == expectedPhase || (current && sample->startupPhase == 5));
    if (!independent || !sample->fenced || !expectedStartup || presentation.isEmpty() ||
        presentation.size() > 16 * 1024 || presentationCount != 1 ||
        sample->compositor != impl_->backend->displayInvocation() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        if (kind == DisplayPresentation::Restoration) {
            if (!independent)
                runtimeStage("linura-s21-display: owner-original-frame-state-unavailable\n");
            else if (presentation.isEmpty())
                runtimeStage("linura-s21-display: owner-original-frame-witness-absent\n");
            else
                runtimeStage("linura-s21-display: owner-original-frame-binding-refused\n");
        } else if (kind == DisplayPresentation::OrdinaryCurrent) {
            if (!independent)
                runtimeStage("linura-s21-display: owner-ordinary-current-state-unavailable\n");
            else if (!sample->fenced || !expectedStartup)
                runtimeStage("linura-s21-display: owner-ordinary-current-phase-refused\n");
            else if (presentation.isEmpty())
                runtimeStage("linura-s21-display: owner-ordinary-current-witness-absent\n");
            else
                runtimeStage("linura-s21-display: owner-ordinary-current-binding-refused\n");
        }
        return std::nullopt;
    }
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!settled ||
        (*settled != NativeObservedLockState::Secure &&
         *settled != NativeObservedLockState::Unlocked) ||
        sample->coverage != (*settled == NativeObservedLockState::Secure ? 1U : 0U)) {
        if (kind == DisplayPresentation::Restoration)
            runtimeStage("linura-s21-display: owner-original-frame-coverage-refused\n");
        else if (kind == DisplayPresentation::OrdinaryCurrent)
            runtimeStage("linura-s21-display: owner-ordinary-current-coverage-refused\n");
        return std::nullopt;
    }
    const auto text = QString::fromUtf8(presentation);
    return text.toUtf8() == presentation ? std::optional{text} : std::nullopt;
}

QString NativeDisplaySample::correlationDigest() const
{
    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const auto &field :
         {QStringLiteral("linura.native.display-sample.v1"), resource, compositor, seat, topology,
          monitors, secure ? QStringLiteral("true") : QStringLiteral("false")}) {
        const auto bytes = field.toUtf8();
        const auto size = qToBigEndian(static_cast<quint64>(bytes.size()));
        hash.addData(QByteArrayView(reinterpret_cast<const char *>(&size), sizeof(size)));
        hash.addData(bytes);
    }
    return QString::fromLatin1(hash.result().toHex());
}

std::optional<NativeDisplaySample> NativeRuntime::displaySample(const QDBusMessage &received,
                                                                NativePeerPurpose purpose)
{
    const auto peer = impl_->caller(received, purpose);
    if (!peer || !impl_->binding || impl_->binding->seat.isEmpty()) {
        runtimeStage("linura-s21-display: owner-display-caller\n");
        return std::nullopt;
    }
    const auto before = impl_->backend->observeDisplayTopology();
    if (!before) {
        runtimeStage("linura-s21-display: owner-display-topology\n");
        return std::nullopt;
    }
    const auto independent = impl_->independentState();
    const auto monitors = observeNativeHyprlandOutputs(impl_->compositorSocket, *impl_->binding);
    if (!independent) {
        runtimeStage("linura-s21-display: owner-display-state\n");
        return std::nullopt;
    }
    if (!monitors || monitors->isEmpty()) {
        runtimeStage("linura-s21-display: owner-display-monitors\n");
        return std::nullopt;
    }
    if (!impl_->currentSession() || !impl_->peers->stillCurrent(purpose, *peer)) {
        runtimeStage("linura-s21-display: owner-display-peer\n");
        return std::nullopt;
    }
    const auto after = impl_->backend->observeDisplayTopology();
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!after || *before != *after) {
        runtimeStage("linura-s21-display: owner-display-topology-change\n");
        return std::nullopt;
    }
    if (!settled || (*settled != NativeObservedLockState::Secure &&
                     *settled != NativeObservedLockState::Unlocked)) {
        runtimeStage("linura-s21-display: owner-display-coverage\n");
        return std::nullopt;
    }
    const QString topology = after->encode();
    // Round-trip UTF-8 strictly; invalid native metadata must not be normalized
    // into different JSON bytes before the typed Rust decoder sees it.
    const QString metadata = QString::fromUtf8(*monitors);
    if (topology.isEmpty() || metadata.toUtf8() != *monitors)
        return std::nullopt;
    const QString recovery = purpose == NativePeerPurpose::PreparedSessionDispatch
                                 ? after->recoveryPreimage()
                                 : QString{};
    if (purpose == NativePeerPurpose::PreparedSessionDispatch && recovery.isEmpty())
        return std::nullopt;
    return NativeDisplaySample{identity().resource,
                               impl_->backend->displayInvocation(),
                               impl_->binding->seat,
                               topology,
                               metadata,
                               *settled == NativeObservedLockState::Secure,
                               recovery};
}

std::optional<quint32> NativeRuntime::dispatchPreparedDisplay(
    const QDBusMessage &received, const NativeDisplayIntent &intent,
    const NativeDisplayCorrelation &correlation, const QString &sampleDigest, quint64 sampledBootMs,
    const QString &nativeBaselineGuard)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || intent.lock != identity() || impl_->approvalScope ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest ||
        !correlation.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs) ||
        !NativeDisplayIntent::parse(intent.encode()))
        return std::nullopt;
    // Root's strict Rust decoder validated this exact raw native sample, not
    // merely a connector name, client layout, epoch or digest credential. Read
    // again on the same owned connection; drift invalidates the handoff.
    const auto sample = displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer)) {
        std::fputs("linura-s21-display: owner-apply-sample-refused\n", stderr);
        return std::nullopt;
    }
    const auto finalClock = NativeDisplayClock::sample();
    if (!finalClock ||
        !correlation.dispatchWindow(sampledBootMs, finalClock->bootMs, finalClock->unixMs))
        return std::nullopt;
    if (!impl_->display || !impl_->display->redeem(intent, correlation)) {
        std::fputs("linura-s21-display: owner-apply-proof-refused\n", stderr);
        return std::nullopt; // No exact live consumed human receipt, no native effect.
    }
    // No Qt/D-Bus event processing or caller callbacks intervene. The backend
    // samples once more and reserves exactly one private native apply. A lost
    // response is ambiguity, never permission to invoke this call again.
    std::fputs("linura-s21-display: owner-apply-native\n", stderr);
    return impl_->backend->dispatchPreparedDisplay(intent, correlation, sampledBootMs,
                                                   nativeBaselineGuard);
}

std::optional<quint32> NativeRuntime::dispatchPreparedSuccessorDisplay(
    const QDBusMessage &received, const NativeDisplayIntent &intent,
    const NativeDisplayCorrelation &correlation, const QString &sampleDigest, quint64 sampledBootMs,
    const QString &nativeBaselineGuard, const QByteArray &preparation)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    const auto clock = NativeDisplayClock::sample();
    if (preparation.isEmpty() || preparation.size() > 64 * 1024 || !peer || !clock ||
        intent.lock != identity() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active() || impl_->unlockRequestLock || impl_->transitionRequest ||
        !correlation.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs) ||
        !NativeDisplayIntent::parse(intent.encode()))
        return std::nullopt;
    // Root's strict Rust decoder validated this exact raw native sample, not
    // merely a connector name, client layout, epoch or digest credential. Read
    // again on the same owned connection; drift invalidates the handoff.
    const auto sample = displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return std::nullopt;
    const auto finalClock = NativeDisplayClock::sample();
    if (!finalClock ||
        !correlation.dispatchWindow(sampledBootMs, finalClock->bootMs, finalClock->unixMs))
        return std::nullopt;
    if (!impl_->display || !impl_->display->redeem(intent, correlation))
        return std::nullopt; // No exact live consumed human receipt, no native effect.
    // No Qt/D-Bus event processing or caller callbacks intervene. The backend
    // samples once more and reserves exactly one private native apply. A lost
    // response is ambiguity, never permission to invoke this call again.
    return impl_->backend->dispatchPreparedSuccessorDisplay(intent, correlation, sampledBootMs,
                                                            nativeBaselineGuard, preparation);
}

std::optional<quint32> NativeRuntime::restoreOriginalDisplay(
    const QDBusMessage &received, const NativeDisplayRestorationIntent &intent,
    const NativeDisplayCorrelation &correlation, const QString &sampleDigest, quint64 sampledBootMs,
    int originalGrant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || originalGrant < 0 || intent.replacement.lock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !correlation.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs) ||
        !NativeDisplayRestorationIntent::parse(intent.encode()))
        return std::nullopt;
    const auto sample = displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return std::nullopt;
    const auto finalClock = NativeDisplayClock::sample();
    if (!finalClock ||
        !correlation.dispatchWindow(sampledBootMs, finalClock->bootMs, finalClock->unixMs) ||
        !impl_->display || !impl_->display->redeemOriginal(intent, correlation))
        return std::nullopt;
    // No event processing separates the exact consumed Recovery receipt from
    // the one-use native request. The compositor authenticates Root itself.
    return impl_->backend->restoreOriginalDisplay(intent, correlation, sampledBootMs,
                                                  originalGrant);
}

std::optional<quint32>
NativeRuntime::adoptKeptDisplay(const QDBusMessage &received,
                                const NativeDisplayKeptAdoptionIntent &intent,
                                const NativeDisplayCorrelation &correlation,
                                const QString &sampleDigest, quint64 sampledBootMs, int grant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto executor = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    const auto clock = NativeDisplayClock::sample();
    if (!executor || !clock || grant < 0 || intent.current().lock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !correlation.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs))
        return std::nullopt;
    const auto root = impl_->peers->namedPeer(NativePeerPurpose::DisplayProtection);
    if (!root || root->serviceInvocation != intent.protectionInvocation())
        return std::nullopt;
    const auto sample = displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!sample || sample->correlationDigest() != sampleDigest || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *executor) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::DisplayProtection, *root))
        return std::nullopt;
    const auto finished = NativeDisplayClock::sample();
    if (!finished ||
        !correlation.dispatchWindow(sampledBootMs, finished->bootMs, finished->unixMs) ||
        !impl_->display || !impl_->display->redeemKeptAdoption(intent.canonicalText(), correlation))
        return std::nullopt;
    return impl_->backend->adoptKeptDisplay(intent, correlation, sampledBootMs, grant);
}

std::optional<quint32>
NativeRuntime::finishKeptAdoption(const QDBusMessage &received,
                                  const NativeDisplayKeptAdoptionIntent &intent,
                                  const NativeDisplayCorrelation &correlation)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto root = impl_->peers->namedPeer(NativePeerPurpose::DisplayProtection);
    if (!peer || !root || root->serviceInvocation != intent.protectionInvocation() ||
        intent.current().lock != identity() || impl_->approvalScope ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::DisplayProtection, *root))
        return std::nullopt;
    return impl_->backend->finishKeptAdoption(intent, correlation);
}

std::optional<quint32> NativeRuntime::retireKeptPredecessor(
    const QDBusMessage &received, const NativeDisplayKeptAdoptionIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &retirement, const QString &comparison)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto root = impl_->peers->namedPeer(NativePeerPurpose::DisplayProtection);
    if (!peer || !root || root->serviceInvocation != intent.protectionInvocation() ||
        intent.current().lock != identity() || impl_->approvalScope ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::DisplayProtection, *root) ||
        !impl_->display ||
        !impl_->display->redeemKeptPredecessorRetirement(intent.canonicalText(), bound, comparison))
        return std::nullopt;
    return impl_->backend->retireKeptPredecessor(intent, bound, retirement, comparison);
}

std::optional<quint32> NativeRuntime::quiesceOriginalDisplayFinalization(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &correlation, const QString &sampleDigest, quint64 sampledBootMs,
    int terminalGrant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || terminalGrant < 0 || intent.currentLock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !correlation.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs) ||
        !NativeDisplayFinalizationIntent::parse(intent.encode()))
        return std::nullopt;
    const auto sample = displaySample(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return std::nullopt;
    const auto finalClock = NativeDisplayClock::sample();
    if (!finalClock ||
        !correlation.dispatchWindow(sampledBootMs, finalClock->bootMs, finalClock->unixMs) ||
        !impl_->display || !impl_->display->redeemFinalization(intent, correlation))
        return std::nullopt;
    // The exact retired terminal receipt is spent before the sole wire attempt.
    // No ordinary Apply/Recovery/Keep/unlock receipt can enter this path.
    return impl_->backend->quiesceOriginalDisplayFinalization(intent, correlation, sampledBootMs,
                                                              terminalGrant);
}

bool NativeRuntime::spendOrdinaryDisplayRelease(const QDBusMessage &received,
                                                const NativeDisplayOrdinaryReleaseIntent &intent,
                                                const NativeDisplayCorrelation &bound,
                                                const QString &sampleDigest, quint64 sampledBootMs,
                                                int grant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || grant < 0 || intent.currentLock != identity() || impl_->approvalScope ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest || !NativeDisplayOrdinaryReleaseIntent::parse(intent.encode()) ||
        !bound.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs))
        return false;
    const auto sample = displaySample(received, NativePeerPurpose::ControlApproval);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return false;
    const auto after = NativeDisplayClock::sample();
    if (!after || !bound.dispatchWindow(sampledBootMs, after->bootMs, after->unixMs) ||
        !impl_->display || !impl_->backend || !impl_->display->redeemOrdinaryRelease(intent, bound))
        return false;
    return impl_->backend->spendOrdinaryDisplayRelease(intent, bound, sampledBootMs, grant);
}

std::optional<quint32> NativeRuntime::spendOriginalDisplayNativeRelease(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &sampleDigest, quint64 sampledBootMs,
    quint64 controlVersion, const QString &controlBinding, const QString &controlObservation,
    int nativeGrant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || nativeGrant < 0 || !controlVersion || intent.currentLock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !bound.dispatchWindow(sampledBootMs, clock->bootMs, clock->unixMs) ||
        !NativeDisplayFinalizationIntent::parse(intent.encode()))
        return std::nullopt;
    NativeDisplayWait wait(bound.deadlineUnixMs, *clock, 2000 - (clock->bootMs - sampledBootMs));
    const auto sample = displaySample(received, NativePeerPurpose::ControlApproval);
    if (!sample || sampleDigest != sample->correlationDigest() || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    const auto finished = NativeDisplayClock::sample();
    if (!finished || !wait.current(finished) ||
        !bound.dispatchWindow(sampledBootMs, finished->bootMs, finished->unixMs) ||
        !impl_->display || !impl_->backend ||
        !impl_->display->continuesFinalization(intent, bound, *peer, wait) ||
        !impl_->backend->heldOriginalDisplayFinalization(bound, &wait))
        return std::nullopt;
    return impl_->backend->spendOriginalDisplayNativeRelease(intent, bound, sampledBootMs,
                                                             controlVersion, controlBinding,
                                                             controlObservation, nativeGrant, wait);
}

std::optional<quint32> NativeRuntime::retireOriginalDisplayCurrent(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->backend->currentOriginalDisplayHandoff(bound) ||
        !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    if (!impl_->backend->heldOriginalDisplayFinalization(bound))
        return std::nullopt;
    const auto result =
        impl_->backend->retireOriginalDisplayCurrent(intent, bound, digest, preparation);
    return impl_->currentSession() &&
                   impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)
               ? result
               : std::nullopt;
}

std::optional<quint32> NativeRuntime::commitOriginalDisplayCurrent(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->backend->currentOriginalDisplayHandoff(bound) ||
        !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    if (!impl_->backend->heldOriginalDisplayFinalization(bound))
        return std::nullopt;
    const auto result =
        impl_->backend->commitOriginalDisplayCurrent(intent, bound, digest, preparation);
    return impl_->currentSession() &&
                   impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)
               ? result
               : std::nullopt;
}

std::optional<quint32> NativeRuntime::retireOriginalDisplayPower(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->backend->currentOriginalDisplayHandoff(bound) ||
        !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    if (!impl_->backend->heldOriginalDisplayFinalization(bound))
        return std::nullopt;
    const auto result =
        impl_->backend->retireOriginalDisplayPower(intent, bound, digest, preparation);
    return impl_->currentSession() &&
                   impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)
               ? result
               : std::nullopt;
}

std::optional<quint32> NativeRuntime::retireOrdinaryDisplayPower(
    const QDBusMessage &received, const NativeDisplayOrdinaryReleaseIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->currentSession() || intent.currentLock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        runtimeUnavailable("linura-s21-display: owner-ordinary-power-admission\n");
        return std::nullopt;
    }
    // The backend independently reads the held interaction and the current
    // startup lifetime at the wire boundary, after these peer/session checks.
    const auto result =
        impl_->backend->retireOrdinaryDisplayPower(intent, bound, digest, preparation);
    if (!impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        runtimeUnavailable("linura-s21-display: owner-ordinary-power-peer-recheck\n");
        return std::nullopt;
    }
    return result;
}

std::optional<quint32> NativeRuntime::commitOrdinaryDisplayCurrent(
    const QDBusMessage &received, const NativeDisplayOrdinaryReleaseIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->currentSession() || intent.currentLock != identity() ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    // The backend verifies the held release and live startup after the
    // completed peer and session checks, immediately before submitting.
    const auto result =
        impl_->backend->commitOrdinaryDisplayCurrent(intent, bound, digest, preparation);
    return impl_->currentSession() &&
                   impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)
               ? result
               : std::nullopt;
}

std::optional<quint32> NativeRuntime::retireOrdinaryDisplayCurrent(
    const QDBusMessage &received, const NativeDisplayOrdinaryReleaseIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, const QByteArray &preparation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->backend || !impl_->backend->currentOrdinaryDisplayHandoff(bound) ||
        !impl_->currentSession() || intent.currentLock != identity() || impl_->approvalScope ||
        impl_->transitionFence.active() || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        impl_->transitionRequest ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    if (!impl_->backend->heldOrdinaryDisplayRelease(bound))
        return std::nullopt;
    const auto result =
        impl_->backend->retireOrdinaryDisplayCurrent(intent, bound, digest, preparation);
    return impl_->currentSession() &&
                   impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)
               ? result
               : std::nullopt;
}

std::optional<quint32> NativeRuntime::transferOriginalDisplayCompletion(
    const QDBusMessage &received, const NativeDisplayFinalizationIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, int grant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || grant < 0 || !bound.valid() || clock->unixMs >= bound.deadlineUnixMs ||
        bound.deadlineUnixMs - clock->unixMs > 2000 || intent.currentLock != identity() ||
        !impl_->currentSession() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active() || impl_->unlockRequestLock || impl_->transitionRequest ||
        !impl_->backend || !impl_->display) {
        runtimeUnavailable("linura-s21-display: owner-original-transfer-refused\n");
        return std::nullopt;
    }
    NativeDisplayWait admission(bound.deadlineUnixMs, *clock, 2000);
    if (!impl_->display->continuesFinalization(intent, bound, *peer, admission) ||
        !impl_->backend->heldOriginalDisplayFinalization(bound, &admission) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        runtimeUnavailable("linura-s21-display: owner-original-transfer-refused\n");
        return std::nullopt;
    }
    runtimeStage("linura-s21-display: owner-original-transfer-admitted\n");
    const auto phase = impl_->backend->transferDisplayCompletion(bound, digest, grant, admission);
    if (phase)
        runtimeStage("linura-s21-display: owner-original-transfer-ack\n");
    else
        runtimeUnavailable("linura-s21-display: owner-original-transfer-ack-missing\n");
    // A missing transfer reply may still have performed the handoff. Observe
    // the exact native lifetime once inside the remaining transfer window.
    // Never retry the effect or infer Control completion from phase 8.
    // Old Control retirement cannot destroy a lifetime
    // that the actual native compositor has already handed off to Root.
    const bool observed = impl_->display->retireAfterCurrentHandoff(bound, admission);
    if (observed)
        runtimeStage("linura-s21-display: owner-original-transfer-readback\n");
    else
        runtimeUnavailable("linura-s21-display: owner-original-transfer-readback-refused\n");
    return observed && admission.current() ? phase : std::nullopt;
}

std::optional<quint32> NativeRuntime::transferOrdinaryDisplayCompletion(
    const QDBusMessage &received, const NativeDisplayOrdinaryReleaseIntent &intent,
    const NativeDisplayCorrelation &bound, const QString &digest, int grant)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto clock = NativeDisplayClock::sample();
    if (!peer || !clock || grant < 0 || !bound.valid() || clock->unixMs >= bound.deadlineUnixMs ||
        bound.deadlineUnixMs - clock->unixMs > 2000 || intent.currentLock != identity() ||
        !impl_->currentSession() || impl_->approvalScope || impl_->transitionFence.active() ||
        impl_->sleepFence.active() || impl_->unlockRequestLock || impl_->transitionRequest ||
        !impl_->backend || !impl_->display) {
        runtimeUnavailable("linura-s21-display: owner-ordinary-transfer-admission\n");
        return {};
    }
    NativeDisplayWait admission(bound.deadlineUnixMs, *clock, 2000);
    if (!impl_->display->continuesOrdinaryRelease(intent, bound, *peer, admission) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        runtimeUnavailable("linura-s21-display: owner-ordinary-transfer-review\n");
        return {};
    }
    // The backend obtains the fresh consumed status just before submitting the
    // grant. Polling it here as well adds a second round trip to the same
    // interaction. The observation after submission is distinct and remains
    // necessary even when the acknowledgement is lost.
    const auto phase = impl_->backend->transferDisplayCompletion(bound, digest, grant, admission);
    if (!phase)
        runtimeUnavailable("linura-s21-display: owner-ordinary-transfer-ack\n");
    const bool observed = impl_->display->retireAfterCurrentHandoff(bound, admission);
    if (!observed)
        runtimeUnavailable("linura-s21-display: owner-ordinary-transfer-readback\n");
    return observed && admission.current() ? phase : std::nullopt;
}

// This narrow effect is reachable only from the current supervised executor.
// Control separately consumed and durably reserved the protected human choice.
// Comparison hashes never substitute for either authenticated boundary.
std::optional<quint32> NativeRuntime::continuePreparedDisplay(const QDBusMessage &received,
                                                              const NativeDisplayIntent &intent,
                                                              const NativeDisplayDecision &decision)
{
    NativeDeadline deadline(std::chrono::milliseconds(2000),
                            NativeDeadline::Stage::DisplayDispatch);
    const auto clock = NativeDisplayClock::sample();
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!peer || !clock || !decision.valid() || intent.lock != identity() || !impl_->binding ||
        impl_->approvalScope || impl_->transitionFence.active() || impl_->sleepFence.active() ||
        impl_->unlockRequestLock || impl_->transitionRequest ||
        !NativeDisplayIntent::parse(intent.encode()))
        return std::nullopt;
    const auto independent = impl_->independentState();
    if (!independent)
        return std::nullopt;
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!settled || (*settled != NativeObservedLockState::Secure &&
                     *settled != NativeObservedLockState::Unlocked))
        return std::nullopt;
    const auto topology = impl_->backend->observeDisplayTopology();
    const auto &lock = identity();
    const auto exactTopology = topology ? QStringLiteral("display:topology:%1:%2:%3:%4:%5:%6:%7")
                                              .arg(lock.boot)
                                              .arg(lock.uid)
                                              .arg(lock.session)
                                              .arg(lock.createdMonotonicUs)
                                              .arg(impl_->binding->seat)
                                              .arg(impl_->backend->displayInvocation())
                                              .arg(topology->generation)
                                        : QString{};
    if (!topology || !intent.nativeOptions(*topology, exactTopology, lock) ||
        !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return std::nullopt;
    if (!impl_->display || !impl_->display->redeemDecision(intent, decision) ||
        !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return std::nullopt;
    return impl_->backend->continuePreparedDisplay(intent, decision, clock->bootMs);
}

std::optional<NativeDisplayAttemptSample>
NativeRuntime::observeDisplayAttempt(const QDBusMessage &received,
                                     const NativeDisplayIntent &intent,
                                     const NativeDisplayCorrelation &correlation)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || !impl_->binding || !correlation.valid() || intent.lock != identity() ||
        !NativeDisplayIntent::parse(intent.encode()))
        return std::nullopt;
    const auto before = impl_->backend->observeDisplayTopology();
    if (!before)
        return std::nullopt;
    const auto &lock = identity();
    const auto topology = QStringLiteral("display:topology:%1:%2:%3:%4:%5:%6:%7")
                              .arg(lock.boot)
                              .arg(lock.uid)
                              .arg(lock.session)
                              .arg(lock.createdMonotonicUs)
                              .arg(impl_->binding->seat)
                              .arg(impl_->backend->displayInvocation())
                              .arg(before->generation);
    if (!intent.nativeOptions(*before, topology, lock))
        return std::nullopt;
    const auto phase = impl_->backend->observeDisplayAttempt(correlation);
    if (!phase || *phase < 2 || *phase > 7)
        return std::nullopt;
    const auto independent = impl_->independentState();
    if (!independent || !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    const auto after = impl_->backend->observeDisplayTopology();
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!after || *after != *before || !settled ||
        (*settled != NativeObservedLockState::Secure &&
         *settled != NativeObservedLockState::Unlocked))
        return std::nullopt;
    // The native protocol matches the complete immutable correlation. Echoed
    // query data alone is not evidence; only its bounded native phase is used.
    // Layout and per-output coverage are independently verified by Control.
    return NativeDisplayAttemptSample{lock.resource,
                                      topology,
                                      correlation.transaction,
                                      correlation.deadlineUnixMs,
                                      *phase,
                                      *settled == NativeObservedLockState::Secure};
}

bool NativeBacklightOwnerSample::displayIdle(const NativeDisplayFlow *flow, bool retiring,
                                             bool recoveryNotice) noexcept
{
    // A normal login has no display approval flow. The compositor's own
    // startup and recovery fences must still be checked on both samples.
    return !retiring && !recoveryNotice && (!flow || !flow->fenced());
}

std::optional<NativeBacklightOwnerSample>
NativeRuntime::observeBacklightOwner(const QDBusMessage &received)
{
    // Do not invoke the security-transition path here. It can retire a protected
    // presentation, which would be a side effect of a read-only query.
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    const auto idle = [&] {
        return impl_->initialized && impl_->binding && impl_->backend && impl_->protocol &&
               NativeBacklightOwnerSample::displayIdle(impl_->display.get(), impl_->displayRetiring,
                                                       impl_->displayRecoveryNotice) &&
               !impl_->approvalScope && !impl_->transitionFence.active() &&
               !impl_->sleepFence.active() && !impl_->unlockRequestPending &&
               !impl_->unlockRequestLock && !impl_->transitionRequest;
    };
    if (!peer || !idle() || !impl_->currentSession()) {
        runtimeStage("linura-backlight: owner session unavailable\n");
        return std::nullopt;
    }
    const auto lock = identity();
    const auto before = impl_->backend->displayStartupSample();
    if (!before || before->fenced || before->startupPhase != 1) {
        runtimeStage("linura-backlight: owner display unavailable\n");
        return std::nullopt;
    }
    const auto independent = impl_->independentState();
    if (!independent || !impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer)) {
        runtimeStage("linura-backlight: owner revalidation unavailable\n");
        return std::nullopt;
    }
    const auto current = impl_->backend->displayStartupSample();
    const auto settled = nativeObservedLockState(*independent, impl_->protocol->inspect(),
                                                 impl_->backend->requestedSecure(),
                                                 impl_->backend->secureCoverage());
    if (!current || !settled || !idle() || identity() != lock ||
        (*settled != NativeObservedLockState::Unlocked &&
         *settled != NativeObservedLockState::Secure) ||
        current->fenced || current->startupPhase != 1 ||
        current->securityEpoch != before->securityEpoch ||
        current->compositor != before->compositor ||
        current->compositor != impl_->backend->displayInvocation() ||
        current->topology != before->topology || current->coverage != before->coverage ||
        current->sampledBootMs < before->sampledBootMs ||
        current->sampledUnixMs < before->sampledUnixMs ||
        current->coverage != (*settled == NativeObservedLockState::Secure ? 1U : 0U)) {
        runtimeStage("linura-backlight: owner state unsettled\n");
        return std::nullopt;
    }
    return NativeBacklightOwnerSample{
        lock.resource,          current->compositor,
        impl_->binding->seat,   current->topology.generation,
        current->securityEpoch, *settled == NativeObservedLockState::Secure};
}

bool NativeRuntime::fencePreparedTransition(const QDBusMessage &received,
                                            const NativeTransitionIdentity &target)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!peer || impl_->approvalScope || impl_->sleepFence.active() || impl_->unlockRequestLock ||
        !impl_->backend->displayAllowsSecurityTransition() || !impl_->transitionRequest ||
        impl_->transitionRequest->first != target ||
        impl_->protocol->inspect() != LockMechanism::State::Secure ||
        impl_->independentState() != NativeCompositorLockState::Locked)
        return false;
    const auto cycles = target.transition == NativeSessionTransition::Suspend
                            ? nativeSuccessfulSuspendCycles()
                            : std::nullopt;
    if (!impl_->currentSession() || !impl_->backend->displayAllowsSecurityTransition() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return false;
    impl_->retireNetwork();
    const bool armed = impl_->transitionFence.arm(target, identity(), true, cycles);
    if (armed) {
        impl_->transitionRecoveryAttempts = 0;
        impl_->transitionRecoveryPending = false;
        QTimer::singleShot(2'000, this, &NativeRuntime::recoverNativeTransition);
    }
    impl_->refreshPresentation();
    return armed;
}

bool NativeRuntime::cancelUndispatchedTransition(const QDBusMessage &received,
                                                 const NativeTransitionIdentity &target)
{
    // Only the separately attested executor can know it has NOT queued an OS effect.
    // Control/client cancellation, lost replies and timeouts cannot clear this.
    const auto peer = impl_->caller(received, NativePeerPurpose::PreparedSessionDispatch);
    if (!peer || target.lock != identity() ||
        impl_->protocol->inspect() != LockMechanism::State::Secure ||
        impl_->independentState() != NativeCompositorLockState::Locked ||
        (target.transition == NativeSessionTransition::Suspend &&
         nativeSuccessfulSuspendCycles() != target.successfulCyclesBefore) ||
        !impl_->peers->stillCurrent(NativePeerPurpose::PreparedSessionDispatch, *peer))
        return false;
    const bool cancelled = impl_->transitionFence.cancelUndispatched(target);
    if (cancelled) {
        impl_->transitionRequest.reset();
        impl_->transitionRecoveryPending = false;
    }
    impl_->refreshPresentation();
    return cancelled;
}

bool NativeRuntime::commitVerifiedTransition(const QDBusMessage &received,
                                             const NativeTransitionIdentity &target)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || impl_->protocol->inspect() != LockMechanism::State::Secure ||
        impl_->independentState() != NativeCompositorLockState::Locked)
        return false;
    const auto cycles = nativeSuccessfulSuspendCycles();
    if (!impl_->currentSession() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return false;
    const bool committed = impl_->transitionFence.commitSuspend(target, identity(), true, cycles);
    // The verified suspend and its retained-receipt observation can both arrive
    // before the next maintenance tick. Trigger a separate native unit check
    // for this cycle only. Neither commit nor a queued callback retires a fence.
    if (committed && !impl_->transitionFence.active() &&
        impl_->sleepFence.baselineCycles() == target.successfulCyclesBefore) {
        QMetaObject::invokeMethod(
            this,
            [this, target] {
                if (identity() == target.lock && !impl_->transitionFence.active() &&
                    impl_->sleepFence.baselineCycles() == target.successfulCyclesBefore)
                    recoverNativeSleepEntry();
            },
            Qt::QueuedConnection);
    }
    if (committed && !impl_->transitionFence.active() && impl_->transitionRequest &&
        impl_->transitionRequest->first == target) {
        impl_->transitionRequest.reset();
        impl_->transitionRecoveryPending = false;
    }
    impl_->refreshPresentation();
    return committed;
}

bool NativeRuntime::verifyReleased(const QDBusMessage &received, const NativeLockIdentity &lock)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval) ||
        impl_->sleepFence.active() || lock != identity() ||
        impl_->independentState() != NativeCompositorLockState::Unlocked)
        return false;
    return impl_->protocol->independentlyVerifiedReleased(lock);
}

bool NativeRuntime::retainedVerifiedRelease(const QDBusMessage &received,
                                            const NativeLockIdentity &lock)
{
    // This is retained native proof, not a second release event. The actual
    // authenticated Control peer and independent compositor must still agree;
    // requested=false by itself is never sufficient (Ready is also unlocked).
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval))
        return false;
    if (impl_->sleepFence.active() || lock != identity())
        return false;
    if (impl_->backend->requestedSecure() || impl_->backend->secureCoverage())
        return false;
    if (impl_->independentState() != NativeCompositorLockState::Unlocked)
        return false;
    return impl_->protocol->retainedVerifiedRelease(lock);
}

bool NativeRuntime::fenceSleepEntry(const QDBusMessage &received,
                                    const NativeSleepEntryIdentity &event,
                                    const NativeLockIdentity &lock)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer)
        return runtimeUnavailable("native-sleep-owner-denied reason=peer\n");
    if (lock != identity() || event.boot != lock.boot)
        return runtimeUnavailable("native-sleep-owner-denied reason=binding\n");
    if (impl_->approvalScope || impl_->unlockRequestLock)
        return runtimeUnavailable("native-sleep-owner-denied reason=scope\n");
    if (!impl_->backend->displayAllowsSecurityTransition())
        return runtimeUnavailable("native-sleep-owner-denied reason=display\n");
    if (impl_->protocol->inspect() != LockMechanism::State::Secure)
        return runtimeUnavailable("native-sleep-owner-denied reason=mechanism\n");
    if (impl_->independentState() != NativeCompositorLockState::Locked)
        return runtimeUnavailable("native-sleep-owner-denied reason=compositor\n");
    NativeDeadline deadline(std::chrono::milliseconds(8'000), NativeDeadline::Stage::SleepEntry);
    const auto cycles = nativeSuccessfulSuspendCycles();
    const auto unit = impl_->peers->sleepUnitSnapshot(true);
    if (!cycles)
        return runtimeUnavailable("native-sleep-owner-denied reason=counter\n");
    if (!unit)
        return runtimeUnavailable("native-sleep-owner-denied reason=unit-snapshot\n");
    if (impl_->transitionFence.active() && !impl_->transitionFence.coversSuspend(lock, *cycles))
        return runtimeUnavailable("native-sleep-owner-denied reason=transition\n");
    if (!impl_->currentSession())
        return runtimeUnavailable("native-sleep-owner-denied reason=session\n");
    if (!impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return runtimeUnavailable("native-sleep-owner-denied reason=peer-generation\n");
    if (nativeSuccessfulSuspendCycles() != cycles)
        return runtimeUnavailable("native-sleep-owner-denied reason=counter-generation\n");
    if (impl_->independentState() != NativeCompositorLockState::Locked)
        return runtimeUnavailable("native-sleep-owner-denied reason=coverage\n");
    if (!impl_->backend->displayAllowsSecurityTransition())
        return runtimeUnavailable("native-sleep-owner-denied reason=display-generation\n");
    // This is solely a fence around already-verified coverage. It cannot make
    // the pre-start helper's receipt into lock, power or unlock authority.
    impl_->retireNetwork();
    const bool fenced = impl_->sleepFence.arm(event, lock, true, cycles, *unit);
    if (!fenced)
        (void)runtimeUnavailable("native-sleep-owner-denied reason=arm\n");
    impl_->refreshPresentation();
    return fenced;
}

void NativeRuntime::recoverNativeSleepEntry()
{
    impl_->correctThread();
    if (!impl_->initialized || !impl_->sleepFence.active() || !impl_->currentSession())
        return;
    NativeDeadline deadline(std::chrono::milliseconds(8'000), NativeDeadline::Stage::SleepRecovery);
    const auto unit = impl_->peers->sleepUnitSnapshot();
    const auto cycles = nativeSuccessfulSuspendCycles();
    if (unit && cycles && impl_->protocol->inspect() == LockMechanism::State::Secure &&
        impl_->independentState() == NativeCompositorLockState::Locked && impl_->currentSession() &&
        nativeSuccessfulSuspendCycles() == cycles) {
        // No caller-supplied completion, replay, timer expiry or unlock opcode.
        const auto before = impl_->sleepFence.baselineCycles();
        if (impl_->sleepFence.retire(identity(), true, cycles, *unit))
            impl_->sleepNotVerified = before == cycles;
    }
    impl_->refreshPresentation();
}

std::optional<QString>
NativeRuntime::observePowerPermission(const QDBusMessage &received,
                                      const NativeTransitionIdentity &transition)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (!peer || transition.lock != identity() || !transition.powerPermissionAction())
        return std::nullopt;
    // Bound even a native library ignoring cancellation. Timeout exits without
    // sending any unlock opcode; never synthesize permission from unavailability.
    NativeDeadline deadline(std::chrono::milliseconds(2'000),
                            NativeDeadline::Stage::PowerPermission);
    const auto result = impl_->authentication->observePowerPermission(transition);
    if (!impl_->currentSession() || transition.lock != identity() ||
        !impl_->peers->stillCurrent(NativePeerPurpose::ControlApproval, *peer))
        return std::nullopt;
    return result;
}

bool NativeRuntime::commitVerifiedRelease(const QDBusMessage &received,
                                          const NativeLockIdentity &lock)
{
    if (!impl_->caller(received, NativePeerPurpose::ControlApproval))
        return false;
    // A lost acknowledgement reply must not rotate twice, cancel a NEW
    // conversation or demand that a later generation be unlocked. Retired
    // generations cannot be dispatched/authenticated/observed as current.
    if (lock.wasRetiredBy(identity()))
        return true;
    if (lock != identity() || impl_->approvalScope ||
        impl_->independentState() != NativeCompositorLockState::Unlocked ||
        impl_->protocol->inspect() != LockMechanism::State::Released)
        return false;
    if (!impl_->protocol->commitVerifiedRelease(lock))
        return false;
    if (!impl_->authentication->advanceIdentity(identity()))
        failClosed(); // Partial rotation is terminal, not reuse.
    return true;
}

void NativeRuntime::cancelApproval(const QDBusMessage &received)
{
    const auto peer = impl_->caller(received, NativePeerPurpose::ControlApproval);
    if (peer && peer == impl_->approvalPeer)
        impl_->clearApproval();
    if (peer && impl_->radioProof && impl_->radioProof->control == *peer)
        impl_->radioProof.reset();
}

bool NativeRuntime::exportNativeEndpoint()
{
    impl_->correctThread();
    if (!impl_->initialized || impl_->endpoint || !impl_->currentSession())
        return runtimeUnavailable("linura-security-owner: endpoint/session\n");
    NativeEndpoint::registerWireTypes();
    auto endpoint = std::make_unique<NativeEndpoint>(*this);
    auto connection = impl_->peers->nativeConnection();
    if (!connection.registerObject(NativeEndpoint::objectPath(), endpoint.get(),
                                   QDBusConnection::ExportAllSlots |
                                       QDBusConnection::ExportAllSignals))
        return runtimeUnavailable("linura-security-owner: endpoint/export\n");
    impl_->endpoint = endpoint.release();
    return true;
}

} // namespace Linura::SecurityOwner
