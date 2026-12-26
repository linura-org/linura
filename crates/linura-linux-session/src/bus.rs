mod output_signature;
pub(crate) use output_signature::has_output_signature;

use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::os::unix::net::UnixStream;
use std::task::Poll;
use std::time::{Duration, Instant};

use async_io::{Async, Timer};
use futures_lite::future;
use zbus::Connection;
use zbus::OwnedVariant;

const BUS_PATH: &str = "/run/dbus/system_bus_socket";
const CONTROL_SERVICE: &str = "org.linura.Authority1";
const EXECUTOR_SERVICE: &str = "org.linura.Executor.Session1";
const DISPLAY_PROTECTION_SERVICE: &str = "org.linura.DisplayProtection1";
const CONNECT_BUDGET: Duration = Duration::from_secs(2);
pub(crate) const CALL_BUDGET: Duration = Duration::from_millis(500);
pub(crate) const PROBE_BUDGET: Duration = Duration::from_secs(2);
pub(crate) const MAX_REPLY_BYTES: usize = 64 * 1024;
pub(crate) const MAX_DISPLAY_REPLY_BYTES: usize = 384 * 1024;
pub(crate) const INTERACTION_BUDGET: Duration = Duration::from_secs(60);

fn reply_limit(role: NativeSessionRole, path: &str, interface: &str, method: &str) -> usize {
    if path == "/org/linura/DisplayProtection1"
        && interface == "org.linura.DisplayProtection1"
        && ((role == NativeSessionRole::Executor
            && matches!(method, "ReserveSuccessor" | "ReserveOrdinarySuccessor"))
            || (role == NativeSessionRole::Control
                && matches!(method, "ReadSuccessor" | "ReadOrdinarySuccessor")))
    {
        return crate::MAX_NATIVE_DISPLAY_SUCCESSOR_PREPARATION + 64;
    }
    let protection = path == "/org/linura/DisplayProtection1"
        && interface == "org.linura.DisplayProtection1"
        && role == NativeSessionRole::Control;
    if protection && method == "ReadOrdinaryOriginal" {
        return MAX_DISPLAY_REPLY_BYTES + 32;
    }
    if protection && method == "ReadOrdinaryCompletion" {
        return crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION + MAX_DISPLAY_REPLY_BYTES + 32;
    }
    if protection && method == "ReadOrdinaryRootPower" {
        return crate::MAX_NATIVE_DISPLAY_ORDINARY_ROOT
            + crate::MAX_NATIVE_DISPLAY_ORDINARY_CURRENT
            + MAX_DISPLAY_REPLY_BYTES
            + 96;
    }
    if protection && method == "ReadRootPower" {
        return crate::MAX_NATIVE_DISPLAY_ROOT_RETIREMENT
            + crate::MAX_NATIVE_DISPLAY_CURRENT_COMMIT
            + MAX_DISPLAY_REPLY_BYTES
            + 160;
    }
    if protection && method == "ReadOrdinaryFinalRetirement" {
        return 2 * crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 1024;
    }
    if protection && method == "ReadFinalRetirement" {
        return 2 * crate::MAX_NATIVE_DISPLAY_FINAL_RETIREMENT + 1024;
    }
    let original = path == "/org/linura/DisplayProtection1"
        && interface == "org.linura.DisplayProtection1"
        && method == "ReadOriginal"
        && role == NativeSessionRole::Control;
    let display = path == "/org/linura/SecurityOwner1"
        && interface == "org.linura.SecurityOwner1"
        && ((method == "ObserveDisplay" && role == NativeSessionRole::Control)
            || (method == "ObservePreparedDisplay" && role == NativeSessionRole::Executor));
    if original || display {
        MAX_DISPLAY_REPLY_BYTES
    } else {
        MAX_REPLY_BYTES
    }
}

pub(crate) enum NativeCallError {
    RestorationCompositorExited,
    TransitionPending,
    CredentialPeerVanished,
    EndpointPeerVanished,
    EndpointAbsent,
    Failure(String),
}
impl NativeCallError {
    fn from_peer(
        error: &zbus::Error,
        role: NativeSessionRole,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
    ) -> Self {
        // Preserve a single closed denial only on the already attested
        // recovery channel. Never reflect the peer's diagnostic text.
        const EXIT: &str = "original restoration compositor exited";
        if method == "ReadOriginal"
            && role == NativeSessionRole::Control
            && path == "/org/linura/DisplayProtection1"
            && interface == DISPLAY_PROTECTION_SERVICE
            && crate::owner::unique_name(owner)
            && let zbus::Error::MethodError(name, Some(detail), reply) = error
            && name.as_str() == "org.freedesktop.DBus.Error.AccessDenied"
            && detail == EXIT
            && reply.message_type() == zbus::message::Type::Error
            && require_sender(reply, owner, method).is_ok()
            && reply.header().unix_fds().unwrap_or_default() == 0
            && reply.body().signature().to_string() == "s"
            && reply.body().len() == EXIT.len() + 5
            && reply.body().deserialize::<&str>().ok() == Some(EXIT)
        {
            return Self::RestorationCompositorExited;
        }
        Self::remote(error, method)
    }

    fn other(label: impl Into<String>) -> Self {
        Self::Failure(label.into())
    }
    pub(crate) fn remote(error: &zbus::Error, method: &str) -> Self {
        if matches!(error, zbus::Error::MethodError(_, _, message) if message.body().len() > MAX_REPLY_BYTES)
        {
            return Self::other("native session reply exceeded its size bound");
        }
        // Only the fixed helper's private method can retain this closed denial
        // diagnostic. It is always a hard failure, never a typed pending reply.
        if method == "ProtectBeforeSleep"
            && error_named(error, "org.freedesktop.DBus.Error.AccessDenied")
            && let zbus::Error::MethodError(_, Some(description), _) = error
            && let Some(label) = sleep_gate_denial(description)
        {
            return Self::Failure(label);
        }
        // The narrow archive method can report a real ENOSPC. Do not copy
        // remote diagnostic text or treat a storage refusal as a retry grant.
        if method == "ArchiveKeptRetirement"
            && error_named(error, "org.freedesktop.DBus.Error.LimitsExceeded")
            && matches!(error, zbus::Error::MethodError(_, Some(detail), _)
                if detail == "kept predecessor archive storage is full")
        {
            return Self::other("kept predecessor archive storage is full");
        }
        // These typed negatives are usable only while inspecting a complete
        // owner-discovery snapshot. Other callers still receive hard failures.
        if method == "GetConnectionCredentials"
            && error_named(error, "org.freedesktop.DBus.Error.NameHasNoOwner")
        {
            return Self::CredentialPeerVanished;
        }
        if method == "Introspect" {
            if [
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "org.freedesktop.DBus.Error.ServiceUnknown",
            ]
            .iter()
            .any(|name| error_named(error, name))
            {
                return Self::EndpointPeerVanished;
            }
            if [
                "org.freedesktop.DBus.Error.UnknownObject",
                "org.freedesktop.DBus.Error.UnknownInterface",
                "org.freedesktop.DBus.Error.UnknownMethod",
            ]
            .iter()
            .any(|name| error_named(error, name))
            {
                return Self::EndpointAbsent;
            }
        }
        // Only this typed reply from the already attested observation endpoint
        // denotes a known transition. No other error can await settling.
        if method == "ObserveLock"
            && matches!(error,
                zbus::Error::MethodError(name, _, _)
                    if name.as_str() == "org.linura.Private.NativeTransitionPending")
        {
            Self::TransitionPending
        } else {
            Self::Failure(native_call_failure(error, method))
        }
    }
    pub(crate) fn label(self) -> String {
        match self {
            Self::RestorationCompositorExited => "original restoration compositor exited".into(),
            Self::TransitionPending => native_failure_label("transition-pending", "ObserveLock"),
            Self::CredentialPeerVanished => {
                native_failure_label("peer-unavailable", "GetConnectionCredentials")
            }
            Self::EndpointPeerVanished => native_failure_label("peer-unavailable", "Introspect"),
            Self::EndpointAbsent => native_failure_label("unsupported", "Introspect"),
            Self::Failure(label) => label,
        }
    }
}

fn sleep_gate_denial(description: &str) -> Option<String> {
    let (stage, reason) = description
        .strip_prefix("native-sleep-gate-denied stage=")?
        .split_once(" reason=")?;
    if ![
        "attestation",
        "entry",
        "coverage",
        "completion",
        "unclassified",
    ]
    .contains(&stage)
        || ![
            "helper-image",
            "helper-arguments",
            "helper-mismatch",
            "helper-identity",
            "unit-contract",
            "unit-programs",
            "unit-codec",
            "assets",
            "generation",
            "deadline",
            "supervisor",
            "no-session",
            "session-class",
            "session-inventory",
            "control-busy",
            "coverage-generation",
            "fence-refused",
            "transport-denied",
            "transport-timeout",
            "process-generation",
            "unclassified",
        ]
        .contains(&reason)
    {
        return None;
    }
    Some(format!(
        "native-sleep-gate-denied stage={stage} reason={reason}"
    ))
}

fn error_named(error: &zbus::Error, expected: &str) -> bool {
    use zbus::DBusError;
    match error {
        zbus::Error::MethodError(name, _, _) => name.as_str() == expected,
        zbus::Error::FDO(error) => error.name().as_str() == expected,
        _ => false,
    }
}

fn native_call_failure(error: &zbus::Error, method: &str) -> String {
    use zbus::DBusError;
    let name = match error {
        zbus::Error::MethodError(name, _, _) => Some(name.as_str()),
        zbus::Error::FDO(error) => {
            return native_named_failure(error.name().as_str(), method);
        }
        zbus::Error::InputOutput(_) | zbus::Error::Connection(_, _) => {
            return native_failure_label("transport", method);
        }
        zbus::Error::InvalidReply
        | zbus::Error::InvalidField
        | zbus::Error::MissingField
        | zbus::Error::IncorrectEndian
        | zbus::Error::ExcessData
        | zbus::Error::IncorrectType
        | zbus::Error::Utf8(_)
        | zbus::Error::PaddingNot0(_)
        | zbus::Error::UnknownFd
        | zbus::Error::SignatureMismatch(_, _)
        | zbus::Error::OutOfBounds
        | zbus::Error::MaxDepthExceeded(_)
        | zbus::Error::SignatureParse(_)
        | zbus::Error::EmptyStructure
        | zbus::Error::InvalidObjectPath => return native_failure_label("malformed", method),
        _ => None,
    };
    native_named_failure(name.unwrap_or_default(), method)
}

fn native_named_failure(name: &str, method: &str) -> String {
    let category = match name {
        "org.freedesktop.DBus.Error.ServiceUnknown"
        | "org.freedesktop.DBus.Error.NameHasNoOwner" => "peer-unavailable",
        "org.freedesktop.DBus.Error.AccessDenied" | "org.freedesktop.DBus.Error.AuthFailed" => {
            "access-denied"
        }
        "org.freedesktop.DBus.Error.NoReply"
        | "org.freedesktop.DBus.Error.Timeout"
        | "org.freedesktop.DBus.Error.TimedOut" => "no-reply",
        "org.freedesktop.DBus.Error.UnknownMethod"
        | "org.freedesktop.DBus.Error.UnknownInterface"
        | "org.freedesktop.DBus.Error.UnknownObject"
        | "org.freedesktop.DBus.Error.NotSupported" => "unsupported",
        "org.freedesktop.DBus.Error.InvalidArgs"
        | "org.freedesktop.DBus.Error.InvalidSignature" => "arguments",
        "org.linura.Private.NativeTransitionPending" if method == "ObserveLock" => {
            "transition-pending"
        }
        "org.linura.Private.NativeUnavailable" => "native-unavailable",
        _ => "remote-failure",
    };
    native_failure_label(category, method)
}

fn native_failure_label(category: &str, method: &str) -> String {
    // Only source-owned labels leave the adapter. Never format error details,
    // messages, names, addresses, request bodies or caller-selected methods.
    let stage = match method {
        "ArmApproval" => "approval-arm",
        "ConsumeApproval" => "approval-consume",
        "GetNameOwner" => "owner-lookup",
        "Introspect" => "endpoint-introspection",
        "ListNames" => "bus-enumeration",
        "Get" | "GetAll" => "properties",
        "GetConnectionCredentials" | "GetConnectionUnixUser" | "GetConnectionUnixProcessID" => {
            "credentials"
        }
        "GetUnit" => "unit-lookup",
        "GetSession" => "session-lookup",
        "CheckAuthorization" => "authentication",
        "ObserveLock" => "lock-observation",
        "VerifyReleased" => "release-verification",
        "RetainedVerifiedRelease" => "retained-release",
        "CommitVerifiedRelease" => "release-commit",
        "ReserveNativeRelease" => "display-release-reserve",
        "DispatchPreparedLock" => "lock-dispatch",
        _ => "mechanism",
    };
    format!("native session call failed: class={category}; stage={stage}")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSessionRole {
    Control,
    Executor,
    DisplayProtection,
}

impl NativeSessionRole {
    pub(crate) fn service(self) -> &'static str {
        match self {
            Self::Control => CONTROL_SERVICE,
            Self::Executor => EXECUTOR_SERVICE,
            Self::DisplayProtection => DISPLAY_PROTECTION_SERVICE,
        }
    }
}

#[derive(Clone)]
pub struct NativeSessionChannel {
    pub(crate) connection: Connection,
    // A login worker owns no service name and has no service role.
    pub(crate) role: Option<NativeSessionRole>,
}

impl Debug for NativeSessionChannel {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeSessionChannel")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

impl NativeSessionChannel {
    pub fn connect(role: NativeSessionRole) -> Result<Self, String> {
        Ok(Self {
            connection: connect_native_bus(Some(role))?,
            role: Some(role),
        })
    }

    /// Fixed guard publication only, after registering its complete object on
    /// the same connection. This grants no client/executor authority.
    pub fn publish_display_protection(&self) -> Result<(), String> {
        // The name does not exist yet. Do not use require_role here: its
        // independent bus-owner check is meaningful only after publication.
        if self.role != Some(NativeSessionRole::DisplayProtection) {
            return Err("native channel has the wrong service role".into());
        }
        zbus::block_on(self.connection.request_name(DISPLAY_PROTECTION_SERVICE))
            .map_err(|_| "display protection name publication failed".to_owned())?;
        self.require_role(NativeSessionRole::DisplayProtection)
    }

    /// Concrete adapter composition only: register the service on the SAME
    /// connection that sends native owner calls. Never pass this to core,
    /// Control-domain, policy, agents, public SDKs or QML contexts.
    pub fn service_connection(&self) -> Connection {
        self.connection.clone()
    }

    pub(crate) fn require_role(&self, expected: NativeSessionRole) -> Result<(), String> {
        self.require_role_started(expected, Instant::now())
    }

    pub(crate) fn require_role_started(
        &self,
        expected: NativeSessionRole,
        started: Instant,
    ) -> Result<(), String> {
        if self.role != Some(expected) {
            return Err("native channel has the wrong service role".into());
        }
        let owner: String = self
            .bus_call("GetNameOwner", &(expected.service(),), started)?
            .body()
            .deserialize()
            .map_err(|_| "native service owner reply is malformed".to_owned())?;
        if self
            .connection
            .unique_name()
            .is_none_or(|name| name.as_str() != owner)
        {
            return Err("native channel no longer owns its canonical service name".into());
        }
        Ok(())
    }
}

pub(crate) fn probe_started_before(deadline: Instant) -> Result<Instant, String> {
    let now = Instant::now();
    if deadline <= now {
        return Err("native observation deadline expired".into());
    }
    // Translate the caller's end into the native budget's origin. Sample
    // timestamps still come from the actual wall and boot clocks.
    deadline
        .checked_sub(PROBE_BUDGET)
        .map(|start| start.min(now))
        .ok_or_else(|| "native observation deadline cannot be represented".into())
}

/// A canonical root-peer-verified system-bus connection for a *separate*
/// original-user native mechanism at a trusted composition root. This is
/// transport identity only, never a Control permission, grant, or registration.
///
/// The actual kernel real/effective UID must be the requested non-root owner.
/// The caller still must attest exact logind session, immutable worker image,
/// supervised invocation and the durable one-use protected handoff.
pub fn connect_original_user_system_bus(
    expected_uid: u32,
    remaining: Duration,
) -> Result<Connection, String> {
    let real = rustix::process::getuid().as_raw();
    let effective = rustix::process::geteuid().as_raw();
    if expected_uid == 0 || real != expected_uid || effective != expected_uid {
        return Err("original user bus requires an exact non-root kernel identity".into());
    }
    connect_with_budget(None, remaining)
}

pub(crate) fn connect_native_bus(role: Option<NativeSessionRole>) -> Result<Connection, String> {
    connect_with_budget(role, CONNECT_BUDGET)
}

fn connect_with_budget(
    role: Option<NativeSessionRole>,
    remaining: Duration,
) -> Result<Connection, String> {
    let budget = remaining.min(CONNECT_BUDGET);
    if budget.is_zero() {
        return Err("native session bus connect deadline expired".into());
    }
    let deadline = Instant::now() + budget;
    let connection = async_io::block_on(future::race(
        async {
            let stream = Async::<UnixStream>::connect(BUS_PATH)
                .await
                .map_err(|_| "canonical native session bus is unavailable".to_owned())?;
            let peer = rustix::net::sockopt::socket_peercred(stream.get_ref())
                .map_err(|_| "native session bus kernel peer cannot be authenticated".to_owned())?;
            if peer.uid.as_raw() != 0 {
                return Err("native session bus kernel peer is not root".into());
            }
            let stream = stream
                .into_inner()
                .map_err(|_| "native bus descriptor is unavailable".to_owned())?;
            let builder = zbus::connection::Builder::unix_stream(stream)
                .method_timeout(INTERACTION_BUDGET)
                .max_queued(const { std::num::NonZeroUsize::new(64).unwrap() });
            let builder = match role {
                Some(NativeSessionRole::Control) => builder.name(CONTROL_SERVICE),
                Some(NativeSessionRole::Executor) => builder.name(EXECUTOR_SERVICE),
                // Type=dbus must not announce readiness before the guard's
                // complete object is registered on this same connection.
                Some(NativeSessionRole::DisplayProtection) => builder,
                None => builder,
            };
            let connection = builder.build().await.map_err(|_| {
                "native session bus authentication/name acquisition failed".to_owned()
            })?;
            Ok::<Connection, String>(connection)
        },
        async {
            Timer::at(deadline).await;
            Err("native session bus connect/authentication exceeded its deadline".into())
        },
    ))?;
    if Instant::now() >= deadline {
        return Err("native session bus connect deadline expired".into());
    }
    Ok(connection)
}

#[test]
fn original_login_connect_cannot_renew_expired_budget() {
    assert!(connect_with_budget(None, Duration::ZERO).is_err());
    assert!(connect_original_user_system_bus(0, CONNECT_BUDGET).is_err());
}

// zbus 6 converts standard D-Bus errors to FDO variants, discarding the
// received sender, signature and descriptors. These denials must retain all
// three. Never classify an unbound error string as a verified negative.
fn peer_reply(
    call: &zbus::Message,
    owner: &str,
    local: &str,
    reply: zbus::Message,
) -> Option<zbus::Result<zbus::Message>> {
    use zbus::message::Type;
    let header = reply.header();
    if !matches!(reply.message_type(), Type::MethodReturn | Type::Error)
        || header.reply_serial() != Some(call.primary_header().serial_num())
    {
        return None;
    }
    if header
        .sender()
        .is_none_or(|sender| sender.as_str() != owner)
        || header
            .destination()
            .is_none_or(|dest| dest.as_str() != local)
    {
        return Some(Err(zbus::Error::InvalidReply));
    }
    Some(if reply.message_type() == Type::Error {
        Err(received_error(reply))
    } else {
        Ok(reply)
    })
}

fn received_error(reply: zbus::Message) -> zbus::Error {
    let Some(name) = reply.header().error_name().map(|name| name.to_owned()) else {
        return zbus::Error::InvalidReply;
    };
    let body = reply.body();
    let detail = if body.len() <= MAX_REPLY_BYTES
        && body.signature() == "s"
        && reply.data().fds().is_empty()
    {
        body.deserialize::<&str>()
            .ok()
            .filter(|text| text.len() + 5 == body.len())
            .map(str::to_owned)
    } else {
        None
    };
    zbus::Error::MethodError(name.into(), detail, reply)
}

impl NativeSessionChannel {
    // The caller supplies the original outer deadline. Subscribe before the
    // single send on the already authenticated connection. No retransmission.
    pub(crate) async fn call_with_peer_reply<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> zbus::Result<zbus::Message> {
        use futures_lite::StreamExt;
        if !crate::owner::unique_name(owner) {
            return Err(zbus::Error::InvalidReply);
        }
        let local = self
            .connection
            .unique_name()
            .ok_or(zbus::Error::InvalidReply)?;
        let call = zbus::Message::method_call(path, method)
            .sender(local)
            .destination(owner)
            .interface(interface)
            .build(body)?;
        let mut replies = zbus::MessageStream::from(&self.connection);
        self.connection.send(&call).await?;
        // Bound work even if unrelated traffic is continuously ready.
        for _ in 0..self.connection.max_queued().get() {
            let reply = replies.next().await.ok_or(zbus::Error::InvalidReply)??;
            if let Some(result) = peer_reply(&call, owner, local.as_str(), reply) {
                return result;
            }
        }
        Err(zbus::Error::InvalidReply)
    }

    pub(crate) fn call<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
        started: Instant,
    ) -> Result<zbus::Message, String> {
        self.call_classified(owner, path, interface, method, body, started)
            .map_err(NativeCallError::label)
    }

    pub(crate) fn call_classified<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
        started: Instant,
    ) -> Result<zbus::Message, NativeCallError> {
        // Body bounds precede deserialization; every native probe retains its
        // original aggregate deadline, including all name/identity rechecks.
        if started.elapsed() >= PROBE_BUDGET {
            return Err(NativeCallError::other(
                "native session probe deadline expired",
            ));
        }
        let deadline = (started + PROBE_BUDGET).min(Instant::now() + CALL_BUDGET);
        let reply = async_io::block_on(
            self.call_until_async(owner, path, interface, method, body, deadline),
        )?;
        if started.elapsed() >= PROBE_BUDGET {
            return Err(NativeCallError::other(
                "native session reply exceeded its time or size bound",
            ));
        }
        Ok(reply)
    }

    pub(crate) fn call_with_budget<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
        budget: Duration,
    ) -> Result<zbus::Message, String> {
        self.call_with_budget_classified(owner, path, interface, method, body, budget)
            .map_err(NativeCallError::label)
    }

    pub(crate) fn call_with_budget_classified<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
        budget: Duration,
    ) -> Result<zbus::Message, NativeCallError> {
        if budget.is_zero() || budget > INTERACTION_BUDGET {
            return Err(NativeCallError::other("native call budget is unsupported"));
        }
        let deadline = Instant::now() + budget;
        async_io::block_on(self.call_until_async(owner, path, interface, method, body, deadline))
    }

    async fn call_until_async<B: serde::Serialize + zbus::DynamicType>(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
        deadline: Instant,
    ) -> Result<zbus::Message, NativeCallError> {
        let reply = bounded_reply(method, deadline, async {
            let result = if matches!(
                method,
                "ReadOriginal" | "ProtectBeforeSleep" | "ArchiveKeptRetirement"
            ) {
                self.call_with_peer_reply(owner, path, interface, method, body)
                    .await
            } else {
                self.connection
                    .call_method(Some(owner), path, Some(interface), method, body)
                    .await
            };
            result.map_err(|error| match self.role {
                Some(role) => {
                    NativeCallError::from_peer(&error, role, owner, path, interface, method)
                }
                None => NativeCallError::other("original-user native query failed"),
            })
        })
        .await?;
        let maximum = self.role.map_or(MAX_REPLY_BYTES, |role| {
            reply_limit(role, path, interface, method)
        });
        if reply.body().len() > maximum {
            return Err(NativeCallError::other(
                "native session reply exceeded its size bound",
            ));
        }
        Ok(reply)
    }

    /// One member of a concurrent, read-only supervision probe. Keep the
    /// parent's absolute cutoff even if a sibling delayed the first poll.
    pub(crate) async fn supervision_read(
        &self,
        peer: &str,
        path: &str,
        interface: &str,
        method: &'static str,
        name: &str,
        started: Instant,
    ) -> Result<zbus::Message, String> {
        let deadline = (started + PROBE_BUDGET).min(Instant::now() + CALL_BUDGET);
        let reply = self
            .call_until_async(peer, path, interface, method, &(name,), deadline)
            .await
            .map_err(NativeCallError::label)?;
        require_sender(&reply, peer, method).map_err(NativeCallError::label)?;
        batch_budget(started.elapsed())?;
        Ok(reply)
    }

    pub(crate) fn bus_call<B: serde::Serialize + zbus::DynamicType>(
        &self,
        method: &str,
        body: &B,
        started: Instant,
    ) -> Result<zbus::Message, String> {
        self.call(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            body,
            started,
        )
    }

    /// Resolve the fixed service and its supervisor on the same authenticated
    /// bus in one bounded read-only batch. Both unique identities are still
    /// checked against credentials, supervision and a second complete pair.
    /// Where local role admission is also required, issue its live name
    /// check first in the same batch, before any peer RPC.
    pub(crate) fn supervised_service_names(
        &self,
        role: NativeSessionRole,
        local: Option<NativeSessionRole>,
        started: Instant,
    ) -> Result<[String; 2], String> {
        let deadline = batch_deadline(started)?;
        let expected = match local {
            None => None,
            Some(required) if self.role == Some(required) => Some(
                self.connection
                    .unique_name()
                    .ok_or("native service connection is unnamed")?
                    .as_str(),
            ),
            Some(_) => return Err("native channel has the wrong service role".into()),
        };
        let requests = local
            .into_iter()
            .map(|role| role.service())
            .chain([role.service(), "org.freedesktop.systemd1"])
            .map(|name| async move {
                self.connection
                    .call_method(
                        Some("org.freedesktop.DBus"),
                        "/org/freedesktop/DBus",
                        Some("org.freedesktop.DBus"),
                        "GetNameOwner",
                        &(name,),
                    )
                    .await
                    .map_err(|error| NativeCallError::remote(&error, "GetNameOwner"))
            })
            .collect();
        let pair = async_io::block_on(collect_service_names(requests, deadline, expected))?;
        if started.elapsed() >= PROBE_BUDGET {
            return Err("native service name observation exceeded its original deadline".into());
        }
        Ok(pair)
    }

    /// Fixed read-only fields from one already-attested peer/interface. This
    /// neither caches metadata nor replaces the caller's fresh revalidation.
    pub(crate) fn fixed_properties(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        names: &[&str],
        started: Instant,
    ) -> Result<HashMap<String, OwnedVariant>, String> {
        async_io::block_on(self.fixed_properties_async(owner, path, interface, names, started))
    }

    pub(crate) async fn fixed_properties_async(
        &self,
        owner: &str,
        path: &str,
        interface: &str,
        names: &[&str],
        started: Instant,
    ) -> Result<HashMap<String, OwnedVariant>, String> {
        validate_property_batch(names, names.len())?;
        let deadline = batch_deadline(started)?;
        let requests = names
            .iter()
            .map(|name| async move {
                let reply = self
                    .connection
                    .call_method(
                        Some(owner),
                        path,
                        Some("org.freedesktop.DBus.Properties"),
                        "Get",
                        &(interface, *name),
                    )
                    .await
                    .map_err(|error| NativeCallError::remote(&error, "Get"))?;
                require_sender(&reply, owner, "Get")?;
                Ok(reply)
            })
            .collect();
        let values = collect_properties(names, requests, deadline).await?;
        if started.elapsed() >= PROBE_BUDGET {
            return Err("native session reply exceeded its time or size bound".into());
        }
        Ok(values)
    }
}

// A stalled reactor can make the timer and the reply ready in the same
// poll. Neither a late positive nor a late typed negative may win that race.
async fn bounded_reply<T>(
    method: &str,
    deadline: Instant,
    call: impl Future<Output = Result<T, NativeCallError>>,
) -> Result<T, NativeCallError> {
    let expired = || NativeCallError::other(native_failure_label("deadline", method));
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = future::race(call, async {
        Timer::at(deadline).await;
        Err(expired())
    })
    .await;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result
}

pub(crate) fn require_sender(
    reply: &zbus::Message,
    owner: &str,
    method: &str,
) -> Result<(), NativeCallError> {
    if reply
        .header()
        .sender()
        .is_none_or(|sender| sender.as_str() != owner)
    {
        return Err(NativeCallError::other(native_failure_label(
            "malformed",
            method,
        )));
    }
    Ok(())
}

pub(crate) fn batch_budget(elapsed: Duration) -> Result<Duration, String> {
    PROBE_BUDGET
        .checked_sub(elapsed)
        .filter(|remaining| !remaining.is_zero())
        .map(|remaining| CALL_BUDGET.min(remaining))
        .ok_or_else(|| "native session probe deadline expired".into())
}

// Fix the end before constructing the batch or parking its caller.
// Queueing and delayed first polls spend the same aggregate budget.
pub(crate) fn batch_deadline(started: Instant) -> Result<Instant, String> {
    let now = Instant::now();
    let elapsed = now
        .checked_duration_since(started)
        .ok_or("native session probe clock moved backward")?;
    Ok(now + batch_budget(elapsed)?)
}

fn validate_property_batch(names: &[&str], request_count: usize) -> Result<(), String> {
    if names.is_empty()
        || names.len() > 32
        || names.len() != request_count
        || names.iter().enumerate().any(|(index, name)| {
            name.is_empty()
                || name.len() > 64
                || name.as_bytes()[0].is_ascii_digit()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || names[..index].contains(name)
        })
    {
        return Err("native property batch contract is unsupported".into());
    }
    Ok(())
}

async fn collect_properties<F>(
    names: &[&str],
    requests: Vec<F>,
    deadline: Instant,
) -> Result<HashMap<String, OwnedVariant>, String>
where
    F: Future<Output = Result<zbus::Message, NativeCallError>>,
{
    validate_property_batch(names, requests.len())?;
    let values = collect_batch(requests, deadline, "Get", |reply| {
        reply
            .map_err(NativeCallError::label)?
            .body()
            .deserialize::<OwnedVariant>()
            .map_err(|_| "native service properties are malformed".to_owned())
    })
    .await?;
    Ok(names
        .iter()
        .map(|name| (*name).to_owned())
        .zip(values)
        .collect())
}

async fn collect_service_names<F>(
    requests: Vec<F>,
    deadline: Instant,
    local: Option<&str>,
) -> Result<[String; 2], String>
where
    F: Future<Output = Result<zbus::Message, NativeCallError>>,
{
    if requests.len() != 2 + usize::from(local.is_some()) {
        return Err("native service name pair is incomplete".into());
    }
    let mut values = collect_batch(requests, deadline, "GetNameOwner", |reply| {
        let reply = reply.map_err(NativeCallError::label)?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != "org.freedesktop.DBus")
            || !has_output_signature(&reply, "s")
        {
            return Err("native service name reply is malformed".into());
        }
        let name = reply
            .body()
            .deserialize::<String>()
            .map_err(|_| "native service name reply is malformed".to_owned())?;
        if !crate::owner::unique_name(&name) {
            return Err("native service name reply is not a bounded unique name".into());
        }
        Ok(name)
    })
    .await?;
    if let Some(expected) = local
        && (values.remove(0) != expected || values.iter().any(|name| name == expected))
    {
        return Err("native channel no longer exclusively owns its canonical name".into());
    }
    let pair: [String; 2] = values
        .try_into()
        .map_err(|_| "native service name pair is incomplete".to_owned())?;
    if pair[0] == pair[1] {
        return Err("native service and supervisor must be distinct peers".into());
    }
    Ok(pair)
}

// Poll all calls on the existing authenticated connection. No per-peer
// threads or repeated timers between listing a peer and querying its UID.
pub(crate) async fn collect_batch<F, T>(
    requests: Vec<F>,
    deadline: Instant,
    method: &'static str,
    mut decode: impl FnMut(Result<zbus::Message, NativeCallError>) -> Result<T, String>,
) -> Result<Vec<T>, String>
where
    F: Future<Output = Result<zbus::Message, NativeCallError>>,
{
    let remaining = deadline.saturating_duration_since(Instant::now());
    if requests.is_empty() || requests.len() > 32 || remaining > CALL_BUDGET {
        return Err("native batch contract is unsupported".into());
    }
    if remaining.is_zero() {
        return Err(native_failure_label("deadline", method));
    }
    let mut requests: Vec<_> = requests.into_iter().map(Box::pin).collect();
    let mut values: Vec<Option<T>> = requests.iter().map(|_| None).collect();
    let mut bytes = 0_usize;
    let result = future::race(
        std::future::poll_fn(|context| {
            for (slot, request) in values.iter_mut().zip(&mut requests) {
                if slot.is_some() {
                    continue;
                }
                // Polling a sibling or decoding its reply can consume the
                // remainder before the timer gets a turn on this thread.
                if Instant::now() >= deadline {
                    return Poll::Ready(Err(native_failure_label("deadline", method)));
                }
                let Poll::Ready(reply) = Future::poll(request.as_mut(), context) else {
                    continue;
                };
                if let Ok(message) = &reply {
                    bytes = bytes
                        .checked_add(message.body().len())
                        .filter(|total| *total <= MAX_REPLY_BYTES)
                        .ok_or("native session reply exceeded its size bound")?;
                }
                *slot = Some(decode(reply)?);
            }
            if values.iter().any(Option::is_none) {
                return Poll::Pending;
            }
            Poll::Ready(
                values
                    .iter_mut()
                    .map(Option::take)
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| "native batch is incomplete".into()),
            )
        }),
        async {
            Timer::at(deadline).await;
            Err(native_failure_label("deadline", method))
        },
    )
    .await;
    if Instant::now() >= deadline {
        return Err(native_failure_label("deadline", method));
    }
    result
}

#[cfg(test)]
mod diagnostic_tests {
    #[test]
    fn expanded_display_reply_bound_requires_exact_role_endpoint_and_method() {
        use super::*;
        for role in [
            NativeSessionRole::Control,
            NativeSessionRole::Executor,
            NativeSessionRole::DisplayProtection,
        ] {
            for path in [
                "/org/linura/SecurityOwner1",
                "/org/linura/DisplayProtection1",
                "/org/linura/Other",
            ] {
                for interface in [
                    "org.linura.SecurityOwner1",
                    "org.linura.DisplayProtection1",
                    "org.linura.Other",
                ] {
                    for method in [
                        "ObserveDisplay",
                        "ObservePreparedDisplay",
                        "ObserveLock",
                        "GetAll",
                        "ReadOriginal",
                        "ReadFinalization",
                        "ReadRootPower",
                        "ReadOrdinaryRootPower",
                        "ReadFinalRetirement",
                        "ReadOrdinaryFinalRetirement",
                        "ReadOrdinaryOriginal",
                        "ReadOrdinaryCompletion",
                        "ReserveSuccessor",
                        "ReadSuccessor",
                        "ReserveOrdinarySuccessor",
                        "ReadOrdinarySuccessor",
                    ] {
                        let admitted = path == "/org/linura/SecurityOwner1"
                            && interface == "org.linura.SecurityOwner1"
                            && matches!(
                                (role, method),
                                (NativeSessionRole::Control, "ObserveDisplay")
                                    | (NativeSessionRole::Executor, "ObservePreparedDisplay")
                            )
                            || path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && role == NativeSessionRole::Control
                                && method == "ReadOriginal";
                        assert_eq!(
                            reply_limit(role, path, interface, method),
                            if path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && matches!(
                                    (role, method),
                                    (
                                        NativeSessionRole::Control,
                                        "ReadSuccessor" | "ReadOrdinarySuccessor"
                                    ) | (
                                        NativeSessionRole::Executor,
                                        "ReserveSuccessor" | "ReserveOrdinarySuccessor"
                                    )
                                )
                            {
                                crate::MAX_NATIVE_DISPLAY_SUCCESSOR_PREPARATION + 64
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadOrdinaryOriginal"
                            {
                                MAX_DISPLAY_REPLY_BYTES + 32
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadOrdinaryCompletion"
                            {
                                crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION
                                    + MAX_DISPLAY_REPLY_BYTES
                                    + 32
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadOrdinaryRootPower"
                            {
                                crate::MAX_NATIVE_DISPLAY_ORDINARY_ROOT
                                    + crate::MAX_NATIVE_DISPLAY_ORDINARY_CURRENT
                                    + MAX_DISPLAY_REPLY_BYTES
                                    + 96
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadRootPower"
                            {
                                crate::MAX_NATIVE_DISPLAY_ROOT_RETIREMENT
                                    + crate::MAX_NATIVE_DISPLAY_CURRENT_COMMIT
                                    + MAX_DISPLAY_REPLY_BYTES
                                    + 160
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadOrdinaryFinalRetirement"
                            {
                                2 * crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 1024
                            } else if role == NativeSessionRole::Control
                                && path == "/org/linura/DisplayProtection1"
                                && interface == "org.linura.DisplayProtection1"
                                && method == "ReadFinalRetirement"
                            {
                                2 * crate::MAX_NATIVE_DISPLAY_FINAL_RETIREMENT + 1024
                            } else if admitted {
                                MAX_DISPLAY_REPLY_BYTES
                            } else {
                                MAX_REPLY_BYTES
                            }
                        );
                    }
                }
            }
        }
    }
    #[test]
    fn full_retirement_reply_shapes_fit_only_their_exact_transport_exceptions()
    -> Result<(), zbus::Error> {
        use super::*;
        let scope = "/org/linura/DisplayProtection1";
        let interface = "org.linura.DisplayProtection1";
        let root = zbus::Message::method_call(scope, "ReadRootPower").build(&(
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_ROOT_RETIREMENT],
            vec![0_u8; MAX_DISPLAY_REPLY_BYTES],
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_CURRENT_COMMIT],
            true,
        ))?;
        let final_record = zbus::Message::method_call(scope, "ReadFinalRetirement").build(&(
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_FINAL_RETIREMENT],
            3_u32,
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_FINAL_RETIREMENT + 512],
        ))?;
        let ordinary_final = zbus::Message::method_call(scope, "ReadOrdinaryFinalRetirement")
            .build(&(
                vec![0_u8; crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL],
                3_u32,
                vec![0_u8; crate::MAX_NATIVE_DISPLAY_ORDINARY_FINAL + 512],
            ))?;
        let ordinary = zbus::Message::method_call(scope, "ReadOrdinaryOriginal")
            .build(&(vec![0_u8; MAX_DISPLAY_REPLY_BYTES],))?;
        let ordinary_completion = zbus::Message::method_call(scope, "ReadOrdinaryCompletion")
            .build(&(
                vec![0_u8; crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION],
                2_u32,
                vec![0_u8; MAX_DISPLAY_REPLY_BYTES],
            ))?;
        let ordinary_root = zbus::Message::method_call(scope, "ReadOrdinaryRootPower").build(&(
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_ORDINARY_ROOT],
            vec![0_u8; MAX_DISPLAY_REPLY_BYTES],
            vec![0_u8; crate::MAX_NATIVE_DISPLAY_ORDINARY_CURRENT],
            true,
        ))?;
        for (message, method) in [
            (ordinary_root, "ReadOrdinaryRootPower"),
            (root, "ReadRootPower"),
            (final_record, "ReadFinalRetirement"),
            (ordinary_final, "ReadOrdinaryFinalRetirement"),
            (ordinary, "ReadOrdinaryOriginal"),
            (ordinary_completion, "ReadOrdinaryCompletion"),
        ] {
            assert!(message.body().len() > MAX_REPLY_BYTES);
            assert!(
                message.body().len()
                    <= reply_limit(NativeSessionRole::Control, scope, interface, method)
            );
            for role in [
                NativeSessionRole::Executor,
                NativeSessionRole::DisplayProtection,
            ] {
                assert!(message.body().len() > reply_limit(role, scope, interface, method));
            }
            assert!(
                message.body().len()
                    > reply_limit(
                        NativeSessionRole::Control,
                        scope,
                        interface,
                        "ReadFinalization"
                    )
            );
        }
        Ok(())
    }
    use super::*;

    fn property_reply(value: OwnedVariant) -> Result<zbus::Message, zbus::Error> {
        let call = zbus::Message::method_call("/org/freedesktop/systemd1/unit/example", "Get")
            .build(&("org.freedesktop.systemd1.Unit", "Example"))?;
        zbus::Message::method_return(&call.header())
            .sender(":1.2")
            .build(&value)
    }

    #[test]
    fn property_replies_require_the_actual_attested_unique_sender() -> Result<(), zbus::Error> {
        let reply = property_reply(1_u32.into())?;
        assert!(require_sender(&reply, ":1.2", "Get").is_ok());
        assert!(require_sender(&reply, ":1.3", "Get").is_err());
        let call = zbus::Message::method_call("/org/freedesktop/systemd1/unit/example", "Get")
            .build(&())?;
        let missing =
            zbus::Message::method_return(&call.header()).build(&OwnedVariant::from(1_u32))?;
        assert!(require_sender(&missing, ":1.2", "Get").is_err());
        Ok(())
    }

    #[test]
    fn property_reads_are_pipelined_and_return_only_a_complete_map() -> Result<(), zbus::Error> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let arrived = Arc::new(AtomicUsize::new(0));
        let requests = [1_u32, 2]
            .into_iter()
            .map(|value| {
                let arrived = arrived.clone();
                let reply = property_reply(value.into());
                async move {
                    arrived.fetch_add(1, Ordering::SeqCst);
                    std::future::poll_fn(|context| {
                        if arrived.load(Ordering::SeqCst) == 2 {
                            Poll::Ready(())
                        } else {
                            context.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                    reply.map_err(|error| NativeCallError::remote(&error, "Get"))
                }
            })
            .collect();
        // A serial implementation cannot complete: neither reply is ready
        // until BOTH requests have actually been polled.
        let result = async_io::block_on(collect_properties(
            &["First", "Second"],
            requests,
            Instant::now() + CALL_BUDGET,
        ));
        let values = result.map_err(zbus::Error::Failure)?;
        assert_eq!(arrived.load(Ordering::SeqCst), 2);
        assert_eq!(values.len(), 2);
        assert_eq!(u32::try_from(&values["First"])?, 1);
        assert_eq!(u32::try_from(&values["Second"])?, 2);
        Ok(())
    }

    #[test]
    fn service_name_pair_preserves_order_and_rejects_incomplete_or_conflicting_replies()
    -> Result<(), zbus::Error> {
        let call = zbus::Message::method_call("/org/freedesktop/DBus", "GetNameOwner")
            .build(&("org.linura.DisplayProtection1",))?;
        let reply = |name: &str| {
            zbus::Message::method_return(&call.header())
                .sender("org.freedesktop.DBus")
                .build(&name)
        };
        let pair = |first, second| {
            async_io::block_on(collect_service_names(
                vec![std::future::ready(first), std::future::ready(second)],
                Instant::now() + CALL_BUDGET,
                None,
            ))
        };
        assert_eq!(
            pair(Ok(reply(":1.42")?), Ok(reply(":1.7")?)),
            Ok([":1.42".into(), ":1.7".into()])
        );
        for invalid in ["org.freedesktop.systemd1", "", ":1.42", ":spoof", ":1."] {
            assert!(pair(Ok(reply(":1.42")?), Ok(reply(invalid)?)).is_err());
        }
        let malformed = zbus::Message::method_return(&call.header())
            .sender("org.freedesktop.DBus")
            .build(&42_u32)?;
        assert!(pair(Ok(reply(":1.42")?), Ok(malformed)).is_err());
        let substituted = zbus::Message::method_return(&call.header())
            .sender(":1.7")
            .build(&":1.7")?;
        assert!(pair(Ok(reply(":1.42")?), Ok(substituted)).is_err());
        assert!(
            pair(
                Ok(reply(":1.42")?),
                Err(NativeCallError::Failure("native peer unavailable".into())),
            )
            .is_err()
        );
        assert!(
            async_io::block_on(collect_service_names(
                vec![std::future::ready(Ok(reply(":1.42")?))],
                Instant::now() + CALL_BUDGET,
                None,
            ))
            .is_err()
        );
        assert!(
            async_io::block_on(collect_service_names(
                vec![std::future::pending(), std::future::pending()],
                Instant::now() + Duration::from_millis(2),
                None,
            ))
            .is_err()
        );
        let with_local = |names: &[&str]| {
            let replies = names
                .iter()
                .map(|name| reply(name).map(|message| std::future::ready(Ok(message))))
                .collect::<Result<Vec<_>, _>>()?;
            Ok::<_, zbus::Error>(async_io::block_on(collect_service_names(
                replies,
                Instant::now() + CALL_BUDGET,
                Some(":1.9"),
            )))
        };
        assert_eq!(
            with_local(&[":1.9", ":1.42", ":1.7"])?,
            Ok([":1.42".into(), ":1.7".into()])
        );
        for invalid in [
            &[":1.42", ":1.7"][..],
            &[":1.10", ":1.42", ":1.7"],
            &[":1.9", ":1.9", ":1.7"],
            &[":1.9", ":1.42", ":1.9"],
            &[":1.9", ":1.42", ":1.42"],
        ] {
            assert!(with_local(invalid)?.is_err());
        }
        Ok(())
    }

    #[test]
    fn expired_single_call_never_dispatches_or_accepts_a_late_result() {
        let dispatched = std::cell::Cell::new(false);
        let result = async_io::block_on(bounded_reply("GetUnit", Instant::now(), async {
            dispatched.set(true);
            Ok(())
        }));
        assert!(!dispatched.get());
        assert!(matches!(result, Err(NativeCallError::Failure(_))));
        for negative in [false, true] {
            let deadline = Instant::now() + Duration::from_millis(2);
            let result = async_io::block_on(bounded_reply("GetUnit", deadline, async {
                // Simulate one blocked poll that completes at the cutoff.
                while Instant::now() < deadline {
                    std::thread::yield_now();
                }
                if negative {
                    Err(NativeCallError::CredentialPeerVanished)
                } else {
                    Ok(())
                }
            }));
            assert!(matches!(result, Err(NativeCallError::Failure(_))));
        }
    }

    #[test]
    fn property_batch_preserves_primitive_and_remaining_probe_limits() {
        assert_eq!(CALL_BUDGET, Duration::from_millis(500));
        assert_eq!(PROBE_BUDGET, Duration::from_secs(2));
        for elapsed in [Duration::ZERO, Duration::from_millis(1_500)] {
            assert_eq!(batch_budget(elapsed), Ok(CALL_BUDGET));
        }
        assert_eq!(
            batch_budget(Duration::from_millis(1_999)),
            Ok(Duration::from_millis(1))
        );
        for elapsed in [PROBE_BUDGET, PROBE_BUDGET + CALL_BUDGET, Duration::MAX] {
            assert!(batch_budget(elapsed).is_err());
        }
        for budget in [Duration::ZERO, CALL_BUDGET + Duration::from_millis(1)] {
            let result = async_io::block_on(collect_properties(
                &["First"],
                vec![std::future::pending()],
                Instant::now() + budget,
            ));
            assert!(result.is_err());
        }
        for names in [&[][..], &["First", "First"][..], &["Invalid.Name"][..]] {
            assert!(validate_property_batch(names, names.len()).is_err());
        }
        assert!(validate_property_batch(&["First"], 0).is_err());
        assert!(validate_property_batch(&["First"], 2).is_err());
        let names: Vec<_> = (0..33).map(|index| format!("Field{index}")).collect();
        let names: Vec<_> = names.iter().map(String::as_str).collect();
        assert!(validate_property_batch(&names, names.len()).is_err());
    }

    #[test]
    fn property_batch_rejects_partial_failed_malformed_and_aggregate_oversize_replies()
    -> Result<(), zbus::Error> {
        let call = zbus::Message::method_call("/org/freedesktop/systemd1/unit/example", "Get")
            .build(&())?;
        let malformed =
            zbus::Message::method_return(&call.header()).build(&("private-wire-marker",))?;
        let error = zbus::Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")
            .build(&("private-wire-marker",))?;
        let denied = NativeCallError::remote(&zbus::Error::from(error), "Get");
        for second in [Ok(malformed), Err(denied)] {
            let result = async_io::block_on(collect_properties(
                &["First", "Second"],
                vec![
                    std::future::ready(Ok(property_reply(1_u32.into())?)),
                    std::future::ready(second),
                ],
                Instant::now() + CALL_BUDGET,
            ));
            assert!(matches!(result, Err(ref error) if !error.contains("private-wire-marker")));
        }
        let payload = zbus::Str::from("x".repeat(MAX_REPLY_BYTES / 2));
        let first = property_reply(OwnedVariant::from(payload))?;
        assert!(first.body().len() < MAX_REPLY_BYTES);
        let result = async_io::block_on(collect_properties(
            &["First", "Second"],
            vec![
                std::future::ready(Ok(first.clone())),
                std::future::ready(Ok(first)),
            ],
            Instant::now() + CALL_BUDGET,
        ));
        assert!(result.is_err()); // Each reply fits; their combined payload does not.
        Ok(())
    }

    #[test]
    fn delayed_batch_admission_preserves_the_parent_deadline() -> Result<(), String> {
        let now = Instant::now();
        let expiry = now + Duration::from_millis(100);
        let deadline = batch_deadline(probe_started_before(expiry)?)?;
        assert_eq!(deadline, expiry);
        assert!(batch_deadline(now + PROBE_BUDGET).is_err());
        let sent = std::cell::Cell::new(false);
        let expired = collect_properties(
            &["First"],
            vec![async {
                sent.set(true);
                Err(NativeCallError::other("unexpected dispatch"))
            }],
            now,
        );
        assert_eq!(
            async_io::block_on(expired).err(),
            Some(native_failure_label("deadline", "Get"))
        );
        assert!(!sent.get());
        Ok(())
    }

    #[test]
    fn a_stalled_batch_member_cannot_start_a_sibling_after_expiry() -> Result<(), zbus::Error> {
        let sent = std::cell::Cell::new(0);
        let requests = [property_reply(1_u32.into())?, property_reply(2_u32.into())?]
            .into_iter()
            .map(|reply| {
                let sent = &sent;
                async move {
                    sent.set(sent.get() + 1);
                    if sent.get() == 1 {
                        // A synchronous first poll can consume the whole batch window.
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok(reply)
                }
            })
            .collect();
        let result = async_io::block_on(collect_properties(
            &["First", "Second"],
            requests,
            Instant::now() + Duration::from_millis(2),
        ));
        assert!(result.is_err());
        assert!(sent.get() <= 1);
        Ok(())
    }

    #[test]
    fn property_batch_rejects_expired_pending_and_late_ready_replies() -> Result<(), zbus::Error> {
        let result = async_io::block_on(collect_properties(
            &["First"],
            vec![std::future::pending()],
            Instant::now() + Duration::from_millis(2),
        ));
        assert!(result.is_err());
        let reply = property_reply(1_u32.into())?;
        let late = async move {
            // Model a synchronous sender/decoder stalling its first poll.
            // Even a now-ready result cannot win against an expired clock.
            std::thread::sleep(Duration::from_millis(10));
            Ok(reply)
        };
        let result = async_io::block_on(collect_properties(
            &["First"],
            vec![late],
            Instant::now() + Duration::from_millis(2),
        ));
        assert!(result.is_err());
        Ok(())
    }

    #[test]
    fn native_peer_replies_bind_serial_sender_and_destination() -> zbus::Result<()> {
        let local = ":1.31";
        let owner = ":1.32";
        let call = zbus::Message::method_call("/org/linura/SleepGate1", "ProtectBeforeSleep")
            .sender(local)
            .destination(owner)
            .build(&())?;
        let reply = zbus::Message::method_return(&call.header())
            .sender(owner)
            .build(&true)?;
        let other =
            zbus::Message::method_call("/org/linura/SleepGate1", "ProtectBeforeSleep").build(&())?;
        assert!(peer_reply(&other, owner, local, reply.clone()).is_none());
        assert!(peer_reply(&call, owner, local, other).is_none());
        assert!(matches!(
            peer_reply(&call, owner, local, reply.clone()),
            Some(Ok(_))
        ));
        let denied =
            zbus::Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")
                .sender(owner)
                .build(&("denied",))?;
        for message in [reply, denied] {
            for (sender, destination) in [(owner, ":1.33"), (":1.33", local)] {
                assert!(matches!(
                    peer_reply(&call, sender, destination, message.clone()),
                    Some(Err(zbus::Error::InvalidReply))
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn restoration_exit_needs_the_exact_root_denial() -> Result<(), zbus::Error> {
        let path = "/org/linura/DisplayProtection1";
        let method = "ReadOriginal";
        let owner = ":1.31";
        let reason = "original restoration compositor exited";
        let denied = "org.freedesktop.DBus.Error.AccessDenied";
        let call = zbus::Message::method_call(path, method).build(&())?;
        let reply = |name: &str, sender: &str, text: &str| {
            zbus::Message::error(&call.header(), name)
                .sender(sender)
                .build(&(text,))
        };
        let collapsed = zbus::Error::from(reply(denied, owner, reason)?);
        assert!(matches!(
            NativeCallError::from_peer(
                &collapsed,
                NativeSessionRole::Control,
                owner,
                path,
                DISPLAY_PROTECTION_SERVICE,
                method
            ),
            NativeCallError::Failure(_)
        ));
        let error = received_error(reply(denied, owner, reason)?);
        let classify = |role, peer: &str, object: &str, interface: &str, op: &str| {
            NativeCallError::from_peer(&error, role, peer, object, interface, op).label()
        };
        let control = NativeSessionRole::Control;
        let service = DISPLAY_PROTECTION_SERVICE;
        assert_eq!(classify(control, owner, path, service, method), reason);
        for label in [
            classify(NativeSessionRole::Executor, owner, path, service, method),
            classify(control, ":1.32", path, service, method),
            classify(control, owner, "/org/linura/Other", service, method),
            classify(control, owner, path, CONTROL_SERVICE, method),
            classify(control, owner, path, service, "ReadFinalization"),
            NativeCallError::remote(&error, method).label(),
        ] {
            assert_ne!(label, reason);
        }
        for message in [
            reply(denied, ":1.9", reason)?,
            reply("org.freedesktop.DBus.Error.Failed", owner, reason)?,
            reply(denied, owner, &format!("{reason} private-wire-marker"))?,
            zbus::Message::error(&call.header(), denied)
                .sender(owner)
                .build(&(reason, 1_u32))?,
        ] {
            let label = NativeCallError::from_peer(
                &received_error(message),
                control,
                owner,
                path,
                service,
                method,
            )
            .label();
            assert!(!label.contains(reason) && !label.contains("private-wire-marker"));
        }
        Ok(())
    }

    #[test]
    fn sleep_denials_are_bounded_method_specific_hard_failures_with_closed_text()
    -> Result<(), zbus::Error> {
        let call =
            zbus::Message::method_call("/org/linura/SleepGate1", "ProtectBeforeSleep").build(&())?;
        let reply = zbus::Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")
            .build(&("private-wire-marker",))?;
        let label = "native-sleep-gate-denied stage=attestation reason=unit-contract";
        let wire_reply =
            zbus::Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")
                .build(&(label,))?;
        assert_eq!(
            NativeCallError::remote(&received_error(wire_reply), "ProtectBeforeSleep").label(),
            label
        );
        let error = zbus::Error::MethodError(
            "org.freedesktop.DBus.Error.AccessDenied".try_into()?,
            Some(label.into()),
            reply.clone(),
        );
        assert!(
            matches!(NativeCallError::remote(&error, "ProtectBeforeSleep"), NativeCallError::Failure(ref actual) if actual == label)
        );
        for method in ["ObserveLock", "Introspect", "DispatchPreparedLock"] {
            let actual = NativeCallError::remote(&error, method);
            assert!(matches!(actual, NativeCallError::Failure(_)));
            assert!(!actual.label().contains("native-sleep-gate-denied"));
        }
        for description in [
            format!("{label}\nprivate-wire-marker"),
            format!("{label} private-wire-marker"),
            "native-sleep-gate-denied stage=private-wire-marker reason=unit-contract".into(),
            "native-sleep-gate-denied stage=attestation reason=private-wire-marker".into(),
        ] {
            let error = zbus::Error::MethodError(
                "org.freedesktop.DBus.Error.AccessDenied".try_into()?,
                Some(description),
                reply.clone(),
            );
            assert_eq!(
                NativeCallError::remote(&error, "ProtectBeforeSleep").label(),
                "native session call failed: class=access-denied; stage=mechanism"
            );
        }
        let wrong_name = zbus::Error::MethodError(
            "org.example.Private".try_into()?,
            Some(label.into()),
            reply.clone(),
        );
        assert!(
            !NativeCallError::remote(&wrong_name, "ProtectBeforeSleep")
                .label()
                .contains(label)
        );
        let oversized =
            zbus::Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")
                .build(&("x".repeat(MAX_REPLY_BYTES + 1),))?;
        let error = zbus::Error::MethodError(
            "org.freedesktop.DBus.Error.AccessDenied".try_into()?,
            Some(label.into()),
            oversized,
        );
        assert_eq!(
            NativeCallError::remote(&error, "ProtectBeforeSleep").label(),
            "native session reply exceeded its size bound"
        );
        Ok(())
    }

    #[test]
    fn discovery_negatives_are_typed_method_specific_bounded_and_private() -> Result<(), zbus::Error>
    {
        for (name, method, kind) in [
            (
                "org.freedesktop.DBus.Error.NameHasNoOwner",
                "GetConnectionCredentials",
                0,
            ),
            ("org.freedesktop.DBus.Error.NameHasNoOwner", "Introspect", 1),
            ("org.freedesktop.DBus.Error.ServiceUnknown", "Introspect", 1),
            ("org.freedesktop.DBus.Error.UnknownObject", "Introspect", 2),
            (
                "org.freedesktop.DBus.Error.UnknownInterface",
                "Introspect",
                2,
            ),
            ("org.freedesktop.DBus.Error.UnknownMethod", "Introspect", 2),
        ] {
            let message =
                zbus::Message::method_call("/org/linura/SecurityOwner1", method).build(&())?;
            let error = zbus::Error::MethodError(
                name.try_into()?,
                Some("private-wire-marker".into()),
                message,
            );
            let classified = NativeCallError::remote(&error, method);
            assert!(matches!(
                (&classified, kind),
                (NativeCallError::CredentialPeerVanished, 0)
                    | (NativeCallError::EndpointPeerVanished, 1)
                    | (NativeCallError::EndpointAbsent, 2)
            ));
            assert!(!classified.label().contains("private-wire-marker"));
            for other in [
                "ObserveLock",
                "ArmApproval",
                "CheckAuthorization",
                "GetNameOwner",
                "Get",
                "GetAll",
            ] {
                assert!(matches!(
                    NativeCallError::remote(&error, other),
                    NativeCallError::Failure(_)
                ));
            }
            let oversized = zbus::Message::method_call("/org/linura/SecurityOwner1", method)
                .build(&vec![0_u8; MAX_REPLY_BYTES + 1])?;
            let error = zbus::Error::MethodError(name.try_into()?, None, oversized);
            assert!(matches!(
                NativeCallError::remote(&error, method),
                NativeCallError::Failure(_)
            ));
        }
        let disappeared = zbus::Error::FDO(Box::new(zbus::fdo::Error::NameHasNoOwner(
            "private-wire-marker".into(),
        )));
        assert!(matches!(
            NativeCallError::remote(&disappeared, "GetConnectionCredentials"),
            NativeCallError::CredentialPeerVanished
        ));
        for error in [
            zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
                "private-wire-marker".into(),
            ))),
            zbus::Error::FDO(Box::new(zbus::fdo::Error::NoReply(
                "private-wire-marker".into(),
            ))),
            zbus::Error::InvalidReply,
            zbus::Error::Failure(
                "org.freedesktop.DBus.Error.NameHasNoOwner private-wire-marker".into(),
            ),
        ] {
            for method in ["GetConnectionCredentials", "Introspect"] {
                let classified = NativeCallError::remote(&error, method);
                assert!(matches!(classified, NativeCallError::Failure(_)));
                assert!(!classified.label().contains("private-wire-marker"));
            }
        }
        Ok(())
    }

    #[test]
    fn only_the_typed_bounded_observation_pending_reply_can_settle() -> Result<(), zbus::Error> {
        let message =
            zbus::Message::method_call("/org/linura/SecurityOwner1", "ObserveLock").build(&())?;
        let pending = zbus::Error::MethodError(
            "org.linura.Private.NativeTransitionPending".try_into()?,
            Some("private-wire-marker".into()),
            message,
        );
        assert!(matches!(
            NativeCallError::remote(&pending, "ObserveLock"),
            NativeCallError::TransitionPending
        ));
        for method in [
            "ArmApproval",
            "VerifyReleased",
            "DispatchPreparedLock",
            "private-wire-marker",
        ] {
            assert!(matches!(
                NativeCallError::remote(&pending, method),
                NativeCallError::Failure(_)
            ));
        }
        for error in [
            zbus::Error::Failure(
                "org.linura.Private.NativeTransitionPending private-wire-marker".into(),
            ),
            zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
                "private-wire-marker".into(),
            ))),
            zbus::Error::FDO(Box::new(zbus::fdo::Error::NoReply(
                "private-wire-marker".into(),
            ))),
            zbus::Error::InvalidReply,
        ] {
            let classified = NativeCallError::remote(&error, "ObserveLock");
            assert!(matches!(classified, NativeCallError::Failure(_)));
            assert!(!classified.label().contains("private-wire-marker"));
        }
        let message = zbus::Message::method_call("/org/linura/SecurityOwner1", "ObserveLock")
            .build(&vec![0_u8; MAX_REPLY_BYTES + 1])?;
        let oversized = zbus::Error::MethodError(
            "org.linura.Private.NativeTransitionPending".try_into()?,
            None,
            message,
        );
        assert!(matches!(
            NativeCallError::remote(&oversized, "ObserveLock"),
            NativeCallError::Failure(_)
        ));
        Ok(())
    }

    #[test]
    fn call_diagnostics_only_expose_fixed_classes_and_stages() -> Result<(), zbus::Error> {
        for (method, stage) in [
            ("ObserveLock", "lock-observation"),
            ("Introspect", "endpoint-introspection"),
            ("ListNames", "bus-enumeration"),
            ("private-wire-marker", "mechanism"),
        ] {
            let failure = NativeCallError::other(native_failure_label("deadline", method));
            assert!(matches!(&failure, NativeCallError::Failure(_)));
            assert_eq!(
                failure.label(),
                format!("native session call failed: class=deadline; stage={stage}")
            );
        }
        for (error, category) in [
            (
                zbus::fdo::Error::AccessDenied("private-wire-marker".into()),
                "access-denied",
            ),
            (
                zbus::fdo::Error::NoReply("private-wire-marker".into()),
                "no-reply",
            ),
            (
                zbus::fdo::Error::NameHasNoOwner("private-wire-marker".into()),
                "peer-unavailable",
            ),
            (
                zbus::fdo::Error::UnknownMethod("private-wire-marker".into()),
                "unsupported",
            ),
            (
                zbus::fdo::Error::InvalidArgs("private-wire-marker".into()),
                "arguments",
            ),
            (
                zbus::fdo::Error::Failed("private-wire-marker".into()),
                "remote-failure",
            ),
        ] {
            let error = zbus::Error::FDO(Box::new(error));
            assert_eq!(
                native_call_failure(&error, "ArmApproval"),
                format!("native session call failed: class={category}; stage=approval-arm")
            );
        }
        for name in ["org.example.private_wire_marker", "private-wire-marker"] {
            assert_eq!(
                native_named_failure(name, "private-wire-marker"),
                "native session call failed: class=remote-failure; stage=mechanism"
            );
        }
        let error = zbus::Error::Failure("private-wire-marker".into());
        assert_eq!(
            native_call_failure(&error, "ConsumeApproval"),
            "native session call failed: class=remote-failure; stage=approval-consume"
        );
        for (name, category) in [
            ("org.freedesktop.DBus.Error.NoReply", "no-reply"),
            ("org.example.private_wire_marker", "remote-failure"),
        ] {
            let message =
                zbus::Message::method_call("/org/linura/Diagnostics", "Probe").build(&())?;
            let error = zbus::Error::MethodError(
                name.try_into()?,
                Some("private-wire-marker".into()),
                message,
            );
            assert_eq!(
                native_call_failure(&error, "ArmApproval"),
                format!("native session call failed: class={category}; stage=approval-arm")
            );
        }
        Ok(())
    }
}
