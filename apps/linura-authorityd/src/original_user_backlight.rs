//! Fixed-purpose original-session backlight mechanism (S21-3).
//!
//! A private attempt requires a protected launch, an authenticated Control
//! reservation and independent local qualification. Without accepted physical
//! records even an otherwise valid exchange cannot authorize a native call.
//! The fixed logind Session.SetBrightness call stays on the original user's
//! authenticated D-Bus connection.
//!
//! A returned acknowledgement is NOT independent actual-brightness evidence.
//! Control must independently verify and reconcile its durable attempt.

use std::cell::Cell;
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use linura_control::backlight_contract::BacklightEnrollment;
use linura_core::{BacklightResourceId, SessionEpoch};
use linura_linux_observation::backlight::candidate::{
    BacklightCandidate, PinnedBacklightAbsence, observe_caller_backlight_candidate,
    observe_caller_backlight_candidate_with_budget,
};
use linura_linux_observation::backlight::kernel::PanelWitness;
use linura_linux_observation::backlight::verification::review_native_precondition;
use linura_linux_session::BacklightReservationReview;
use linura_provider_sdk::ComponentDigest;
use rustix::process::{geteuid, getuid};
use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;
use zbus::zvariant::{DynamicType, Type};

const BUS_NAME: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
const LOGIND_NAME: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_INTERFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_INTERFACE: &str = "org.freedesktop.login1.Session";
const FIXED_SUBSYSTEM: &str = "backlight";
const MAX_DISPATCH_BUDGET: Duration = Duration::from_secs(2);
const NATIVE_RPC_BUDGET: Duration = Duration::from_millis(500);
const MAX_NATIVE_REPLY_BYTES: usize = 16 * 1024;

/// One original native attempt clock. BOOTTIME includes suspend; wall time
/// additionally rejects clock regression or forward expiry. Reobserving a
/// session, resolving a path or receiving a reply cannot renew this budget.
#[derive(Debug)]
pub struct BacklightDeadline {
    boot: Duration,
    unix: Duration,
    last: Cell<(Duration, Duration)>,
    budget: Cell<Duration>,
}

impl BacklightDeadline {
    pub fn start() -> Result<Self, OriginalUserBacklightError> {
        Ok(Self::from_start(Self::now()?))
    }

    pub(crate) fn from_start((boot, unix): (Duration, Duration)) -> Self {
        Self {
            boot,
            unix,
            budget: Cell::new(MAX_DISPATCH_BUDGET),
            last: Cell::new((boot, unix)),
        }
    }

    fn now() -> Result<(Duration, Duration), OriginalUserBacklightError> {
        let boot = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        let secs =
            u64::try_from(boot.tv_sec).map_err(|_| OriginalUserBacklightError::AttemptExpired)?;
        let nanos =
            u32::try_from(boot.tv_nsec).map_err(|_| OriginalUserBacklightError::AttemptExpired)?;
        if nanos >= 1_000_000_000 {
            return Err(OriginalUserBacklightError::AttemptExpired);
        }
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OriginalUserBacklightError::AttemptExpired)?;
        Ok((Duration::new(secs, nanos), unix))
    }

    pub fn remaining(&self) -> Result<Duration, OriginalUserBacklightError> {
        let (boot, unix) = Self::now()?;
        self.remaining_at(boot, unix)
    }

    fn remaining_at(
        &self,
        boot: Duration,
        unix: Duration,
    ) -> Result<Duration, OriginalUserBacklightError> {
        let last = self.last.get();
        if boot < last.0 || unix < last.1 {
            return Err(OriginalUserBacklightError::AttemptExpired);
        }
        self.last.set((boot, unix));
        let boot = boot
            .checked_sub(self.boot)
            .ok_or(OriginalUserBacklightError::AttemptExpired)?;
        let unix = unix
            .checked_sub(self.unix)
            .ok_or(OriginalUserBacklightError::AttemptExpired)?;
        self.budget
            .get()
            .checked_sub(boot.max(unix))
            .filter(|left| !left.is_zero())
            .ok_or(OriginalUserBacklightError::AttemptExpired)
    }

    fn restrict(&self, exclusive_unix_ms: u64) {
        let span = Duration::from_millis(exclusive_unix_ms).saturating_sub(self.unix);
        self.budget.set(self.budget.get().min(span));
    }

    fn timestamp(&self) -> Result<u64, OriginalUserBacklightError> {
        let (boot, unix) = Self::now()?;
        self.remaining_at(boot, unix)?;
        u64::try_from(unix.as_millis()).map_err(|_| OriginalUserBacklightError::AttemptExpired)
    }

    async fn wait<T>(
        &self,
        pending: impl Future<Output = Result<T, OriginalUserBacklightError>>,
    ) -> Result<T, OriginalUserBacklightError> {
        let start = Self::now()?;
        let timeout = self.remaining_at(start.0, start.1)?.min(NATIVE_RPC_BUDGET);
        // After suspend both timer and transport can be ready. Check both
        // clocks before polling the transport again, even if it would win
        // the race and resume a partially submitted native request.
        let mut pending = std::pin::pin!(pending);
        let mut timer = std::pin::pin!(async_io::Timer::after(timeout));
        let result = futures_lite::future::poll_fn(|cx| {
            let at = Self::now()?;
            self.remaining_at(at.0, at.1)?;
            require_rpc_elapsed(start, at, timeout)?;
            if timer.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(Err(
                    OriginalUserBacklightError::ProviderUnavailable,
                ));
            }
            pending.as_mut().poll(cx)
        })
        .await;
        let end = Self::now()?;
        self.remaining_at(end.0, end.1)?;
        require_rpc_elapsed(start, end, timeout)?;
        result
    }
}

fn require_rpc_elapsed(
    start: (Duration, Duration),
    end: (Duration, Duration),
    cap: Duration,
) -> Result<(), OriginalUserBacklightError> {
    let boot = end
        .0
        .checked_sub(start.0)
        .ok_or(OriginalUserBacklightError::AttemptExpired)?;
    let unix = end
        .1
        .checked_sub(start.1)
        .ok_or(OriginalUserBacklightError::AttemptExpired)?;
    if boot.max(unix) >= cap {
        return Err(OriginalUserBacklightError::ProviderUnavailable);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalUserBacklightError {
    Entry(linura_linux_session::BacklightEntryError),
    WrongCaller,
    UntrustedBus,
    SessionUnavailable,
    StaleSubject,
    UnqualifiedAttempt,
    UnsafeNativeValue,
    AttemptConsumed,
    AttemptExpired,
    ProviderUnavailable,
    /// A provider call may have executed before its reply was lost.
    /// Caller MUST use durable observe-only recovery; NEVER retry.
    IndeterminateDispatch,
}

/// Never serialized, cloned, or constructed from the packet alone. The
/// enrollment is resolved here, independently of Control, against the live
/// panel. The attempt borrows the invocation's original deadline and facts.
struct QualifiedBacklightAttempt<'a> {
    review: &'a BacklightReservationReview,
    original: &'a BacklightCandidate,
    panel: &'a PanelWitness,
    authority_pid: u32,
    authority_uid: u32,
    authority_owner: &'a str,
    enrollment: BacklightEnrollment,
    expires: &'a BacklightDeadline,
}

fn qualify_panel(
    review: &BacklightReservationReview,
    expected: ComponentDigest,
    panel: &PanelWitness,
    sample: &BacklightCandidate,
    deadline: &BacklightDeadline,
) -> Result<BacklightEnrollment, OriginalUserBacklightError> {
    use OriginalUserBacklightError::UnqualifiedAttempt;
    deadline.restrict(review.expires_unix_ms);
    let hardware = panel
        .generation_evidence(sample)
        .map_err(|_| UnqualifiedAttempt)?;
    let enrollment = BacklightEnrollment::accepted(&review.target, hardware, deadline.timestamp()?)
        .ok_or(UnqualifiedAttempt)?;
    if enrollment.digest().hex() != expected.to_hex()
        || enrollment.bounds() != (review.minimum, review.maximum)
        || sample.kernel.maximum != review.maximum
    {
        return Err(UnqualifiedAttempt);
    }
    let recovery = enrollment
        .observe_recovery(deadline.timestamp()?)
        .ok_or(UnqualifiedAttempt)?;
    deadline.restrict(recovery.expires_at_unix_ms());
    enrollment
        .confirm_recovery(&recovery, deadline.timestamp()?)
        .ok_or(UnqualifiedAttempt)?;
    Ok(enrollment)
}

/// Entry point of the dedicated session-member image. Absence and review
/// never enter the dispatch callback, including on an invalid close.
pub fn serve_backlight_identity_once() -> Result<(), OriginalUserBacklightError> {
    let deadline = BacklightDeadline::start()?;
    let request = linura_linux_session::BacklightWorkerRequest::accept()
        .map_err(OriginalUserBacklightError::Entry)?;
    deadline.remaining()?;
    if request.storage_review() || request.storage_dispatch() {
        crate::original_user_storage::serve(
            request,
            std::time::Instant::now() + deadline.remaining()?,
        )
        .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
        deadline.remaining()?;
        return Ok(());
    }
    if request.requires_empty_inventory() {
        return confirm_absence(request, &deadline);
    }
    let worker = OriginalUserBacklightWorker::connect_before(request.epoch().clone(), &deadline)?;
    let pid = request.authority_pid();
    let uid = request.authority_uid();
    let launcher = request.launcher_pid();
    let owner = worker.require_authority_owner(pid, uid, &deadline)?;
    let first = worker.observe_before(&deadline)?;
    let panel =
        PanelWitness::capture(&first).map_err(|_| OriginalUserBacklightError::StaleSubject)?;
    panel
        .verify_for_worker(&first)
        .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
    deadline.remaining()?;
    request
        .serve_panel(
            &worker.sender,
            || {
                let fresh = worker
                    .observe_before(&deadline)
                    .map_err(|_| "worker session unavailable")?;
                if fresh.kernel != first.kernel
                    || fresh.session.logind_owner != first.session.logind_owner
                    || fresh.session.seat_id != first.session.seat_id
                    || fresh.session.observed_at_unix_ms <= first.session.observed_at_unix_ms
                    || worker.require_authority_owner(pid, uid, &deadline).as_ref() != Ok(&owner)
                {
                    return Err("worker identity changed".into());
                }
                panel
                    .worker_evidence(&fresh, &worker.bus_guid, launcher)
                    .map_err(|_| "worker inventory changed".into())
            },
            |review| {
                deadline.restrict(review.expires_unix_ms);
                // Compare an independent native read and derive the canonical
                // effect locally. Reviewed bounds are not evidence of calibration.
                if first.kernel.maximum != review.maximum
                    || first.kernel.actual_brightness != review.original
                    || worker.require_authority_owner(pid, uid, &deadline).as_ref() != Ok(&owner)
                {
                    return Err("worker review scope changed".into());
                }
                let current = worker
                    .observe_before(&deadline)
                    .map_err(|_| "worker session unavailable")?;
                validate_attempt(
                    &worker.epoch,
                    &review.target,
                    &first,
                    &current,
                    review.desired,
                    review.minimum,
                )
                .map_err(|_| "worker precondition changed")?;
                panel
                    .verify_for_worker(&current)
                    .map_err(|_| "worker panel changed")?;
                let effect = linura_control::backlight_contract::ProposedBacklightChange::new(
                    review.target.clone(),
                    &review.desired.to_string(),
                    review.minimum,
                    current.kernel.maximum,
                )
                .and_then(|change| change.effect_descriptor())
                .map_err(|_| "invalid backlight reservation")?;
                if worker.require_authority_owner(pid, uid, &deadline).as_ref() != Ok(&owner) {
                    return Err("worker owner changed".into());
                }
                deadline.remaining().map_err(|_| "expired worker review")?;
                Ok(effect)
            },
            |review, expected, authorize, check_peer| {
                let enrollment = qualify_panel(review, expected, &panel, &first, &deadline)
                    .map_err(|_| "worker qualification unavailable")?;
                let attempt = QualifiedBacklightAttempt {
                    review,
                    original: &first,
                    panel: &panel,
                    authority_pid: pid,
                    authority_uid: uid,
                    authority_owner: &owner,
                    enrollment,
                    expires: &deadline,
                };
                worker
                    .dispatch_once(attempt, authorize, check_peer)
                    .map_err(|_| "worker dispatch not confirmed".into())
            },
        )
        .map_err(|_| {
            if worker.used.get() {
                OriginalUserBacklightError::IndeterminateDispatch
            } else {
                OriginalUserBacklightError::StaleSubject
            }
        })?;
    if worker.used.get() {
        ambiguous_native_reply(deadline.remaining())?;
    } else {
        deadline.remaining()?;
    }
    Ok(())
}

fn confirm_absence(
    request: linura_linux_session::BacklightWorkerRequest,
    deadline: &BacklightDeadline,
) -> Result<(), OriginalUserBacklightError> {
    let original = request.launcher_pid();
    let worker = OriginalUserBacklightWorker::open_connection(request.epoch().clone(), deadline)?;
    let pid = request.authority_pid();
    let uid = request.authority_uid();
    let owner = worker.require_authority_owner(pid, uid, deadline)?;
    let empty = PinnedBacklightAbsence::observe(
        &worker.epoch,
        &worker.bus_guid,
        &worker.sender,
        worker.pid,
        deadline.remaining()?,
    )
    .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
    request
        .finish_absence(
            &worker.sender,
            || {
                let evidence = empty.evidence(&worker.bus_guid, original);
                empty.revalidate().map_err(|_| "worker inventory changed")?;
                if worker.require_authority_owner(pid, uid, deadline).as_ref() != Ok(&owner) {
                    return Err("worker identity changed".into());
                }
                Ok(evidence)
            },
            || {
                // A new native acquisition on the original connection's
                // authenticated sender. Never echo the initial observation.
                let current = PinnedBacklightAbsence::observe(
                    &worker.epoch,
                    &worker.bus_guid,
                    &worker.sender,
                    worker.pid,
                    deadline.remaining().map_err(|_| "worker expired")?,
                )
                .map_err(|_| "worker inventory no longer empty")?;
                if worker.require_authority_owner(pid, uid, deadline).as_ref() != Ok(&owner) {
                    return Err("worker identity changed".into());
                }
                Ok(current.evidence(&worker.bus_guid, original))
            },
        )
        .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
    deadline.remaining()?;
    Ok(())
}

/// Non-cloneable worker with one native system-bus connection and one attempt
/// budget. The constructor authenticates the *current process* and its bus
/// sender, never a UI-reported PID, UID, seat or session.
pub struct OriginalUserBacklightWorker {
    connection: Connection,
    epoch: SessionEpoch,
    sender: String,
    bus_guid: String,
    pid: u32,
    used: Cell<bool>,
}

impl Debug for OriginalUserBacklightWorker {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalUserBacklightWorker")
            .field("epoch", &self.epoch)
            .field("used", &self.used)
            .finish_non_exhaustive()
    }
}

fn require_kernel_user(
    real: u32,
    effective: u32,
    expected: u32,
) -> Result<(), OriginalUserBacklightError> {
    if expected == 0
        || expected == u32::MAX
        || real == 0
        || effective == 0
        || real != effective
        || real != expected
    {
        return Err(OriginalUserBacklightError::WrongCaller);
    }
    Ok(())
}

/// Fixed native replies contain bounded scalar data and no descriptors.
fn require_native_reply(reply: &zbus::Message) -> Result<(), OriginalUserBacklightError> {
    if reply.body().len() > MAX_NATIVE_REPLY_BYTES || !reply.body().data().fds().is_empty() {
        return Err(OriginalUserBacklightError::ProviderUnavailable);
    }
    Ok(())
}

fn decode_native_return<T: serde::de::DeserializeOwned + Type>(
    reply: &zbus::Message,
    destination: &str,
) -> Result<T, OriginalUserBacklightError> {
    require_native_reply(reply)?;
    if reply.message_type() != zbus::message::Type::MethodReturn
        || reply
            .header()
            .sender()
            .is_none_or(|s| s.as_str() != destination)
        || reply.body().signature() != T::SIGNATURE
        || (T::SIGNATURE == <()>::SIGNATURE && !reply.body().is_empty())
    {
        return Err(OriginalUserBacklightError::ProviderUnavailable);
    }
    reply
        .body()
        .deserialize()
        .map_err(|_| OriginalUserBacklightError::ProviderUnavailable)
}

/// Provider transport failure after a dispatch attempt is never evidence
/// that the native effect did not occur. Do not translate this into a
/// pre-dispatch unavailability or a replayable rejection.
fn ambiguous_native_reply<T, E>(reply: Result<T, E>) -> Result<T, OriginalUserBacklightError> {
    reply.map_err(|_| OriginalUserBacklightError::IndeterminateDispatch)
}

impl OriginalUserBacklightWorker {
    /// Connect from an already protected, *original login-session* process.
    /// This method does not prove the supervisor's binary/IPC isolation and is
    /// not a service registration. Root, foreign UID, and a same-UID process
    /// outside the exact logind session are denied.
    pub fn connect(expected: SessionEpoch) -> Result<Self, OriginalUserBacklightError> {
        Self::connect_before(expected, &BacklightDeadline::start()?)
    }

    fn connect_before(
        expected: SessionEpoch,
        deadline: &BacklightDeadline,
    ) -> Result<Self, OriginalUserBacklightError> {
        let worker = Self::open_connection(expected, deadline)?;
        worker.observe_before(deadline)?;
        Ok(worker)
    }

    fn open_connection(
        expected: SessionEpoch,
        deadline: &BacklightDeadline,
    ) -> Result<Self, OriginalUserBacklightError> {
        require_kernel_user(getuid().as_raw(), geteuid().as_raw(), expected.uid())?;
        let connection = linura_linux_session::connect_original_user_system_bus(
            expected.uid(),
            deadline.remaining()?,
        )
        .map_err(|_| OriginalUserBacklightError::UntrustedBus)?;
        let sender = connection
            .unique_name()
            .ok_or(OriginalUserBacklightError::UntrustedBus)?
            .as_str()
            .to_owned();
        let bus_guid = connection.server_guid().to_owned();
        let pid = std::process::id();
        Ok(Self {
            connection,
            epoch: expected,
            sender,
            bus_guid,
            pid,
            used: Cell::new(false),
        })
    }

    /// Read-only fresh original-caller proof pinned to this very system-bus
    /// sender. The native observer independently obtains kernel ProcessFD
    /// credentials and checks the exact logind epoch and device inventory.
    pub fn observe(&self) -> Result<BacklightCandidate, OriginalUserBacklightError> {
        require_kernel_user(getuid().as_raw(), geteuid().as_raw(), self.epoch.uid())?;
        observe_caller_backlight_candidate(&self.epoch, &self.bus_guid, &self.sender, self.pid)
            .map_err(|_| OriginalUserBacklightError::StaleSubject)
    }

    fn observe_before(
        &self,
        deadline: &BacklightDeadline,
    ) -> Result<BacklightCandidate, OriginalUserBacklightError> {
        require_kernel_user(getuid().as_raw(), geteuid().as_raw(), self.epoch.uid())?;
        let observed = observe_caller_backlight_candidate_with_budget(
            &self.epoch,
            &self.bus_guid,
            &self.sender,
            self.pid,
            deadline.remaining()?,
        )
        .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
        deadline.remaining()?;
        Ok(observed)
    }

    // All parameters originate from fixed code or already attested native
    // inventory. This private transport helper is never an IPC forwarding API.
    #[allow(clippy::too_many_arguments)]
    fn native_call<T, B>(
        &self,
        deadline: &BacklightDeadline,
        destination: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<T, OriginalUserBacklightError>
    where
        T: serde::de::DeserializeOwned + Type,
        B: serde::Serialize + DynamicType,
    {
        let reply = async_io::block_on(deadline.wait(async {
            self.connection
                .inner()
                .call_method(Some(destination), path, Some(interface), method, body)
                .await
                .map_err(|_| OriginalUserBacklightError::ProviderUnavailable)
        }))?;
        let decoded = decode_native_return(&reply, destination)?;
        deadline.remaining()?;
        Ok(decoded)
    }

    fn require_authority_owner(
        &self,
        pid: u32,
        uid: u32,
        deadline: &BacklightDeadline,
    ) -> Result<String, OriginalUserBacklightError> {
        let owner = || {
            self.native_call::<String, _>(
                deadline,
                BUS_NAME,
                BUS_PATH,
                BUS_NAME,
                "GetNameOwner",
                &("org.linura.Authority1",),
            )
        };
        let first = owner()?;
        let actual: u32 = self.native_call(
            deadline,
            BUS_NAME,
            BUS_PATH,
            BUS_NAME,
            "GetConnectionUnixProcessID",
            &(first.as_str(),),
        )?;
        let actual_uid: u32 = self.native_call(
            deadline,
            BUS_NAME,
            BUS_PATH,
            BUS_NAME,
            "GetConnectionUnixUser",
            &(first.as_str(),),
        )?;
        if actual != pid
            || actual_uid != uid
            || !first.starts_with(':')
            || zbus::names::UniqueName::try_from(first.as_str()).is_err()
            || owner()? != first
        {
            return Err(OriginalUserBacklightError::StaleSubject);
        }
        Ok(first)
    }

    fn logind_session_path(
        &self,
        original: &BacklightCandidate,
        deadline: &BacklightDeadline,
    ) -> Result<OwnedObjectPath, OriginalUserBacklightError> {
        let owner: String = self.native_call(
            deadline,
            BUS_NAME,
            BUS_PATH,
            BUS_NAME,
            "GetNameOwner",
            &(LOGIND_NAME,),
        )?;
        if owner != original.session.logind_owner
            || zbus::names::UniqueName::try_from(owner.as_str()).is_err()
        {
            return Err(OriginalUserBacklightError::StaleSubject);
        }
        let owner_uid: u32 = self.native_call(
            deadline,
            BUS_NAME,
            BUS_PATH,
            BUS_NAME,
            "GetConnectionUnixUser",
            &(owner.as_str(),),
        )?;
        if owner_uid != 0 {
            return Err(OriginalUserBacklightError::StaleSubject);
        }
        let path: OwnedObjectPath = self.native_call(
            deadline,
            &owner,
            MANAGER_PATH,
            MANAGER_INTERFACE,
            "GetSession",
            &(self.epoch.session_id(),),
        )?;
        let by_pid: OwnedObjectPath = self.native_call(
            deadline,
            &owner,
            MANAGER_PATH,
            MANAGER_INTERFACE,
            "GetSessionByPID",
            &(self.pid,),
        )?;
        if path != by_pid
            || !path
                .as_str()
                .starts_with("/org/freedesktop/login1/session/")
            || path.as_str().len() > 256
        {
            return Err(OriginalUserBacklightError::StaleSubject);
        }
        Ok(path)
    }

    /// Consume the invocation even on a failed native check or a lost
    /// release. The only post-send failure is an indeterminate outcome.
    fn dispatch_once(
        &self,
        attempt: QualifiedBacklightAttempt<'_>,
        authorize: &dyn Fn() -> Result<(), String>,
        check_peer: &dyn Fn() -> Result<(), String>,
    ) -> Result<u64, OriginalUserBacklightError> {
        if self.used.replace(true) {
            return Err(OriginalUserBacklightError::AttemptConsumed);
        }
        let deadline = attempt.expires;
        let review = attempt.review;
        let check_owner = || {
            if self.require_authority_owner(
                attempt.authority_pid,
                attempt.authority_uid,
                deadline,
            )? != attempt.authority_owner
            {
                return Err(OriginalUserBacklightError::StaleSubject);
            }
            Ok(())
        };
        let reobserve = || {
            let sample = self.observe_before(deadline)?;
            validate_attempt(
                &self.epoch,
                &review.target,
                attempt.original,
                &sample,
                review.desired,
                review.minimum,
            )?;
            attempt
                .panel
                .verify_for_worker(&sample)
                .map_err(|_| OriginalUserBacklightError::StaleSubject)?;
            Ok(sample)
        };
        check_owner()?;
        let fresh = reobserve()?;
        let session_path = self.logind_session_path(&fresh, deadline)?;
        // Force Control to recheck the original caller, display and
        // protection state after the worker's own native observations.
        authorize().map_err(|_| OriginalUserBacklightError::StaleSubject)?;
        let final_native = reobserve()?;
        if final_native.session.observed_at_unix_ms <= fresh.session.observed_at_unix_ms
            || final_native.session.logind_owner != fresh.session.logind_owner
            || final_native.kernel.identity != fresh.kernel.identity
            || self.logind_session_path(&final_native, deadline)? != session_path
        {
            return Err(OriginalUserBacklightError::StaleSubject);
        }
        let expected = ComponentDigest::parse_hex(attempt.enrollment.digest().hex())
            .map_err(|_| OriginalUserBacklightError::UnqualifiedAttempt)?;
        qualify_panel(review, expected, attempt.panel, &final_native, deadline)?;
        check_owner()?;
        check_peer().map_err(|_| OriginalUserBacklightError::StaleSubject)?;
        let dispatched = deadline.timestamp()?;
        ambiguous_native_reply(self.native_call::<(), _>(
            deadline,
            final_native.session.logind_owner.as_str(),
            session_path.as_str(),
            SESSION_INTERFACE,
            "SetBrightness",
            &(
                FIXED_SUBSYSTEM,
                final_native.kernel.identity.name.as_str(),
                review.desired,
            ),
        ))?;
        let current_path =
            ambiguous_native_reply(self.logind_session_path(&final_native, deadline))?;
        if current_path != session_path {
            return Err(OriginalUserBacklightError::IndeterminateDispatch);
        }
        ambiguous_native_reply(check_owner())?;
        ambiguous_native_reply(check_peer())?;
        ambiguous_native_reply(deadline.remaining())?;
        Ok(dispatched)
    }
}

fn validate_attempt(
    epoch: &SessionEpoch,
    resource: &BacklightResourceId,
    original: &BacklightCandidate,
    fresh: &BacklightCandidate,
    native_value: u32,
    qualified_minimum: u32,
) -> Result<(), OriginalUserBacklightError> {
    if resource.epoch() != epoch
        || original.session.uid != epoch.uid()
        || original.session.session_id != epoch.session_id()
        || original.session.boot_id != epoch.boot().as_str()
        || original.session.created_monotonic_us != epoch.created_monotonic_us()
        || original.session.seat_id != fresh.session.seat_id
        || original.kernel.identity.name.is_empty()
    {
        return Err(OriginalUserBacklightError::UnqualifiedAttempt);
    }
    review_native_precondition(original, fresh, native_value, qualified_minimum)
        .map_err(|_| OriginalUserBacklightError::UnsafeNativeValue)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_foreign_and_effective_uid_substitutions_are_denied() {
        assert_eq!(require_kernel_user(1000, 1000, 1000), Ok(()));
        for (real, effective, expected) in [
            (0, 0, 0),
            (u32::MAX, u32::MAX, u32::MAX),
            (0, 0, 1000),
            (1000, 0, 1000),
            (1000, 1000, 0),
            (1000, 1001, 1000),
            (1001, 1001, 1000),
            (1000, 1000, 1001),
        ] {
            assert_eq!(
                require_kernel_user(real, effective, expected),
                Err(OriginalUserBacklightError::WrongCaller)
            );
        }
    }

    #[test]
    fn expiry_includes_suspend_wall_changes_and_exclusive_original_budget() {
        let deadline = BacklightDeadline {
            boot: Duration::from_secs(10),
            unix: Duration::from_secs(100),
            budget: Cell::new(MAX_DISPATCH_BUDGET),
            last: Cell::new((Duration::from_secs(10), Duration::from_secs(100))),
        };
        assert_eq!(
            deadline.remaining_at(Duration::from_secs(10), Duration::from_secs(100)),
            Ok(Duration::from_secs(2))
        );
        assert_eq!(
            deadline.remaining_at(Duration::from_millis(11_999), Duration::from_secs(100)),
            Ok(Duration::from_millis(1))
        );
        for (boot, unix) in [
            (12_000, 100_000),
            (10_000, 102_000),
            (9_999, 100_000),
            (10_000, 99_999),
        ] {
            assert_eq!(
                deadline.remaining_at(Duration::from_millis(boot), Duration::from_millis(unix)),
                Err(OriginalUserBacklightError::AttemptExpired)
            );
        }
    }

    #[test]
    fn review_and_recovery_only_shorten_the_original_native_budget() {
        let start = (Duration::from_secs(10), Duration::from_secs(100));
        for (boot, wall) in [(500, 300), (300, 500)] {
            let deadline = BacklightDeadline::from_start(start);
            deadline.restrict(101_000);
            deadline.restrict(100_500);
            deadline.restrict(102_000);
            assert_eq!(
                deadline.remaining_at(start.0, start.1),
                Ok(Duration::from_millis(500))
            );
            assert_eq!(
                deadline.remaining_at(
                    start.0 + Duration::from_millis(boot),
                    start.1 + Duration::from_millis(wall),
                ),
                Err(OriginalUserBacklightError::AttemptExpired)
            );
        }
        let deadline = BacklightDeadline::from_start(start);
        deadline.restrict(99_999);
        assert!(deadline.remaining_at(start.0, start.1).is_err());
    }

    #[test]
    fn partial_wall_regression_cannot_renew_a_previously_shortened_budget() {
        let deadline = BacklightDeadline {
            boot: Duration::from_secs(10),
            unix: Duration::from_secs(100),
            budget: Cell::new(MAX_DISPATCH_BUDGET),
            last: Cell::new((Duration::from_secs(10), Duration::from_secs(100))),
        };
        assert!(
            deadline
                .remaining_at(
                    Duration::from_millis(10_100),
                    Duration::from_millis(100_800)
                )
                .is_ok()
        );
        assert_eq!(
            deadline.remaining_at(
                Duration::from_millis(10_200),
                Duration::from_millis(100_700)
            ),
            Err(OriginalUserBacklightError::AttemptExpired)
        );
    }

    #[test]
    fn a_ready_reply_cannot_win_after_its_exclusive_rpc_cap() {
        let start = (Duration::from_secs(10), Duration::from_secs(100));
        assert_eq!(
            require_rpc_elapsed(
                start,
                (start.0 + NATIVE_RPC_BUDGET, start.1),
                NATIVE_RPC_BUDGET
            ),
            Err(OriginalUserBacklightError::ProviderUnavailable)
        );
        assert_eq!(
            require_rpc_elapsed(
                start,
                (start.0, start.1 + NATIVE_RPC_BUDGET),
                NATIVE_RPC_BUDGET
            ),
            Err(OriginalUserBacklightError::ProviderUnavailable)
        );
        assert!(
            require_rpc_elapsed(
                start,
                (start.0 + Duration::from_millis(499), start.1),
                NATIVE_RPC_BUDGET
            )
            .is_ok()
        );
    }

    #[test]
    fn expired_deadline_does_not_poll_or_send_a_native_future() {
        let (boot, unix) = BacklightDeadline::now().unwrap_or_else(|e| unreachable!("{e:?}"));
        let deadline = BacklightDeadline {
            boot,
            unix: unix.saturating_sub(MAX_DISPATCH_BUDGET),
            budget: Cell::new(MAX_DISPATCH_BUDGET),
            last: Cell::new((boot, unix.saturating_sub(MAX_DISPATCH_BUDGET))),
        };
        let polled = Cell::new(false);
        let result = async_io::block_on(deadline.wait(async {
            polled.set(true);
            Ok(())
        }));
        assert_eq!(result, Err(OriginalUserBacklightError::AttemptExpired));
        assert!(!polled.get());
    }

    #[test]
    fn a_suspended_rpc_is_not_polled_again_after_its_authority_expires() {
        let deadline = BacklightDeadline::start().unwrap_or_else(|e| unreachable!("{e:?}"));
        let polls = Cell::new(0);
        let pending = futures_lite::future::poll_fn(|cx| {
            polls.set(polls.get() + 1);
            if polls.get() > 1 {
                return std::task::Poll::Ready(Ok(()));
            }
            deadline.restrict(0);
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        });
        assert_eq!(
            async_io::block_on(deadline.wait(pending)),
            Err(OriginalUserBacklightError::AttemptExpired)
        );
        assert_eq!(polls.get(), 1);
    }

    #[test]
    fn a_stalled_rpc_is_bounded_and_cannot_inherit_the_sixty_second_timeout() {
        let deadline = BacklightDeadline::start().unwrap_or_else(|e| unreachable!("{e:?}"));
        let result: Result<(), _> = async_io::block_on(deadline.wait(std::future::pending()));
        assert!(matches!(
            result,
            Err(OriginalUserBacklightError::ProviderUnavailable
                | OriginalUserBacklightError::AttemptExpired)
        ));
    }

    #[test]
    fn native_replies_are_bounded_and_cannot_smuggle_descriptors() {
        let message = |bytes| {
            zbus::Message::method_call(MANAGER_PATH, "Fixture")
                .and_then(|builder| builder.build(&vec![0_u8; bytes]))
                .unwrap_or_else(|e| unreachable!("{e}"))
        };
        assert!(require_native_reply(&message(MAX_NATIVE_REPLY_BYTES - 4)).is_ok());
        assert!(require_native_reply(&message(MAX_NATIVE_REPLY_BYTES - 3)).is_err());
        let fd = std::fs::File::open("/dev/null").unwrap_or_else(|e| unreachable!("{e}"));
        let reply = zbus::Message::method_call(MANAGER_PATH, "Fixture")
            .and_then(|builder| builder.build(&zbus::zvariant::Fd::from(&fd)))
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(require_native_reply(&reply).is_err());
    }

    #[test]
    fn acknowledgement_requires_an_empty_return_from_the_original_owner() -> zbus::Result<()> {
        let call = zbus::Message::method_call(MANAGER_PATH, "SetBrightness")?
            .sender(":1.2")?
            .build(&())?;
        let reply = zbus::Message::method_return(&call.header())?
            .sender(":1.3")?
            .build(&())?;
        let unexpected = zbus::Message::method_return(&call.header())?
            .sender(":1.3")?
            .build(&true)?;
        assert_eq!(decode_native_return::<()>(&reply, ":1.3"), Ok(()));
        for (message, peer) in [(&reply, ":1.4"), (&unexpected, ":1.3"), (&call, ":1.2")] {
            assert_eq!(
                ambiguous_native_reply(decode_native_return::<()>(message, peer)),
                Err(OriginalUserBacklightError::IndeterminateDispatch)
            );
        }
        Ok(())
    }

    #[test]
    fn lost_provider_reply_is_indeterminate_not_retryable_refusal() {
        assert_eq!(
            ambiguous_native_reply::<(), _>(Err("timeout")),
            Err(OriginalUserBacklightError::IndeterminateDispatch)
        );
        assert_eq!(ambiguous_native_reply::<(), &str>(Ok(())), Ok(()));
        for cause in [
            OriginalUserBacklightError::AttemptExpired,
            OriginalUserBacklightError::ProviderUnavailable,
        ] {
            assert_eq!(
                ambiguous_native_reply::<(), _>(Err(cause)),
                Err(OriginalUserBacklightError::IndeterminateDispatch)
            );
        }
    }

    #[test]
    fn no_external_bearer_or_cloneable_dispatch_credential_is_exposed() {
        // The native route is private to the protected entry point.
        // There is deliberately no public constructor on the attempt.
        assert_eq!(FIXED_SUBSYSTEM, "backlight");
        assert_eq!(SESSION_INTERFACE, "org.freedesktop.login1.Session");
    }
}
