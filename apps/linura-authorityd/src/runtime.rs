use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::{Arc, Mutex};

use linura_control::{
    MANAGED_SYSTEMD_CAPABILITY, MANAGED_SYSTEMD_INTENT_ORIGIN, MANAGED_SYSTEMD_PROVIDER,
    ManagedLifecycleControl, PlanPreviewControl, ProtectiveLockSettingsControl, managed_request_id,
};
use linura_core::{CapabilityId, IntentId, PrincipalId, ProviderId, RequestId, SemanticReason};
use linura_dbus::{
    Authority1BacklightContext, Authority1Context, Authority1Handler, Authority1ManagedRequest,
    Authority1SessionContext,
};
use linura_executor_systemd::{ManagedActiveState, ManagedUnitName};
use linura_linux_observation::{LogindSessionObserver, SystemdObserver};
use linura_linux_session::{
    NativeDisplayObserver, NativeLockObserver, NativePowerPermissionObserver, NativeSessionChannel,
    NativeSleepEntryObserver,
};
use linura_observation_control::ObservationCoordinator;
use linura_persistence_sqlite::{
    SqliteApprovedRequestJournal, SqliteIdleAdvisoryPreferenceStore, SqliteIntegrityKey,
    SqliteProtectiveLockSettingStore, SqliteTransactionStore, is_physical_storage_exhaustion,
};
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::Observer;
use linura_transaction::{
    AbortRequest, TransactionAuthorityKey, TransactionState, TransactionStore,
    TransactionStoreError, digest_parts,
};

use crate::session_adapter::{FreshSessionVerifier, SessionExecutorClient};
use crate::session_approval::NativeSessionApprovalAuthorizer;
use crate::systemd_adapter::{FreshSystemdVerifier, SystemdExecutorClient};

const DEFAULT_STATE_DIR: &str = "/var/lib/linura-authority";
const STATE_DIR_ENV: &str = "LINURA_AUTHORITY_STATE_DIR";
const AUTHORITY_KEY_FILE: &str = "transaction-authority.key";
const INTEGRITY_KEY_FILE: &str = "sqlite-integrity.key";
const DATABASE_FILE: &str = "authority.sqlite3";
const REQUEST_JOURNAL_KEY_FILE: &str = "approved-request-integrity.key";
const REQUEST_JOURNAL_FILE: &str = "approved-requests.sqlite3";
const PROTECTIVE_SETTING_AUTHORITY_KEY_FILE: &str = "protective-lock-authority.key";
const PROTECTIVE_SETTING_INTEGRITY_KEY_FILE: &str = "protective-lock-integrity.key";
const PROTECTIVE_SETTING_FILE: &str = "protective-lock-settings.sqlite3";
const IDLE_ADVISORY_INTEGRITY_KEY_FILE: &str = "idle-advisory-integrity.key";
const IDLE_ADVISORY_FILE: &str = "idle-advisory-settings.sqlite3";
const SECRET_BYTES: usize = 32;
const MAX_REASON_BYTES: usize = 1024;
const SECRET_INSTALL_ATTEMPTS: u32 = 32;

#[derive(Debug)]
pub(crate) struct ManagedRuntime {
    control: Arc<Mutex<ManagedLifecycleControl<SqliteTransactionStore>>>,
    executor: SystemdExecutorClient,
    verifier: FreshSystemdVerifier,
    session_channel: NativeSessionChannel,
    session_executor: SessionExecutorClient,
    session_verifier: FreshSessionVerifier,
    sleep_monitor: linura_control::NativeSleepGateMonitor,
    // Advisory configuration is deliberately nonessential to the security-
    // critical S17 authority. Its corruption disables only this feature.
    idle_preferences: Option<SqliteIdleAdvisoryPreferenceStore>,
}

impl ManagedRuntime {
    #[cfg(feature = "s21-display-qualification")]
    fn qualified_display_decision(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
        action: linura_control::DisplayContinuationAction,
    ) -> Result<linura_protocol::DisplayLayoutReceipt, String> {
        crate::s21_qualification::require_guest()?;
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        let mut control = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?;
        self.session_channel
            .with_display_decision_peer(&approval.principal, || {
                control
                    .decide_display_layout(
                        context.principal,
                        context.actor,
                        &request_id,
                        action,
                        &approval,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                    )
                    .map_err(|e| e.to_string())
            })
    }

    fn require_own_idle_preference_session(
        &mut self,
        context: &Authority1SessionContext,
    ) -> Result<u32, String> {
        let uid = own_uid(&context.principal)?;
        let sample = self.session_channel.observe_current_lock(uid, 1)?;
        let lock = linura_core::SessionLockId::from_resource(&sample.resource)
            .map_err(|error| error.to_string())?;
        let native = self
            .session_verifier
            .transitions
            .observe_authoritative(
                &lock
                    .epoch()
                    .resource_id()
                    .map_err(|error| error.to_string())?,
                &CapabilityId::new(linura_linux_observation::LOGIND_SESSION_CAPABILITY)
                    .map_err(|error| error.to_string())?,
            )
            .map_err(|error| error.to_string())?;
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "idle preference clock unavailable")?
                .as_millis(),
        )
        .map_err(|_| "idle preference clock overflow")?;
        sample
            .require_current(now)
            .map_err(|error| error.to_string())?;
        linura_control::SessionSafetyReview::review(
            &context.principal,
            lock.epoch(),
            linura_control::SessionAction::Lock,
            &native,
            now,
        )
        .map_err(|error| error.to_string())?;
        Ok(uid)
    }

    pub(crate) fn open(
        state_dir: &Path,
        connect_control: impl FnOnce() -> Result<NativeSessionChannel, String>,
    ) -> Result<
        (
            Self,
            crate::sleep_gate::NativeSleepGate,
            zbus::blocking::Connection,
        ),
        String,
    > {
        prepare_state_dir(state_dir)?;
        // Separate provisioned key and database: retained structured requests
        // are historical material, never approval or privileged credentials.
        let journal_key = load_or_create_secret(&state_dir.join(REQUEST_JOURNAL_KEY_FILE))?;
        let journal = SqliteApprovedRequestJournal::open(
            state_dir.join(REQUEST_JOURNAL_FILE),
            SqliteIntegrityKey::new(journal_key).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("cannot open approved structured request journal: {error}"))?;

        // The Control connection claims Authority1, which makes the Type=dbus
        // unit ready. Let cold journal refusal complete before claiming it.
        // Keep transaction recovery behind the existing singleton bus name.
        let channel = connect_control()?;
        let connection = channel.service_connection();
        let authority_bytes = load_or_create_secret(&state_dir.join(AUTHORITY_KEY_FILE))?;
        let integrity_bytes = load_or_create_secret(&state_dir.join(INTEGRITY_KEY_FILE))?;
        let protective_settings = open_protective_settings(state_dir)?;
        let authority_key = TransactionAuthorityKey::new(authority_bytes.clone())
            .map_err(|error| format!("invalid transaction authority key: {error}"))?;
        let (authority_signer, _unused_verifier) = authority_key.split();
        let store = open_authority_store(
            &state_dir.join(DATABASE_FILE),
            &authority_bytes,
            &integrity_bytes,
        )?;

        // Establish required recovery storage first. Corrupt optional state
        // cannot prevent protected session and power recovery on startup.
        let idle_preferences = open_idle_preferences(state_dir).ok();

        let control_observer = SystemdObserver::connect()
            .map_err(|error| format!("cannot connect authoritative systemd observer: {error}"))?;
        let mut coordinator = ObservationCoordinator::with_worker_binding(
            NativeSessionChannel::display_probe_binding,
        );
        coordinator
            .register_observer(Box::new(control_observer))
            .map_err(|error| format!("cannot register authoritative systemd observer: {error}"))?;
        coordinator
            .register_observer(Box::new(LogindSessionObserver::connect().map_err(
                |error| format!("cannot connect native session observer: {error}"),
            )?))
            .map_err(|error| error.to_string())?;
        coordinator
            .register_observer(Box::new(NativeLockObserver::new(channel.clone())?))
            .map_err(|error| error.to_string())?;
        coordinator
            .register_observer(Box::new(NativeDisplayObserver::new(channel.clone())?))
            .map_err(|error| error.to_string())?;
        #[cfg(feature = "s21-display-qualification")]
        coordinator
            .register_observer(Box::new(
                linura_linux_session::NativeOriginalDisplayObserver::new(channel.clone())?,
            ))
            .map_err(|error| error.to_string())?;
        coordinator
            .register_observer(Box::new(NativePowerPermissionObserver::new(
                channel.clone(),
            )?))
            .map_err(|error| error.to_string())?;
        let (entry_observer, entry_binding) = NativeSleepEntryObserver::scoped(channel.clone())?;
        coordinator
            .register_observer(Box::new(entry_observer))
            .map_err(|e| e.to_string())?;
        let previews = PlanPreviewControl::new(coordinator);
        let control = ManagedLifecycleControl::new(previews, store, authority_signer)
            .map_err(|error| error.to_string())?
            .with_request_journal(Box::new(journal))
            .map_err(|error| error.to_string())?
            .with_protective_lock_settings(protective_settings);

        let control = Arc::new(Mutex::new(control));
        let sleep_monitor = linura_control::NativeSleepGateMonitor::default();
        let gate = crate::sleep_gate::NativeSleepGate::new(
            control.clone(),
            channel.clone(),
            entry_binding,
            sleep_monitor.clone(),
        )?;
        Ok((
            Self {
                control,
                executor: SystemdExecutorClient::connect()?,
                verifier: FreshSystemdVerifier::connect()?,
                session_executor: SessionExecutorClient {
                    channel: channel.clone(),
                    display_sequence: 0,
                },
                session_verifier: FreshSessionVerifier {
                    channel: channel.clone(),
                    sequence: 0,
                    transitions: LogindSessionObserver::connect().map_err(|e| e.to_string())?,
                },
                session_channel: channel,
                sleep_monitor,
                idle_preferences,
            },
            gate,
            connection,
        ))
    }
}

#[cfg(feature = "s21-display-qualification")]
#[path = "s21_qualification_steps.rs"]
mod s21_steps;

impl Authority1Handler for ManagedRuntime {
    #[cfg(feature = "s21-display-qualification")]
    fn s21_qualification_call(
        &mut self,
    ) -> Option<Box<dyn linura_dbus::S21QualificationCall + '_>> {
        s21_steps::eligible_call(self)
    }

    // Only the separately compiled, exact-source disposable-guest authority
    // has these overrides. Default product composition retains Unsupported.
    // Eligibility is not authorization: every request still enters unchanged
    // canonical Control, protected native approval and prepared execution.
    #[cfg(feature = "s21-display-qualification")]
    fn begin_display_layout(
        &mut self,
        context: Authority1SessionContext,
        request: linura_protocol::DisplayLayoutRequest,
    ) -> Result<linura_protocol::DisplayLayoutReceipt, String> {
        crate::s21_qualification::require_guest()?;
        let material = linura_core::DisplayLayoutMaterial::decode(request.material())
            .map_err(|e| e.to_string())?;
        if own_uid(&context.principal)? != material.lock().epoch().uid() {
            return Err("display intent belongs to another principal".into());
        }
        let mut structured = PlanDesiredStateRequest {
            request_id: RequestId::new("request:v010:display-layout:pending")
                .map_err(|e| e.to_string())?,
            provider: ProviderId::new(linura_observation::DISPLAY_PROVIDER)
                .map_err(|e| e.to_string())?,
            resource: material
                .topology()
                .resource_id()
                .map_err(|e| e.to_string())?,
            observation_capability: CapabilityId::new(
                linura_observation::DISPLAY_OUTPUTS_CAPABILITY,
            )
            .map_err(|e| e.to_string())?,
            desired_state: BTreeMap::from([("layout".into(), request.material().into())]),
            reason: SemanticReason {
                summary: request.reason().into(),
                intent_ids: vec![
                    IntentId::new("intent:v010:s21:display-layout").map_err(|e| e.to_string())?,
                ],
                requirement_ids: vec![],
                capability_ids: vec![],
            },
        };
        structured.request_id =
            managed_request_id(request.operation_id(), &structured).map_err(|e| e.to_string())?;
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .begin_display_layout(
                context.principal,
                context.actor,
                structured,
                &approval,
                &mut self.session_executor,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "s21-display-qualification")]
    fn confirm_display_layout(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_protocol::DisplayLayoutReceipt, String> {
        self.qualified_display_decision(
            context,
            request_id,
            linura_control::DisplayContinuationAction::Confirm,
        )
    }

    #[cfg(feature = "s21-display-qualification")]
    fn revert_display_layout(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_protocol::DisplayLayoutReceipt, String> {
        self.qualified_display_decision(
            context,
            request_id,
            linura_control::DisplayContinuationAction::Revert,
        )
    }
    fn probe_own_backlight_absence(
        &mut self,
        context: Authority1BacklightContext,
    ) -> Result<u32, String> {
        let uid = own_uid(context.principal())?;
        let worker = linura_authorityd::backlight_handoff::confirm_absence(
            context,
            uid,
            &self.session_channel,
            &mut self.session_verifier.sequence,
        )?;
        // A fixed result, never caller supplied text or native identity.
        eprintln!("linura-backlight: verified original-login empty inventory");
        Ok(worker)
    }

    fn own_native_backlight_candidate(
        &mut self,
        context: Authority1BacklightContext,
    ) -> Result<linura_dbus::BacklightCandidateWire, String> {
        let uid = own_uid(context.principal())?;
        linura_authorityd::backlight_handoff::BacklightPanelObservation::observe(
            context,
            uid,
            &self.session_channel,
            &self.session_verifier.transitions,
            &mut self.session_verifier.sequence,
        )?
        .into_diagnostic()
    }

    fn own_native_sleep_gate_status(
        &mut self,
        context: Authority1SessionContext,
    ) -> Result<linura_protocol::NativeSleepGateStatus, String> {
        let uid = own_uid(&context.principal)?;
        let sample = self.session_channel.observe_current_lock(uid, 1)?;
        let lock = linura_core::SessionLockId::from_resource(&sample.resource)
            .map_err(|e| e.to_string())?;
        let native = self
            .session_verifier
            .transitions
            .observe_authoritative(
                &lock.epoch().resource_id().map_err(|e| e.to_string())?,
                &CapabilityId::new("session.epoch.observe").map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        // This read uses the existing owner/local/current-session predicates,
        // never cached coverage or the managed lifecycle mutex.
        linura_control::SessionSafetyReview::review(
            &context.principal,
            lock.epoch(),
            linura_control::SessionAction::Lock,
            &native,
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| "sleep diagnostic clock unavailable")?
                    .as_millis(),
            )
            .map_err(|_| "sleep diagnostic clock overflow")?,
        )
        .map_err(|e| e.to_string())?;
        self.sleep_monitor
            .snapshot(&context.principal, lock.epoch())
    }

    fn own_idle_advisory_preference(
        &mut self,
        context: Authority1SessionContext,
    ) -> Result<(u32, u64), String> {
        let uid = self.require_own_idle_preference_session(&context)?;
        let record = self
            .idle_preferences
            .as_ref()
            .ok_or("idle advisory preferences unavailable")?
            .get(uid)?;
        Ok((record.seconds, record.revision))
    }

    fn set_own_idle_advisory_preference(
        &mut self,
        context: Authority1SessionContext,
        seconds: u32,
        expected_revision: u64,
    ) -> Result<(u32, u64), String> {
        let uid = self.require_own_idle_preference_session(&context)?;
        let record = self
            .idle_preferences
            .as_mut()
            .ok_or("idle advisory preferences unavailable")?
            .compare_and_set(uid, seconds, expected_revision)?;
        Ok((record.seconds, record.revision))
    }

    fn own_native_idle_status(
        &mut self,
        context: Authority1SessionContext,
    ) -> Result<(String, String, bool, u64), String> {
        use linura_observation::ObservedValue;

        let uid = own_uid(&context.principal)?;
        let current = self.session_channel.observe_current_lock(uid, 1)?;
        let lock = linura_core::SessionLockId::from_resource(&current.resource)
            .map_err(|error| error.to_string())?;
        let resource = lock
            .epoch()
            .resource_id()
            .map_err(|error| error.to_string())?;
        let session_cap = CapabilityId::new(linura_linux_observation::LOGIND_SESSION_CAPABILITY)
            .map_err(|error| error.to_string())?;
        let idle_cap = CapabilityId::new(linura_linux_observation::LOGIND_IDLE_CAPABILITY)
            .map_err(|error| error.to_string())?;
        let native_session = self
            .session_verifier
            .transitions
            .observe_authoritative(&resource, &session_cap)
            .map_err(|error| error.to_string())?;
        let idle = self
            .session_verifier
            .transitions
            .observe_authoritative(&resource, &idle_cap)
            .map_err(|error| error.to_string())?;
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "native idle clock unavailable")?
                .as_millis(),
        )
        .map_err(|_| "native idle clock overflow")?;
        current
            .require_current(now)
            .map_err(|error| error.to_string())?;
        if idle.authority != linura_observation::ObservationAuthority::NativeApi
            || idle.sequence <= native_session.sequence
            || idle.observed_at_unix_ms < native_session.observed_at_unix_ms
            || idle.valid_for_ms > 2_000
        {
            return Err("untrusted or out-of-order native idle observation".into());
        }
        linura_control::SessionSafetyReview::review(
            &context.principal,
            lock.epoch(),
            linura_control::SessionAction::Lock,
            &native_session,
            now,
        )
        .map_err(|error| error.to_string())?;
        idle.validate(
            &ProviderId::new("logind").map_err(|error| error.to_string())?,
            &resource,
            &idle_cap,
        )
        .map_err(|error| error.to_string())?;
        idle.require_current(now)
            .map_err(|error| error.to_string())?;
        // Bind the native hint to independently reviewed active, local and
        // exact-session identity. A changed seat or owner never gets relabeled.
        for key in [
            "boot_id",
            "session_id",
            "uid",
            "created_monotonic_us",
            "seat",
            "session_type",
            "session_class",
            "state",
            "active",
            "remote",
            "leader_present",
            "locked_hint",
        ] {
            if idle.attributes.get(key) != native_session.attributes.get(key) {
                return Err("native idle session identity or activity changed".into());
            }
        }
        let seat = match idle.attributes.get("seat") {
            Some(ObservedValue::Text(seat)) => seat.clone(),
            _ => return Err("native idle seat unavailable".into()),
        };
        let hint = match idle.attributes.get("idle_hint") {
            Some(ObservedValue::Bool(value)) => *value,
            _ => return Err("native idle hint unavailable".into()),
        };
        let since = match idle.attributes.get("idle_changed_monotonic_us") {
            Some(ObservedValue::U64(value)) => *value,
            _ => return Err("native idle timestamp unavailable".into()),
        };
        Ok((resource.as_str().into(), seat, hint, since))
    }

    fn configure_protective_lock(
        &mut self,
        context: Authority1SessionContext,
        request: linura_protocol::ProtectiveLockSettingRequest,
    ) -> Result<linura_protocol::ProtectiveLockSettingReceipt, String> {
        if own_uid(&context.principal)? != request.lock.epoch().uid() {
            return Err("protective-lock policy belongs to another principal".into());
        }
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .configure_protective_lock(&context.principal, &request, &approval)
    }

    fn recorded_protective_lock_setting(
        &mut self,
        context: Authority1SessionContext,
        epoch: linura_core::SessionEpoch,
    ) -> Result<Option<linura_protocol::ProtectiveLockSettingReceipt>, String> {
        own_uid(&context.principal)?;
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .recorded_protective_lock_setting(&context.principal, &epoch)
    }

    fn protective_lock_setting_request_status(
        &mut self,
        context: Authority1SessionContext,
        request: RequestId,
    ) -> Result<linura_protocol::ProtectiveLockSettingReceipt, String> {
        own_uid(&context.principal)?;
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .protective_lock_setting_request_status(&context.principal, &request)
    }

    fn own_session_transition(
        &mut self,
        context: Authority1SessionContext,
        action: String,
    ) -> Result<String, String> {
        use linura_core::{SessionLockId, SessionTransition, SessionTransitionId};
        let uid = own_uid(&context.principal)?;
        let observation = self.session_channel.observe_current_lock(uid, 1)?;
        let lock =
            SessionLockId::from_resource(&observation.resource).map_err(|e| e.to_string())?;
        let transition = match action.as_str() {
            "suspend" => SessionTransition::Suspend {
                successful_cycles_before: 0,
            },
            "logout" => SessionTransition::Logout,
            "reboot" => SessionTransition::Reboot,
            "power-off" => SessionTransition::PowerOff,
            _ => return Err("session transition action is unsupported".into()),
        };
        let mut target =
            SessionTransitionId::new(lock.clone(), transition).map_err(|e| e.to_string())?;
        if action == "suspend" {
            let native = self
                .session_verifier
                .transitions
                .observe_authoritative(
                    &target.resource_id().map_err(|e| e.to_string())?,
                    &CapabilityId::new("session.transition.observe").map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
            let Some(linura_observation::ObservedValue::U64(cycles)) =
                native.attributes.get("successful_suspend_cycles")
            else {
                return Err("native suspend generation is unsupported".into());
            };
            target = SessionTransitionId::new(
                lock,
                SessionTransition::Suspend {
                    successful_cycles_before: *cycles,
                },
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(target
            .resource_id()
            .map_err(|e| e.to_string())?
            .as_str()
            .into())
    }

    fn converge_session_transition(
        &mut self,
        context: Authority1SessionContext,
        request: linura_protocol::SessionTransitionRequest,
    ) -> Result<linura_control::ManagedMutationReceipt, String> {
        if own_uid(&context.principal)? != request.target.lock().epoch().uid() {
            return Err("session transition belongs to another principal".into());
        }
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        let structured = managed_transition_request(&request)?;
        let receipt = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .converge_session_transition(
                context.principal,
                context.actor,
                structured,
                &approval,
                &mut self.session_executor,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())?;
        if matches!(
            request.target.transition(),
            linura_core::SessionTransition::Suspend { .. }
        ) && !self
            .session_channel
            .commit_verified_transition(&request.target)?
        {
            return Err("suspend was durably committed but its native coverage acknowledgement is pending; never replay".into());
        }
        Ok(receipt)
    }

    fn recover_session_transition(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_control::ManagedMutationReceipt, String> {
        let status = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .session_transition_request_status(&context.principal, &request_id)
            .map_err(|e| e.to_string())?;
        let receipt = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .recover_session_request_without_replay(
                context.principal,
                context.actor,
                &request_id,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())?;
        if matches!(
            status.target.transition(),
            linura_core::SessionTransition::Suspend { .. }
        ) && !self
            .session_channel
            .commit_verified_transition(&status.target)?
        {
            return Err("verified suspend is durable but native acknowledgement remains pending; no replay permitted".into());
        }
        Ok(receipt)
    }

    fn session_transition_request_status(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_protocol::SessionTransitionRequestStatus, String> {
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .session_transition_request_status(&context.principal, &request_id)
            .map_err(|e| e.to_string())
    }

    fn acknowledge_session_transition(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<bool, String> {
        let status = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .session_transition_request_status(&context.principal, &request_id)
            .map_err(|e| e.to_string())?;
        if status.state != "committed"
            || !matches!(
                status.target.transition(),
                linura_core::SessionTransition::Suspend { .. }
            )
        {
            return Err(
                "only a durably committed suspend can retire its native coverage fence".into(),
            );
        }
        self.session_channel
            .commit_verified_transition(&status.target)
    }
    fn session_lock_request_status(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_protocol::SessionLockRequestStatus, String> {
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .session_lock_request_status(&context.principal, &request_id)
            .map_err(|error| error.to_string())
    }

    fn acknowledge_session_lock_release(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<bool, String> {
        let status = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .session_lock_request_status(&context.principal, &request_id)
            .map_err(|error| error.to_string())?;
        if status.secure || status.state != "committed" {
            return Err(
                "only a durably verified committed release can retire its native generation".into(),
            );
        }
        self.session_channel.commit_verified_release(&status.lock)
    }

    fn own_session_lock(&mut self, context: Authority1SessionContext) -> Result<String, String> {
        let uid = own_uid(&context.principal)?;
        let observation = self.session_channel.observe_current_lock(uid, 1)?;
        Ok(observation.resource.as_str().into())
    }

    fn own_display_snapshot(
        &mut self,
        context: Authority1SessionContext,
    ) -> Result<linura_protocol::DisplaySnapshot, String> {
        let uid = own_uid(&context.principal)?;
        // Independent logind and native owner facts are combined inward by
        // Control. No policy/approval/executor or durable mutation is involved.
        linura_control::DisplayLayoutSafetyReview::query_own_display_snapshot(
            &context.principal,
            || self.session_channel.observe_current_display(uid, 1),
            |epoch| {
                self.session_verifier
                    .transitions
                    .observe_authoritative(
                        &epoch.resource_id().map_err(|e| e.to_string())?,
                        &CapabilityId::new("session.epoch.observe").map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(|e| e.to_string())
    }

    fn display_layout_status(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_protocol::DisplayLayoutReceipt, String> {
        let _uid = own_uid(&context.principal)?;
        // Exact retained owner/request/history is checked inward. This path
        // independently observes and reconciles bookkeeping; it cannot apply,
        // confirm or restore a layout, including after adapter/Control restart.
        self.control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .display_layout_status(
                context.principal,
                context.actor,
                &request_id,
                &mut self.session_executor,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())
    }

    fn converge_session_lock(
        &mut self,
        context: Authority1SessionContext,
        request: linura_protocol::SessionLockRequest,
    ) -> Result<linura_control::ManagedMutationReceipt, String> {
        if own_uid(&context.principal)? != request.lock.epoch().uid() {
            return Err("session lock request belongs to another principal".into());
        }
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        let structured = managed_lock_request(&request)?;
        let receipt = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .converge_session_lock(
                context.principal,
                context.actor,
                structured,
                &approval,
                &mut self.session_executor,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())?;
        if !request.secure
            && !self
                .session_channel
                .commit_verified_release(&request.lock)?
        {
            return Err("release was committed but its native generation acknowledgement is pending; do not replay the effect".into());
        }
        Ok(receipt)
    }

    fn recover_session_lock(
        &mut self,
        context: Authority1SessionContext,
        request_id: RequestId,
    ) -> Result<linura_control::ManagedMutationReceipt, String> {
        let request = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .retained_session_request(&context.principal, &request_id)
            .map_err(|e| e.to_string())?;
        let (lock, secure) =
            crate::session_adapter::parse_effect(&linura_executor_session::lock_effect(
                &linura_core::SessionLockId::from_resource(&request.resource)
                    .map_err(|e| e.to_string())?,
                match request.desired_state.get("secure").map(String::as_str) {
                    Some("true") => true,
                    Some("false") => false,
                    _ => return Err("retained session state is not canonical".into()),
                },
            )?)?;
        let receipt = self
            .control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .recover_session_request_without_replay(
                context.principal,
                context.actor,
                &request_id,
                &mut self.session_verifier,
            )
            .map_err(|e| e.to_string())?;
        if !secure && !self.session_channel.commit_verified_release(&lock)? {
            return Err("verified release is durable but native acknowledgement is pending; no replay permitted".into());
        }
        Ok(receipt)
    }

    fn converge_systemd_active_state(
        &mut self,
        context: Authority1Context,
        request: Authority1ManagedRequest,
    ) -> Result<linura_control::ManagedMutationReceipt, String> {
        let request = managed_request(&request)?;
        let Self {
            control,
            executor,
            verifier,
            ..
        } = self;
        control
            .lock()
            .map_err(|_| "managed Control state is poisoned")?
            .converge_systemd_active_state(
                context.principal,
                context.actor,
                request,
                context.approval.as_ref(),
                executor,
                verifier,
            )
            .map_err(|error| error.to_string())
    }
}

fn open_idle_preferences(state_dir: &Path) -> Result<SqliteIdleAdvisoryPreferenceStore, String> {
    let key_path = state_dir.join(IDLE_ADVISORY_INTEGRITY_KEY_FILE);
    let database = state_dir.join(IDLE_ADVISORY_FILE);
    // Loss of either half of a provisioned pair must never reset the CAS
    // history or silently generate a substitute key for retained records.
    let present = |path: &Path| match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err("invalid idle preference storage"),
    };
    if present(&key_path)? != present(&database)? {
        return Err("incomplete idle preference storage".into());
    }
    let key = SqliteIntegrityKey::new(load_or_create_secret(&key_path)?)
        .map_err(|error| error.to_string())?;
    SqliteIdleAdvisoryPreferenceStore::open(database, key)
}

fn open_protective_settings(state_dir: &Path) -> Result<ProtectiveLockSettingsControl, String> {
    // Separate keys and store: local owner consent cannot become a managed
    // execution credential, nor can the journal integrity key forge consent.
    let protective_key = TransactionAuthorityKey::new(load_or_create_secret(
        &state_dir.join(PROTECTIVE_SETTING_AUTHORITY_KEY_FILE),
    )?)
    .map_err(|e| e.to_string())?;
    let (signer, verifier) = protective_key.split();
    let integrity = SqliteIntegrityKey::new(load_or_create_secret(
        &state_dir.join(PROTECTIVE_SETTING_INTEGRITY_KEY_FILE),
    )?)
    .map_err(|e| e.to_string())?;
    let store = SqliteProtectiveLockSettingStore::open(
        state_dir.join(PROTECTIVE_SETTING_FILE),
        integrity,
        verifier,
    )
    .map_err(|e| format!("cannot open protective-lock policy journal: {e}"))?;
    ProtectiveLockSettingsControl::new(Box::new(store), signer)
}

fn own_uid(principal: &linura_control::AuthenticatedPrincipal) -> Result<u32, String> {
    let uid: u32 = principal
        .as_str()
        .strip_prefix("unix:uid:")
        .ok_or("native session principal is unsupported")?
        .parse()
        .map_err(|_| "native session principal UID is invalid".to_owned())?;
    if uid == 0 || principal.as_str() != format!("unix:uid:{uid}") {
        return Err("native session principal is noncanonical or unsupported".into());
    }
    Ok(uid)
}

fn managed_transition_request(
    wire: &linura_protocol::SessionTransitionRequest,
) -> Result<PlanDesiredStateRequest, String> {
    if wire.reason.is_empty()
        || wire.reason.len() > MAX_REASON_BYTES
        || wire.reason.chars().any(char::is_control)
    {
        return Err("reason must be 1..1024 bytes without control characters".into());
    }
    let mut request = PlanDesiredStateRequest {
        request_id: RequestId::new("request:v010:session-transition:pending")
            .map_err(|e| e.to_string())?,
        provider: ProviderId::new("logind").map_err(|e| e.to_string())?,
        resource: wire.target.resource_id().map_err(|e| e.to_string())?,
        observation_capability: CapabilityId::new("session.transition.observe")
            .map_err(|e| e.to_string())?,
        reason: SemanticReason {
            summary: wire.reason.clone(),
            intent_ids: vec![
                IntentId::new(format!(
                    "intent:v010:s17:session-transition:{}",
                    wire.target.transition().as_str()
                ))
                .map_err(|e| e.to_string())?,
            ],
            requirement_ids: vec![],
            capability_ids: vec![],
        },
        desired_state: BTreeMap::from([("completed".into(), "true".into())]),
    };
    request.request_id =
        managed_request_id(&wire.operation_id, &request).map_err(|e| e.to_string())?;
    Ok(request)
}

fn managed_lock_request(
    wire: &linura_protocol::SessionLockRequest,
) -> Result<PlanDesiredStateRequest, String> {
    if wire.reason.is_empty()
        || wire.reason.len() > MAX_REASON_BYTES
        || wire.reason.chars().any(char::is_control)
    {
        return Err("reason must be 1..1024 bytes without control characters".into());
    }
    let mut request = PlanDesiredStateRequest {
        request_id: RequestId::new("request:v010:session-lock:pending")
            .map_err(|e| e.to_string())?,
        provider: ProviderId::new("session-locker").map_err(|e| e.to_string())?,
        resource: wire.lock.resource_id().map_err(|e| e.to_string())?,
        observation_capability: CapabilityId::new("session.secure-lock.observe")
            .map_err(|e| e.to_string())?,
        reason: SemanticReason {
            summary: wire.reason.clone(),
            intent_ids: vec![
                IntentId::new("intent:v010:s17:session-lock").map_err(|e| e.to_string())?,
            ],
            requirement_ids: vec![],
            capability_ids: vec![],
        },
        desired_state: BTreeMap::from([("secure".into(), wire.secure.to_string())]),
    };
    request.request_id =
        managed_request_id(&wire.operation_id, &request).map_err(|e| e.to_string())?;
    Ok(request)
}

fn managed_request(wire: &Authority1ManagedRequest) -> Result<PlanDesiredStateRequest, String> {
    if wire.reason.is_empty()
        || wire.reason.len() > MAX_REASON_BYTES
        || wire.reason.chars().any(char::is_control)
    {
        return Err("reason must be 1..1024 bytes without control characters".into());
    }
    let unit = ManagedUnitName::parse(&wire.unit).map_err(|error| error.to_string())?;
    let state = ManagedActiveState::parse(&wire.desired_active_state).map_err(str::to_owned)?;
    let resource = unit.resource_id().map_err(|error| error.to_string())?;
    let mut request = PlanDesiredStateRequest {
        request_id: RequestId::new("request:v06:pending").map_err(|error| error.to_string())?,
        provider: ProviderId::new(MANAGED_SYSTEMD_PROVIDER).map_err(|error| error.to_string())?,
        resource,
        observation_capability: CapabilityId::new(MANAGED_SYSTEMD_CAPABILITY)
            .map_err(|error| error.to_string())?,
        reason: SemanticReason {
            summary: wire.reason.clone(),
            intent_ids: vec![
                IntentId::new(MANAGED_SYSTEMD_INTENT_ORIGIN).map_err(|error| error.to_string())?,
            ],
            requirement_ids: vec![],
            capability_ids: vec![],
        },
        desired_state: BTreeMap::from([("active_state".to_owned(), state.as_str().to_owned())]),
    };
    request.request_id =
        managed_request_id(&wire.operation_id, &request).map_err(|error| error.to_string())?;
    Ok(request)
}

fn open_authority_store(
    database: &Path,
    authority_bytes: &[u8],
    integrity_bytes: &[u8],
) -> Result<SqliteTransactionStore, String> {
    match open_store_once(database, authority_bytes, integrity_bytes, false) {
        Ok(store) => Ok(store),
        Err(error) if is_physical_storage_exhaustion(database, &error) => {
            let mut recovery = open_store_once(database, authority_bytes, integrity_bytes, true)
                .map_err(|recovery_error| {
                    format!(
                        "cannot open durable authority store after ENOSPC recovery headroom release: {recovery_error}"
                    )
                })?;
            retire_prepared_after_restart(&mut recovery)?;
            drop(recovery);
            open_store_once(database, authority_bytes, integrity_bytes, false).map_err(|error| {
                format!("cannot reopen durable authority store after terminal recovery: {error}")
            })
        }
        Err(error) => Err(format!("cannot open durable authority store: {error}")),
    }
}

fn open_store_once(
    database: &Path,
    authority_bytes: &[u8],
    integrity_bytes: &[u8],
    terminal_recovery: bool,
) -> Result<SqliteTransactionStore, TransactionStoreError> {
    let authority_key = TransactionAuthorityKey::new(authority_bytes.to_vec())
        .map_err(|error| TransactionStoreError::Corruption(error.to_string()))?;
    let (_unused_signer, authority_verifier) = authority_key.split();
    let integrity_key = SqliteIntegrityKey::new(integrity_bytes.to_vec())?;
    if terminal_recovery {
        SqliteTransactionStore::open_for_terminal_recovery(
            database,
            authority_verifier,
            integrity_key,
        )
    } else {
        SqliteTransactionStore::open(database, authority_verifier, integrity_key)
    }
}

fn retire_prepared_after_restart(store: &mut SqliteTransactionStore) -> Result<(), String> {
    let prepared = store
        .list_state(TransactionState::Prepared)
        .map_err(|error| {
            format!("cannot enumerate Prepared authority during ENOSPC recovery: {error}")
        })?;
    let reason = digest_parts(
        "linura.control.restart-prepared-abort.v1",
        [b"process-local mutable authority state was lost at restart".as_slice()],
    );
    for snapshot in prepared {
        store
            .abort_prepared(&AbortRequest {
                transaction_id: snapshot.transaction_id.clone(),
                expected_generation: snapshot.current_generation,
                expected_state_version: snapshot.state_version,
                reason_digest: reason.clone(),
            })
            .map_err(|error| {
                format!(
                    "cannot retire Prepared authority {} during ENOSPC recovery: {error}",
                    snapshot.transaction_id.as_str()
                )
            })?;
    }
    Ok(())
}

fn prepare_state_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path)
        .map_err(|error| format!("cannot create authority state dir: {error}"))?;
    let metadata = fs::metadata(path).map_err(|error| error.to_string())?;
    if !metadata.is_dir() {
        return Err("authority state path is not a directory".into());
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("cannot harden authority state directory: {error}"))?;
    }
    Ok(())
}

fn load_or_create_secret(path: &Path) -> Result<Vec<u8>, String> {
    match fs::read(path) {
        Ok(bytes) => {
            validate_secret_file(path, &bytes)?;
            Ok(bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => create_secret(path),
        Err(error) => Err(format!("cannot read {}: {error}", path.display())),
    }
}

fn validate_secret_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.len() != SECRET_BYTES || bytes.iter().all(|byte| *byte == 0) {
        return Err(format!(
            "{} is not a non-zero 256-bit secret",
            path.display()
        ));
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| error.to_string())?;
    if !metadata.file_type().is_file() {
        return Err(format!("{} is not a regular secret file", path.display()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} permissions are broader than 0600",
            path.display()
        ));
    }
    Ok(())
}

fn create_secret(path: &Path) -> Result<Vec<u8>, String> {
    let mut random = File::open("/dev/urandom")
        .map_err(|error| format!("cannot open kernel random source: {error}"))?;
    let mut bytes = vec![0_u8; SECRET_BYTES];
    random
        .read_exact(&mut bytes)
        .map_err(|error| format!("cannot read kernel random source: {error}"))?;
    if bytes.iter().all(|byte| *byte == 0) {
        return Err("kernel random source returned an invalid all-zero secret".into());
    }
    install_secret_atomically(path, &bytes)
}

fn install_secret_atomically(path: &Path, bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() != SECRET_BYTES || bytes.iter().all(|byte| *byte == 0) {
        return Err("refusing to provision an invalid authority secret".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| format!("{} has no canonical UTF-8 file name", path.display()))?;

    for attempt in 0..SECRET_INSTALL_ATTEMPTS {
        let temporary = parent.join(format!(".{name}.tmp-{}-{attempt}", process::id()));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "cannot create temporary secret {}: {error}",
                    temporary.display()
                ));
            }
        };

        let provision = (|| -> Result<Vec<u8>, String> {
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|error| {
                    format!("cannot durably write {}: {error}", temporary.display())
                })?;
            drop(file);

            match fs::hard_link(&temporary, path) {
                Ok(()) => {
                    fs::remove_file(&temporary).map_err(|error| {
                        format!(
                            "cannot remove temporary secret {}: {error}",
                            temporary.display()
                        )
                    })?;
                    File::open(parent)
                        .and_then(|directory| directory.sync_all())
                        .map_err(|error| {
                            format!("cannot durably publish {}: {error}", path.display())
                        })?;
                    validate_secret_file(path, bytes)?;
                    Ok(bytes.to_vec())
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    fs::remove_file(&temporary).map_err(|remove_error| {
                        format!(
                            "cannot clean temporary secret {} after concurrent creation: {remove_error}",
                            temporary.display()
                        )
                    })?;
                    let existing = fs::read(path).map_err(|read_error| {
                        format!("cannot read {}: {read_error}", path.display())
                    })?;
                    validate_secret_file(path, &existing)?;
                    Ok(existing)
                }
                Err(error) => Err(format!(
                    "cannot atomically publish {}: {error}",
                    path.display()
                )),
            }
        })();

        if provision.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return provision;
    }

    Err(format!(
        "cannot allocate a unique temporary secret beside {}",
        path.display()
    ))
}

pub(crate) fn state_dir() -> PathBuf {
    env::var_os(STATE_DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn wire(unit: &str, state: &str) -> Authority1ManagedRequest {
        Authority1ManagedRequest {
            operation_id: "qualification-operation".into(),
            unit: unit.into(),
            desired_active_state: state.into(),
            reason: "qualify exact managed request".into(),
        }
    }

    fn scratch(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or_default();
        env::temp_dir().join(format!(
            "linura-authorityd-{label}-{}-{nonce}",
            process::id()
        ))
    }

    #[test]
    fn request_builder_retains_exact_v06_boundary_and_origin() {
        let request = managed_request(&wire("linura-managed-example.service", "active"))
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(request.provider.as_str(), MANAGED_SYSTEMD_PROVIDER);
        assert_eq!(
            request.observation_capability.as_str(),
            MANAGED_SYSTEMD_CAPABILITY
        );
        assert_eq!(
            request.resource.as_str(),
            "systemd:unit:linura-managed-example.service"
        );
        assert_eq!(
            request
                .desired_state
                .get("active_state")
                .map(String::as_str),
            Some("active")
        );
        assert_eq!(request.reason.intent_ids.len(), 1);
        assert_eq!(
            request.reason.intent_ids[0].as_str(),
            MANAGED_SYSTEMD_INTENT_ORIGIN
        );
    }

    #[test]
    fn request_builder_rejects_scope_widening() {
        assert!(managed_request(&wire("sshd.service", "active")).is_err());
        assert!(managed_request(&wire("linura-managed-example.service", "failed")).is_err());
    }

    #[test]
    fn backlight_sqlite_reopens_reserved_control_and_journal_without_replay() {
        let root = scratch("backlight-managed-restart");
        prepare_state_dir(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let key = |name| {
            let bytes = load_or_create_secret(&root.join(name))
                .unwrap_or_else(|error| unreachable!("{error}"));
            SqliteIntegrityKey::new(bytes).unwrap_or_else(|error| unreachable!("{error}"))
        };
        linura_control::qualify_backlight_storage(|verifier| {
            let store = SqliteTransactionStore::open(
                root.join(DATABASE_FILE),
                verifier,
                key(INTEGRITY_KEY_FILE),
            )
            .unwrap_or_else(|error| unreachable!("{error}"));
            let journal = SqliteApprovedRequestJournal::open(
                root.join(REQUEST_JOURNAL_FILE),
                key(REQUEST_JOURNAL_KEY_FILE),
            )
            .unwrap_or_else(|error| unreachable!("{error}"));
            (store, journal)
        });
        fs::remove_dir_all(root).unwrap_or_else(|error| unreachable!("{error}"));
    }

    #[test]
    fn storage_sqlite_reopens_each_method_without_replay() {
        let root = scratch("storage-managed-restart");
        prepare_state_dir(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let key = |name| {
            let bytes = load_or_create_secret(&root.join(name))
                .unwrap_or_else(|error| unreachable!("{error}"));
            SqliteIntegrityKey::new(bytes).unwrap_or_else(|error| unreachable!("{error}"))
        };
        linura_control::qualify_storage_restart(|verifier| {
            let store = SqliteTransactionStore::open(
                root.join(DATABASE_FILE),
                verifier,
                key(INTEGRITY_KEY_FILE),
            )
            .unwrap_or_else(|error| unreachable!("{error}"));
            let journal = SqliteApprovedRequestJournal::open(
                root.join(REQUEST_JOURNAL_FILE),
                key(REQUEST_JOURNAL_KEY_FILE),
            )
            .unwrap_or_else(|error| unreachable!("{error}"));
            (store, journal)
        });
        fs::remove_dir_all(root).unwrap_or_else(|error| unreachable!("{error}"));
    }

    #[test]
    fn a_damaged_request_journal_refuses_before_control_claims_its_bus_name() {
        let root = scratch("cold-journal-readiness");
        prepare_state_dir(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let journal = root.join(REQUEST_JOURNAL_FILE);
        let damaged = b"damaged SQLite journal fixture";
        fs::write(&journal, damaged).unwrap_or_else(|error| unreachable!("{error}"));
        let result = ManagedRuntime::open(&root, || {
            unreachable!("damaged storage must refuse before connecting to D-Bus")
        });
        assert!(matches!(result, Err(error) if error.starts_with(
            "cannot open approved structured request journal: "
        )));
        assert_eq!(
            fs::read(journal).unwrap_or_else(|error| unreachable!("{error}")),
            damaged
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn atomic_secret_install_never_replaces_existing_secret() {
        let root = scratch("secret-race");
        fs::create_dir_all(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let path = root.join("authority.key");
        let original = vec![0x11; SECRET_BYTES];
        let competing = vec![0x22; SECRET_BYTES];
        fs::write(&path, &original).unwrap_or_else(|error| unreachable!("{error}"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| unreachable!("{error}"));

        let installed = install_secret_atomically(&path, &competing)
            .unwrap_or_else(|error| unreachable!("{error}"));
        assert_eq!(installed, original);
        assert_eq!(fs::read(&path).unwrap_or_default(), original);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn partial_final_secret_fails_closed_instead_of_being_overwritten() {
        let root = scratch("partial-secret");
        fs::create_dir_all(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let path = root.join("authority.key");
        fs::write(&path, [1_u8, 2, 3]).unwrap_or_else(|error| unreachable!("{error}"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|error| unreachable!("{error}"));

        let error = match load_or_create_secret(&path) {
            Ok(_) => unreachable!("partial final key must fail closed"),
            Err(error) => error,
        };
        assert!(error.contains("not a non-zero 256-bit secret"));
        assert_eq!(fs::read(&path).unwrap_or_default(), vec![1_u8, 2, 3]);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn filesystem_full_detection_is_narrow() {
        let root = scratch("capacity-probe");
        fs::create_dir_all(&root).unwrap_or_else(|error| unreachable!("{error}"));
        let database = root.join("authority.sqlite3");
        assert!(is_physical_storage_exhaustion(
            &database,
            &TransactionStoreError::Storage("database or disk is full".into())
        ));
        assert!(is_physical_storage_exhaustion(
            &database,
            &TransactionStoreError::Storage("No space left on device".into())
        ));
        assert!(!is_physical_storage_exhaustion(
            &database,
            &TransactionStoreError::Corruption("bad tag".into())
        ));
        assert!(!is_physical_storage_exhaustion(
            &database,
            &TransactionStoreError::CapacityExceeded
        ));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn idle_store_loss_never_resets_revisions_or_disables_protective_policy() {
        for lost in [IDLE_ADVISORY_FILE, IDLE_ADVISORY_INTEGRITY_KEY_FILE] {
            let root = scratch("idle-store");
            prepare_state_dir(&root).unwrap_or_else(|e| unreachable!("{e}"));
            let mut store = open_idle_preferences(&root).unwrap_or_else(|e| unreachable!("{e}"));
            assert!(store.compare_and_set(1000, 600, 0).is_ok());
            drop(store);
            fs::remove_file(root.join(lost)).unwrap_or_else(|e| unreachable!("{e}"));
            assert!(open_idle_preferences(&root).is_err());
            assert!(!root.join(lost).exists());
            assert!(open_protective_settings(&root).is_ok());
            fs::remove_dir_all(root).unwrap_or_else(|e| unreachable!("{e}"));
        }
    }

    #[test]
    fn protective_policy_provisioning_preserves_independent_keys_and_restart_identity() {
        let root = scratch("protective-policy-provisioning");
        prepare_state_dir(&root).unwrap_or_else(|e| unreachable!("{e}"));
        let first = open_protective_settings(&root).unwrap_or_else(|e| unreachable!("{e}"));
        drop(first);
        let names = [
            AUTHORITY_KEY_FILE,
            INTEGRITY_KEY_FILE,
            REQUEST_JOURNAL_KEY_FILE,
            PROTECTIVE_SETTING_AUTHORITY_KEY_FILE,
            PROTECTIVE_SETTING_INTEGRITY_KEY_FILE,
        ];
        let mut keys = Vec::new();
        for name in names {
            let path = root.join(name);
            let bytes = load_or_create_secret(&path).unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(bytes.len(), SECRET_BYTES);
            assert!(!keys.contains(&bytes));
            assert_eq!(
                fs::symlink_metadata(&path)
                    .unwrap_or_else(|e| unreachable!("{e}"))
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            keys.push(bytes);
        }
        for _ in 0..2 {
            drop(open_protective_settings(&root).unwrap_or_else(|e| unreachable!("{e}")));
        }
        for (index, name) in names.into_iter().enumerate() {
            assert_eq!(
                fs::read(root.join(name)).unwrap_or_else(|e| unreachable!("{e}")),
                keys[index]
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn protective_policy_wrong_or_partial_keys_never_reinitialize_retained_store() {
        let root = scratch("protective-policy-wrong-key");
        prepare_state_dir(&root).unwrap_or_else(|e| unreachable!("{e}"));
        drop(open_protective_settings(&root).unwrap_or_else(|e| unreachable!("{e}")));
        let database = root.join(PROTECTIVE_SETTING_FILE);
        let original_database = fs::read(&database).unwrap_or_else(|e| unreachable!("{e}"));
        for name in [
            PROTECTIVE_SETTING_AUTHORITY_KEY_FILE,
            PROTECTIVE_SETTING_INTEGRITY_KEY_FILE,
        ] {
            let path = root.join(name);
            let original = fs::read(&path).unwrap_or_else(|e| unreachable!("{e}"));
            for bad in [
                vec![1_u8, 2, 3],
                original.iter().map(|byte| byte ^ 0x55).collect(),
            ] {
                fs::write(&path, &bad).unwrap_or_else(|e| unreachable!("{e}"));
                assert!(open_protective_settings(&root).is_err());
                assert_eq!(fs::read(&path).unwrap_or_else(|e| unreachable!("{e}")), bad);
                assert_eq!(
                    fs::read(&database).unwrap_or_else(|e| unreachable!("{e}")),
                    original_database
                );
            }
            fs::write(&path, original).unwrap_or_else(|e| unreachable!("{e}"));
            drop(open_protective_settings(&root).unwrap_or_else(|e| unreachable!("{e}")));
        }
        let _ = fs::remove_dir_all(root);
    }
}
