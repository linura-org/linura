//! Fresh display verification uses independent native mechanisms, never a
//! dispatch acknowledgement, retained desired state or native attempt flag.
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use linura_control::{
    AuthenticatedPrincipal, AuthorizedDisplayApplication, AuthorizedDisplayContinuation,
    DisplayAttemptQuery, DisplayLayoutSafetyReview, DisplayTransactionPort,
    DisplayVerificationTarget, IndependentDisplayVerifier,
};
use linura_core::{CapabilityId, DisplayLayoutMaterial};
use linura_observation::DisplayObservationFacts;
use linura_protocol::PlanDesiredStateRequest;
use linura_provider_sdk::{Observer, VerificationDisposition, VerificationOutcome};

use crate::session_adapter::{FreshSessionVerifier, SessionExecutorClient};

fn kept_failure(stage: &'static str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "linura-s21-display: {stage}");
}

// Cross this representation boundary once, with a typed input. Passing the
// prefixed Control string to a raw native digest decoder cannot type-check.
fn native_component_digest(
    digest: &linura_transaction::ContentDigest,
) -> Result<linura_provider_sdk::ComponentDigest, String> {
    linura_provider_sdk::ComponentDigest::parse_hex(digest.hex()).map_err(|error| error.to_string())
}

impl linura_control::KeptDisplayAdoptionPort for SessionExecutorClient {
    fn dispatch_kept_adoption(
        &mut self,
        request: linura_control::AuthorizedKeptDisplayAdoption,
    ) -> Result<linura_provider_sdk::ExecutionOutcome, String> {
        let (authorization, material, deadline) = request.into_executor_request();
        let (effect, binding) = authorization.into_executor_request();
        if effect != linura_provider_sdk::display_kept_adoption_effect(&material)? {
            return Err("prepared kept adoption differs from the canonical intent".into());
        }
        self.channel
            .handoff_kept_adoption(&material, &binding, deadline)
            .inspect_err(|_| kept_failure("control-kept-dispatch"))
    }
}

impl linura_control::OriginalDisplayRestorationPort for SessionExecutorClient {
    fn dispatch_original(
        &mut self,
        restoration: linura_control::AuthorizedOriginalDisplayRestoration,
    ) -> Result<linura_provider_sdk::ExecutionOutcome, String> {
        let (authorization, material, deadline) = restoration.into_executor_request();
        let (effect, binding) = authorization.into_executor_request();
        if effect != linura_provider_sdk::display_restoration_effect(&material)? {
            return Err("prepared restoration effect differs from its complete intent".into());
        }
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        self.channel
            .handoff_original_display_restoration(&material, &binding, deadline)
    }
}
impl linura_control::OrdinaryDisplayReleasePort for SessionExecutorClient {
    fn dispatch_ordinary_release(
        &mut self,
        release: linura_control::AuthorizedOrdinaryDisplayRelease,
    ) -> Result<linura_provider_sdk::ExecutionOutcome, String> {
        let (authorization, material, deadline) = release.into_executor_request();
        let (effect, binding) = authorization.into_executor_request();
        if effect != linura_provider_sdk::display_ordinary_release_effect(&material)? {
            return Err("prepared ordinary release differs from complete canonical intent".into());
        }
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        self.channel
            .dispatch_ordinary_display_release(&material, &binding, deadline)
    }
}

impl linura_control::OriginalDisplayFinalizationPort for SessionExecutorClient {
    fn dispatch_finalization(
        &mut self,
        finalization: linura_control::AuthorizedOriginalDisplayFinalization,
    ) -> Result<linura_provider_sdk::ExecutionOutcome, String> {
        let (authorization, material, deadline) = finalization.into_executor_request();
        let (effect, binding) = authorization.into_executor_request();
        if effect != linura_provider_sdk::display_finalization_effect(&material)? {
            return Err("prepared terminal effect differs from its complete intent".into());
        }
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        self.channel
            .handoff_original_display_finalization(&material, &binding, deadline)
    }
}

impl linura_control::OriginalDisplayRetirementPreparationPort for SessionExecutorClient {
    fn prepare_retirement(
        &mut self,
        preparation: linura_control::AuthorizedOriginalDisplayRetirementPreparation,
    ) -> Result<(), String> {
        let terminal = preparation.terminal();
        self.channel.prepare_root_retired_held(
            preparation.material(),
            terminal.transaction_id.as_str(),
            preparation.dispatch_digest(),
            terminal.state_version,
            native_component_digest(&terminal.binding_digest)?,
            native_component_digest(preparation.observation_digest())?,
            preparation.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OriginalDisplayNativeReleaseReservationPort for SessionExecutorClient {
    fn reserve_native_release(
        &mut self,
        reservation: linura_control::AuthorizedOriginalDisplayNativeReleaseReservation,
    ) -> Result<(), String> {
        let terminal = reservation.terminal();
        self.channel.reserve_root_native_release(
            reservation.material(),
            terminal.transaction_id.as_str(),
            reservation.dispatch_digest(),
            terminal.state_version,
            native_component_digest(&terminal.binding_digest)?,
            native_component_digest(reservation.control_observation())?,
            reservation.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OriginalDisplayNativeReleaseSpendPort for SessionExecutorClient {
    fn spend_native_release(
        &mut self,
        attempt: linura_control::AuthorizedOriginalDisplayNativeReleaseSpend,
    ) -> Result<(), String> {
        let terminal = attempt.terminal();
        self.channel.spend_root_native_release(
            attempt.material(),
            terminal.transaction_id.as_str(),
            attempt.dispatch_digest(),
            terminal.state_version,
            native_component_digest(&terminal.binding_digest)?,
            native_component_digest(attempt.control_observation())?,
            attempt.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OrdinaryDisplayCompletionPort for SessionExecutorClient {
    fn dispatch_ordinary_completion(
        &mut self,
        completion: linura_control::AuthorizedOrdinaryDisplayCompletion,
    ) -> Result<(), String> {
        self.channel.transfer_ordinary_display_completion(
            completion.material(),
            completion.release().transaction_id.as_str(),
            completion.dispatch(),
            completion.root_preparation(),
            linura_provider_sdk::ComponentDigest::parse_hex(completion.preparation().hex())
                .map_err(|_| "ordinary completion digest unavailable".to_owned())?,
            linura_provider_sdk::ComponentDigest::parse_hex(completion.verification().hex())
                .map_err(|_| "ordinary completion digest unavailable".to_owned())?,
            completion.frames(),
            completion.expires_at_unix_ms(),
        )
    }
}
impl linura_control::OrdinaryDisplayNativePowerRetirementPort for SessionExecutorClient {
    fn retire_ordinary_native_power(
        &mut self,
        permit: linura_control::AuthorizedOrdinaryDisplayNativePowerRetirement,
    ) -> Result<(), String> {
        self.channel.retire_ordinary_display_native_power(
            permit.root(),
            permit.frames(),
            linura_provider_sdk::ComponentDigest::parse_hex(permit.preparation().hex())
                .map_err(|_| "ordinary power preparation invalid")?,
            linura_provider_sdk::ComponentDigest::parse_hex(permit.checkpoint().hex())
                .map_err(|_| "ordinary power checkpoint invalid")?,
            permit.expires_at_unix_ms(),
        )
    }
}
impl linura_control::OriginalDisplayCompletionPort for SessionExecutorClient {
    fn dispatch_completion(
        &mut self,
        completion: linura_control::AuthorizedOriginalDisplayCompletion,
    ) -> Result<(), String> {
        let terminal = completion.terminal();
        self.channel.transfer_original_display_completion(
            completion.material(),
            terminal.transaction_id.as_str(),
            completion.dispatch_digest(),
            terminal.state_version,
            native_component_digest(&terminal.binding_digest)?,
            native_component_digest(completion.retirement_observation())?,
            native_component_digest(completion.preparation_digest())?,
            native_component_digest(completion.verification_digest())?,
            completion.frames(),
            completion.expires_at_unix_ms(),
        )
    }
}

impl DisplayTransactionPort for SessionExecutorClient {
    fn dispatch_layout(
        &mut self,
        application: AuthorizedDisplayApplication,
        request: &PlanDesiredStateRequest,
        deadline_unix_ms: u64,
    ) -> Result<linura_provider_sdk::ExecutionOutcome, String> {
        let material = display_material(request)?;
        let (authorization, native_guard, predecessor) = application.into_executor_request();
        let (effect, binding) = authorization.into_executor_request();
        if effect != linura_provider_sdk::display_layout_effect(material)? {
            return Err(
                "prepared display effect differs from its canonical structured request".into(),
            );
        }
        binding.validate_for(&effect).map_err(|e| e.to_string())?;
        if let Some(linura_control::DisplaySuccessorPredecessor::Restoration(predecessor)) =
            predecessor
        {
            self.channel.handoff_prepared_successor_display(
                material,
                &binding,
                deadline_unix_ms,
                &native_guard,
                &predecessor,
            )
        } else if let Some(linura_control::DisplaySuccessorPredecessor::Ordinary(predecessor)) =
            predecessor
        {
            self.channel.handoff_prepared_ordinary_successor_display(
                material,
                &binding,
                deadline_unix_ms,
                &native_guard,
                &predecessor,
            )
        } else {
            self.channel.handoff_prepared_display(
                material,
                &binding,
                deadline_unix_ms,
                &native_guard,
            )
        }
    }

    fn observe_attempt(
        &mut self,
        query: &DisplayAttemptQuery<'_>,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        self.observe_attempt_before(query, Instant::now() + Duration::from_secs(2))
    }

    fn observe_attempt_before(
        &mut self,
        query: &DisplayAttemptQuery<'_>,
        deadline: Instant,
    ) -> Result<linura_observation::ObservationEnvelope, String> {
        let material = display_material(query.request())?;
        self.display_sequence = self
            .display_sequence
            .checked_add(1)
            .ok_or("native display attempt sequence exhausted")?;
        self.channel.observe_display_attempt_before(
            material,
            query.transaction_id(),
            &linura_provider_sdk::ComponentDigest::parse_hex(query.dispatch_digest())
                .map_err(|e| e.to_string())?,
            query.deadline_unix_ms(),
            self.display_sequence,
            deadline,
        )
    }

    fn continue_layout(
        &mut self,
        continuation: AuthorizedDisplayContinuation,
    ) -> Result<(), String> {
        let material = display_material(continuation.request())?;
        let parse = |value: &str| {
            linura_provider_sdk::ComponentDigest::parse_hex(value).map_err(|e| e.to_string())
        };
        let decision_digest = |value: &str| {
            let value = linura_transaction::ContentDigest::new(value).map_err(|e| e.to_string())?;
            parse(value.hex())
        };
        let native = linura_linux_session::NativeDisplayContinuation::new(
            material,
            continuation.transaction_id(),
            parse(continuation.dispatch_digest())?,
            continuation.deadline_unix_ms(),
            decision_digest(continuation.decision_digest())?,
            decision_digest(continuation.protected_decision_digest())?,
            continuation.action() == linura_control::DisplayContinuationAction::Confirm,
        )?;
        self.channel.handoff_display_continuation(&native)?;
        // A native phase acknowledges only the attempted decision. Control
        // obtains independent fresh layout/coverage evidence before retirement.
        Ok(())
    }
}

pub(crate) fn display_material(request: &PlanDesiredStateRequest) -> Result<&str, String> {
    if request.provider.as_str() != linura_observation::DISPLAY_PROVIDER
        || request.observation_capability.as_str() != linura_observation::DISPLAY_OUTPUTS_CAPABILITY
        || request.desired_state.len() != 1
    {
        return Err("display adapter received an unsupported canonical effect shape".into());
    }
    let text = request
        .desired_state
        .get("layout")
        .ok_or("display intent is missing")?;
    let material = DisplayLayoutMaterial::decode(text).map_err(|e| e.to_string())?;
    if material
        .topology()
        .resource_id()
        .map_err(|e| e.to_string())?
        != request.resource
    {
        return Err("display adapter resource differs from its complete intent".into());
    }
    Ok(text)
}

impl IndependentDisplayVerifier for FreshSessionVerifier {
    fn verify_layout(
        &mut self,
        request: &PlanDesiredStateRequest,
        target: DisplayVerificationTarget,
        after_unix_ms: u64,
    ) -> Result<VerificationOutcome, String> {
        self.verify_layout_before(
            request,
            target,
            after_unix_ms,
            Instant::now() + Duration::from_secs(2),
        )
    }

    fn verify_layout_before(
        &mut self,
        request: &PlanDesiredStateRequest,
        target: DisplayVerificationTarget,
        after_unix_ms: u64,
        deadline: Instant,
    ) -> Result<VerificationOutcome, String> {
        if request.provider.as_str() != linura_observation::DISPLAY_PROVIDER
            || request.observation_capability.as_str()
                != linura_observation::DISPLAY_OUTPUTS_CAPABILITY
            || request.desired_state.len() != 1
        {
            return Err("display verifier received an unsupported effect shape".into());
        }
        let material = DisplayLayoutMaterial::decode(
            request
                .desired_state
                .get("layout")
                .ok_or("display intent is missing")?,
        )
        .map_err(|e| e.to_string())?;
        if material
            .topology()
            .resource_id()
            .map_err(|e| e.to_string())?
            != request.resource
        {
            return Err("display verifier resource differs from its intent".into());
        }
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("display verifier sequence exhausted")?;
        let session_resource = material
            .topology()
            .session()
            .resource_id()
            .map_err(|e| e.to_string())?;
        let session_capability =
            CapabilityId::new("session.epoch.observe").map_err(|e| e.to_string())?;
        let (display, coverage, session) = std::thread::scope(|workers| {
            let session_worker = std::thread::Builder::new()
                .spawn_scoped(workers, || {
                    self.transitions
                        .observe_authoritative_before(
                            &session_resource,
                            &session_capability,
                            deadline,
                        )
                        .map_err(|e| e.to_string())
                })
                .map_err(|_| "display session verifier could not start")?;
            // Both canonical capabilities come from one coherent native
            // sample. Independently sample logind within the same budget.
            let native = self.channel.observe_display_pair_before(
                material.topology(),
                material.lock(),
                self.sequence,
                deadline,
            );
            let session = session_worker
                .join()
                .map_err(|_| "display session verifier failed");
            let (display, coverage) = native?;
            Ok::<_, String>((display, coverage, session??))
        })?;
        let now = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "display verification clock is unsupported")?
                .as_millis(),
        )
        .map_err(|_| "display verification clock overflow")?;
        // This is one probe per mechanism, with no hidden settling or retry.
        // Control owns any additional scheduling. Never widen native freshness.
        if Instant::now() >= deadline {
            return Err("display verification exceeded its aggregate budget".into());
        }
        let facts = DisplayObservationFacts::from_envelope(&display, material.topology(), now)
            .map_err(|e| e.to_string())?;
        let intent = material
            .validate_native(facts.inventory(), facts.capabilities())
            .map_err(|e| e.to_string())?;
        let restoration = matches!(target, DisplayVerificationTarget::Restored { .. });
        let expected = match target {
            DisplayVerificationTarget::Restored {
                native_baseline_guard,
            } => {
                if linura_provider_sdk::display_baseline_guard(&facts)? != native_baseline_guard {
                    return VerificationOutcome::new(
                        VerificationDisposition::NotSatisfied,
                        "fresh native baseline ownership differs from the original checkpoint",
                    )
                    .map_err(|e| e.to_string());
                }
                intent.baseline()
            }
            DisplayVerificationTarget::Desired => {
                if facts
                    .recovery_metadata()
                    .is_none_or(|metadata| metadata.values().any(|output| !output.linura_owned()))
                {
                    return VerificationOutcome::new(
                        VerificationDisposition::NotSatisfied,
                        "fresh native desired layout has no complete Linura overlay ownership",
                    )
                    .map_err(|e| e.to_string());
                }
                intent.desired()
            }
        };
        let principal =
            AuthenticatedPrincipal::new(format!("unix:uid:{}", intent.lock().epoch().uid()))
                .map_err(|e| e.to_string())?;
        // This principal is only the retained request's expected observation
        // scope. It grants no approval; Control separately authenticates caller
        // ownership and the exact durable transaction before invoking us.
        match DisplayLayoutSafetyReview::review_current_postcondition(
            &principal,
            expected,
            intent.lock(),
            &display,
            &session,
            &coverage,
            after_unix_ms,
            now,
        ) {
            Ok(_) => VerificationOutcome::new(
                VerificationDisposition::Satisfied,
                if restoration {
                    "independent native baseline and coverage verified"
                } else {
                    "independent native desired layout and coverage verified"
                },
            ),
            Err(linura_control::DisplaySafetyError::Postcondition) => VerificationOutcome::new(
                VerificationDisposition::NotSatisfied,
                "fresh native layout differs from the retained postcondition",
            ),
            Err(error) => return Err(error.to_string()),
        }
        .map_err(|e| e.to_string())
    }
}

impl linura_control::IndependentKeptAdoptionVerifier for FreshSessionVerifier {
    fn observe_root_reference_inventory(
        &self,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        dispatch_digest: &str,
    ) -> Result<linura_control::KeptAdoptionCheckpointInventory, String> {
        let dispatch = linura_provider_sdk::ComponentDigest::parse_hex(dispatch_digest)
            .map_err(|error| error.to_string())?;
        let [reservation, predecessor_dispatch, membership] = self
            .channel
            .read_kept_adoption_references(material.protection(), dispatch)?;
        Ok(linura_control::KeptAdoptionCheckpointInventory {
            reservation,
            predecessor_dispatch,
            membership,
        })
    }

    fn observe_kept_adoption(
        &mut self,
        _: &AuthenticatedPrincipal,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        dispatch_digest: &str,
        after_unix_ms: u64,
    ) -> Result<linura_control::KeptAdoptionEvidence, String> {
        self.observe_kept_ownership(material, dispatch_digest, after_unix_ms, None)
            .map(|(evidence, _)| evidence)
    }
}

struct KeptRootObservation {
    reservation: linura_provider_sdk::ComponentDigest,
    finished: bool,
    retirement: Option<(
        linura_control::KeptAdoptionCheckpointInventory,
        linura_provider_sdk::ComponentDigest,
    )>,
}

impl FreshSessionVerifier {
    fn observe_kept_ownership(
        &mut self,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        dispatch_digest: &str,
        after_unix_ms: u64,
        retirement: Option<linura_provider_sdk::ComponentDigest>,
    ) -> Result<(linura_control::KeptAdoptionEvidence, KeptRootObservation), String> {
        let started = Instant::now();
        let sampled_from_boot_ms = self.channel.kept_adoption_boot_ms()?;
        let sampled_from_unix_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "display verification clock is unsupported")?
                .as_millis(),
        )
        .map_err(|_| "display verification clock overflow")?;
        let current = material.current();
        let dispatch = linura_provider_sdk::ComponentDigest::parse_hex(dispatch_digest)
            .map_err(|error| error.to_string())?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or("display verifier sequence exhausted")?;
        let (root, session, presentation, display, coverage) = std::thread::scope(|workers| {
            let root = workers.spawn(|| -> Result<KeptRootObservation, String> {
                if let Some(retirement) = retirement {
                    let [reservation, predecessor_dispatch, membership, receipt] = self
                        .channel
                        .read_kept_retirement(material.protection(), dispatch, retirement)?;
                    return Ok(KeptRootObservation {
                        reservation,
                        finished: true,
                        retirement: Some((
                            linura_control::KeptAdoptionCheckpointInventory {
                                reservation,
                                predecessor_dispatch,
                                membership,
                            },
                            receipt,
                        )),
                    });
                }
                let (reservation, finished) = self
                    .channel
                    .read_kept_adoption_spend(material.protection(), &dispatch)?;
                Ok(KeptRootObservation {
                    reservation,
                    finished,
                    retirement: None,
                })
            });
            let session = workers.spawn(|| {
                self.transitions
                    .observe_authoritative(
                        &current
                            .topology()
                            .session()
                            .resource_id()
                            .map_err(|error| error.to_string())?,
                        &CapabilityId::new("session.epoch.observe")
                            .map_err(|error| error.to_string())?,
                    )
                    .map_err(|error| error.to_string())
            });
            // These two reads use the same native owner's connection. They
            // retain their original budgets while the independent sources run.
            let native = self
                .channel
                .observe_kept_adoption_presentation(current.lock(), &dispatch)
                .inspect_err(|_| kept_failure("control-kept-presentation"))
                .and_then(|presentation| {
                    self.channel
                        .observe_display_pair(current.topology(), current.lock(), self.sequence)
                        .inspect_err(|_| kept_failure("control-kept-display"))
                        .map(|(display, coverage)| (presentation, display, coverage))
                });
            // Report the supervised Root lifetime loss even if its downstream
            // compositor presentation disappears in the same interval.
            let root = root
                .join()
                .map_err(|_| "Root verifier failed")?
                .inspect_err(|_| kept_failure("control-kept-root"))?;
            let (presentation, display, coverage) = native?;
            Ok::<_, String>((
                root,
                session.join().map_err(|_| "session verifier failed")??,
                presentation,
                display,
                coverage,
            ))
        })?;
        let now = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "display verification clock is unsupported")?
                .as_millis(),
        )
        .map_err(|_| "display verification clock overflow")?;
        if started.elapsed() >= Duration::from_secs(2)
            || self
                .channel
                .kept_adoption_boot_ms()?
                .checked_sub(sampled_from_boot_ms)
                .is_none_or(|age| age >= 2000)
            || presentation.reservation() != root.reservation
            || presentation.finished() != root.finished
            || presentation.predecessor_retirement() != retirement
        {
            return Err("kept adoption reservation or observation window differs".into());
        }
        let facts = DisplayObservationFacts::from_envelope(&display, current.topology(), now)
            .map_err(|error| error.to_string())?;
        let desired = current
            .validate_native(facts.inventory(), facts.capabilities())
            .map_err(|error| error.to_string())?;
        presentation.require_current_layout(
            desired.baseline(),
            desired.desired(),
            after_unix_ms,
            now,
        )?;
        Ok((
            linura_control::KeptAdoptionEvidence {
                reservation: root.reservation,
                native_proof: presentation.proof(),
                retained_native_predecessor: presentation.retained_predecessor(),
                finished: root.finished,
                sampled_from_unix_ms,
                sampled_from_boot_ms,
                display,
                session,
                coverage,
            },
            root,
        ))
    }
}

impl linura_control::IndependentKeptPredecessorRetirementVerifier for FreshSessionVerifier {
    fn observe_retired_kept_predecessor(
        &mut self,
        _: &AuthenticatedPrincipal,
        material: &linura_core::DisplayKeptAdoptionMaterial<'_>,
        replacement: &linura_control::KeptDisplayAdoptionHandoff,
        retirement: &linura_control::KeptPredecessorRetirementHandoff,
        replacement_dispatched_at_unix_ms: u64,
    ) -> Result<linura_control::KeptPredecessorRetirementEvidence, String> {
        let (protection, root) = self.observe_kept_ownership(
            material,
            &replacement.dispatch_digest,
            replacement_dispatched_at_unix_ms,
            Some(retirement.dispatch_digest),
        )?;
        let (root_inventory, root_receipt) =
            root.retirement.ok_or("live Root retirement proof absent")?;
        Ok(linura_control::KeptPredecessorRetirementEvidence {
            protection,
            root_inventory,
            retirement_dispatch: retirement.dispatch_digest,
            root_receipt,
        })
    }
}

impl linura_control::KeptPredecessorRetirementPort for SessionExecutorClient {
    fn dispatch_kept_predecessor_retirement(
        &mut self,
        request: linura_control::AuthorizedKeptPredecessorRetirement<'_>,
    ) -> Result<(), String> {
        use linura_provider_sdk::ComponentDigest;
        let text = request.replacement_material();
        let material = linura_core::DisplayKeptAdoptionMaterial::decode(text)
            .map_err(|error| error.to_string())?;
        let replacement = request.replacement();
        let adoption = ComponentDigest::parse_hex(&replacement.dispatch_digest)
            .map_err(|error| error.to_string())?;
        let root = request.root_inventory();
        let wall = request.deadline_unix_ms();
        let boot = request.deadline_boot_ms();
        let original_deadline = request.replacement_deadline_unix_ms();
        let (effect, binding) = request.into_effect().into_executor_request();
        let target = linura_provider_sdk::kept_predecessor_retirement_scope(&effect.resource)?;
        if effect.operation != "retire-kept-display-predecessor"
            || target.original_dispatch() != material.release().lineage().original_dispatch
            || root.predecessor_dispatch.to_hex() != target.original_dispatch()
            || target.current() != material.current().topology()
        {
            return Err("prepared retirement differs from the replacement's native scope".into());
        }
        let payload =
            std::str::from_utf8(&effect.canonical_payload).map_err(|error| error.to_string())?;
        let comparison = ComponentDigest::parse_hex(
            payload
                .strip_prefix(linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX)
                .ok_or("prepared retirement review domain differs")?,
        )
        .map_err(|error| error.to_string())?;
        self.channel.arm_kept_retirement(
            material.protection(),
            [
                adoption,
                binding.dispatch_digest,
                root.reservation,
                root.membership,
            ],
            (wall, boot),
        )?;
        self.channel.retire_kept_predecessor(
            text,
            replacement.transaction_id.as_str(),
            adoption,
            original_deadline,
            [binding.dispatch_digest, comparison],
            wall,
        )
    }
}

impl linura_control::KeptPredecessorArchivalPort for SessionExecutorClient {
    fn archive_kept_predecessor(
        &mut self,
        archive: linura_control::VerifiedKeptPredecessorArchival<'_>,
    ) -> Result<linura_provider_sdk::ComponentDigest, String> {
        self.channel.archive_kept_retirement(
            archive.protection(),
            archive.scope(),
            archive.deadline(),
        )
    }
}

impl linura_control::KeptAdoptionCompletionPort for SessionExecutorClient {
    fn finish_kept_adoption(
        &mut self,
        request: linura_control::AuthorizedKeptAdoptionCompletion<'_>,
    ) -> Result<(), String> {
        let (text, handoff, reservation, deadline, (expires, boot_expires)) =
            request.into_native_request();
        let material = linura_core::DisplayKeptAdoptionMaterial::decode(text)
            .map_err(|error| error.to_string())?;
        let dispatch = linura_provider_sdk::ComponentDigest::parse_hex(&handoff.dispatch_digest)
            .map_err(|error| error.to_string())?;
        self.channel.arm_kept_adoption_completion(
            material.protection(),
            dispatch,
            reservation,
            expires,
            boot_expires,
        )?;
        self.channel
            .finish_kept_adoption(text, handoff.transaction_id.as_str(), dispatch, deadline)
    }
}

impl linura_control::OriginalDisplayNativePowerRetirementPort for SessionExecutorClient {
    fn retire_native_power(
        &mut self,
        prepared: linura_control::AuthorizedOriginalDisplayNativePowerRetirement,
    ) -> Result<(), String> {
        self.channel.retire_original_display_native_power(
            prepared.root(),
            prepared.frames(),
            native_component_digest(prepared.preparation())?,
            native_component_digest(prepared.checkpoint())?,
            prepared.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OriginalDisplayRootPowerRetirementPort for SessionExecutorClient {
    fn retire_root_power(
        &mut self,
        prepared: linura_control::AuthorizedOriginalDisplayRootPowerRetirement,
    ) -> Result<(), String> {
        self.channel.retire_original_display_root_power(
            prepared.root(),
            prepared.power(),
            prepared.frames(),
            native_component_digest(prepared.preparation())?,
            native_component_digest(prepared.verification())?,
            prepared.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OriginalDisplayCurrentCommitPort for SessionExecutorClient {
    fn commit_current(
        &mut self,
        prepared: linura_control::AuthorizedOriginalDisplayCurrentCommit,
    ) -> Result<(), String> {
        let committed = prepared.committed();
        let snapshot = committed.terminal();
        self.channel.commit_original_display_current(
            prepared.root(),
            prepared.frames(),
            native_component_digest(prepared.preparation())?,
            native_component_digest(committed.record_digest())?,
            snapshot.current_generation,
            snapshot.state_version,
            native_component_digest(&snapshot.binding_digest)?,
            prepared.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OriginalDisplayFinalRetirementPort for SessionExecutorClient {
    fn retire_current(
        &mut self,
        prepared: linura_control::AuthorizedOriginalDisplayFinalRetirement,
    ) -> Result<(), String> {
        self.channel.retire_original_display_current(
            prepared.root(),
            prepared.frames(),
            native_component_digest(prepared.preparation())?,
            native_component_digest(prepared.qualification())?,
            prepared.expires_at_unix_ms(),
        )
    }
}
impl linura_control::OriginalDisplayReleasedCurrentPort for SessionExecutorClient {
    fn complete_released_current(
        &mut self,
        completion: linura_control::OriginalDisplayReleasedCurrentCompletion,
    ) -> Result<(), String> {
        self.channel.complete_original_display_released_current(
            completion.scope(),
            *completion.final_record(),
            native_component_digest(completion.verification())?,
            completion.first_window(),
        )
    }
}

impl linura_control::OrdinaryDisplayRootPowerRetirementPort for SessionExecutorClient {
    fn retire_ordinary_root_power(
        &mut self,
        permit: linura_control::AuthorizedOrdinaryDisplayRootPowerRetirement,
    ) -> Result<(), String> {
        self.channel.retire_ordinary_display_root_power(
            permit.power(),
            permit.frames(),
            native_component_digest(permit.preparation())?,
            native_component_digest(permit.verification())?,
            permit.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OrdinaryDisplayCurrentCommitPort for SessionExecutorClient {
    fn commit_ordinary_current(
        &mut self,
        permit: linura_control::AuthorizedOrdinaryDisplayCurrentCommit,
    ) -> Result<(), String> {
        self.channel.commit_ordinary_display_current(
            permit.root(),
            permit.frames(),
            native_component_digest(permit.preparation())?,
            native_component_digest(permit.committed().record_digest())?,
            permit.committed().release().current_generation,
            permit.committed().release().state_version,
            native_component_digest(&permit.committed().release().binding_digest)?,
            permit.expires_at_unix_ms(),
        )
    }
}

impl linura_control::OrdinaryDisplayFinalRetirementPort for SessionExecutorClient {
    fn retire_ordinary_current(
        &mut self,
        permit: linura_control::AuthorizedOrdinaryDisplayFinalRetirement,
    ) -> Result<(), String> {
        self.channel.retire_ordinary_display_current(
            permit.root(),
            permit.frames(),
            native_component_digest(permit.preparation())?,
            native_component_digest(permit.qualification())?,
            permit.expires_at_unix_ms(),
        )
    }
}
impl linura_control::OrdinaryDisplayReleasedCurrentPort for SessionExecutorClient {
    fn complete_ordinary_released_current(
        &mut self,
        metadata: linura_control::OrdinaryDisplayReleasedCurrentCompletion,
    ) -> Result<(), String> {
        self.channel.complete_ordinary_display_released_current(
            metadata.scope(),
            *metadata.final_record(),
            native_component_digest(metadata.verification())?,
            metadata.first_window(),
        )
    }
}

#[cfg(test)]
mod digest_boundary_tests {
    #[test]
    fn control_content_digest_is_encoded_as_native_fixed_sha256_not_prefixed_text() {
        let control =
            linura_transaction::digest_bytes("test.native-boundary", b"canonical preparation");
        assert!(control.as_str().starts_with("sha256:"));
        assert!(linura_provider_sdk::ComponentDigest::parse_hex(control.as_str()).is_err());
        let native =
            super::native_component_digest(&control).unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(native.to_hex(), control.hex());
    }
}
