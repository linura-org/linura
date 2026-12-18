//! Real disposable-guest composition, inside the supervised Authority process.
//! These steps use ordinary Control managed authorization and actual native
//! adapters. Replies are acknowledgements, not independent acceptance evidence.
use super::*;
use linura_dbus::S21QualificationStep;

impl ManagedRuntime {
    pub(super) fn qualified_begin_kept_adoption(
        &mut self,
        context: Authority1SessionContext,
        release: RequestId,
        operation: String,
        rows: Vec<(u64, u64, u64, u64)>,
    ) -> Result<String, String> {
        use linura_core::{
            DisplayKeptAdoptionMapping, DisplayOutputId, DisplayOutputSet, DisplayTopologyId,
        };
        crate::s21_qualification::require_guest()?;
        let uid = own_uid(&context.principal)?;
        let mut control = self
            .control
            .try_lock()
            .map_err(|_| "managed Control is busy or poisoned")?;
        let previous = control
            .retained_ordinary_display_kept_intent(context.principal.clone(), &release)
            .map_err(|error| error.to_string())?;
        let old = previous.desired_layout().topology().clone();
        let inventory = DisplayOutputSet::new(
            old.clone(),
            previous
                .desired_layout()
                .outputs()
                .iter()
                .map(|output| output.output().clone())
                .collect(),
        )
        .map_err(|error| error.to_string())?;
        let (display, lock) = self.session_channel.observe_current_display(uid, 1)?;
        let topology = DisplayTopologyId::from_resource(&display.resource)
            .map_err(|error| error.to_string())?;
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "invalid qualification clock")?
                .as_millis(),
        )
        .map_err(|_| "qualification clock overflow")?;
        let current =
            linura_observation::DisplayObservationFacts::from_envelope(&display, &topology, now)
                .map_err(|error| error.to_string())?;
        let pairs = rows
            .into_iter()
            .map(|(old_handle, old_gen, new_handle, new_gen)| {
                Ok((
                    DisplayOutputId::new(old.clone(), old_handle, old_gen)
                        .map_err(|error| error.to_string())?,
                    DisplayOutputId::new(topology.clone(), new_handle, new_gen)
                        .map_err(|error| error.to_string())?,
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let mapping =
            DisplayKeptAdoptionMapping::new(inventory, current.inventory().clone(), pairs)
                .map_err(|error| error.to_string())?;
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str())
                .map_err(|error| error.to_string())?,
        };
        let reason = SemanticReason {
            summary: "Adopt the authenticated kept layout in the disposable S21 guest".into(),
            intent_ids: vec![
                IntentId::new(format!("intent:v010:s21-qualification:{operation}"))
                    .map_err(|error| error.to_string())?,
            ],
            requirement_ids: vec![],
            capability_ids: vec![],
        };
        let receipt = control
            .begin_kept_display_adoption(
                context.principal,
                context.actor,
                linura_control::KeptDisplayAdoptionRequest {
                    operation_id: operation,
                    release_request: release,
                    mapping,
                    lock,
                    reason,
                },
                &approval,
                &mut self.session_executor,
            )
            .map_err(|error| error.to_string())?;
        Ok(receipt.request_id.as_str().to_owned())
    }

    pub(super) fn qualified_ordinary_display_step(
        &mut self,
        context: Authority1SessionContext,
        step: S21QualificationStep,
        request: RequestId,
        operation: String,
    ) -> Result<String, String> {
        crate::s21_qualification::require_guest()?;
        let approval = NativeSessionApprovalAuthorizer {
            channel: self.session_channel.clone(),
            principal: PrincipalId::new(context.principal.as_str()).map_err(|e| e.to_string())?,
        };
        // A separate adapter instance borrows the same authenticated service
        // connection. No new process, chosen role, provider or executor path is
        // admitted. Attempt queries retain their existing sequence counter.
        let mut native = SessionExecutorClient {
            channel: self.session_channel.clone(),
            display_sequence: 0,
        };
        let mut control = self
            .control
            .try_lock()
            .map_err(|_| "managed Control is busy or poisoned")?;
        let Authority1SessionContext { principal, actor } = context;
        let mut result_id = request.as_str().to_owned();
        match step {
            S21QualificationStep::BeginOriginalRestoration => {
                let uid = own_uid(&principal)?;
                let (display, lock) = self.session_channel.observe_current_display(uid, 1)?;
                let replacement = linura_core::DisplayTopologyId::from_resource(&display.resource)
                    .map_err(|error| error.to_string())?;
                let reason = SemanticReason {
                    summary:
                        "Restore the original display after the qualification compositor exited"
                            .into(),
                    intent_ids: vec![
                        IntentId::new(format!("intent:v010:s21-qualification:{operation}"))
                            .map_err(|error| error.to_string())?,
                    ],
                    requirement_ids: vec![],
                    capability_ids: vec![],
                };
                let receipt = control
                    .begin_original_display_restoration(
                        principal,
                        actor,
                        linura_control::OriginalDisplayRestorationRequest {
                            operation_id: operation,
                            original_request: request,
                            replacement,
                            lock,
                            reason,
                        },
                        &approval,
                        &mut self.session_executor,
                    )
                    .map_err(|error| error.to_string())?;
                result_id = receipt.request_id.as_str().to_owned();
            }
            S21QualificationStep::RetireOriginalRestoration => {
                control
                    .retire_original_display_restoration(principal, actor, &request)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::BeginOriginalFinalization => {
                let reason = SemanticReason {
                    summary: "Finish the independently verified original display recovery".into(),
                    intent_ids: vec![
                        IntentId::new(format!("intent:v010:s21-qualification:{operation}"))
                            .map_err(|error| error.to_string())?,
                    ],
                    requirement_ids: vec![],
                    capability_ids: vec![],
                };
                let receipt = control
                    .begin_original_display_finalization(
                        principal,
                        actor,
                        linura_control::OriginalDisplayFinalizationRequest {
                            operation_id: operation,
                            restoration_request: request,
                            reason,
                        },
                        &approval,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
                result_id = receipt.request_id.as_str().to_owned();
            }
            S21QualificationStep::PrepareOriginalRetirement => {
                control
                    .prepare_original_display_terminal_retirement(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::ReserveOriginalRelease => {
                control
                    .prepare_original_display_native_release(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::SpendOriginalRelease => {
                control
                    .spend_original_display_native_release(principal, actor, &request, &mut native)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::CompleteOriginalHandoff => {
                control
                    .dispatch_original_display_completion(principal, actor, &request, &mut native)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::RetireOriginalNativePower => {
                control
                    .dispatch_original_display_native_power_retirement(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::RetireOriginalRootPower => {
                control
                    .dispatch_original_display_root_power_retirement(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::CommitOriginalState => {
                control
                    .commit_original_display_current(principal, actor, &request)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::CommitOriginalCurrent => {
                control
                    .dispatch_original_display_current_commit(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::VerifyOriginalCurrent => {
                control
                    .verify_original_display_qualified_current(principal, &request)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::RetireOriginalFinal => {
                control
                    .dispatch_original_display_final_retirement(
                        principal,
                        actor,
                        &request,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::CompleteOriginalRelease => {
                control
                    .complete_original_display_released_current(principal, &request, &mut native)
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::ArchiveKeptPredecessor => {
                control
                    .archive_kept_predecessor(
                        &principal,
                        &request,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::BeginKeptPredecessorRetirement => {
                let handoff = control
                    .begin_kept_predecessor_retirement(
                        &principal,
                        actor,
                        &linura_control::KeptPredecessorRetirementRequest {
                            replacement: request,
                            operation_id: operation,
                        },
                        &approval,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|error| error.to_string())?;
                result_id = handoff.request_id.as_str().to_owned();
            }
            S21QualificationStep::CompleteKeptPredecessorRetirement => {
                control
                    .reconcile_kept_predecessor_retirement(
                        &principal,
                        actor,
                        &request,
                        &mut self.session_verifier,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::ReviewKeptPredecessorRetirement => {
                let review = control
                    .review_kept_predecessor_retirement(
                        &principal,
                        actor,
                        &request,
                        &operation,
                        &mut self.session_verifier,
                    )
                    .map_err(|error| error.to_string())?;
                result_id = review.challenge.request_id().as_str().to_owned();
            }
            S21QualificationStep::VerifyKeptPredecessorClaims => {
                control
                    .verify_kept_predecessor_claims(
                        &principal,
                        &request,
                        &mut self.session_verifier,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::CompleteKeptAdoption => {
                control
                    .complete_kept_display_adoption(
                        &principal,
                        actor,
                        &request,
                        &mut native,
                        &mut self.session_verifier,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::VerifyPendingKeptAdoption => {
                control
                    .verify_pending_kept_display_adoption(
                        &principal,
                        &request,
                        &mut self.session_verifier,
                    )
                    .map_err(|error| error.to_string())?;
            }
            S21QualificationStep::BeginOrdinaryRelease => {
                let reason = SemanticReason {
                    summary: "Exact-source disposable S21 ordinary display release qualification"
                        .into(),
                    intent_ids: vec![
                        IntentId::new(format!("intent:v010:s21-qualification:{operation}"))
                            .map_err(|e| e.to_string())?,
                    ],
                    requirement_ids: vec![],
                    capability_ids: vec![],
                };
                let receipt =
                    self.session_channel
                        .with_display_decision_peer(&approval.principal, || {
                            control
                                .begin_ordinary_display_release(
                                    principal,
                                    actor,
                                    linura_control::OrdinaryDisplayReleaseRequest {
                                        operation_id: operation,
                                        original_request: request,
                                        reason,
                                    },
                                    &approval,
                                    &mut self.session_executor,
                                    &mut self.session_verifier,
                                    &mut native,
                                )
                                .map_err(|error| error.to_string())
                        })?;
                result_id = receipt.request_id.as_str().into();
            }
            S21QualificationStep::CompleteOrdinary => {
                // Discover afresh for completion. The comparisons before and
                // after each durable write must all revalidate the same live
                // peer, even if unrelated bus clients leave during the call.
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .dispatch_ordinary_display_completion(
                                principal,
                                actor,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::RetireNativePower => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .retire_ordinary_display_native_power(
                                principal,
                                actor,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::RetireRootPower => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .retire_ordinary_display_root_power(
                                principal,
                                actor,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::CommitCurrent => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .dispatch_ordinary_display_current_commit(
                                principal,
                                actor,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::VerifyCurrent => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .verify_ordinary_display_qualified_current(
                                principal,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::RetireFinal => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .dispatch_ordinary_display_final_retirement(
                                principal,
                                actor,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
            S21QualificationStep::CompleteReleased => {
                self.session_channel
                    .with_display_decision_peer(&approval.principal, || {
                        control
                            .complete_ordinary_display_released_current(
                                principal,
                                &request,
                                &mut self.session_executor,
                                &mut self.session_verifier,
                                &mut native,
                            )
                            .map_err(|e| e.to_string())
                    })?;
            }
        }
        Ok(result_id)
    }
}
