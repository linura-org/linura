//! Real disposable-guest composition, inside the supervised Authority process.
//! These steps use ordinary Control managed authorization and actual native
//! adapters. Replies are acknowledgements, not independent acceptance evidence.
use super::*;
use linura_dbus::S21QualificationStep;

impl ManagedRuntime {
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
                let receipt = control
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
                    .map_err(|e| e.to_string())?;
                result_id = receipt.request_id.as_str().into();
            }
            S21QualificationStep::CompleteOrdinary => {
                control
                    .dispatch_ordinary_display_completion(
                        principal,
                        actor,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::RetireNativePower => {
                control
                    .retire_ordinary_display_native_power(
                        principal,
                        actor,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::RetireRootPower => {
                control
                    .retire_ordinary_display_root_power(
                        principal,
                        actor,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::CommitCurrent => {
                control
                    .dispatch_ordinary_display_current_commit(
                        principal,
                        actor,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::VerifyCurrent => {
                control
                    .verify_ordinary_display_qualified_current(
                        principal,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::RetireFinal => {
                control
                    .dispatch_ordinary_display_final_retirement(
                        principal,
                        actor,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
            S21QualificationStep::CompleteReleased => {
                control
                    .complete_ordinary_display_released_current(
                        principal,
                        &request,
                        &mut self.session_executor,
                        &mut self.session_verifier,
                        &mut native,
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(result_id)
    }
}
