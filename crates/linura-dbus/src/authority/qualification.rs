//! Disposable-guest test transport. An acknowledgement is never acceptance
//! evidence. Identity and every managed transition remain owned by Authority1
//! and Control; no executor, principal or executable plan is client-selectable.
use super::*;

const S21_QUALIFICATION_OBJECT_PATH: &str = "/org/linura/S21Qualification1";
const S21_QUALIFICATION_INTERFACE_NAME: &str = "org.linura.S21Qualification1";
const ANNOTATIONS: [(&str, &str); 3] = [
    ("org.linura.ContractId", "dbus.org.linura.S21Qualification1"),
    ("org.linura.ContractVersion", "1"),
    ("org.linura.Stability", "experimental"),
];

/// A fresh eligibility check under the locked handler borrows that same
/// handler for one call. Registration drops its borrow unused. A call
/// cannot be cloned, reused, or transferred into a later request.
pub trait S21QualificationCall {
    fn begin_kept_adoption(
        self: Box<Self>,
        context: Authority1SessionContext,
        release: linura_core::RequestId,
        operation: String,
        mapping: Vec<(u64, u64, u64, u64)>,
    ) -> Result<String, String>;
    fn step(
        self: Box<Self>,
        context: Authority1SessionContext,
        step: S21QualificationStep,
        request: linura_core::RequestId,
        operation: String,
    ) -> Result<String, String>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S21QualificationStep {
    BeginOriginalRestoration,
    RetireOriginalRestoration,
    BeginOriginalFinalization,
    PrepareOriginalRetirement,
    ReserveOriginalRelease,
    SpendOriginalRelease,
    CompleteOriginalHandoff,
    RetireOriginalNativePower,
    RetireOriginalRootPower,
    CommitOriginalState,
    CommitOriginalCurrent,
    VerifyOriginalCurrent,
    RetireOriginalFinal,
    CompleteOriginalRelease,
    BeginOrdinaryRelease,
    CompleteOrdinary,
    RetireNativePower,
    RetireRootPower,
    CommitCurrent,
    VerifyCurrent,
    RetireFinal,
    CompleteReleased,
    AdoptReleasedState,
    VerifyPendingKeptAdoption,
    CompleteKeptAdoption,
    VerifyKeptPredecessorClaims,
    ReviewKeptPredecessorRetirement,
    BeginKeptPredecessorRetirement,
    CompleteKeptPredecessorRetirement,
    ArchiveKeptPredecessor,
}

fn canonical_hex(text: &str) -> bool {
    text.len() == 64
        && text.bytes().any(|b| b != b'0')
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl S21QualificationStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeginOriginalRestoration => "begin-original-restoration",
            Self::RetireOriginalRestoration => "retire-original-restoration",
            Self::BeginOriginalFinalization => "begin-original-finalization",
            Self::PrepareOriginalRetirement => "prepare-original-retirement",
            Self::ReserveOriginalRelease => "reserve-original-release",
            Self::SpendOriginalRelease => "spend-original-release",
            Self::CompleteOriginalHandoff => "complete-original-handoff",
            Self::RetireOriginalNativePower => "retire-original-native-power",
            Self::RetireOriginalRootPower => "retire-original-root-power",
            Self::CommitOriginalState => "commit-original-state",
            Self::CommitOriginalCurrent => "commit-original-current",
            Self::VerifyOriginalCurrent => "verify-original-current",
            Self::RetireOriginalFinal => "retire-original-final",
            Self::CompleteOriginalRelease => "complete-original-release",
            Self::BeginOrdinaryRelease => "begin-ordinary-release",
            Self::CompleteOrdinary => "complete-ordinary",
            Self::RetireNativePower => "retire-native-power",
            Self::RetireRootPower => "retire-root-power",
            Self::CommitCurrent => "commit-current",
            Self::VerifyCurrent => "verify-current",
            Self::RetireFinal => "retire-final",
            Self::CompleteReleased => "complete-released",
            Self::AdoptReleasedState => "adopt-released-state",
            Self::VerifyPendingKeptAdoption => "verify-pending-kept-adoption",
            Self::CompleteKeptAdoption => "complete-kept-adoption",
            Self::VerifyKeptPredecessorClaims => "verify-kept-predecessor-claims",
            Self::ReviewKeptPredecessorRetirement => "review-predecessor-retirement",
            Self::BeginKeptPredecessorRetirement => "begin-predecessor-retirement",
            Self::CompleteKeptPredecessorRetirement => "complete-predecessor-retirement",
            Self::ArchiveKeptPredecessor => "archive-kept-predecessor",
        }
    }

    fn decode(stage: &str, request: &str, operation: &str) -> Result<Self, String> {
        let step = match stage {
            "begin-original-restoration" => Self::BeginOriginalRestoration,
            "retire-original-restoration" => Self::RetireOriginalRestoration,
            "begin-original-finalization" => Self::BeginOriginalFinalization,
            "prepare-original-retirement" => Self::PrepareOriginalRetirement,
            "reserve-original-release" => Self::ReserveOriginalRelease,
            "spend-original-release" => Self::SpendOriginalRelease,
            "complete-original-handoff" => Self::CompleteOriginalHandoff,
            "retire-original-native-power" => Self::RetireOriginalNativePower,
            "retire-original-root-power" => Self::RetireOriginalRootPower,
            "commit-original-state" => Self::CommitOriginalState,
            "commit-original-current" => Self::CommitOriginalCurrent,
            "verify-original-current" => Self::VerifyOriginalCurrent,
            "retire-original-final" => Self::RetireOriginalFinal,
            "complete-original-release" => Self::CompleteOriginalRelease,
            "begin-ordinary-release" => Self::BeginOrdinaryRelease,
            "complete-ordinary" => Self::CompleteOrdinary,
            "retire-native-power" => Self::RetireNativePower,
            "retire-root-power" => Self::RetireRootPower,
            "commit-current" => Self::CommitCurrent,
            "verify-current" => Self::VerifyCurrent,
            "retire-final" => Self::RetireFinal,
            "complete-released" => Self::CompleteReleased,
            "adopt-released-state" => Self::AdoptReleasedState,
            "verify-pending-kept-adoption" => Self::VerifyPendingKeptAdoption,
            "complete-kept-adoption" => Self::CompleteKeptAdoption,
            "verify-kept-predecessor-claims" => Self::VerifyKeptPredecessorClaims,
            "review-predecessor-retirement" => Self::ReviewKeptPredecessorRetirement,
            "begin-predecessor-retirement" => Self::BeginKeptPredecessorRetirement,
            "complete-predecessor-retirement" => Self::CompleteKeptPredecessorRetirement,
            "archive-kept-predecessor" => Self::ArchiveKeptPredecessor,
            _ => return Err("unknown S21 qualification step".into()),
        };
        let prefix = match step {
            Self::BeginOrdinaryRelease | Self::BeginOriginalRestoration => {
                linura_protocol::DISPLAY_LAYOUT_REQUEST_PREFIX
            }
            Self::RetireOriginalRestoration | Self::BeginOriginalFinalization => {
                "request:v010:display-restoration:"
            }
            Self::PrepareOriginalRetirement
            | Self::ReserveOriginalRelease
            | Self::SpendOriginalRelease
            | Self::CompleteOriginalHandoff
            | Self::RetireOriginalNativePower
            | Self::RetireOriginalRootPower
            | Self::CommitOriginalState
            | Self::CommitOriginalCurrent
            | Self::VerifyOriginalCurrent
            | Self::RetireOriginalFinal
            | Self::CompleteOriginalRelease => "request:v010:display-finalization:",
            Self::VerifyPendingKeptAdoption
            | Self::CompleteKeptAdoption
            | Self::VerifyKeptPredecessorClaims
            | Self::ReviewKeptPredecessorRetirement
            | Self::BeginKeptPredecessorRetirement => "request:v010:display-kept-adoption:",
            Self::CompleteKeptPredecessorRetirement | Self::ArchiveKeptPredecessor => {
                "request:v010:display-kept-predecessor-retirement:"
            }
            _ => "request:v010:display-ordinary-release:",
        };
        if !request.strip_prefix(prefix).is_some_and(canonical_hex)
            || if matches!(
                step,
                Self::BeginOrdinaryRelease
                    | Self::BeginOriginalRestoration
                    | Self::BeginOriginalFinalization
                    | Self::ReviewKeptPredecessorRetirement
                    | Self::BeginKeptPredecessorRetirement
            ) {
                !canonical_hex(operation)
            } else {
                !operation.is_empty()
            }
        {
            return Err("S21 qualification request has another scope or purpose".into());
        }
        Ok(step)
    }
}

struct Service {
    handler: Arc<Mutex<Box<dyn Authority1Handler>>>,
}

fn with_eligible_call<T>(
    handler: &Mutex<Box<dyn Authority1Handler>>,
    dispatch: impl FnOnce(Box<dyn S21QualificationCall + '_>) -> zbus::fdo::Result<T>,
) -> zbus::fdo::Result<T> {
    let mut handler = handler
        .try_lock()
        .map_err(|_| fdo_failed("S21 qualification authority is busy or poisoned"))?;
    let call = handler
        .s21_qualification_call()
        .ok_or_else(|| fdo_failed("S21 qualification environment is unavailable"))?;
    dispatch(call)
}

#[zbus::interface(name = "org.linura.S21Qualification1")]
impl Service {
    #[zbus(out_args("request_id"))]
    async fn begin_kept_adoption(
        &self,
        release_request: &str,
        operation_id: &str,
        mapping: Vec<(u64, u64, u64, u64)>,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<String> {
        if !release_request
            .strip_prefix("request:v010:display-ordinary-release:")
            .is_some_and(canonical_hex)
            || !canonical_hex(operation_id)
            || mapping.is_empty()
            || mapping.len() > 16
        {
            return Err(fdo_failed("invalid qualification kept-adoption scope"));
        }
        let request = linura_core::RequestId::new(release_request)
            .map_err(|error| fdo_failed(error.to_string()))?;
        let context = session_context(connection, &header).await?;
        let handler = Arc::clone(&self.handler);
        let operation = operation_id.to_owned();
        blocking::unblock(move || {
            with_eligible_call(&handler, |call| {
                call.begin_kept_adoption(context, request, operation, mapping)
                    .map_err(fdo_failed)
            })
        })
        .await
    }
    #[zbus(out_args("request_id", "acknowledged_step"))]
    async fn step(
        &self,
        stage: &str,
        request_id: &str,
        operation_id: &str,
        #[zbus(connection)] connection: &zbus::Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> zbus::fdo::Result<(String, String)> {
        // Bound before decoding or resolving any native identity. The caller
        // supplies correlation only, never an approval, plan or claimed UID.
        if stage.len() > 32 || request_id.len() > 128 || operation_id.len() > 64 {
            return Err(fdo_failed("S21 qualification input exceeds its bound"));
        }
        let step =
            S21QualificationStep::decode(stage, request_id, operation_id).map_err(fdo_failed)?;
        let request =
            linura_core::RequestId::new(request_id).map_err(|e| fdo_failed(e.to_string()))?;
        let context = session_context(connection, &header).await?;
        let handler = Arc::clone(&self.handler);
        let operation = operation_id.to_owned();
        blocking::unblock(move || {
            with_eligible_call(&handler, |call| {
                let request = call
                    .step(context, step, request, operation)
                    .map_err(fdo_failed)?;
                Ok((request, step.as_str().into()))
            })
        })
        .await
    }
}

pub(super) fn register(
    connection: &zbus::Connection,
    authority: &Authority1Service,
) -> Result<(), TransportError> {
    let eligible = authority
        .handler
        .try_lock()
        .map_err(|_| TransportError::new("S21 qualification authority is unavailable"))?
        .s21_qualification_call()
        .is_some();
    if !eligible {
        return Ok(()); // No private interface outside the exact-source guest.
    }
    if <Service as zbus::object_server::Interface>::name().as_str()
        != S21_QUALIFICATION_INTERFACE_NAME
    {
        return Err(TransportError::new("S21 qualification interface mismatch"));
    }
    let service = ContractAnnotatedInterface::new(
        Service {
            handler: Arc::clone(&authority.handler),
        },
        &ANNOTATIONS,
    );
    if zbus::block_on(
        connection
            .object_server()
            .at(S21_QUALIFICATION_OBJECT_PATH, service),
    )?
    .is_some()
    {
        return Err(TransportError::new(
            "S21 qualification is already registered",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ineligible_or_busy_handler_cannot_enter_either_continuation() {
        let authority = Authority1Service::new(super::super::tests::NeverCalled);
        let attempt = || with_eligible_call(&authority.handler, |_| Ok(()));
        assert!(
            matches!(attempt(), Err(zbus::fdo::Error::Failed(ref s)) if s.contains("environment"))
        );
        let locked = authority
            .handler
            .try_lock()
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(matches!(attempt(), Err(zbus::fdo::Error::Failed(ref s)) if s.contains("busy")));
        drop(locked);
        assert!(
            matches!(attempt(), Err(zbus::fdo::Error::Failed(ref s)) if s.contains("environment"))
        );
    }

    #[test]
    fn private_feature_has_a_separate_closed_contract_and_no_default_admission() {
        use zbus::object_server::Interface;
        let authority = Authority1Service::new(super::super::tests::NeverCalled);
        assert!(
            authority
                .handler
                .lock()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .s21_qualification_call()
                .is_none()
        );
        let service = ContractAnnotatedInterface::new(
            Service {
                handler: authority.handler,
            },
            &ANNOTATIONS,
        );
        let mut live = String::new();
        service.introspect_to_writer(&mut live, 0);
        let canonical =
            include_str!("../../../../interfaces/dbus/org.linura.S21Qualification1.xml");
        for (name, value) in ANNOTATIONS {
            assert!(live.contains(&format!("name=\"{name}\" value=\"{value}\"")));
            assert!(canonical.contains(&format!("name=\"{name}\" value=\"{value}\"")));
        }
        assert!(live.contains("interface name=\"org.linura.S21Qualification1\""));
        assert_eq!(live.matches("<method ").count(), 2);
        assert_eq!(live.matches("<arg ").count(), 9);
        assert!(!live.contains("principal"));
        assert!(!live.contains("executor"));
        for name in [
            "stage",
            "request_id",
            "operation_id",
            "acknowledged_step",
            "release_request",
            "mapping",
        ] {
            assert!(live.contains(&format!("name=\"{name}\"")));
            assert!(canonical.contains(&format!("name=\"{name}\"")));
        }
    }
    #[test]
    fn closed_steps_bind_original_or_release_namespaces_without_authority_arguments() {
        let layout = format!(
            "{}{}",
            linura_protocol::DISPLAY_LAYOUT_REQUEST_PREFIX,
            "1".repeat(64)
        );
        let restoration = format!("request:v010:display-restoration:{}", "2".repeat(64));
        let operation = "2".repeat(64);
        let begin = S21QualificationStep::BeginOriginalRestoration;
        let retire = S21QualificationStep::RetireOriginalRestoration;
        assert_eq!(
            S21QualificationStep::decode(begin.as_str(), &layout, &operation),
            Ok(begin)
        );
        assert_eq!(
            S21QualificationStep::decode(retire.as_str(), &restoration, ""),
            Ok(retire)
        );
        assert!(S21QualificationStep::decode(begin.as_str(), &restoration, &operation).is_err());
        assert!(S21QualificationStep::decode(retire.as_str(), &layout, "").is_err());
        assert!(S21QualificationStep::decode(retire.as_str(), &restoration, &operation).is_err());
        for step in [
            S21QualificationStep::BeginOrdinaryRelease,
            S21QualificationStep::CompleteOrdinary,
            S21QualificationStep::RetireNativePower,
            S21QualificationStep::RetireRootPower,
            S21QualificationStep::CommitCurrent,
            S21QualificationStep::VerifyCurrent,
            S21QualificationStep::RetireFinal,
            S21QualificationStep::CompleteReleased,
            S21QualificationStep::AdoptReleasedState,
        ] {
            let begin = step == S21QualificationStep::BeginOrdinaryRelease;
            let prefix = if begin {
                linura_protocol::DISPLAY_LAYOUT_REQUEST_PREFIX
            } else {
                "request:v010:display-ordinary-release:"
            };
            let request = format!("{prefix}{}", "1".repeat(64));
            let operation = if begin { "2".repeat(64) } else { String::new() };
            assert_eq!(
                S21QualificationStep::decode(step.as_str(), &request, &operation),
                Ok(step)
            );
            for bad in ["", "request:v010:display-finalization:old", "unix:uid:0"] {
                assert!(S21QualificationStep::decode(step.as_str(), bad, &operation).is_err());
            }
            assert!(
                S21QualificationStep::decode(step.as_str(), &request, "trusted-approval").is_err()
            );
            assert!(S21QualificationStep::decode("apply", &request, &operation).is_err());
            assert!(
                S21QualificationStep::decode(
                    step.as_str(),
                    &format!("{prefix}{}", "0".repeat(64)),
                    &operation
                )
                .is_err()
            );
        }
        let request = format!("request:v010:display-kept-adoption:{}", "1".repeat(64));
        let ordinary = request.replace("display-kept-adoption", "display-ordinary-release");
        for stage in [
            S21QualificationStep::VerifyPendingKeptAdoption,
            S21QualificationStep::CompleteKeptAdoption,
            S21QualificationStep::VerifyKeptPredecessorClaims,
        ] {
            assert_eq!(
                S21QualificationStep::decode(stage.as_str(), &request, ""),
                Ok(stage)
            );
            assert!(
                S21QualificationStep::decode(stage.as_str(), &request, &"2".repeat(64)).is_err()
            );
            assert!(S21QualificationStep::decode(stage.as_str(), &ordinary, "").is_err());
        }
        let operation = "2".repeat(64);
        for stage in [
            S21QualificationStep::ReviewKeptPredecessorRetirement,
            S21QualificationStep::BeginKeptPredecessorRetirement,
        ] {
            assert_eq!(
                S21QualificationStep::decode(stage.as_str(), &request, &operation),
                Ok(stage)
            );
            assert!(S21QualificationStep::decode(stage.as_str(), &request, "").is_err());
            assert!(S21QualificationStep::decode(stage.as_str(), &ordinary, &operation).is_err());
        }
        let complete = S21QualificationStep::CompleteKeptPredecessorRetirement;
        let retirement = request.replace(
            "display-kept-adoption",
            "display-kept-predecessor-retirement",
        );
        assert_eq!(
            S21QualificationStep::decode(complete.as_str(), &retirement, ""),
            Ok(complete)
        );
        assert!(S21QualificationStep::decode(complete.as_str(), &request, "").is_err());
        assert!(S21QualificationStep::decode(complete.as_str(), &retirement, &operation).is_err());
    }

    #[test]
    fn terminal_qualification_steps_require_their_exact_restoration_or_finalization_scope() {
        let operation = "1".repeat(64);
        let restoration = format!("request:v010:display-restoration:{}", "2".repeat(64));
        let finalization = format!("request:v010:display-finalization:{operation}");
        let begin = S21QualificationStep::BeginOriginalFinalization;
        assert_eq!(
            S21QualificationStep::decode(begin.as_str(), &restoration, &operation),
            Ok(begin)
        );
        assert!(S21QualificationStep::decode(begin.as_str(), &restoration, "").is_err());
        assert!(S21QualificationStep::decode(begin.as_str(), &finalization, &operation).is_err());
        for step in [
            S21QualificationStep::PrepareOriginalRetirement,
            S21QualificationStep::ReserveOriginalRelease,
            S21QualificationStep::SpendOriginalRelease,
            S21QualificationStep::CompleteOriginalHandoff,
            S21QualificationStep::RetireOriginalNativePower,
            S21QualificationStep::RetireOriginalRootPower,
            S21QualificationStep::CommitOriginalState,
            S21QualificationStep::CommitOriginalCurrent,
            S21QualificationStep::VerifyOriginalCurrent,
            S21QualificationStep::RetireOriginalFinal,
            S21QualificationStep::CompleteOriginalRelease,
        ] {
            assert!(step.as_str().len() <= 32);
            assert_eq!(
                S21QualificationStep::decode(step.as_str(), &finalization, ""),
                Ok(step)
            );
            assert!(S21QualificationStep::decode(step.as_str(), &restoration, "").is_err());
            assert!(
                S21QualificationStep::decode(step.as_str(), &finalization, &operation).is_err()
            );
        }
    }
}
