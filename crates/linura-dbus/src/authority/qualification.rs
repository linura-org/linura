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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S21QualificationStep {
    BeginOrdinaryRelease,
    CompleteOrdinary,
    RetireNativePower,
    RetireRootPower,
    CommitCurrent,
    VerifyCurrent,
    RetireFinal,
    CompleteReleased,
}

impl S21QualificationStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeginOrdinaryRelease => "begin-ordinary-release",
            Self::CompleteOrdinary => "complete-ordinary",
            Self::RetireNativePower => "retire-native-power",
            Self::RetireRootPower => "retire-root-power",
            Self::CommitCurrent => "commit-current",
            Self::VerifyCurrent => "verify-current",
            Self::RetireFinal => "retire-final",
            Self::CompleteReleased => "complete-released",
        }
    }

    fn decode(stage: &str, request: &str, operation: &str) -> Result<Self, String> {
        let step = match stage {
            "begin-ordinary-release" => Self::BeginOrdinaryRelease,
            "complete-ordinary" => Self::CompleteOrdinary,
            "retire-native-power" => Self::RetireNativePower,
            "retire-root-power" => Self::RetireRootPower,
            "commit-current" => Self::CommitCurrent,
            "verify-current" => Self::VerifyCurrent,
            "retire-final" => Self::RetireFinal,
            "complete-released" => Self::CompleteReleased,
            _ => return Err("unknown S21 qualification step".into()),
        };
        let prefix = if step == Self::BeginOrdinaryRelease {
            linura_protocol::DISPLAY_LAYOUT_REQUEST_PREFIX
        } else {
            "request:v010:display-ordinary-release:"
        };
        let hex = |text: &str| {
            text.len() == 64
                && text.bytes().any(|b| b != b'0')
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !request.strip_prefix(prefix).is_some_and(hex)
            || if step == Self::BeginOrdinaryRelease {
                !hex(operation)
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

#[zbus::interface(name = "org.linura.S21Qualification1")]
impl Service {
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
            let mut handler = handler
                .try_lock()
                .map_err(|_| fdo_failed("S21 qualification authority is busy or poisoned"))?;
            if !handler.s21_qualification_ready() {
                return Err(fdo_failed("S21 qualification environment is unavailable"));
            }
            let request = handler
                .s21_qualification_step(context, step, request, operation)
                .map_err(fdo_failed)?;
            Ok((request, step.as_str().into()))
        })
        .await
    }
}

pub(super) fn register(
    connection: &zbus::blocking::Connection,
    authority: &Authority1Service,
) -> Result<(), TransportError> {
    let eligible = authority
        .handler
        .try_lock()
        .map_err(|_| TransportError::new("S21 qualification authority is unavailable"))?
        .s21_qualification_ready();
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
    if !connection
        .object_server()
        .at(S21_QUALIFICATION_OBJECT_PATH, service)?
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
    fn private_feature_has_a_separate_closed_contract_and_no_default_admission() {
        use zbus::object_server::Interface;
        let authority = Authority1Service::new(super::super::tests::NeverCalled);
        assert!(
            !authority
                .handler
                .lock()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .s21_qualification_ready()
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
        assert_eq!(live.matches("<method ").count(), 1);
        assert_eq!(live.matches("<arg ").count(), 5);
        assert!(!live.contains("principal"));
        assert!(!live.contains("executor"));
        for name in ["stage", "request_id", "operation_id", "acknowledged_step"] {
            assert!(live.contains(&format!("name=\"{name}\"")));
            assert!(canonical.contains(&format!("name=\"{name}\"")));
        }
    }
    #[test]
    fn closed_steps_bind_original_or_release_namespaces_without_authority_arguments() {
        for step in [
            S21QualificationStep::BeginOrdinaryRelease,
            S21QualificationStep::CompleteOrdinary,
            S21QualificationStep::RetireNativePower,
            S21QualificationStep::RetireRootPower,
            S21QualificationStep::CommitCurrent,
            S21QualificationStep::VerifyCurrent,
            S21QualificationStep::RetireFinal,
            S21QualificationStep::CompleteReleased,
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
    }
}
