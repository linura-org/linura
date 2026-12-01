//! Composition of sealed canonical Apply/terminal challenges with native review/PAM.
//! Public display execution remains unavailable until its complete recovery and
//! native acceptance are qualified. Neither this proof nor Polkit is an executor
//! credential; managed prepare and fresh pre-dispatch revalidation remain inward.
use std::thread;
use std::time::Duration;

use linura_control::{ManagedApprovalChallenge, ManagedApprovalClass, TrustedHumanApproval};
use linura_core::{DisplayLayoutMaterial, PrincipalId};
use linura_linux_session::{NativeDisplayApprovalRequest, NativeSessionChannel};

const INTERACTION_BUDGET: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

pub(crate) fn authorize(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &ManagedApprovalChallenge,
) -> Result<TrustedHumanApproval, String> {
    let request = request(principal, challenge)?;
    complete(
        &ProductionPort { channel },
        &request,
        &|| request.remaining(),
        &thread::sleep,
    )?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

pub(crate) fn authorize_finalization(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &linura_control::OriginalDisplayFinalizationChallenge,
) -> Result<TrustedHumanApproval, String> {
    let managed = challenge.managed();
    if managed.principal() != principal
        || managed.change_key() != "finalize_original"
        || managed.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("terminal native approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_finalization_effect(challenge.material())?;
    if effect.resource != *managed.resource()
        || effect.canonical_payload.as_slice() != managed.desired_value().as_bytes()
    {
        return Err(
            "terminal native approval material differs from the canonical challenge".into(),
        );
    }
    let request = NativeDisplayApprovalRequest::new_finalization(
        principal.clone(),
        managed.request_id().clone(),
        managed.plan_id().clone(),
        super::session_approval::digest(managed.request_digest())?,
        super::session_approval::digest(managed.observation_digest())?,
        super::session_approval::digest(managed.review_digest())?,
        challenge.material(),
        managed.reason(),
        INTERACTION_BUDGET,
    )?;
    complete(
        &ProductionPort { channel },
        &request,
        &|| request.remaining(),
        &thread::sleep,
    )?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        managed,
    ))
}

pub(crate) fn authorize_ordinary_release(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &linura_control::OrdinaryDisplayReleaseChallenge,
) -> Result<TrustedHumanApproval, String> {
    let managed = challenge.managed();
    if managed.principal() != principal
        || managed.change_key() != "release_ordinary"
        || managed.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("ordinary release native approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_ordinary_release_effect(challenge.material())?;
    if effect.resource != *managed.resource()
        || effect.canonical_payload.as_slice() != managed.desired_value().as_bytes()
    {
        return Err("ordinary release material differs from its canonical challenge".into());
    }
    let request = NativeDisplayApprovalRequest::new_ordinary_release(
        principal.clone(),
        managed.request_id().clone(),
        managed.plan_id().clone(),
        super::session_approval::digest(managed.request_digest())?,
        super::session_approval::digest(managed.observation_digest())?,
        super::session_approval::digest(managed.review_digest())?,
        challenge.material(),
        managed.reason(),
        INTERACTION_BUDGET,
    )?;
    complete(
        &ProductionPort { channel },
        &request,
        &|| request.remaining(),
        &thread::sleep,
    )?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        managed,
    ))
}

pub(crate) fn authorize_kept_adoption(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    review: &linura_control::KeptDisplayAdoptionReview,
) -> Result<TrustedHumanApproval, String> {
    let challenge = review.challenge();
    if challenge.principal() != principal
        || challenge.change_key() != "adopt_kept"
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("kept adoption approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_kept_adoption_effect(review.material())?;
    if effect.resource != *challenge.resource()
        || effect.canonical_payload.as_slice() != challenge.desired_value().as_bytes()
    {
        return Err("kept adoption material differs from the canonical challenge".into());
    }
    let request = NativeDisplayApprovalRequest::new_kept_adoption(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        super::session_approval::digest(challenge.request_digest())?,
        super::session_approval::digest(challenge.observation_digest())?,
        super::session_approval::digest(challenge.review_digest())?,
        review.material(),
        challenge.reason(),
        INTERACTION_BUDGET,
    )?;
    complete(
        &ProductionPort { channel },
        &request,
        &|| request.remaining(),
        &thread::sleep,
    )?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

pub(crate) fn authorize_kept_predecessor_retirement(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    review: &linura_control::KeptPredecessorRetirementApproval<'_>,
) -> Result<TrustedHumanApproval, String> {
    let challenge = review.challenge();
    if challenge.principal() != principal
        || challenge.change_key() != "retire_kept_predecessor"
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err(
            "kept predecessor retirement approval has another principal/class/purpose".into(),
        );
    }
    use linura_provider_sdk::{ComponentDigest, KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX};
    let payload = challenge.desired_value();
    linura_provider_sdk::display_kept_predecessor_retirement_effect(challenge.resource(), payload)?;
    let target = linura_provider_sdk::kept_predecessor_retirement_scope(challenge.resource())?;
    let material = linura_core::DisplayKeptAdoptionMaterial::decode(review.replacement_material())
        .map_err(|error| error.to_string())?;
    if target.current() != material.current().topology()
        || target.original_dispatch() != material.release().lineage().original_dispatch
        || review.root_inventory().predecessor_dispatch.to_hex() != target.original_dispatch()
    {
        return Err(
            "kept predecessor retirement approval does not match the live replacement".into(),
        );
    }
    let comparison = ComponentDigest::parse_hex(
        payload
            .strip_prefix(KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX)
            .ok_or("retirement review domain differs")?,
    )
    .map_err(|error| error.to_string())?;
    let request = NativeDisplayApprovalRequest::new_kept_predecessor_retirement(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        super::session_approval::digest(challenge.request_digest())?,
        super::session_approval::digest(challenge.observation_digest())?,
        super::session_approval::digest(challenge.review_digest())?,
        review.replacement_material(),
        ComponentDigest::parse_hex(&review.replacement().dispatch_digest)
            .map_err(|error| error.to_string())?,
        comparison,
        challenge.reason(),
        INTERACTION_BUDGET,
    )?;
    complete(
        &ProductionPort { channel },
        &request,
        &|| request.remaining(),
        &thread::sleep,
    )?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

fn request(
    principal: &PrincipalId,
    challenge: &ManagedApprovalChallenge,
) -> Result<NativeDisplayApprovalRequest, String> {
    if challenge.principal() != principal
        || challenge.change_key() != "layout"
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("native display approval has another principal/class/purpose".into());
    }
    let material =
        DisplayLayoutMaterial::decode(challenge.desired_value()).map_err(|e| e.to_string())?;
    if material
        .topology()
        .resource_id()
        .map_err(|e| e.to_string())?
        != *challenge.resource()
    {
        return Err("native display approval material has another resource".into());
    }
    NativeDisplayApprovalRequest::new(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        super::session_approval::digest(challenge.request_digest())?,
        super::session_approval::digest(challenge.observation_digest())?,
        super::session_approval::digest(challenge.review_digest())?,
        challenge.desired_value(),
        challenge.reason(),
        INTERACTION_BUDGET,
    )
}

trait Port {
    fn arm(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String>;
    fn ready(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String>;
    fn authenticate(&self, request: &NativeDisplayApprovalRequest) -> Result<(), String>;
    fn consume(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String>;
    fn cancel(&self, request: &NativeDisplayApprovalRequest);
}

struct Pending<'a, P: Port> {
    port: &'a P,
    request: &'a NativeDisplayApprovalRequest,
    consumed: bool,
}
impl<P: Port> Drop for Pending<'_, P> {
    fn drop(&mut self) {
        if !self.consumed {
            self.port.cancel(self.request);
        }
    }
}

fn complete<P: Port>(
    port: &P,
    request: &NativeDisplayApprovalRequest,
    remaining: &impl Fn() -> Result<Duration, String>,
    wait: &impl Fn(Duration),
) -> Result<(), String> {
    // Register cleanup before Arm: a lost reply can leave the native view live.
    // Its exact immutable scope cannot cancel a later or replaced conversation.
    let mut pending = Pending {
        port,
        request,
        consumed: false,
    };
    remaining()?;
    if !port.arm(request)? {
        return Err("native display owner refused the scoped review".into());
    }
    remaining()?;
    loop {
        remaining()?;
        let ready = port.ready(request)?;
        remaining()?;
        if ready {
            break;
        }
        wait(POLL.min(remaining()?));
    }
    // Only the native owner may report that the final physically acknowledged
    // page and fresh frame are ready. Control owns bounded scheduling; the
    // native adapter never polls, renews a deadline or supplies approval itself.
    port.authenticate(request)?;
    remaining()?;
    if !port.consume(request)? {
        return Err("native display owner did not prove fresh scoped authentication".into());
    }
    remaining()?; // A late consume reply cannot authorize dispatch.
    pending.consumed = true;
    Ok(())
}

struct ProductionPort<'a> {
    channel: &'a NativeSessionChannel,
}
impl Port for ProductionPort<'_> {
    fn arm(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String> {
        self.channel.arm_display_approval(request)
    }
    fn ready(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String> {
        self.channel.display_approval_ready(request)
    }
    fn authenticate(&self, request: &NativeDisplayApprovalRequest) -> Result<(), String> {
        self.channel.authenticate_display_approval(request)
    }
    fn consume(&self, request: &NativeDisplayApprovalRequest) -> Result<bool, String> {
        self.channel.consume_display_approval(request)
    }
    fn cancel(&self, request: &NativeDisplayApprovalRequest) {
        let _cancelled_or_unavailable = self.channel.cancel_display_approval(request);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{PlanId, RequestId};
    use linura_provider_sdk::ComponentDigest;
    use std::cell::{Cell, RefCell};

    fn value<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    fn fixture() -> NativeDisplayApprovalRequest {
        let topology = "display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:3";
        let layout = format!("LNDL:1;{topology};1:2:enabled:1920:1080:60000:1000:0:0:0:-;");
        let material = format!(
            "LNDI:1;session:lock:11111111-1111-4111-8111-111111111111:1000:c2:42:22222222-2222-4222-8222-222222222222:1;{layout}{layout}"
        );
        value(NativeDisplayApprovalRequest::new(
            value(PrincipalId::new("unix:uid:1000")),
            value(RequestId::new("request:v010:display-layout:approval")),
            value(PlanId::new("request:v010:display-layout:approval")),
            ComponentDigest::from_bytes([1; 32]),
            ComponentDigest::from_bytes([2; 32]),
            ComponentDigest::from_bytes([3; 32]),
            &material,
            "Keep the requested native layout",
            INTERACTION_BUDGET,
        ))
    }
    struct Fake {
        calls: RefCell<Vec<&'static str>>,
        budget: Cell<u64>,
        waiting: Cell<bool>,
        fault: Option<&'static str>,
        late: Option<&'static str>,
        refused: Option<&'static str>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                budget: Cell::new(1000),
                waiting: Cell::new(true),
                fault: None,
                late: None,
                refused: None,
            }
        }
        fn call(&self, stage: &'static str) -> Result<bool, String> {
            self.calls.borrow_mut().push(stage);
            if self.late == Some(stage) {
                self.budget.set(0);
            }
            if self.fault == Some(stage) {
                return Err("native unavailable".into());
            }
            Ok(self.refused != Some(stage))
        }
        fn run(&self, request: &NativeDisplayApprovalRequest) -> Result<(), String> {
            complete(
                self,
                request,
                &|| {
                    if self.budget.get() == 0 {
                        Err("original deadline expired".into())
                    } else {
                        Ok(Duration::from_millis(self.budget.get()))
                    }
                },
                &|delay| {
                    self.calls.borrow_mut().push("wait");
                    self.waiting.set(false);
                    self.budget
                        .set(self.budget.get().saturating_sub(delay.as_millis() as u64));
                },
            )
        }
    }
    impl Port for Fake {
        fn arm(&self, _: &NativeDisplayApprovalRequest) -> Result<bool, String> {
            self.call("arm")
        }
        fn ready(&self, _: &NativeDisplayApprovalRequest) -> Result<bool, String> {
            Ok(self.call("ready")? && !self.waiting.get())
        }
        fn authenticate(&self, _: &NativeDisplayApprovalRequest) -> Result<(), String> {
            if self.call("authenticate")? {
                Ok(())
            } else {
                Err("denied".into())
            }
        }
        fn consume(&self, _: &NativeDisplayApprovalRequest) -> Result<bool, String> {
            self.call("consume")
        }
        fn cancel(&self, _: &NativeDisplayApprovalRequest) {
            self.calls.borrow_mut().push("cancel");
        }
    }
    #[test]
    fn fresh_ready_frame_precedes_authentication_and_one_native_consumption() {
        let port = Fake::new();
        assert!(port.run(&fixture()).is_ok());
        assert_eq!(
            *port.calls.borrow(),
            ["arm", "ready", "wait", "ready", "authenticate", "consume"]
        );
    }
    #[test]
    fn every_uncertain_or_late_reply_cancels_without_advancing_or_retrying() {
        for stage in ["arm", "ready", "authenticate", "consume"] {
            for late in [false, true] {
                let mut port = Fake::new();
                if late {
                    port.late = Some(stage);
                } else {
                    port.fault = Some(stage);
                }
                assert!(port.run(&fixture()).is_err());
                let calls = port.calls.borrow();
                assert_eq!(calls.last(), Some(&"cancel"));
                assert_eq!(calls.iter().filter(|value| **value == stage).count(), 1);
                let index = value(
                    calls
                        .iter()
                        .position(|value| *value == stage)
                        .ok_or("missing stage"),
                );
                assert_eq!(calls[index + 1..], ["cancel"]);
            }
        }
    }
    #[test]
    fn denial_missing_proof_and_expiry_never_return_approval() {
        for stage in ["arm", "ready", "authenticate", "consume"] {
            let mut port = Fake::new();
            port.refused = Some(stage);
            assert!(port.run(&fixture()).is_err());
            let calls = port.calls.borrow();
            assert_eq!(calls.last(), Some(&"cancel"));
            if stage != "consume" {
                assert!(!calls.contains(&"consume"));
            }
        }
        let port = Fake::new();
        port.budget.set(0);
        assert!(port.run(&fixture()).is_err());
        assert_eq!(*port.calls.borrow(), ["cancel"]);
    }
}
