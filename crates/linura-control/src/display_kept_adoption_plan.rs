//! Read-only canonical planning for a new kept-intent ownership lifetime.
//! Historical completion supplies intent, never current native authority.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use linura_core::{Actor, CapabilityId, DisplayKeptAdoptionMaterial, ProviderId};
use linura_observation::{
    DISPLAY_KEPT_PROTECTION_CAPABILITY, DISPLAY_OUTPUTS_CAPABILITY,
    DISPLAY_PROTECTION_GENERATION_CAPABILITY, DISPLAY_PROVIDER, DISPLAY_RECOVERY_PROVIDER,
    DisplayKeptProtectionBasis, DisplayKeptProtectionFacts, DisplayObservationFacts,
    DisplayProtectionGenerationFacts, ObservationEnvelope, ObservedValue,
};
use linura_planner::{
    DesiredResource, DeterministicPlanner, PlanFinding, PlanFindingLevel, PlanningFreshness,
    PlanningObservation, ReconciliationPlan,
};
use linura_protocol::{ObservationRequest, PlanDesiredStateRequest};
use linura_transaction::ContentDigest;

use crate::{
    AuthenticatedPrincipal, DisplayLayoutSafetyReview, PlanPreviewControl, PlanPreviewControlError,
    RetainedOrdinaryDisplayKeptIntent,
};

pub(crate) const CAPABILITY: &str = "display.kept-adoption.observe";

#[derive(Clone, Debug)]
pub(crate) struct KeptAdoptionPlanningContext {
    pub(crate) principal: AuthenticatedPrincipal,
    pub(crate) kept: Arc<RetainedOrdinaryDisplayKeptIntent>,
    pub(crate) material: String,
}
#[derive(Debug)]
struct BoundContext {
    source: KeptAdoptionPlanningContext,
    request: ContentDigest,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct KeptAdoptionContextSlot(Arc<Mutex<Option<Arc<BoundContext>>>>);
pub(crate) struct KeptAdoptionContextGuard {
    slot: KeptAdoptionContextSlot,
    context: Arc<BoundContext>,
}
impl Drop for KeptAdoptionContextGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.slot.0.lock()
            && slot
                .as_ref()
                .is_some_and(|value| Arc::ptr_eq(value, &self.context))
        {
            *slot = None;
        }
    }
}
impl PlanPreviewControl {
    pub(crate) fn enter_kept_display_adoption_context(
        &mut self,
        source: KeptAdoptionPlanningContext,
        request: &PlanDesiredStateRequest,
    ) -> Result<KeptAdoptionContextGuard, PlanPreviewControlError> {
        let material = DisplayKeptAdoptionMaterial::decode(&source.material).map_err(fail)?;
        let effect =
            linura_provider_sdk::display_kept_adoption_effect(&source.material).map_err(fail)?;
        if source.kept.material().snapshot.principal.as_str() != source.principal.as_str()
            || material.lineage().release_request != source.kept.release_request().request_id
            || request.provider.as_str() != DISPLAY_RECOVERY_PROVIDER
            || request.observation_capability.as_str() != CAPABILITY
            || request.resource != effect.resource
            || request.desired_state.len() != 1
            || request
                .desired_state
                .get("adopt_kept")
                .map(String::as_bytes)
                != Some(effect.canonical_payload.as_slice())
        {
            return Err(fail(
                "kept-adoption context differs from authenticated intent",
            ));
        }
        let context = Arc::new(BoundContext {
            source,
            request: crate::durable_authority::digest_request(request).map_err(fail)?,
        });
        let mut slot = self
            .kept_adoption_context
            .0
            .try_lock()
            .map_err(|_| fail("kept-adoption context unavailable"))?;
        if slot.is_some() {
            return Err(fail("kept-adoption context already in use"));
        }
        *slot = Some(Arc::clone(&context));
        Ok(KeptAdoptionContextGuard {
            slot: self.kept_adoption_context.clone(),
            context,
        })
    }

    pub(super) fn build_fresh_kept_display_adoption_plan(
        &mut self,
        principal: &AuthenticatedPrincipal,
        actor: Actor,
        request: &PlanDesiredStateRequest,
    ) -> Result<(ReconciliationPlan, ObservationEnvelope), PlanPreviewControlError> {
        // Client-authored material/digests cannot establish historical context.
        let bound = self
            .kept_adoption_context
            .0
            .try_lock()
            .map_err(|_| fail("kept-adoption context unavailable"))?
            .as_ref()
            .cloned()
            .ok_or_else(|| fail("kept-adoption planning requires authenticated kept history"))?;
        if bound.source.principal != *principal
            || bound.request != crate::durable_authority::digest_request(request).map_err(fail)?
        {
            return Err(fail(
                "kept-adoption context belongs to another principal/request",
            ));
        }
        let material = DisplayKeptAdoptionMaterial::decode(&bound.source.material).map_err(fail)?;
        let current = material.current();
        let topology = current.topology();
        let mut root = self.kept_adoption_root_generation(topology.session().boot())?;
        let display = self
            .observe(&ObservationRequest {
                provider: ProviderId::new(DISPLAY_PROVIDER).map_err(fail)?,
                capability: CapabilityId::new(DISPLAY_OUTPUTS_CAPABILITY).map_err(fail)?,
                resource: topology.resource_id().map_err(fail)?,
            })?
            .observation;
        let session = self
            .observe(&ObservationRequest {
                provider: ProviderId::new("logind").map_err(fail)?,
                capability: CapabilityId::new("session.epoch.observe").map_err(fail)?,
                resource: topology.session().resource_id().map_err(fail)?,
            })?
            .observation;
        let coverage = self
            .observe(&ObservationRequest {
                provider: ProviderId::new("session-locker").map_err(fail)?,
                capability: CapabilityId::new(linura_observation::DISPLAY_COVERAGE_CAPABILITY)
                    .map_err(fail)?,
                resource: current.lock().resource_id().map_err(fail)?,
            })?
            .observation;
        let lease = self
            .observe(&ObservationRequest {
                provider: ProviderId::new("session-locker").map_err(fail)?,
                capability: CapabilityId::new(DISPLAY_KEPT_PROTECTION_CAPABILITY).map_err(fail)?,
                resource: DisplayKeptProtectionFacts::resource(topology).map_err(fail)?,
            })?
            .observation;
        let rechecked_root = self.kept_adoption_root_generation(topology.session().boot())?;
        let now = now_ms()?;
        let first =
            DisplayProtectionGenerationFacts::from_envelope(&root, topology.session().boot(), now)
                .map_err(fail)?;
        let last = DisplayProtectionGenerationFacts::from_envelope(
            &rechecked_root,
            topology.session().boot(),
            now,
        )
        .map_err(fail)?;
        let protection =
            DisplayKeptProtectionFacts::from_envelope(&lease, topology, now).map_err(fail)?;
        if first.invocation() != last.invocation()
            || first.invocation() != material.protection()
            || protection.root() != last.invocation()
            || protection.lock() != current.lock()
            || protection.sampled_boot_ms() < first.sampled_boot_ms()
            || protection.sampled_boot_ms() > last.sampled_boot_ms()
            || protection.source_guard() != material.current_source_guard()
            || material.mapping().replacement()
                == linura_core::DisplayKeptAdoptionReplacement::ProtectionReplacement
                && protection.basis() != DisplayKeptProtectionBasis::ReplacementRecovery
            || last.sampled_boot_ms() < first.sampled_boot_ms()
            || rechecked_root.observed_at_unix_ms < root.observed_at_unix_ms
            || rechecked_root.sequence <= root.sequence
        {
            return Err(fail(
                "kept-adoption supervised Root changed during observation",
            ));
        }
        bound
            .source
            .kept
            .validate_replacement_candidate_material(
                &bound.source.material,
                &display,
                &rechecked_root,
                now,
            )
            .map_err(fail)?;
        let facts =
            DisplayObservationFacts::from_envelope(&display, topology, now).map_err(fail)?;
        let intent = current
            .validate_native(facts.inventory(), facts.capabilities())
            .map_err(fail)?;
        if facts.layout() != intent.baseline() {
            return Err(fail("kept-adoption recovery baseline changed"));
        }
        if coverage.resource != current.lock().resource_id().map_err(fail)? {
            return Err(fail("kept-adoption lock generation changed"));
        }
        DisplayLayoutSafetyReview::review(
            principal,
            intent.desired(),
            &display,
            &session,
            &coverage,
            now,
        )
        .map_err(fail)?;
        let findings = [&display, &session, &coverage, &lease]
            .into_iter()
            .map(crate::display_plan::native_finding)
            .collect::<Vec<_>>();
        // Every contributing original deadline is retained; the join never
        // starts a new two-second window or promotes stored facts to current.
        for (name, source) in [
            ("display", &display),
            ("session", &session),
            ("coverage", &coverage),
            ("lease", &lease),
            ("rechecked_protection", &rechecked_root),
        ] {
            crate::plan_preview::restrict_session_validity(&mut root, source, now)?;
            root.attributes.insert(
                format!("control.kept_adoption.{name}_digest"),
                ObservedValue::Text(
                    crate::durable_authority::digest_observation(source)
                        .map_err(fail)?
                        .as_str()
                        .into(),
                ),
            );
        }
        root.attributes.insert(
            "control.kept_adoption.protection_epoch".into(),
            ObservedValue::U64(protection.security_epoch()),
        );
        root.attributes.insert(
            "control.kept_adoption.protection_basis".into(),
            ObservedValue::Text(protection.basis().as_str().into()),
        );
        root.capability = CapabilityId::new(CAPABILITY).map_err(fail)?;
        root.resource = request.resource.clone();
        let observed = PlanningObservation {
            provider: root.provider.clone(),
            resource: root.resource.clone(),
            observation_capability: root.capability.clone(),
            authority: root.authority.as_str().into(),
            evidence_id: root.evidence_id(),
            freshness: PlanningFreshness::Current,
            // Equal geometry is still a new ownership effect, not NoChange.
            attributes: BTreeMap::from([("adopt_kept".into(), "new lifetime not adopted".into())]),
        };
        let desired = DesiredResource {
            provider: request.provider.clone(),
            resource: request.resource.clone(),
            observation_capability: request.observation_capability.clone(),
            state: request.desired_state.clone(),
            reason: request.reason.clone(),
        };
        let mut plan = DeterministicPlanner
            .plan_resource(request.request_id.clone(), actor, desired, &observed)
            .map_err(fail)?;
        plan.findings.extend(findings);
        plan.findings.push(PlanFinding {
            code: "display-kept-adoption-protection-generation".into(), level: PlanFindingLevel::Pass,
            message: format!("Independently supervised protection generation {}; this identity does not establish a native protection or ownership lifetime", material.protection().as_str()),
        });
        plan.findings.push(PlanFinding {
            code: "display-kept-adoption".into(), level: PlanFindingLevel::Warning,
            message: format!("Adopt kept intent from {} through a new separately protected managed lifetime; historical completion, matching geometry and this plan grant no native execution or reference retirement permission", bound.source.kept.original_request().request_id.as_str()),
        });
        root.require_current(now_ms()?).map_err(fail)?;
        Ok((plan, root))
    }

    pub(crate) fn kept_adoption_root_generation(
        &mut self,
        boot: &linura_core::BootId,
    ) -> Result<ObservationEnvelope, PlanPreviewControlError> {
        Ok(self
            .observe(&ObservationRequest {
                provider: ProviderId::new(DISPLAY_RECOVERY_PROVIDER).map_err(fail)?,
                capability: CapabilityId::new(DISPLAY_PROTECTION_GENERATION_CAPABILITY)
                    .map_err(fail)?,
                resource: DisplayProtectionGenerationFacts::resource(boot).map_err(fail)?,
            })?
            .observation)
    }
}
fn fail(error: impl ToString) -> PlanPreviewControlError {
    PlanPreviewControlError::Planning {
        reason: error.to_string(),
    }
}
fn now_ms() -> Result<u64, PlanPreviewControlError> {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(fail)?
            .as_millis(),
    )
    .map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::{ActorId, ActorKind, RequestId, SemanticReason};
    use linura_observation_control::ObservationCoordinator;
    fn value<T, E: std::fmt::Debug>(v: Result<T, E>) -> T {
        v.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    #[test]
    fn client_adoption_digest_cannot_establish_history_or_probe_current_sources() {
        for text in [
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"),
            include_str!(
                "../../linura-core/src/display_recovery/fixtures/kept-adoption-compositor.txt"
            ),
        ] {
            let effect = value(linura_provider_sdk::display_kept_adoption_effect(
                text.trim_end(),
            ));
            for principal in ["unix:uid:0", "unix:uid:1000", "unix:uid:1001"] {
                let mut previews = PlanPreviewControl::new(ObservationCoordinator::new());
                let request = PlanDesiredStateRequest {
                    request_id: value(RequestId::new("request:v010:display-kept-adoption:client")),
                    provider: value(ProviderId::new(DISPLAY_RECOVERY_PROVIDER)),
                    observation_capability: value(CapabilityId::new(CAPABILITY)),
                    resource: effect.resource.clone(),
                    desired_state: BTreeMap::from([(
                        "adopt_kept".into(),
                        value(String::from_utf8(effect.canonical_payload.clone())),
                    )]),
                    reason: SemanticReason {
                        summary: "Adopt kept display intent".into(),
                        intent_ids: vec![],
                        requirement_ids: vec![],
                        capability_ids: vec![value(CapabilityId::new(CAPABILITY))],
                    },
                };
                let error = previews
                    .authority_candidate(
                        value(AuthenticatedPrincipal::new(principal)),
                        Actor {
                            id: value(ActorId::new("actor:adoption-client")),
                            kind: ActorKind::Human,
                            interactive: true,
                        },
                        request,
                    )
                    .err()
                    .unwrap_or_else(|| unreachable!("client established historical context"));
                assert!(
                    matches!(&error, PlanPreviewControlError::Planning { reason } if reason == "kept-adoption planning requires authenticated kept history"),
                    "{error:?}"
                );
                assert!(value(previews.kept_adoption_context.0.try_lock()).is_none());
            }
        }
    }

    #[test]
    fn client_retirement_digest_cannot_start_review() {
        use crate::operation_registry::{
            DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY, DISPLAY_PREDECESSOR_RETIREMENT_KEY,
        };
        let adoption = value(linura_provider_sdk::display_kept_adoption_effect(
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt")
                .trim_end(),
        ));
        let resource = value(linura_core::ResourceId::new(
            adoption.resource.as_str().replacen(
                "display:adopt-kept:",
                linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_RESOURCE_PREFIX,
                1,
            ),
        ));
        let payload = format!(
            "{}{}",
            linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX,
            "a".repeat(64)
        );
        value(linura_provider_sdk::display_kept_predecessor_retirement_effect(&resource, &payload));
        let mut previews = PlanPreviewControl::new(ObservationCoordinator::new());
        let request = PlanDesiredStateRequest {
            request_id: value(RequestId::new(
                "request:v010:display-kept-predecessor-retirement:client",
            )),
            provider: value(ProviderId::new(DISPLAY_RECOVERY_PROVIDER)),
            observation_capability: value(CapabilityId::new(
                DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY,
            )),
            resource,
            desired_state: BTreeMap::from([(DISPLAY_PREDECESSOR_RETIREMENT_KEY.into(), payload)]),
            reason: SemanticReason {
                summary: "Retire kept display predecessor".into(),
                intent_ids: vec![],
                requirement_ids: vec![],
                capability_ids: vec![value(CapabilityId::new(
                    DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY,
                ))],
            },
        };
        assert!(matches!(previews.authority_candidate(
            value(AuthenticatedPrincipal::new("unix:uid:0")),
            Actor { id: value(ActorId::new("actor:retirement-client")), kind: ActorKind::Human, interactive: true },
            request,
        ), Err(PlanPreviewControlError::Planning { reason })
            if reason == "kept predecessor retirement requires a live Control reference comparison"));
    }
}
