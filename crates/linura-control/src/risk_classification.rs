use std::collections::BTreeMap;

use linura_core::RiskClass;
use linura_planner::{PlanStatus, ReconciliationPlan};

pub(crate) const BASELINE_RISK_POLICY_REVISION: &str = "risk-policy:v0.3:1";
const SESSION_LOCK_RISK_POLICY_REVISION: &str = "risk-policy:v0.10:session-lock:1";
pub(crate) const REGISTERED_OPERATION_RISK_POLICY_REVISION: &str =
    "risk-policy:v0.10:registered-operation-floor";
pub(crate) const REGISTERED_TRANSIENT_RISK_POLICY_REVISION: &str =
    "risk-policy:v0.10:registered-transient-refinement";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RiskRule {
    id: &'static str,
    provider: &'static str,
    capability: &'static str,
    resource_prefix: &'static str,
    change_keys: &'static [&'static str],
    risk: RiskClass,
}

impl RiskRule {
    fn matches(self, plan: &ReconciliationPlan) -> bool {
        let material_keys = plan
            .changes
            .iter()
            .map(|change| change.key.as_str())
            .collect::<Vec<_>>();
        self.matches_material_keys(plan, &material_keys)
    }

    fn matches_material_keys(self, plan: &ReconciliationPlan, material_keys: &[&str]) -> bool {
        plan.provider.as_str() == self.provider
            && plan.observation_capability.as_str() == self.capability
            && plan.resource.as_str().starts_with(self.resource_prefix)
            && !material_keys.is_empty()
            && material_keys
                .iter()
                .all(|key| self.change_keys.contains(key))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RiskClassification {
    NotApplicable {
        risk: RiskClass,
    },
    Classified {
        risk: RiskClass,
        revision: &'static str,
        rule_ids: Vec<&'static str>,
    },
    Unclassified {
        revision: &'static str,
        reason: String,
    },
    DowngradeRejected {
        revision: &'static str,
        floor: RiskClass,
        classified: RiskClass,
        rule_ids: Vec<&'static str>,
    },
}

#[derive(Clone, Debug)]
struct RiskPolicy {
    revision: &'static str,
    rules: Vec<RiskRule>,
}

impl RiskPolicy {
    fn baseline() -> Self {
        // v0.3 has no supported mutation path, so the initial trusted risk policy
        // is intentionally narrow and conservative. Starting/stopping any systemd
        // unit can change service exposure, privilege boundaries or availability;
        // classify that route as security-sensitive rather than guessing that an
        // arbitrary unit is an ordinary mutation. Other mutation shapes fail
        // closed until a reviewed typed rule is introduced.
        Self {
            revision: BASELINE_RISK_POLICY_REVISION,
            rules: vec![
                RiskRule {
                    id: "systemd.unit.active-state.security-sensitive",
                    provider: "systemd",
                    capability: "systemd.unit.observe",
                    resource_prefix: "systemd:unit:",
                    change_keys: &["active_state"],
                    risk: RiskClass::SecuritySensitive,
                },
                RiskRule {
                    id: "audio.session.output-state.user-state",
                    provider: "pipewire",
                    capability: "audio.session.observe",
                    resource_prefix: "audio:session:",
                    change_keys: &["muted", "volume_percent"],
                    risk: RiskClass::UserState,
                },
            ],
        }
    }

    fn classify(&self, plan: &ReconciliationPlan) -> RiskClassification {
        self.classify_with_registered_transient_refinement(plan, false, None)
    }

    fn classify_registered_transient(
        &self,
        plan: &ReconciliationPlan,
        requested_state: &BTreeMap<String, String>,
    ) -> RiskClassification {
        self.classify_with_registered_transient_refinement(plan, true, Some(requested_state))
    }

    fn classify_with_registered_transient_refinement(
        &self,
        plan: &ReconciliationPlan,
        allow_registered_transient_refinement: bool,
        requested_state: Option<&BTreeMap<String, String>>,
    ) -> RiskClassification {
        if plan.status != PlanStatus::ChangeProposed || plan.changes.is_empty() {
            return RiskClassification::NotApplicable {
                risk: plan.prospective_risk,
            };
        }

        let material_keys = requested_state.map_or_else(
            || {
                plan.changes
                    .iter()
                    .map(|change| change.key.as_str())
                    .collect::<Vec<_>>()
            },
            |state| state.keys().map(String::as_str).collect::<Vec<_>>(),
        );
        if material_keys.is_empty() {
            return RiskClassification::Unclassified {
                revision: self.revision,
                reason: "registered transient requested state is empty".into(),
            };
        }

        let mut matched: Vec<RiskRule> = self
            .rules
            .iter()
            .copied()
            .filter(|rule| {
                if allow_registered_transient_refinement {
                    rule.matches_material_keys(plan, &material_keys)
                } else {
                    rule.matches(plan)
                }
            })
            .collect();
        matched.sort_by_key(|rule| rule.id);

        if matched.is_empty() {
            return RiskClassification::Unclassified {
                revision: self.revision,
                reason: format!(
                    "no trusted risk rule covers provider={} resource={} capability={} material_keys={material_keys:?}",
                    plan.provider.as_str(),
                    plan.resource.as_str(),
                    plan.observation_capability.as_str()
                ),
            };
        }

        let classified = matched
            .iter()
            .map(|rule| rule.risk)
            .max()
            .unwrap_or(plan.prospective_risk);
        let rule_ids = matched.iter().map(|rule| rule.id).collect::<Vec<_>>();

        if classified < plan.prospective_risk && !allow_registered_transient_refinement {
            return RiskClassification::DowngradeRejected {
                revision: self.revision,
                floor: plan.prospective_risk,
                classified,
                rule_ids,
            };
        }

        RiskClassification::Classified {
            risk: classified,
            revision: if classified < plan.prospective_risk {
                REGISTERED_TRANSIENT_RISK_POLICY_REVISION
            } else {
                self.revision
            },
            rule_ids,
        }
    }
}

pub(crate) fn classify_plan_risk(plan: &ReconciliationPlan) -> RiskClassification {
    if plan.provider.as_str() == linura_observation::DISPLAY_RECOVERY_PROVIDER {
        if plan.observation_capability.as_str()
            == crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY
        {
            let key = crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_KEY;
            let valid = matches!(plan.changes.as_slice(), [change]
                if change.key == key
                    && linura_provider_sdk::display_kept_predecessor_retirement_effect(
                        &plan.resource, &change.desired,
                    ).is_ok());
            return RiskPolicy {
                revision: "risk-policy:v0.10:display-kept-predecessor-retirement:1",
                rules: if valid {
                    vec![RiskRule {
                        id: "hyprland.kept-predecessor-retirement.security-sensitive",
                        provider: linura_observation::DISPLAY_RECOVERY_PROVIDER,
                        capability:
                            crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_CAPABILITY,
                        resource_prefix:
                            linura_provider_sdk::KEPT_PREDECESSOR_RETIREMENT_RESOURCE_PREFIX,
                        change_keys: &[
                            crate::operation_registry::DISPLAY_PREDECESSOR_RETIREMENT_KEY,
                        ],
                        risk: RiskClass::SecuritySensitive,
                    }]
                } else {
                    vec![]
                },
            }
            .classify(plan);
        }
        if plan.observation_capability.as_str() == crate::display_kept_adoption_plan::CAPABILITY {
            let valid = matches!(plan.changes.as_slice(), [change]
                if change.key == "adopt_kept"
                    && linura_provider_sdk::display_kept_adoption_effect_for_payload(
                        &plan.resource, &change.desired,
                    ).is_ok());
            return RiskPolicy {
                revision: "risk-policy:v0.10:display-kept-adoption:1",
                rules: if valid {
                    vec![RiskRule {
                        id: "hyprland.kept-adoption.security-sensitive",
                        provider: linura_observation::DISPLAY_RECOVERY_PROVIDER,
                        capability: crate::display_kept_adoption_plan::CAPABILITY,
                        resource_prefix: "display:adopt-kept:",
                        change_keys: &["adopt_kept"],
                        risk: RiskClass::SecuritySensitive,
                    }]
                } else {
                    vec![]
                },
            }
            .classify(plan);
        }
        if plan.observation_capability.as_str()
            == linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY
        {
            let valid_scope =
                linura_core::DisplayOrdinaryReleaseScope::from_resource(&plan.resource).is_ok();
            return RiskPolicy {
                revision: "risk-policy:v0.10:display-ordinary-release:1",
                rules: if valid_scope && plan.changes.len() == 1 {
                    vec![RiskRule {
                        id: "hyprland.ordinary-release.security-sensitive",
                        provider: linura_observation::DISPLAY_RECOVERY_PROVIDER,
                        capability: linura_observation::DISPLAY_ORDINARY_ORIGINAL_CAPABILITY,
                        resource_prefix: "display:ordinary-release:",
                        change_keys: &["release_ordinary"],
                        risk: RiskClass::SecuritySensitive,
                    }]
                } else {
                    vec![]
                },
            }
            .classify(plan);
        }
        let valid_scope = linura_core::DisplayRecoveryScope::from_resource(&plan.resource).is_ok();
        if plan.observation_capability.as_str()
            == linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY
        {
            return RiskPolicy {
                revision: "risk-policy:v0.10:display-finalization:1",
                rules: if valid_scope && plan.changes.len() == 1 {
                    vec![RiskRule {
                        id: "hyprland.original-finalization.security-sensitive",
                        provider: linura_observation::DISPLAY_RECOVERY_PROVIDER,
                        capability: linura_observation::DISPLAY_ORIGINAL_FINALIZATION_CAPABILITY,
                        resource_prefix: "display:recovery:",
                        change_keys: &["finalize_original"],
                        risk: RiskClass::SecuritySensitive,
                    }]
                } else {
                    vec![]
                },
            }
            .classify(plan);
        }
        return RiskPolicy {
            revision: "risk-policy:v0.10:display-restoration:1",
            rules: if valid_scope && plan.changes.len() == 1 {
                vec![RiskRule {
                    id: "hyprland.original-restoration.security-sensitive",
                    provider: linura_observation::DISPLAY_RECOVERY_PROVIDER,
                    capability: linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY,
                    resource_prefix: "display:recovery:",
                    change_keys: &["restore_original"],
                    risk: RiskClass::SecuritySensitive,
                }]
            } else {
                vec![]
            },
        }
        .classify(plan);
    }
    if plan.provider.as_str() == linura_observation::DISPLAY_PROVIDER {
        let valid_topology = linura_core::DisplayTopologyId::from_resource(&plan.resource).is_ok();
        return RiskPolicy {
            revision: "risk-policy:v0.10:display-layout:1",
            rules: if valid_topology {
                vec![RiskRule {
                    id: "hyprland.display-layout.security-sensitive",
                    provider: linura_observation::DISPLAY_PROVIDER,
                    capability: linura_observation::DISPLAY_OUTPUTS_CAPABILITY,
                    resource_prefix: "display:topology:",
                    change_keys: &["layout"],
                    risk: RiskClass::SecuritySensitive,
                }]
            } else {
                vec![]
            },
        }
        .classify(plan);
    }
    if plan.provider.as_str() == crate::operation_registry::MANAGED_SESSION_TRANSITION_PROVIDER
        && plan.observation_capability.as_str()
            == crate::operation_registry::MANAGED_SESSION_TRANSITION_CAPABILITY
    {
        let rules = crate::operation_registry::SESSION_TRANSITION_ROUTES
            .into_iter()
            .map(|(_, _, resource_prefix, id, risk)| RiskRule {
                id,
                provider: "logind",
                capability: "session.transition.observe",
                resource_prefix,
                change_keys: &["completed"],
                risk,
            })
            .collect();
        return RiskPolicy {
            revision: "risk-policy:v0.10:session-transition:1",
            rules,
        }
        .classify(plan);
    }
    if plan.provider.as_str() == crate::operation_registry::STORAGE_PROVIDER {
        use crate::StorageOperation;
        const REVISION: &str = "risk-policy:v0.10:storage:1";
        let Some(proposal) = crate::ProposedStorageEffect::parse(&plan.resource) else {
            return RiskClassification::Unclassified {
                revision: REVISION,
                reason: "missing exact removable storage generation".into(),
            };
        };
        let op = proposal.operation();
        return RiskPolicy {
            revision: REVISION,
            rules: vec![RiskRule {
                id: op.floor_rule(),
                provider: crate::operation_registry::STORAGE_PROVIDER,
                capability: crate::operation_registry::STORAGE_OBSERVATION_CAPABILITY,
                resource_prefix: op.resource_prefix(),
                change_keys: match op {
                    StorageOperation::Mount | StorageOperation::Unmount => &["mounted"],
                    StorageOperation::Eject => &["ejected"],
                    StorageOperation::PowerOff => &["powered_off"],
                },
                risk: op.risk_floor(),
            }],
        }
        .classify(plan);
    }
    if plan.provider.as_str() == crate::backlight_contract::PROVIDER {
        if linura_core::BacklightResourceId::from_resource(&plan.resource).is_err() {
            return RiskClassification::Unclassified {
                revision: "risk-policy:v0.10:backlight:1",
                reason:
                    "backlight requires an exact non-root session and physical device generation"
                        .into(),
            };
        }
        // Classify the proposed contract conservatively without registering it.
        // Risk review, including approval, cannot create native execution
        // authority or qualify the hardware. The live operation registry and
        // sealed managed effect factory still reject this unsupported route.
        return RiskPolicy {
            revision: "risk-policy:v0.10:backlight:1",
            rules: vec![RiskRule {
                id: "display.backlight.native-value.security-sensitive",
                provider: crate::backlight_contract::PROVIDER,
                capability: crate::backlight_contract::OBSERVATION,
                resource_prefix: crate::backlight_contract::RESOURCE_PREFIX,
                change_keys: &[crate::backlight_contract::NATIVE_CHANGE_KEY],
                risk: RiskClass::SecuritySensitive,
            }],
        }
        .classify(plan);
    }
    if plan.provider.as_str() == "session-locker" {
        return RiskPolicy {
            revision: SESSION_LOCK_RISK_POLICY_REVISION,
            rules: vec![RiskRule {
                id: "session.native-lock.security-sensitive",
                provider: "session-locker",
                capability: "session.secure-lock.observe",
                resource_prefix: "session:lock:",
                change_keys: &["secure"],
                risk: RiskClass::SecuritySensitive,
            }],
        }
        .classify(plan);
    }
    RiskPolicy::baseline().classify(plan)
}

pub(crate) fn classify_exact_registered_transient_risk(
    plan: &ReconciliationPlan,
    requested_state: &BTreeMap<String, String>,
) -> RiskClassification {
    RiskPolicy::baseline().classify_registered_transient(plan, requested_state)
}

pub(crate) fn classify_plan_risk_with_floor(
    plan: &ReconciliationPlan,
    floor: RiskClass,
    floor_rule_id: &'static str,
) -> RiskClassification {
    match classify_plan_risk(plan) {
        RiskClassification::Classified {
            risk, mut rule_ids, ..
        } => {
            rule_ids.push(floor_rule_id);
            rule_ids.sort_unstable();
            rule_ids.dedup();
            RiskClassification::Classified {
                risk: std::cmp::max(risk, floor),
                revision: REGISTERED_OPERATION_RISK_POLICY_REVISION,
                rule_ids,
            }
        }
        RiskClassification::NotApplicable { risk } => RiskClassification::NotApplicable {
            risk: std::cmp::max(risk, floor),
        },
        other @ (RiskClassification::Unclassified { .. }
        | RiskClassification::DowngradeRejected { .. }) => other,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use linura_core::{
        Actor, ActorId, ActorKind, CapabilityId, IntentId, ProviderId, RequestId, ResourceId,
        SemanticReason,
    };
    use linura_planner::{
        DesiredResource, DeterministicPlanner, PlanningFreshness, PlanningObservation,
    };

    use super::*;

    fn canonical_plan(resource: &str) -> ReconciliationPlan {
        let provider = ProviderId::new("systemd").unwrap_or_else(|error| unreachable!("{error}"));
        let resource = ResourceId::new(resource).unwrap_or_else(|error| unreachable!("{error}"));
        let capability = CapabilityId::new("systemd.unit.observe")
            .unwrap_or_else(|error| unreachable!("{error}"));
        let desired = DesiredResource {
            provider: provider.clone(),
            resource: resource.clone(),
            observation_capability: capability.clone(),
            state: BTreeMap::from([("active_state".into(), "active".into())]),
            reason: SemanticReason {
                summary: "manage test unit".into(),
                intent_ids: vec![
                    IntentId::new("intent:risk").unwrap_or_else(|error| unreachable!("{error}")),
                ],
                requirement_ids: vec![],
                capability_ids: vec![],
            },
        };
        let observation = PlanningObservation {
            provider,
            resource,
            observation_capability: capability,
            authority: "authoritative".into(),
            evidence_id: "evidence:risk".into(),
            freshness: PlanningFreshness::Current,
            attributes: BTreeMap::from([("active_state".into(), "inactive".into())]),
        };
        DeterministicPlanner
            .plan_resource(
                RequestId::new("request:risk").unwrap_or_else(|error| unreachable!("{error}")),
                Actor {
                    id: ActorId::new("actor:human").unwrap_or_else(|error| unreachable!("{error}")),
                    kind: ActorKind::Human,
                    interactive: true,
                },
                desired,
                &observation,
            )
            .unwrap_or_else(|error| unreachable!("{error}"))
    }

    #[test]
    fn kept_adoption_requires_exact_scope_digest_and_security_sensitive_risk() {
        let text =
            include_str!("../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt")
                .trim_end();
        let effect = linura_provider_sdk::display_kept_adoption_effect(text)
            .unwrap_or_else(|e| unreachable!("{e}"));
        let mut plan = canonical_plan("systemd:unit:test.service");
        plan.provider = ProviderId::new(linura_observation::DISPLAY_RECOVERY_PROVIDER)
            .unwrap_or_else(|e| unreachable!("{e}"));
        plan.resource = effect.resource;
        plan.observation_capability =
            CapabilityId::new(crate::display_kept_adoption_plan::CAPABILITY)
                .unwrap_or_else(|e| unreachable!("{e}"));
        plan.changes[0].key = "adopt_kept".into();
        plan.changes[0].desired =
            String::from_utf8(effect.canonical_payload).unwrap_or_else(|e| unreachable!("{e}"));
        assert!(
            matches!(classify_plan_risk(&plan), RiskClassification::Classified {
            risk: RiskClass::SecuritySensitive, revision: "risk-policy:v0.10:display-kept-adoption:1", ref rule_ids,
        } if rule_ids == &["hyprland.kept-adoption.security-sensitive"])
        );
        for fault in 0..7 {
            let mut other = plan.clone();
            match fault {
                0 => other.changes[0].key = "layout".into(),
                1 => other.changes[0].desired = "LNKA-SHA256:1:".into(),
                2 => other.changes[0].desired = format!("LNKA-SHA256:1:{}", "0".repeat(64)),
                3 => other.changes[0].desired = other.changes[0].desired.replace("LNKA", "LNOR"),
                4 => {
                    other.resource = ResourceId::new("display:adopt-kept:current")
                        .unwrap_or_else(|e| unreachable!("{e}"))
                }
                5 => {
                    other.observation_capability = CapabilityId::new(
                        linura_observation::DISPLAY_ORIGINAL_PROTECTION_CAPABILITY,
                    )
                    .unwrap_or_else(|e| unreachable!("{e}"))
                }
                _ => other.changes.push(other.changes[0].clone()),
            }
            assert!(
                matches!(
                    classify_plan_risk(&other),
                    RiskClassification::Unclassified { .. }
                ),
                "{fault}"
            );
        }
        plan.prospective_risk = RiskClass::Destructive;
        assert!(matches!(
            classify_plan_risk(&plan),
            RiskClassification::DowngradeRejected { .. }
        ));
    }

    #[test]
    fn display_layout_has_exact_security_sensitive_rule_and_denies_shape_substitution() {
        let mut plan = canonical_plan("systemd:unit:test.service");
        plan.provider = ProviderId::new("hyprland").unwrap_or_else(|e| unreachable!("{e}"));
        plan.resource = ResourceId::new("display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:33333333-3333-4333-8333-333333333333:3").unwrap_or_else(|e| unreachable!("{e}"));
        plan.observation_capability =
            CapabilityId::new("display.outputs.observe").unwrap_or_else(|e| unreachable!("{e}"));
        plan.changes[0].key = "layout".into();
        assert!(
            matches!(classify_plan_risk(&plan), RiskClassification::Classified {
            risk: RiskClass::SecuritySensitive,
            revision: "risk-policy:v0.10:display-layout:1", ref rule_ids,
        } if rule_ids == &["hyprland.display-layout.security-sensitive"])
        );
        for fault in ["capability", "key", "alias", "generation"] {
            let mut substituted = plan.clone();
            match fault {
                "capability" => {
                    substituted.observation_capability = CapabilityId::new("display.discovery")
                        .unwrap_or_else(|e| unreachable!("{e}"))
                }
                "key" => substituted.changes[0].key = "command".into(),
                "alias" => {
                    substituted.resource = ResourceId::new("display:topology:current")
                        .unwrap_or_else(|e| unreachable!("{e}"))
                }
                _ => {
                    substituted.resource = ResourceId::new(
                        plan.resource.as_str().trim_end_matches('3').to_owned() + "0",
                    )
                    .unwrap_or_else(|e| unreachable!("{e}"))
                }
            }
            assert!(
                matches!(
                    classify_plan_risk(&substituted),
                    RiskClassification::Unclassified { .. }
                ),
                "{fault}"
            );
        }
    }

    #[test]
    fn baseline_systemd_active_state_is_security_sensitive() {
        let plan = canonical_plan("systemd:unit:test.service");
        let classification = classify_plan_risk(&plan);
        assert!(matches!(
            classification,
            RiskClassification::Classified {
                risk: RiskClass::SecuritySensitive,
                ..
            }
        ));
    }

    fn canonical_audio_plan() -> ReconciliationPlan {
        let provider = ProviderId::new("pipewire").unwrap_or_else(|error| unreachable!("{error}"));
        let resource = ResourceId::new("audio:session:uid:1000")
            .unwrap_or_else(|error| unreachable!("{error}"));
        let capability = CapabilityId::new("audio.session.observe")
            .unwrap_or_else(|error| unreachable!("{error}"));
        let desired = DesiredResource {
            provider: provider.clone(),
            resource: resource.clone(),
            observation_capability: capability.clone(),
            state: BTreeMap::from([("volume_percent".into(), "40".into())]),
            reason: SemanticReason {
                summary: "set current session volume".into(),
                intent_ids: vec![
                    IntentId::new("intent:audio-volume")
                        .unwrap_or_else(|error| unreachable!("{error}")),
                ],
                requirement_ids: vec![],
                capability_ids: vec![],
            },
        };
        let observation = PlanningObservation {
            provider,
            resource,
            observation_capability: capability,
            authority: "authoritative".into(),
            evidence_id: "evidence:audio-volume".into(),
            freshness: PlanningFreshness::Current,
            attributes: BTreeMap::from([("volume_percent".into(), "20".into())]),
        };
        DeterministicPlanner
            .plan_resource(
                RequestId::new("request:audio-volume")
                    .unwrap_or_else(|error| unreachable!("{error}")),
                Actor {
                    id: ActorId::new("actor:human").unwrap_or_else(|error| unreachable!("{error}")),
                    kind: ActorKind::Human,
                    interactive: true,
                },
                desired,
                &observation,
            )
            .unwrap_or_else(|error| unreachable!("{error}"))
    }

    #[test]
    fn exact_registered_transient_can_refine_conservative_planner_risk() {
        let plan = canonical_audio_plan();
        assert_eq!(plan.prospective_risk, RiskClass::SystemMutation);
        assert!(matches!(
            classify_plan_risk(&plan),
            RiskClassification::DowngradeRejected {
                floor: RiskClass::SystemMutation,
                classified: RiskClass::UserState,
                ..
            }
        ));
        let requested_state = BTreeMap::from([("volume_percent".to_owned(), "40".to_owned())]);
        assert_eq!(
            classify_exact_registered_transient_risk(&plan, &requested_state),
            RiskClassification::Classified {
                risk: RiskClass::UserState,
                revision: REGISTERED_TRANSIENT_RISK_POLICY_REVISION,
                rule_ids: vec!["audio.session.output-state.user-state"],
            }
        );
    }

    #[test]
    fn exact_registered_transient_requires_complete_requested_state_coverage() {
        let plan = canonical_audio_plan();
        let requested_state = BTreeMap::from([
            ("privileged_toggle".to_owned(), "false".to_owned()),
            ("volume_percent".to_owned(), "40".to_owned()),
        ]);
        assert!(matches!(
            classify_exact_registered_transient_risk(&plan, &requested_state),
            RiskClassification::Unclassified { .. }
        ));
    }

    #[test]
    fn registered_operation_floor_is_bound_into_risk_provenance() {
        let plan = canonical_plan("systemd:unit:test.service");
        let classification = classify_plan_risk_with_floor(
            &plan,
            RiskClass::Destructive,
            "operation-registry:test-floor",
        );
        assert_eq!(
            classification,
            RiskClassification::Classified {
                risk: RiskClass::Destructive,
                revision: REGISTERED_OPERATION_RISK_POLICY_REVISION,
                rule_ids: vec![
                    "operation-registry:test-floor",
                    "systemd.unit.active-state.security-sensitive",
                ],
            }
        );
    }

    #[test]
    fn unmatched_change_shape_fails_closed() {
        let mut plan = canonical_plan("systemd:unit:test.service");
        plan.changes[0].key = "fragment_path".into();
        let classification = classify_plan_risk(&plan);
        assert!(matches!(
            classification,
            RiskClassification::Unclassified { .. }
        ));
    }

    #[test]
    fn lower_rule_cannot_downgrade_planner_floor() {
        let plan = canonical_plan("systemd:unit:test.service");
        let policy = RiskPolicy {
            revision: "risk-policy:test:downgrade",
            rules: vec![RiskRule {
                id: "unsafe-downgrade",
                provider: "systemd",
                capability: "systemd.unit.observe",
                resource_prefix: "systemd:unit:",
                change_keys: &["active_state"],
                risk: RiskClass::UserState,
            }],
        };
        assert!(matches!(
            policy.classify(&plan),
            RiskClassification::DowngradeRejected {
                floor: RiskClass::SystemMutation,
                classified: RiskClass::UserState,
                ..
            }
        ));
    }

    #[test]
    fn canonical_plan_can_be_classified_destructive_by_trusted_rule() {
        let plan = canonical_plan("systemd:unit:dangerous.service");
        let policy = RiskPolicy {
            revision: "risk-policy:test:destructive",
            rules: vec![RiskRule {
                id: "test.destructive",
                provider: "systemd",
                capability: "systemd.unit.observe",
                resource_prefix: "systemd:unit:dangerous.service",
                change_keys: &["active_state"],
                risk: RiskClass::Destructive,
            }],
        };
        assert!(matches!(
            policy.classify(&plan),
            RiskClassification::Classified {
                risk: RiskClass::Destructive,
                ..
            }
        ));
    }

    #[test]
    fn overlapping_rules_choose_the_highest_risk_deterministically() {
        let plan = canonical_plan("systemd:unit:critical.service");
        let policy = RiskPolicy {
            revision: "risk-policy:test:overlap",
            rules: vec![
                RiskRule {
                    id: "z-broad",
                    provider: "systemd",
                    capability: "systemd.unit.observe",
                    resource_prefix: "systemd:unit:",
                    change_keys: &["active_state"],
                    risk: RiskClass::SystemMutation,
                },
                RiskRule {
                    id: "a-critical",
                    provider: "systemd",
                    capability: "systemd.unit.observe",
                    resource_prefix: "systemd:unit:critical.service",
                    change_keys: &["active_state"],
                    risk: RiskClass::Destructive,
                },
            ],
        };
        assert_eq!(
            policy.classify(&plan),
            RiskClassification::Classified {
                risk: RiskClass::Destructive,
                revision: "risk-policy:test:overlap",
                rule_ids: vec!["a-critical", "z-broad"],
            }
        );
    }
}
