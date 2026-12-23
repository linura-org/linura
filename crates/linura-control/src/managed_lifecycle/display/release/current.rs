//! Independent ordinary current scanout join. Inspection never completes a signed
//! transaction, retires a fence, admits a successor or authorizes cleanup.
use super::*;
use crate::display_ordinary_release_intent::OrdinaryReleaseIntent;
use linura_core::{CapabilityId, DisplayOrdinaryReleaseMaterial, ProviderId};
use linura_observation::{
    DISPLAY_COVERAGE_CAPABILITY, DISPLAY_ORDINARY_COMPLETION_CAPABILITY,
    DISPLAY_ORDINARY_CURRENT_CAPABILITY, DISPLAY_ORDINARY_ROOT_RETIREMENT_CAPABILITY,
    DISPLAY_OUTPUTS_CAPABILITY, DISPLAY_PROVIDER, DISPLAY_RECOVERY_PROVIDER,
    DisplayObservationFacts, DisplayOrdinaryCompletionFacts, DisplayOrdinaryCurrentFacts,
    DisplayOrdinaryRootRetirementFacts,
};
use linura_protocol::ObservationRequest;
use linura_transaction::TransactionSnapshot;

fn unavailable_at(stage: &str) -> ManagedLifecycleError {
    ManagedLifecycleError::Verification(format!(
        "ordinary current completion unavailable at {stage}; no completion authority"
    ))
}

#[derive(Debug)]
pub struct OrdinaryDisplayCurrentInspection {
    pub(super) observation: ObservationEnvelope,
    frames: DisplayOrdinaryCurrentFacts,
    root: DisplayOrdinaryCompletionFacts,
    release: TransactionSnapshot,
    comparison_release: TransactionSnapshot,
    request: PlanDesiredStateRequest,
    layout: linura_core::DisplayLayout,
}
impl OrdinaryDisplayCurrentInspection {
    pub const fn current_layout(&self) -> &linura_core::DisplayLayout {
        &self.layout
    }
    #[must_use]
    pub const fn observation(&self) -> &ObservationEnvelope {
        &self.observation
    }
    #[must_use]
    pub const fn frames(&self) -> &DisplayOrdinaryCurrentFacts {
        &self.frames
    }
    #[must_use]
    pub const fn root(&self) -> &DisplayOrdinaryCompletionFacts {
        &self.root
    }
    #[must_use]
    pub const fn request(&self) -> &PlanDesiredStateRequest {
        &self.request
    }
    #[must_use]
    /// Historical Indeterminate comparison authenticated against immutable
    /// before-CAS records and the actual signed release. Never authority.
    pub const fn comparison_release(&self) -> &TransactionSnapshot {
        &self.comparison_release
    }
    pub const fn release(&self) -> &TransactionSnapshot {
        &self.release
    }
}

/// Only the post-probe read scope survives the comparison. The borrows
/// prevent a new mutable Control operation until callers finish readback.
pub(super) struct CheckedFrameComparison<'a, B, T> {
    pub(super) current: OrdinaryDisplayCurrentInspection,
    pub(super) before: B,
    pub(super) between: T,
    pub(super) history: CheckedDisplayHistoryRead<'a>,
}

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    /// A lost dispatch acknowledgement can be inspected without replaying the
    /// native port. All contributors and immutable history must still agree.
    pub fn inspect_current_ordinary_display_completion<
        P: DisplayTransactionPort,
        V: IndependentDisplayVerifier,
    >(
        &mut self,
        principal: AuthenticatedPrincipal,
        release_request: &RequestId,
        attempt: &mut P,
        verifier: &mut V,
    ) -> Result<OrdinaryDisplayCurrentInspection, ManagedLifecycleError> {
        let current = self
            .compare_ordinary_current_between_frames(
                principal,
                release_request,
                attempt,
                verifier,
                true,
                false,
                |_| Ok(()),
                |_, _| Ok(()),
            )?
            .current;
        Ok(current)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn compare_ordinary_current_between_frames<
        P: DisplayTransactionPort,
        V: IndependentDisplayVerifier,
        B,
        T,
    >(
        &mut self,
        principal: AuthenticatedPrincipal,
        release_request: &RequestId,
        attempt: &mut P,
        verifier: &mut V,
        power_held: bool,
        root_retired: bool,
        check_before: impl FnOnce(&dyn ApprovedRequestJournal) -> Result<B, ManagedLifecycleError>,
        compare: impl FnOnce(
            &mut PlanPreviewControl,
            &linura_core::DisplayOrdinaryReleaseScope,
        ) -> Result<T, ManagedLifecycleError>,
    ) -> Result<CheckedFrameComparison<'_, B, T>, ManagedLifecycleError> {
        let principal_id = PrincipalId::new(principal.as_str()).map_err(|_| invalid_original())?;
        let checked = self.checked_display_history()?;
        let before = check_before(checked.journal)?;
        let retained = checked
            .journal
            .load(&principal_id, release_request)
            .map_err(|_| invalid_original())?;
        if retained.principal() != &principal_id || retained.request_id() != release_request {
            return Err(unavailable_at("retained request identity"));
        }
        let request = crate::retained_request::decode(&retained)?;
        validate_public_request(&request)?;
        validate_request_identity(&request)?;
        let intent = OrdinaryReleaseIntent::load(self.display_journal()?, &principal_id, &request)?;
        intent.require_claim(self.display_journal()?, &principal_id, &request)?;
        let actual = self
            .authority
            .matching_request_snapshot(&principal, &request)?;
        let snapshot = if root_retired {
            self.ordinary_current_comparison_snapshot(&principal, &request, &actual)?
        } else {
            actual.clone()
        };
        let receipt = self.ordinary_release_receipt_at(&principal, &request, &snapshot)?;
        let dispatch = receipt
            .dispatch_digest
            .as_deref()
            .ok_or_else(invalid_original)?;
        if snapshot.state != TransactionState::Indeterminate {
            return Err(unavailable_at("signed release dispatch"));
        }
        let material = DisplayOrdinaryReleaseMaterial::decode(intent.material())
            .map_err(|_| invalid_original())?;
        let scope = material.release_scope().map_err(|_| invalid_original())?;
        let original_request = &material.lineage().original_request;
        let original_history =
            self.ordinary_release_history_checked(&checked, &principal, original_request)?;
        drop(checked);
        let query = |provider: &str, capability: &str, resource: ResourceId| {
            Ok::<_, ManagedLifecycleError>(ObservationRequest {
                provider: ProviderId::new(provider).map_err(|_| invalid_original())?,
                capability: CapabilityId::new(capability).map_err(|_| invalid_original())?,
                resource,
            })
        };
        let observe = |this: &mut Self, query: &ObservationRequest| {
            this.previews
                .observe(query)
                .map(|value| value.observation)
                .map_err(|_| unavailable_at(query.capability.as_str()))
        };
        let resource = scope.resource_id().map_err(|_| invalid_original())?;
        let root_query = query(
            DISPLAY_RECOVERY_PROVIDER,
            if root_retired {
                DISPLAY_ORDINARY_ROOT_RETIREMENT_CAPABILITY
            } else {
                DISPLAY_ORDINARY_COMPLETION_CAPABILITY
            },
            resource.clone(),
        )?;
        let frame_query = query(
            DISPLAY_PROVIDER,
            DISPLAY_ORDINARY_CURRENT_CAPABILITY,
            resource,
        )?;
        let mut root = observe(self, &root_query)?;
        // The exact Root resource provides both completion and the original
        // checkpoint at each edge, in the applicable held or retired phase.
        // The whole native comparison remains inside this bracket.
        let root_facts = |sample: &ObservationEnvelope, now| {
            if root_retired {
                let retired =
                    DisplayOrdinaryRootRetirementFacts::from_envelope(sample, &scope, now)?;
                Ok((
                    retired.completion().clone(),
                    retired.original().clone(),
                    Some(retired),
                ))
            } else {
                let (completion, original) =
                    DisplayOrdinaryCompletionFacts::from_envelope(sample, &scope, now)?;
                Ok((completion, original.comparison().clone(), None))
            }
        };
        let (before_root, before_original, before_retired) = root_facts(&root, now_ms()?).map_err(
            |_: linura_observation::DisplayEvidenceError| unavailable_at("Root spend comparison"),
        )?;
        // Trace the comparisons spanning native power and current preparation.
        // Later qualified-state inspections can repeat without using the trace budget.
        let report = |name| {
            if (power_held && actual.state == TransactionState::Indeterminate)
                || (actual.state == TransactionState::Committed
                    && before_retired
                        .as_ref()
                        .is_some_and(|root| root.current_grant().is_none()))
            {
                current_commit::stage(name);
            }
        };
        report("control-ordinary-current-root-read");
        // Observe independent layout, session and lock coverage alongside
        // the original native witness under the first Root observation's bound.
        let started = std::time::Instant::now();
        let now = now_ms()?;
        let remaining = root
            .observed_at_unix_ms
            .checked_add(root.valid_for_ms)
            .and_then(|expiry| expiry.checked_sub(now))
            .ok_or_else(|| unavailable_at("Root spend comparison"))?;
        let deadline = started + handoff::HANDOFF_READ_BUDGET.min(Duration::from_millis(remaining));
        let pending = self
            .previews
            .start_independent_observations(
                [
                    &query(
                        DISPLAY_PROVIDER,
                        DISPLAY_OUTPUTS_CAPABILITY,
                        scope
                            .topology()
                            .resource_id()
                            .map_err(|_| invalid_original())?,
                    )?,
                    &query(
                        "logind",
                        "session.epoch.observe",
                        scope
                            .topology()
                            .session()
                            .resource_id()
                            .map_err(|_| invalid_original())?,
                    )?,
                    &query(
                        "session-locker",
                        DISPLAY_COVERAGE_CAPABILITY,
                        material
                            .current_lock()
                            .resource_id()
                            .map_err(|_| invalid_original())?,
                    )?,
                ],
                deadline,
            )
            .map_err(|_| unavailable_at("independent layout, session and coverage reads"))?;
        // Wait for the independent probes before reopening either durable
        // read scope, including on an unsuccessful original comparison.
        let native_original = self.compare_ordinary_release_native(
            &original_history,
            attempt,
            verifier,
            Some(deadline),
            report,
        );
        let [display, session, coverage] =
            self.previews
                .finish_independent_observations(pending)
                .map_err(|_| unavailable_at("independent layout, session and coverage reads"))?;
        let native_original = native_original?;
        report("control-ordinary-current-original-read");
        // Check the original history and completion preparation in one fresh
        // durable scope before either side of the current-frame pair.
        let checked = self.checked_display_history()?;
        let original = self.finish_ordinary_current_original(
            &checked,
            &principal,
            original_history,
            native_original,
            root.clone(),
            &before_original,
            before_retired
                .as_ref()
                .and_then(|retired| retired.current_grant().cloned()),
        )?;
        completion::require_current_preparation(
            self.display_journal()?,
            &principal_id,
            &request,
            &snapshot,
            &before_root,
        )
        .map_err(|_| unavailable_at("retained completion preparation"))?;
        drop(checked);
        let eligibility = original.eligibility();
        if material.original_text() != original.request().desired_state["layout"]
            || material.lineage().original_dispatch != eligibility.dispatch_digest()
            || material.lineage().terminal_record
                != linura_transaction::ContentDigest::new(eligibility.terminal_record_digest())
                    .map_err(|_| invalid_original())?
                    .hex()
            || material.lineage().signed_binding
                != original.original_snapshot().binding_digest.hex()
            || material.lineage().generation != original.original_snapshot().current_generation
            || material.lineage().state_version != original.original_snapshot().state_version
            || material.lineage().original_checkpoint != original.checkpoint
        {
            return Err(unavailable_at("original signed terminal ancestry"));
        }
        report("control-ordinary-current-history-rechecked");
        let frames = observe(self, &frame_query)?;
        report("control-ordinary-current-frame-read");
        let now = now_ms()?;
        root.require_current(now)
            .map_err(|_| unavailable_at("Root spend comparison"))?;
        let native = DisplayOrdinaryCurrentFacts::from_envelope(&frames, &scope, now)
            .map_err(|_| unavailable_at("native first-frame comparison"))?;
        let current = DisplayObservationFacts::from_envelope(&display, scope.topology(), now)
            .map_err(|_| unavailable_at("current layout evidence"))?;
        let target = material
            .validate_native(current.inventory(), current.capabilities())
            .map_err(|_| unavailable_at("recorded layout and native inventory"))?;
        let final_sample = if let Some(digest) = native.final_retirement_digest() {
            if !root_retired || actual.state != TransactionState::Committed {
                return Err(invalid_original());
            }
            let final_sample = observe(
                self,
                &query(
                    DISPLAY_RECOVERY_PROVIDER,
                    linura_observation::DISPLAY_ORDINARY_FINAL_RETIREMENT_CAPABILITY,
                    scope.resource_id().map_err(|_| invalid_original())?,
                )?,
            )?;
            let final_root =
                linura_observation::DisplayOrdinaryFinalRetirementFacts::from_envelope(
                    &final_sample,
                    &scope,
                    now_ms()?,
                )
                .map_err(|_| invalid_original())?;
            if final_root.phase() < 2
                || final_root.lineage().record != digest
                || Some(final_root.lineage().current_grant.as_str())
                    != native.current_commit_digest()
                || original.current_grant().is_none_or(|g| {
                    g.record != final_root.lineage().current_grant
                        || g.committed_record != final_root.lineage().committed_record
                })
                || !native.follows_final_retirement(final_root.checkpoint())
            {
                return Err(invalid_original());
            }
            Some(final_sample)
        } else {
            None
        };
        let lineage = before_root.first().lineage();
        let comparison = before_root.lineage();
        if comparison.material != intent.material()
            || lineage.release_transaction != snapshot.transaction_id.as_str()
            || lineage.release_effect != effect_from_request(&request)?.digest().to_hex()
            || lineage.release_dispatch != dispatch
            || !native.follows_handoff(before_root.first())
            || native.completion_digest() != comparison.record
            || native.power_fence_held() != power_held
            || native.current_commit_digest().is_some_and(|digest| {
                !root_retired
                    || actual.state != TransactionState::Committed
                    || original
                        .current_grant()
                        .is_none_or(|grant| grant.record != digest)
            })
            || native.lineage().original_transaction
                != original.original_snapshot().transaction_id.as_str()
            || native.lineage().original_effect
                != effect_from_request(original.request())?.digest().to_hex()
            || !native.matches_layout(&target)
            || current.layout() != &target
            || !current.has_powered_independent_output()
            || linura_provider_sdk::display_baseline_guard(&current)
                .map_err(|_| invalid_original())?
                .to_hex()
                != material.lineage().current_source_guard
        {
            return Err(unavailable_at(
                "Root, native, layout and original lineage join",
            ));
        }
        crate::DisplayLayoutSafetyReview::review(
            &principal, &target, &display, &session, &coverage, now,
        )
        .map_err(|_| unavailable_at("independent session and lock review"))?;
        // A caller can insert an independent read inside the two fresh
        // current-frame and Root completion observations. No checked
        // durable read scope is live across this callback.
        let comparison = compare(&mut self.previews, &scope)?;
        report("control-ordinary-current-power-compared");
        let after_frames = observe(self, &frame_query)?;
        report("control-ordinary-current-frame-reread");
        let after_root = observe(self, &root_query)?;
        report("control-ordinary-current-root-reread");
        let checked_frames =
            DisplayOrdinaryCurrentFacts::from_envelope(&after_frames, &scope, now_ms()?)
                .map_err(|_| unavailable_at("post-read native frame evidence"))?;
        let (checked_root, checked_original, checked_retired) = root_facts(&after_root, now_ms()?)
            .map_err(|_| unavailable_at("post-read Root completion evidence"))?;
        if after_frames.sequence <= frames.sequence
            || after_root.sequence <= root.sequence
            || after_frames.observed_at_unix_ms < frames.observed_at_unix_ms
            || after_root.observed_at_unix_ms < root.observed_at_unix_ms
            || !checked_frames.reconciles(&native)
            || checked_root != before_root
            || checked_original != before_original
            || checked_retired != before_retired
            || !checked_frames.follows_handoff(checked_root.first())
            || checked_frames.completion_digest() != checked_root.lineage().record
        {
            return Err(unavailable_at("post-read frame and Root reconciliation"));
        }
        let checked = self.checked_display_history()?;
        self.require_ordinary_terminal_history_checked(
            &checked,
            &principal,
            original.request(),
            original.original_snapshot(),
            original.eligibility(),
        )?;
        if self
            .authority
            .matching_request_snapshot(&principal, &request)?
            != actual
            || self
                .display_journal()?
                .load(&principal_id, release_request)
                .map_err(|_| invalid_original())?
                != retained
            || OrdinaryReleaseIntent::load(self.display_journal()?, &principal_id, &request)?
                != intent
            || self.ordinary_release_receipt_at(&principal, &request, &snapshot)? != receipt
        {
            return Err(unavailable_at("post-read durable history"));
        }
        intent.require_claim(self.display_journal()?, &principal_id, &request)?;
        completion::require_current_preparation(
            self.display_journal()?,
            &principal_id,
            &request,
            &snapshot,
            &checked_root,
        )
        .map_err(|_| unavailable_at("retained completion preparation after native probes"))?;
        // The native probes have finished. Authenticate their power records
        // in this same post-probe snapshot. Its borrow blocks further provider
        // calls and all journal writes until the comparison is complete.
        let now = now_ms()?;
        for (label, source) in [
            ("original", original.observation()),
            ("display", &display),
            ("session", &session),
            ("coverage", &coverage),
            ("current_frame", &frames),
            ("reconciled_frame", &after_frames),
            ("rechecked_root", &after_root),
        ] {
            crate::plan_preview::restrict_session_validity(&mut root, source, now)
                .map_err(|_| unavailable_at(&format!("{label} evidence freshness")))?;
            root.attributes.insert(
                format!("control.ordinary-current.{label}_digest"),
                ObservedValue::Text(
                    crate::durable_authority::digest_observation(source)?
                        .as_str()
                        .into(),
                ),
            );
        }
        if let Some(sample) = &final_sample {
            crate::plan_preview::restrict_session_validity(&mut root, sample, now_ms()?)
                .map_err(|_| invalid_original())?;
            root.attributes.insert(
                "control.ordinary-current.final_grant_digest".into(),
                ObservedValue::Text(
                    crate::durable_authority::digest_observation(sample)?
                        .as_str()
                        .into(),
                ),
            );
        }
        root.require_current(now_ms()?)
            .map_err(|_| unavailable_at("final current evidence freshness"))?;
        Ok(CheckedFrameComparison {
            current: OrdinaryDisplayCurrentInspection {
                observation: root,
                frames: checked_frames,
                root: checked_root,
                comparison_release: snapshot,
                release: actual,
                request,
                layout: target,
            },
            before,
            between: comparison,
            history: checked,
        })
    }
}
