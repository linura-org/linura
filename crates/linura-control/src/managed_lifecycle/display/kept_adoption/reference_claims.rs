//! Read-only predecessor references for a currently verified replacement.
use super::*;
use linura_transaction::{
    MAX_RETAINED_INVENTORY_BYTES, MAX_RETAINED_INVENTORY_RECORDS, digest_parts,
};

impl<S: TransactionStore> ManagedLifecycleControl<S> {
    /// Compare the complete sealed request inventory across a fresh read of
    /// the committed replacement's actual protection. This verifies the
    /// kept-adoption claim on the predecessor and refuses any additional kept
    /// adoption that references the same checkpoint, including orphans.
    pub fn verify_kept_predecessor_claims(
        &self,
        principal: &AuthenticatedPrincipal,
        request_id: &RequestId,
        verifier: &mut dyn IndependentKeptAdoptionVerifier,
    ) -> Result<KeptDisplayAdoptionHandoff, ManagedLifecycleError> {
        let history = self.retained_kept_display_adoption_handoff(principal, request_id)?;
        if history.snapshot.state != TransactionState::Committed {
            return Err(contract_error("kept replacement has no signed commitment"));
        }
        let material =
            DisplayKeptAdoptionMaterial::decode(&history.text).map_err(contract_error)?;
        let digest = crate::durable_authority::digest_request(&history.request)?;
        let claim = adoption_claim(
            &history.snapshot.principal,
            &material.lineage().release_request,
            &digest,
        )?;
        let key = material_key(&digest)?;
        let checked = || {
            let scope = self.checked_display_history()?;
            let rows = scope
                .journal
                .retained_inventory(MAX_RETAINED_INVENTORY_RECORDS, MAX_RETAINED_INVENTORY_BYTES)
                .map_err(contract_error)?;
            require_no_other_recovery_claim(
                scope.journal,
                &rows,
                &history.snapshot.principal,
                &material,
            )?;
            kept_predecessor_claim_inventory(&rows, &claim, &key, &material)
        };
        let before = checked()?;
        let dispatch = history.handoff.dispatch_digest.as_str();
        let root = verifier
            .observe_root_reference_inventory(&material, dispatch)
            .map_err(contract_error)?;
        let predecessor =
            ComponentDigest::parse_hex(material.release().lineage().original_dispatch)
                .map_err(contract_error)?;
        if root.predecessor_dispatch != predecessor
            || root.membership == ComponentDigest::from_bytes([0; 32])
        {
            return Err(contract_error(
                "Root inventory refers to another predecessor",
            ));
        }
        let comparison_started = std::time::Instant::now();
        let (evidence, live) = self.observe_kept_adoption(principal, &history, verifier)?;
        if !evidence.finished || evidence.reservation != root.reservation {
            return Err(contract_error(
                "replacement protection differs from Root reference inventory",
            ));
        }
        let (current_root, current_journal) = thread::scope(|workers| {
            let material = &material;
            let native = workers
                .spawn(move || verifier.observe_root_reference_inventory(material, dispatch));
            let journal = checked();
            let native = native
                .join()
                .map_err(|_| contract_error("Root reference inventory reader failed"))?
                .map_err(contract_error)?;
            Ok::<_, ManagedLifecycleError>((native, journal?))
        })?;
        if before != current_journal || root != current_root {
            return Err(contract_error(
                "kept replacement or predecessor claim membership changed",
            ));
        }
        if comparison_started.elapsed() >= Duration::from_secs(2) {
            return Err(contract_error("kept predecessor comparison window expired"));
        }
        live.require_current(now_ms()?).map_err(contract_error)?;
        Ok(history.handoff)
    }
}

fn require_no_other_recovery_claim(
    journal: &dyn ApprovedRequestJournal,
    rows: &[RetainedRequest],
    principal: &PrincipalId,
    adoption: &DisplayKeptAdoptionMaterial<'_>,
) -> Result<(), ManagedLifecycleError> {
    let protected = adoption.release().lineage().original_dispatch;
    for row in rows {
        if successor::retained_ordinary_successor_scope(journal, row)?
            .is_some_and(|scope| scope.original_dispatch() == protected)
            || finalization::retained_restoration_successor_scope(journal, row)?
                .is_some_and(|scope| scope.original_dispatch() == protected)
        {
            return Err(contract_error(
                "successor claim references the kept predecessor",
            ));
        }
        let id = row.request_id().as_str();
        let ordinary = id.starts_with(DISPLAY_ORDINARY_RELEASE_REQUEST_PREFIX);
        let restoration = id.starts_with(DISPLAY_RESTORATION_REQUEST_PREFIX);
        let finalization = id.starts_with(DISPLAY_FINALIZATION_REQUEST_PREFIX);
        if !(ordinary || restoration || finalization) {
            continue;
        }
        // These structured requests can retain a reference without a signed
        // transaction, for example after incomplete durable preparation.
        let request = crate::retained_request::decode(row)?;
        validate_public_request(&request)?;
        validate_request_identity(&request)?;
        if row.digest() != &crate::durable_authority::digest_request(&request)? {
            return Err(contract_error(
                "retained recovery reference does not match its request",
            ));
        }
        let references = if ordinary {
            let intent = crate::display_ordinary_release_intent::OrdinaryReleaseIntent::load(
                journal,
                row.principal(),
                &request,
            )?;
            let material = linura_core::DisplayOrdinaryReleaseMaterial::decode(intent.material())
                .map_err(contract_error)?;
            let predecessor = row.principal() == principal
                && row.request_id() == &adoption.lineage().release_request
                && intent.material() == adoption.release_text();
            !predecessor && material.lineage().original_dispatch == protected
        } else if restoration {
            let text = request
                .desired_state
                .get("restore_original")
                .ok_or_else(|| contract_error("retained restoration reference is unavailable"))?;
            let material =
                linura_core::DisplayRestorationMaterial::decode(text).map_err(contract_error)?;
            material.original_dispatch() == protected
        } else {
            let intent = crate::display_finalization_intent::FinalizationIntent::load(
                journal,
                row.principal(),
                &request,
            )?;
            let material = linura_core::DisplayFinalizationMaterial::decode(intent.material())
                .map_err(contract_error)?;
            material.restoration().original_dispatch() == protected
        };
        if references {
            return Err(contract_error(
                "another retained recovery request references the kept predecessor",
            ));
        }
    }
    Ok(())
}

fn kept_predecessor_claim_inventory(
    rows: &[RetainedRequest],
    claim: &RetainedRequest,
    expected_material: &RequestId,
    adoption: &DisplayKeptAdoptionMaterial<'_>,
) -> Result<ContentDigest, ManagedLifecycleError> {
    let mut comparison = BTreeMap::new();
    let mut have_claim = false;
    let mut have_material = false;
    for row in rows {
        if comparison
            .insert((row.principal(), row.request_id()), row)
            .is_some()
        {
            return Err(contract_error(
                "duplicate retained display inventory identity",
            ));
        }
        if row.principal() == claim.principal() && row.request_id() == claim.request_id() {
            if row != claim {
                return Err(contract_error(
                    "kept predecessor claim differs from signed adoption",
                ));
            }
            have_claim = true;
        }
        if row.request_id().as_str().starts_with(MATERIAL_PREFIX) {
            let text = std::str::from_utf8(row.canonical()).map_err(contract_error)?;
            let candidate = DisplayKeptAdoptionMaterial::decode(text).map_err(contract_error)?;
            if row.principal() == claim.principal() && row.request_id() == expected_material {
                if &candidate != adoption {
                    return Err(contract_error(
                        "kept predecessor material changed in inventory",
                    ));
                }
                have_material = true;
            } else if candidate.release().lineage().original_dispatch
                == adoption.release().lineage().original_dispatch
            {
                return Err(contract_error(
                    "another retained adoption references the kept predecessor",
                ));
            }
        }
    }
    if !have_claim || !have_material {
        return Err(contract_error(
            "kept predecessor claim or material missing from sealed inventory",
        ));
    }
    for row in comparison.values() {
        if let Some(digest) = row
            .canonical()
            .strip_prefix(ADOPTION_CLAIM_PREFIX.as_bytes())
        {
            let digest = ContentDigest::new(std::str::from_utf8(digest).map_err(contract_error)?)
                .map_err(contract_error)?;
            let key = material_key(&digest)?;
            let dependency = comparison
                .get(&(row.principal(), &key))
                .ok_or_else(|| contract_error("retained adoption claim has no material"))?;
            let text = std::str::from_utf8(dependency.canonical()).map_err(contract_error)?;
            let dependent = DisplayKeptAdoptionMaterial::decode(text).map_err(contract_error)?;
            if **row
                != adoption_claim(
                    row.principal(),
                    &dependent.lineage().release_request,
                    &digest,
                )?
            {
                return Err(contract_error(
                    "retained adoption claim and material disagree",
                ));
            }
        }
    }
    Ok(digest_parts(
        "linura.display.kept-predecessor-claim-inventory.v1",
        comparison.into_values().flat_map(|row| {
            [
                row.principal().as_str().as_bytes(),
                row.request_id().as_str().as_bytes(),
                row.digest().as_str().as_bytes(),
            ]
        }),
    ))
}

#[cfg(test)]
mod claim_inventory_tests {
    use super::*;

    fn value<T, E: Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|error| unreachable!("{error:?}"))
    }

    #[test]
    fn sealed_claim_comparison_requires_the_exact_owner_and_excludes_orphan_shares() {
        let text = include_str!(
            "../../../../../linura-core/src/display_recovery/fixtures/kept-adoption-root.txt"
        )
        .trim_end();
        let material = value(DisplayKeptAdoptionMaterial::decode(text));
        let principal = value(PrincipalId::new("unix:uid:1000"));
        let digest = digest_bytes("fixture", b"exact adoption request");
        let key = value(material_key(&digest));
        let owner = value(adoption_claim(
            &principal,
            &material.lineage().release_request,
            &digest,
        ));
        let own = value(RetainedRequest::new(
            principal.clone(),
            key.clone(),
            text.as_bytes().to_vec(),
        ));
        let foreign = value(PrincipalId::new("unix:uid:1001"));
        let orphan = value(RetainedRequest::new(
            foreign.clone(),
            key.clone(),
            text.as_bytes().to_vec(),
        ));
        let orphan_claim = value(adoption_claim(
            &foreign,
            &material.lineage().release_request,
            &digest,
        ));
        let unrelated = value(RetainedRequest::new(
            foreign,
            value(RequestId::new("request:another-purpose")),
            b"retained unrelated data".to_vec(),
        ));
        let compare = |rows: &[RetainedRequest]| {
            kept_predecessor_claim_inventory(rows, &owner, &key, &material)
        };
        let initial = value(compare(&[owner.clone(), own.clone()]));
        assert_eq!(value(compare(&[own.clone(), owner.clone()])), initial);
        assert_ne!(
            value(compare(&[owner.clone(), own.clone(), unrelated])),
            initial
        );
        assert!(compare(&[owner.clone(), own.clone(), orphan]).is_err());
        assert!(compare(&[owner.clone(), own.clone(), orphan_claim]).is_err());
        assert!(compare(&[owner.clone(), own.clone(), own.clone()]).is_err());
        assert!(compare(std::slice::from_ref(&own)).is_err());
        assert!(compare(std::slice::from_ref(&owner)).is_err());
        let substitute = value(RetainedRequest::new(
            principal,
            owner.request_id().clone(),
            b"another purpose".to_vec(),
        ));
        assert!(compare(&[substitute, own]).is_err());
    }
}
