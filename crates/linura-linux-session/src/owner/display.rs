//! One bounded native owner probe. The private DTO is decoded into the existing
//! canonical envelopes, not retained as another observation or identity authority.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use linura_core::{
    CapabilityId, CompositorInvocationId, DisplayLayout, DisplayMode, DisplayOutputId,
    DisplayOutputLayout, DisplayOutputSet, DisplayScale, DisplayTopologyId, DisplayTransform,
    NativeOutputCapabilities, ProviderId, SessionLockId,
};
use linura_observation::{
    DISPLAY_COVERAGE_CAPABILITY, DISPLAY_OUTPUTS_CAPABILITY, DISPLAY_PROVIDER,
    DisplayRecoveryMetadata, ObservationEnvelope, ObservedValue, display_observation_attributes,
    display_recovery_observation_attributes,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::{
    ENDPOINT, INTERFACE, NativeSessionChannel, NativeSessionRole, boot_ms, current_boot,
    observation, owner_reply_budget, unix_ms,
};
mod approval;
mod attempt;
mod ordinary;
mod ordinary_completion;
mod ordinary_current;
mod ordinary_handoff;
mod ordinary_power;
pub use approval::{
    NativeDisplayApprovalBinding, NativeDisplayApprovalPurpose, NativeDisplayApprovalRequest,
    StorageReviewTarget,
};
mod continuation;
mod decision;
mod safety;
pub use decision::{NativeDisplayDecisionBinding, NativeDisplayDecisionRequest};
pub use safety::NativeDisplaySafetyRequest;
mod image;
mod power;
mod power_retirement;
mod preimage;
mod root_power_retirement;
mod startup;
pub use startup::{NativeDisplayStartupPeer, NativeDisplayStartupRequest};
mod completion;
mod current;
mod current_commit;
mod final_retirement;
mod finalization;
mod handoff;
mod kept_presentation;
mod kept_protection;
pub use kept_presentation::KeptAdoptionPresentation;
mod original;
mod prepared;
mod presentation;
pub use continuation::NativeDisplayContinuation;
pub use power::{NativeDisplayPowerFence, NativeDisplayRetiredPowerFence};
pub use preimage::{NativeDisplayRecoveryCheckpoint, NativeKeptAdoptionCheckpoint};

type Wire = (String, String, String, u64, String, String, bool);

#[derive(Clone, Copy)]
enum SampleLayout {
    PreEffect,
    Restored,
}

fn validate_prepared_layout(
    material: &linura_core::DisplayLayoutMaterial<'_>,
    facts: &linura_observation::DisplayObservationFacts,
    expected: SampleLayout,
) -> Result<(), String> {
    let intent = material
        .validate_native(facts.inventory(), facts.capabilities())
        .map_err(|e| e.to_string())?;
    let expected_layout = match expected {
        SampleLayout::PreEffect => intent.baseline(),
        SampleLayout::Restored => intent.desired(),
    };
    if facts.layout() != expected_layout
        || !facts.has_powered_independent_output()
        || !intent.desired().outputs().iter().any(|row| {
            matches!(row,
            DisplayOutputLayout::Enabled { output, mirror: None, .. }
                if facts.powered_outputs().contains(output))
        })
    {
        return Err("prepared display baseline or visible recovery output changed".into());
    }
    Ok(())
}

// Process-local, one-call correlation with the exact owner/boot sampled by the
// strict native decoder. This is never serialized or reusable authority.
struct PreparedSample {
    owner: super::NativeOwnerIdentity,
    boot: linura_core::BootId,
    started: Instant,
    digest: linura_provider_sdk::ComponentDigest,
    sampled_boot_ms: u64,
    native_baseline_guard: Option<linura_provider_sdk::ComponentDigest>,
    recovery_preimage: String,
}

fn sample_digest(sample: &Wire) -> linura_provider_sdk::ComponentDigest {
    let (resource, compositor, seat, _, topology, monitors, secure) = sample;
    let mut hash = Sha256::new();
    for field in [
        "linura.native.display-sample.v1",
        resource,
        compositor,
        seat,
        topology,
        monitors,
        if *secure { "true" } else { "false" },
    ] {
        hash.update((field.len() as u64).to_be_bytes());
        hash.update(field.as_bytes());
    }
    linura_provider_sdk::ComponentDigest::from_bytes(hash.finalize().into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Topology {
    schema: u32,
    generation: String,
    heads: Vec<Head>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    handle: String,
    generation: String,
    name: String,
    enabled: bool,
    covered: bool,
    modes: Vec<[u32; 3]>,
    #[serde(deserialize_with = "required_current_mode")]
    current_mode: Option<[u32; 3]>,
    x: i32,
    y: i32,
    transform: u32,
    scale_fixed: i32,
    scale_milli: u32,
    scale_float_bits: u32,
    linura_owned: bool,
    owned_target: String,
    base_rule_digest: String,
    output_identity_digest: String,
    kernel_drm: [u32; 3],
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Monitor {
    id: u64,
    name: String,
    disabled: bool,
    dpms_status: bool,
    mirror_of: String,
}

fn required_current_mode<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<[u32; 3]>, D::Error> {
    Option::<[u32; 3]>::deserialize(deserializer)
}

fn number(value: &str) -> Result<u64, String> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("native display identity is malformed".into());
    }
    let parsed: u64 = value
        .parse()
        .map_err(|_| "native display identity overflow")?;
    if parsed.to_string() != value {
        return Err("native display identity is not canonical".into());
    }
    Ok(parsed)
}
fn name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn mode(value: [u32; 3]) -> Result<DisplayMode, String> {
    DisplayMode::new(value[0], value[1], value[2]).map_err(|e| e.to_string())
}

// Private, versioned comparison data. Parse into existing typed values; never
// interpret the native string as a selector, command or recovery permission.
fn owned_target(
    head: &Head,
    output: &DisplayOutputId,
    identities: &BTreeMap<u64, DisplayOutputId>,
) -> Result<Option<DisplayOutputLayout>, String> {
    if !head.linura_owned {
        return if head.owned_target.is_empty() {
            Ok(None)
        } else {
            Err("unowned native output carries an overlay target".into())
        };
    }
    if head.owned_target.len() > 512 {
        return Err("native owned target exceeds its bound".into());
    }
    let raw = head
        .owned_target
        .strip_prefix("LNOT:1;")
        .and_then(|value| value.strip_suffix(';'))
        .ok_or("native owned target version is unsupported")?;
    let fields: Vec<_> = raw.split(';').collect();
    let [
        handle,
        generation,
        enabled,
        width,
        height,
        refresh,
        scale,
        transform,
        x,
        y,
        mirror_handle,
        mirror_generation,
    ] = fields.as_slice()
    else {
        return Err("native owned target shape is malformed".into());
    };
    if number(handle)? != output.handle() || number(generation)? != output.generation() {
        return Err("native owned target belongs to another output lifetime".into());
    }
    let u32_field = |field: &str| {
        u32::try_from(number(field)?).map_err(|_| "native target integer overflow".to_string())
    };
    let position = |field: &str| -> Result<i32, String> {
        let parsed: i32 = field
            .parse()
            .map_err(|_| "native owned position is malformed")?;
        if parsed.to_string() != field || !(-65536..=65536).contains(&parsed) {
            return Err("native owned position is not canonical or bounded".into());
        }
        Ok(parsed)
    };
    let (mirror_handle, mirror_generation) = (number(mirror_handle)?, number(mirror_generation)?);
    if *enabled == "0" {
        if fields[3..].iter().any(|field| *field != "0") {
            return Err("disabled native overlay retains layout fields".into());
        }
        return Ok(Some(DisplayOutputLayout::Disabled {
            output: output.clone(),
        }));
    }
    if *enabled != "1" {
        return Err("native owned enabled state is malformed".into());
    }
    let mirror = if (mirror_handle, mirror_generation) == (0, 0) {
        None
    } else {
        Some(
            identities
                .values()
                .find(|candidate| {
                    candidate.handle() == mirror_handle
                        && candidate.generation() == mirror_generation
                        && *candidate != output
                })
                .ok_or("native owned mirror is absent or replaced")?
                .clone(),
        )
    };
    Ok(Some(DisplayOutputLayout::Enabled {
        output: output.clone(),
        mode: mode([u32_field(width)?, u32_field(height)?, u32_field(refresh)?])?,
        scale: DisplayScale::new(u32_field(scale)?).map_err(|e| e.to_string())?,
        transform: DisplayTransform::from_native(u32_field(transform)?)
            .map_err(|e| e.to_string())?,
        x: position(x)?,
        y: position(y)?,
        mirror,
    }))
}

/// Native peer, boot, session, supervisor invocation and deadline must already
/// have been revalidated by the channel. This decoder grants no authority.
fn project(
    coverage: ObservationEnvelope,
    compositor: &str,
    seat: &str,
    topology: &str,
    monitors: &str,
) -> Result<(ObservationEnvelope, ObservationEnvelope), String> {
    project_with_connectors(coverage, compositor, seat, topology, monitors).map(|p| p.pair)
}

struct ProjectedDisplay {
    pair: (ObservationEnvelope, ObservationEnvelope),
    connectors: BTreeMap<[u32; 3], DisplayOutputId>,
}

fn project_with_connectors(
    mut coverage: ObservationEnvelope,
    compositor: &str,
    seat: &str,
    topology: &str,
    monitors: &str,
) -> Result<ProjectedDisplay, String> {
    if topology.len() > 64 * 1024 || monitors.len() > 256 * 1024 || coverage.sequence == 0 {
        return Err("native display data exceeds its bound".into());
    }
    let lock = SessionLockId::from_resource(&coverage.resource).map_err(|e| e.to_string())?;
    let native: Topology =
        serde_json::from_str(topology).map_err(|_| "native display topology is malformed")?;
    let metadata: Vec<Monitor> =
        serde_json::from_str(monitors).map_err(|_| "native display metadata is malformed")?;
    if native.schema != 4
        || native.heads.is_empty()
        || native.heads.len() > 16
        || metadata.len() != native.heads.len()
    {
        return Err("native display inventory is incomplete or unsupported".into());
    }
    let topology = DisplayTopologyId::new(
        lock.epoch().clone(),
        seat,
        CompositorInvocationId::new(compositor).map_err(|e| e.to_string())?,
        number(&native.generation)?,
    )
    .map_err(|e| e.to_string())?;
    let mut by_name = BTreeMap::new();
    let mut native_ids = BTreeSet::new();
    for monitor in &metadata {
        if !name(&monitor.name)
            || !native_ids.insert(monitor.id)
            || by_name.insert(monitor.name.as_str(), monitor).is_some()
        {
            return Err("native display monitor identity is ambiguous".into());
        }
    }
    let mut names = BTreeSet::new();
    let mut handles = BTreeSet::new();
    let mut kernel_outputs = BTreeMap::new();
    let mut identities = BTreeMap::new();
    for head in &native.heads {
        let kernel = head.kernel_drm;
        if kernel != [0; 3]
            && (kernel[0] != 226
                || kernel[1] > 63
                || kernel[2] == 0
                || kernel_outputs.contains_key(&kernel))
        {
            return Err("native DRM output binding is malformed or ambiguous".into());
        }
        if !name(&head.name)
            || !names.insert(head.name.as_str())
            || !by_name.contains_key(head.name.as_str())
        {
            return Err("native display head identity is ambiguous".into());
        }
        let output = DisplayOutputId::new(
            topology.clone(),
            number(&head.handle)?,
            number(&head.generation)?,
        )
        .map_err(|e| e.to_string())?;
        if !handles.insert(output.handle()) {
            return Err("native display handle is duplicated".into());
        }
        if kernel != [0; 3] {
            kernel_outputs.insert(kernel, output.clone());
        }
        identities.insert(by_name[head.name.as_str()].id, output);
    }
    let mut layouts = Vec::new();
    let mut capabilities = Vec::new();
    let mut powered = BTreeSet::new();
    let mut active = BTreeMap::new();
    let mut covered = BTreeMap::new();
    let mut recovery = BTreeMap::new();
    let mut checkpoint_eligible = true;
    let secure = match coverage.attributes.get("secure") {
        Some(ObservedValue::Bool(value)) => *value,
        _ => return Err("native lock state is unsupported".into()),
    };
    for head in &native.heads {
        // Nested/headless facts remain readable but cannot checkpoint a DRM
        // mutation or imply continuity of a physical connector after restart.
        checkpoint_eligible &= head.kernel_drm != [0; 3];
        let metadata = by_name[head.name.as_str()];
        let output = identities[&metadata.id].clone();
        if metadata.disabled == head.enabled
            || (!secure && head.covered)
            || (!head.enabled && head.covered)
        {
            return Err("independent native display sources disagree".into());
        }
        let modes = head
            .modes
            .iter()
            .copied()
            .map(mode)
            .collect::<Result<Vec<_>, _>>()?;
        capabilities.push(
            NativeOutputCapabilities::new(output.clone(), modes, true)
                .map_err(|e| e.to_string())?,
        );
        let mirror = if metadata.mirror_of == "none" {
            None
        } else {
            Some(
                identities
                    .get(&number(&metadata.mirror_of)?)
                    .ok_or("native mirror refers to an absent output")?
                    .clone(),
            )
        };
        if head.enabled {
            let mode = mode(head.current_mode.ok_or("native current mode is missing")?)?;
            let scale = DisplayScale::new(head.scale_milli).map_err(|e| e.to_string())?;
            let native_scale = head.scale_milli as f32 / 1000.0;
            if native_scale.to_bits() != head.scale_float_bits
                || (f64::from(native_scale) * 256.0).round_ties_even()
                    != f64::from(head.scale_fixed)
            {
                return Err(
                    "native scale differs from its exact compositor and wlr projections".into(),
                );
            }
            let row = DisplayOutputLayout::Enabled {
                output: output.clone(),
                mode,
                scale,
                transform: DisplayTransform::from_native(head.transform)
                    .map_err(|e| e.to_string())?,
                x: head.x,
                y: head.y,
                mirror,
            };
            active.insert(
                output.handle(),
                format!("{}:{}", output.handle(), output.generation()),
            );
            if head.covered {
                covered.insert(
                    output.handle(),
                    format!("{}:{}", output.handle(), output.generation()),
                );
            }
            if metadata.dpms_status {
                powered.insert(output.clone());
            }
            layouts.push(row);
        } else {
            if head.current_mode.is_some()
                || head.scale_fixed != 0
                || head.scale_milli != 0
                || head.scale_float_bits != 0
                || head.transform != 0
                || head.x != 0
                || head.y != 0
                || mirror.is_some()
            {
                return Err("disabled native display retains current layout state".into());
            }
            layouts.push(DisplayOutputLayout::Disabled {
                output: output.clone(),
            });
        }
        if let Some(owned) = owned_target(head, &output, &identities)? {
            // Partial apply/compensation must remain independently observable,
            // but cannot be captured as a fresh last-known-good checkpoint.
            checkpoint_eligible &= layouts.last() == Some(&owned);
        }
        recovery.insert(
            output,
            DisplayRecoveryMetadata::new(
                head.linura_owned,
                head.base_rule_digest.clone(),
                head.output_identity_digest.clone(),
            )
            .map_err(|e| e.to_string())?,
        );
    }
    let inventory = DisplayOutputSet::new(topology.clone(), identities.into_values().collect())
        .map_err(|e| e.to_string())?;
    let layout =
        DisplayLayout::new(&inventory, &capabilities, layouts).map_err(|e| e.to_string())?;
    let attributes = if checkpoint_eligible {
        display_recovery_observation_attributes(
            &inventory,
            &capabilities,
            &layout,
            &powered,
            &recovery,
        )
    } else {
        display_observation_attributes(&inventory, &capabilities, &layout, &powered)
    }
    .map_err(|e| e.to_string())?;
    let display = ObservationEnvelope {
        provider: ProviderId::new(DISPLAY_PROVIDER).map_err(|e| e.to_string())?,
        capability: CapabilityId::new(DISPLAY_OUTPUTS_CAPABILITY).map_err(|e| e.to_string())?,
        resource: topology.resource_id().map_err(|e| e.to_string())?,
        attributes,
        authority: coverage.authority,
        observed_at_unix_ms: coverage.observed_at_unix_ms,
        valid_for_ms: coverage.valid_for_ms,
        sequence: coverage.sequence,
    };
    coverage.capability =
        CapabilityId::new(DISPLAY_COVERAGE_CAPABILITY).map_err(|e| e.to_string())?;
    coverage.attributes.extend([
        (
            "display_topology".into(),
            ObservedValue::Text(display.resource.as_str().into()),
        ),
        (
            "observed_outputs".into(),
            ObservedValue::Text(active.into_values().collect::<Vec<_>>().join(",")),
        ),
        (
            "covered_outputs".into(),
            ObservedValue::Text(covered.into_values().collect::<Vec<_>>().join(",")),
        ),
    ]);
    Ok(ProjectedDisplay {
        pair: (display, coverage),
        connectors: kernel_outputs,
    })
}

impl NativeSessionChannel {
    /// Executor-only read/validation. Returned digest and conservative boot time
    /// correlate the strict decoder with the owner's immediate native recheck;
    /// neither is a prepared permit or a reusable mutation credential.
    pub fn validate_prepared_display(
        &self,
        material: &str,
        sequence: u64,
    ) -> Result<(linura_provider_sdk::ComponentDigest, u64), String> {
        let sample = self.prepared_display_sample(material, sequence)?;
        Ok((sample.digest, sample.sampled_boot_ms))
    }

    fn prepared_display_sample(
        &self,
        material: &str,
        sequence: u64,
    ) -> Result<PreparedSample, String> {
        self.require_role(NativeSessionRole::Executor)?;
        let material =
            linura_core::DisplayLayoutMaterial::decode(material).map_err(|e| e.to_string())?;
        self.prepared_display_material(&material, sequence)
    }

    fn prepared_display_material(
        &self,
        material: &linura_core::DisplayLayoutMaterial<'_>,
        sequence: u64,
    ) -> Result<PreparedSample, String> {
        self.prepared_display_material_for_layout(material, sequence, SampleLayout::PreEffect)
    }

    fn prepared_restored_display_material(
        &self,
        terminal: &linura_core::DisplayFinalizationMaterial<'_>,
        sequence: u64,
    ) -> Result<PreparedSample, String> {
        let restored = terminal.restoration().replacement();
        if terminal.current_lock() != restored.lock() {
            return Err("terminal current lock differs from the actual restoration lock".into());
        }
        let sample =
            self.prepared_display_material_for_layout(restored, sequence, SampleLayout::Restored)?;
        let guard =
            linura_provider_sdk::ComponentDigest::parse_hex(terminal.restored_source_guard())
                .map_err(|e| e.to_string())?;
        if sample.native_baseline_guard != Some(guard) {
            return Err("restored native source changed before terminal reservation".into());
        }
        Ok(sample)
    }

    fn prepared_display_material_for_layout(
        &self,
        material: &linura_core::DisplayLayoutMaterial<'_>,
        sequence: u64,
        expected: SampleLayout,
    ) -> Result<PreparedSample, String> {
        self.require_role(NativeSessionRole::Executor)?;
        let started = Instant::now();
        let boot = current_boot()?;
        let identity = self.discover(material.lock().epoch().uid(), started)?;
        let reply = self.call_with_budget(
            &identity.unique_name,
            ENDPOINT,
            INTERFACE,
            "ObservePreparedDisplay",
            &(),
            owner_reply_budget(started.elapsed())?,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.unique_name)
        {
            return Err(
                "prepared native display sample has a different authenticated sender".into(),
            );
        }
        if reply.body().signature().to_string_no_parens() != "((ssstssb)ss)" {
            return Err("prepared native display observation signature mismatch".into());
        }
        let ((sample, digest, recovery_preimage),): ((Wire, String, String),) = reply
            .body()
            .deserialize()
            .map_err(|_| "prepared native display observation codec mismatch")?;
        if sample.0.len() > 256
            || sample.1.len() > 36
            || sample.2.len() > 32
            || sample.4.len() > 64 * 1024
            || sample.5.len() > 256 * 1024
        {
            return Err("prepared native display sample exceeds its bound".into());
        }
        let digest =
            linura_provider_sdk::ComponentDigest::parse_hex(&digest).map_err(|e| e.to_string())?;
        if sample_digest(&sample) != digest {
            return Err("prepared native display sample correlation mismatch".into());
        }
        let recovery_preimage = preimage::checked(recovery_preimage, &sample.4)?;
        self.revalidate_observation(&identity, &boot, started)?;
        let now = unix_ms()?;
        let coverage = observation(
            &identity,
            &boot,
            &sample.0,
            sample.6,
            sample.3,
            boot_ms()?,
            now,
            sequence,
        )?;
        if coverage.resource != material.lock().resource_id().map_err(|e| e.to_string())? {
            return Err("prepared display lock generation changed".into());
        }
        let (display, coverage) = project(coverage, &sample.1, &sample.2, &sample.4, &sample.5)?;
        let active = coverage.attributes.get("observed_outputs");
        let covered = coverage.attributes.get("covered_outputs");
        if sample.6 && active != covered
            || !sample.6 && covered != Some(&ObservedValue::Text(String::new()))
        {
            return Err("prepared display has incomplete independent lock coverage".into());
        }
        let facts = linura_observation::DisplayObservationFacts::from_envelope(
            &display,
            material.topology(),
            unix_ms()?,
        )
        .map_err(|e| e.to_string())?;
        validate_prepared_layout(material, &facts, expected)?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("prepared display validation exceeded its original deadline".into());
        }
        display
            .require_current(unix_ms()?)
            .map_err(|e| e.to_string())?;
        Ok(PreparedSample {
            owner: identity,
            boot,
            started,
            digest,
            sampled_boot_ms: sample.3,
            native_baseline_guard: facts
                .recovery_metadata()
                .map(|_| linura_provider_sdk::display_baseline_guard(&facts))
                .transpose()?,
            recovery_preimage,
        })
    }

    fn native_display_projection(
        &self,
        uid: u32,
        sequence: u64,
        deadline: Instant,
    ) -> Result<ProjectedDisplay, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        self.require_role_started(NativeSessionRole::Control, started)?;
        let boot = current_boot()?;
        let identity = self
            .discover(uid, started)
            .inspect_err(|_| ordinary_power::stage("control-original-layout-peer"))?;
        let reply = self
            .call_with_budget(
                &identity.unique_name,
                ENDPOINT,
                INTERFACE,
                "ObserveDisplay",
                &(),
                owner_reply_budget(started.elapsed())?,
            )
            .inspect_err(|_| ordinary_power::stage("control-original-layout-reply"))?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != identity.unique_name)
            || !crate::bus::has_output_signature(&reply, "(ssstssb)")
        {
            return Err("native display observation signature mismatch".into());
        }
        let ((resource, compositor, seat, sampled_boot_ms, topology, monitors, secure),): (Wire,) =
            reply
                .body()
                .deserialize()
                .map_err(|_| "native display observation codec mismatch")?;
        self.revalidate_observation(&identity, &boot, started)
            .inspect_err(|_| ordinary_power::stage("control-original-layout-revalidate"))?;
        let now = unix_ms()?;
        let coverage = observation(
            &identity,
            &boot,
            &resource,
            secure,
            sampled_boot_ms,
            boot_ms()?,
            now,
            sequence,
        )
        .inspect_err(|_| ordinary_power::stage("control-original-layout-lock"))?;
        let result = project_with_connectors(coverage, &compositor, &seat, &topology, &monitors)
            .inspect_err(|_| ordinary_power::stage("control-original-layout-projection"))?;
        if started.elapsed() >= crate::bus::PROBE_BUDGET {
            return Err("native display observation exceeded its original deadline".into());
        }
        result
            .pair
            .0
            .require_current(unix_ms()?)
            .map_err(|e| e.to_string())?;
        Ok(result)
    }
    fn native_display_sample(
        &self,
        uid: u32,
        sequence: u64,
        deadline: Instant,
    ) -> Result<(ObservationEnvelope, ObservationEnvelope), String> {
        self.native_display_projection(uid, sequence, deadline)
            .map(|p| p.pair)
    }

    /// Resolve only the connector from this exact, validated native projection.
    /// No monitor name or ordinal can select a target on its own.
    pub fn observe_backlight_display_before(
        &self,
        uid: u32,
        connector: [u32; 3],
        sequence: u64,
        deadline: Instant,
    ) -> Result<(ObservationEnvelope, ObservationEnvelope, DisplayOutputId), String> {
        let mut projection = self.native_display_projection(uid, sequence, deadline)?;
        let panel = projection
            .connectors
            .remove(&connector)
            .ok_or("internal panel is absent from the native topology")?;
        Ok((projection.pair.0, projection.pair.1, panel))
    }

    pub fn observe_current_display(
        &self,
        uid: u32,
        sequence: u64,
    ) -> Result<(ObservationEnvelope, SessionLockId), String> {
        let (display, coverage) =
            self.native_display_sample(uid, sequence, Instant::now() + crate::bus::PROBE_BUDGET)?;
        let lock = SessionLockId::from_resource(&coverage.resource).map_err(|e| e.to_string())?;
        Ok((display, lock))
    }
    pub(crate) fn observe_display_before(
        &self,
        expected: &DisplayTopologyId,
        sequence: u64,
        deadline: Instant,
    ) -> Result<ObservationEnvelope, String> {
        let (display, _) =
            self.native_display_sample(expected.session().uid(), sequence, deadline)?;
        if display.resource != expected.resource_id().map_err(|e| e.to_string())? {
            return Err("native display topology generation was replaced".into());
        }
        Ok(display)
    }
    pub(crate) fn observe_display_coverage_before(
        &self,
        expected: &SessionLockId,
        sequence: u64,
        deadline: Instant,
    ) -> Result<ObservationEnvelope, String> {
        let (_, coverage) =
            self.native_display_sample(expected.epoch().uid(), sequence, deadline)?;
        if coverage.resource != expected.resource_id().map_err(|e| e.to_string())? {
            return Err("native display lock generation was replaced".into());
        }
        Ok(coverage)
    }
    /// One coherent native sample projected into two canonical capabilities.
    /// Neither result is an executor receipt or permission to change outputs.
    pub fn observe_display_pair(
        &self,
        topology: &DisplayTopologyId,
        lock: &SessionLockId,
        sequence: u64,
    ) -> Result<(ObservationEnvelope, ObservationEnvelope), String> {
        self.observe_display_pair_before(
            topology,
            lock,
            sequence,
            Instant::now() + crate::bus::PROBE_BUDGET,
        )
    }

    pub fn observe_display_pair_before(
        &self,
        topology: &DisplayTopologyId,
        lock: &SessionLockId,
        sequence: u64,
        deadline: Instant,
    ) -> Result<(ObservationEnvelope, ObservationEnvelope), String> {
        if topology.session() != lock.epoch() {
            return Err("display and lock refer to different sessions".into());
        }
        let (display, coverage) =
            self.native_display_sample(topology.session().uid(), sequence, deadline)?;
        if display.resource != topology.resource_id().map_err(|e| e.to_string())?
            || coverage.resource != lock.resource_id().map_err(|e| e.to_string())?
        {
            return Err("native display or lock generation was replaced".into());
        }
        Ok((display, coverage))
    }
}

// The transport origin can include budget already spent by Control. It
// must never replace the producer's wall or BOOTTIME observation.
fn require_original_frame_deadlines(
    observation: &ObservationEnvelope,
    boot_window: std::ops::Range<u64>,
    boot: u64,
    wall: u64,
    started: Instant,
    finished: Instant,
) -> Result<(), String> {
    observation
        .require_current(wall)
        .map_err(|e| e.to_string())?;
    if !boot_window.contains(&boot)
        || wall
            .checked_sub(observation.observed_at_unix_ms)
            .is_none_or(|age| age >= observation.valid_for_ms)
        || finished
            .checked_duration_since(started)
            .is_none_or(|age| age >= crate::bus::PROBE_BUDGET)
    {
        return Err("original display frame exceeded its original budget".into());
    }
    Ok(())
}

fn current_display_probe_deadline(
    window: linura_observation::DisplayNativeHandoffWindow,
    expiry: u64,
) -> Result<Instant, String> {
    let started = Instant::now();
    let remaining = remaining_display_window(window, expiry, unix_ms()?, boot_ms()?)?;
    Ok(started + remaining)
}

fn remaining_display_window(
    window: linura_observation::DisplayNativeHandoffWindow,
    expiry: u64,
    wall: u64,
    boot: u64,
) -> Result<std::time::Duration, String> {
    window
        .valid_for_ms()
        .map_err(|_| "invalid native display observation window")?;
    if wall < window.observed_unix_ms || boot < window.observed_boot_ms {
        return Err("native display clock moved behind its observation".into());
    }
    let remaining = expiry
        .min(window.deadline_unix_ms)
        .checked_sub(wall)
        .zip(window.deadline_boot_ms.checked_sub(boot))
        .map(|(wall, boot)| wall.min(boot))
        .filter(|remaining| *remaining > 0 && *remaining <= 2000)
        .ok_or("native display observation window expired")?;
    Ok(std::time::Duration::from_millis(remaining))
}

#[cfg(test)]
mod tests;

mod ordinary_root;

mod ordinary_current_commit;

mod ordinary_final;
