//! Request construction shared by the Authority process and its fault matrix.
//! Display request construction cannot grant approval. The separate backlight
//! adapter requires a protected original-user invocation.
#![forbid(unsafe_code)]

use linura_control::{ManagedApprovalChallenge, ManagedApprovalClass};
use linura_core::PrincipalId;
use linura_linux_session::NativeDisplayApprovalRequest;
use linura_provider_sdk::ComponentDigest;
use std::time::Duration;

pub const INTERACTION_BUDGET: Duration = Duration::from_secs(60);

pub fn challenge_digest(value: &str) -> Result<ComponentDigest, String> {
    let hex = value
        .strip_prefix("sha256:")
        .ok_or("native challenge digest has the wrong domain")?;
    if hex
        .bytes()
        .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err("native challenge digest is noncanonical".into());
    }
    ComponentDigest::parse_hex(hex).map_err(|e| e.to_string())
}

pub fn display_request(
    principal: &PrincipalId,
    challenge: &ManagedApprovalChallenge,
) -> Result<Option<NativeDisplayApprovalRequest>, String> {
    // The effect binds the canonical resource. Its digest payload cannot
    // substitute for the complete, reviewable material in the native request.
    let check = |effect: linura_provider_sdk::EffectDescriptor| {
        if challenge.principal() != principal
            || challenge.approval_class() != ManagedApprovalClass::Administrator
            || effect.resource != *challenge.resource()
        {
            return Err("native display approval has another principal, class or resource");
        }
        Ok(())
    };
    let material = challenge.desired_value();
    let build = match challenge.change_key() {
        "layout" => {
            check(linura_provider_sdk::display_layout_effect(material)?)?;
            NativeDisplayApprovalRequest::new
        }
        "restore_original" => {
            check(linura_provider_sdk::display_restoration_effect(material)?)?;
            NativeDisplayApprovalRequest::new_restoration
        }
        _ => return Ok(None),
    };
    build(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        challenge_digest(challenge.request_digest())?,
        challenge_digest(challenge.observation_digest())?,
        challenge_digest(challenge.review_digest())?,
        material,
        challenge.reason(),
        INTERACTION_BUDGET,
    )
    .map(Some)
}

/// Original-session ports gated on registration and physical qualification.
pub mod backlight_handoff;
pub mod display_approval;
pub mod original_user_backlight;
mod original_user_storage;
pub mod storage_handoff;
