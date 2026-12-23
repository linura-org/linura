//! Complete, bounded comparison for one separately prepared native power
//! retirement. It preserves the original Root completion and checkpoint;
//! neither these bytes nor a historical verification digest grants authority.
use crate::display_completion_preparation::{
    append, append_ordinary_current_frames, digest, field, number, read_ordinary_current_frames,
};
fn invalid() -> String {
    "ordinary native power preparation unavailable; no authority".into()
}
use crate::NativeDisplayOrdinaryCompletionPreparation;
use linura_observation::DisplayOrdinaryCurrentFacts;
use linura_provider_sdk::ComponentDigest;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"linura.native-display.ordinary-power-retirement.v1";
pub const MAX_NATIVE_DISPLAY_ORDINARY_POWER: usize =
    crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION + 8 * 1024;

#[derive(Debug)]
pub struct NativeDisplayOrdinaryPowerPreparation {
    parent: NativeDisplayOrdinaryCompletionPreparation,
    preparation: ComponentDigest,
    checkpoint: ComponentDigest,
    frames: DisplayOrdinaryCurrentFacts,
    expiry: u64,
}
impl NativeDisplayOrdinaryPowerPreparation {
    pub fn new(
        parent: &NativeDisplayOrdinaryCompletionPreparation,
        preparation: ComponentDigest,
        checkpoint: ComponentDigest,
        frames: &DisplayOrdinaryCurrentFacts,
        expiry: u64,
    ) -> Result<Self, String> {
        Self::from_parent(
            NativeDisplayOrdinaryCompletionPreparation::decode(&parent.canonical_bytes())?,
            preparation,
            checkpoint,
            frames,
            expiry,
        )
    }
    // The private factory consumes an already validated parent. Re-decoding it
    // here would multiply validation work at every level of the retained chain.
    fn from_parent(
        parent: NativeDisplayOrdinaryCompletionPreparation,
        preparation: ComponentDigest,
        checkpoint: ComponentDigest,
        frames: &DisplayOrdinaryCurrentFacts,
        expiry: u64,
    ) -> Result<Self, String> {
        let window = frames.window();
        let end = window
            .observed_unix_ms
            .checked_add(window.valid_for_ms().map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        if preparation == ComponentDigest::from_bytes([0; 32])
            || checkpoint == ComponentDigest::from_bytes([0; 32])
            || preparation == checkpoint
            || !frames.follows_handoff(parent.frames())
            || frames.completion_digest()
                != ComponentDigest::from_bytes(Sha256::digest(parent.canonical_bytes()).into())
                    .to_hex()
            || !frames.input_retired()
            || !frames.power_fence_held()
            || expiry <= window.observed_unix_ms
            || expiry > end
        {
            return Err(invalid());
        }
        let result = Self {
            parent,
            preparation,
            checkpoint,
            frames: frames.clone(),
            expiry,
        };
        if result.canonical_bytes().len() > MAX_NATIVE_DISPLAY_ORDINARY_POWER {
            return Err(invalid());
        }
        Ok(result)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() || bytes.len() > MAX_NATIVE_DISPLAY_ORDINARY_POWER {
            return Err(invalid());
        }
        let mut rest = bytes;
        if field(&mut rest, DOMAIN.len())? != DOMAIN {
            return Err(invalid());
        }
        let parent = NativeDisplayOrdinaryCompletionPreparation::decode(field(
            &mut rest,
            crate::MAX_NATIVE_DISPLAY_ORDINARY_COMPLETION,
        )?)?;
        let preparation = digest(&mut rest)?;
        let checkpoint = digest(&mut rest)?;
        let expiry = number(&mut rest)?;
        let (window, outputs) =
            read_ordinary_current_frames(rest, parent.frames().outputs().keys(), invalid)?;
        let frames = DisplayOrdinaryCurrentFacts::new(
            parent.frames().scope().clone(),
            parent.frames().lineage().clone(),
            window,
            outputs,
            ComponentDigest::from_bytes(Sha256::digest(parent.canonical_bytes()).into()).to_hex(),
            true,
            true,
            None,
            None,
        )
        .map_err(|_| invalid())?;
        let result = Self::from_parent(parent, preparation, checkpoint, &frames, expiry)?;
        if result.canonical_bytes() != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for value in [
            DOMAIN,
            &self.parent.canonical_bytes(),
            self.preparation.to_hex().as_bytes(),
            self.checkpoint.to_hex().as_bytes(),
        ] {
            append(&mut out, value);
        }
        append(&mut out, self.expiry.to_string().as_bytes());
        append_ordinary_current_frames(&mut out, self.frames.window(), self.frames.outputs());
        out
    }
    pub fn record_digest(&self) -> ComponentDigest {
        ComponentDigest::from_bytes(Sha256::digest(self.canonical_bytes()).into())
    }
    pub fn parent(&self) -> &NativeDisplayOrdinaryCompletionPreparation {
        &self.parent
    }
    pub fn frames(&self) -> &DisplayOrdinaryCurrentFacts {
        &self.frames
    }
    pub fn preparation_digest(&self) -> &ComponentDigest {
        &self.preparation
    }
    pub fn checkpoint_digest(&self) -> &ComponentDigest {
        &self.checkpoint
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expiry
    }
}
