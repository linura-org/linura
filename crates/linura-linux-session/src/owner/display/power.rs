//! Fixed protection mechanism inside an already admitted prepared display
//! operation. This cannot request power, bypass an inhibitor or authorize an
//! effect. Keep its ORIGINAL logind FIFO outside compositor memory; never
//! reacquire it after service replacement or infer terminal recovery from it.
use super::*;
use crate::bus::{
    NativeCallError, batch_budget, collect_batch, has_output_signature, require_sender,
};
use crate::owner::{decode_credentials, unique_name};
use futures_lite::future::block_on;
use rustix::event::{PollFd, PollFlags, Timespec};
use std::os::fd::OwnedFd;

const MANAGER: &str = "/org/freedesktop/login1";
const INTERFACE: &str = "org.freedesktop.login1.Manager";
const BUS: &str = "org.freedesktop.DBus";

fn unavailable() -> String {
    "independent display recovery power fence unavailable; no continuation".into()
}

#[derive(Debug)]
struct Lease {
    fd: OwnedFd,
    valid: bool,
}
impl Lease {
    fn verify(&mut self) -> Result<(), String> {
        let result = (|| {
            if !self.valid
                || rustix::fs::FileType::from_raw_mode(
                    rustix::fs::fstat(&self.fd)
                        .map_err(|_| unavailable())?
                        .st_mode,
                ) != rustix::fs::FileType::Fifo
                || !rustix::io::fcntl_getfd(&self.fd)
                    .map_err(|_| unavailable())?
                    .contains(rustix::io::FdFlags::CLOEXEC)
            {
                return Err(unavailable());
            }
            let mut poll = [PollFd::new(&self.fd, PollFlags::IN)];
            if rustix::event::poll(
                &mut poll,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .map_err(|_| unavailable())?
                != 0
                || !poll[0].revents().is_empty()
            {
                return Err(unavailable());
            }
            Ok(())
        })();
        if result.is_err() {
            self.valid = false;
        }
        result
    }
}

/// An opaque, non-cloneable original logind lifetime. Independent protection retains it
/// across executor/compositor loss; only separately qualified terminal handling may
/// retire it. No pipe or bus primitive leaves this concrete adapter.
pub struct NativeDisplayPowerFence {
    owner: String,
    boot: linura_core::BootId,
    lease: Lease,
    dispatch: linura_provider_sdk::ComponentDigest,
}
/// Opaque evidence of closing the one original descriptor. It is not proof
/// that logind has processed that close; fresh absence is checked separately.
pub struct NativeDisplayRetiredPowerFence {
    owner: String,
    boot: linura_core::BootId,
    dispatch: linura_provider_sdk::ComponentDigest,
}
impl std::fmt::Debug for NativeDisplayRetiredPowerFence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeDisplayRetiredPowerFence")
            .finish_non_exhaustive()
    }
}
impl NativeDisplayPowerFence {
    /// Consume only after the original Root's separately authorized, durable
    /// before-effect preparation and fresh revalidation. No descriptor escapes.
    /// An error after this close is indeterminate; this lease cannot be reopened.
    pub fn retire(self) -> NativeDisplayRetiredPowerFence {
        let Self {
            owner,
            boot,
            dispatch,
            lease,
        } = self;
        drop(lease);
        NativeDisplayRetiredPowerFence {
            owner,
            boot,
            dispatch,
        }
    }
}
fn inhibitor_reason(dispatch: &linura_provider_sdk::ComponentDigest) -> String {
    format!("Display recovery checkpoint {}", dispatch.to_hex())
}
impl std::fmt::Debug for NativeDisplayPowerFence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeDisplayPowerFence")
            .finish_non_exhaustive()
    }
}
// collect_batch returns replies in request order, regardless of completion
// order. Only the bus can attest these identities. The credentials reply may
// carry additional fields (including a ProcessFD) on newer buses.
fn require_power_peers(
    protection: Option<&str>,
    logind: &str,
    mut replies: Vec<zbus::Message>,
) -> Result<(), String> {
    let credentials = replies.pop().ok_or_else(unavailable)?;
    if replies.len() != 1 + usize::from(protection.is_some())
        || protection == Some(logind)
        || credentials.body().signature().to_string() != "a{sv}"
        || decode_credentials(credentials)
            .map_err(NativeCallError::label)?
            .0
            != 0
    {
        return Err(unavailable());
    }
    for (reply, expected) in replies.iter().zip(protection.into_iter().chain([logind])) {
        require_sender(reply, BUS, "GetNameOwner").map_err(NativeCallError::label)?;
        if !unique_name(expected)
            || !has_output_signature(reply, "s")
            || reply
                .body()
                .deserialize::<String>()
                .map_err(|_| unavailable())?
                != expected
        {
            return Err(unavailable());
        }
    }
    Ok(())
}

impl NativeSessionChannel {
    /// Only revalidation has a retained unique login1 owner. Query that
    /// connection's credentials alongside the fresh name lookup. A restarted
    /// service fails either binding even when its replacement is also root.
    async fn check_power_peers(
        &self,
        owner: &str,
        started: Instant,
        before_properties: bool,
    ) -> Result<(), String> {
        if self.role != Some(NativeSessionRole::DisplayProtection) || !unique_name(owner) {
            return Err(unavailable());
        }
        let protection = if before_properties {
            Some(
                self.connection
                    .unique_name()
                    .ok_or_else(unavailable)?
                    .as_str(),
            )
        } else {
            None
        };
        let deadline = crate::bus::batch_deadline(started)?;
        let requests = protection
            .map(|_| {
                (
                    "GetNameOwner",
                    NativeSessionRole::DisplayProtection.service(),
                )
            })
            .into_iter()
            .chain([
                ("GetNameOwner", "org.freedesktop.login1"),
                ("GetConnectionCredentials", owner),
            ])
            .map(|(method, name)| async move {
                self.connection
                    .inner()
                    .call_method(
                        Some(BUS),
                        "/org/freedesktop/DBus",
                        Some(BUS),
                        method,
                        &(name,),
                    )
                    .await
                    .map_err(|error| NativeCallError::remote(&error, method))
            })
            .collect();
        let replies = collect_batch(requests, deadline, "GetNameOwner", |reply| {
            reply.map_err(NativeCallError::label)
        })
        .await?;
        require_power_peers(protection, owner, replies)?;
        batch_budget(started.elapsed()).map(drop)
    }

    async fn display_power_conditions(&self, owner: &str, started: Instant) -> Result<(), String> {
        let properties = self
            .fixed_properties_async(
                owner,
                MANAGER,
                INTERFACE,
                &["PreparingForSleep", "PreparingForShutdown"],
                started,
            )
            .await?;
        not_preparing(&properties)
    }
    /// Called only by independent protection during the fixed executor's original
    /// prepared-checkpoint callback. No caller-selected reason, scope, mode, peer or retry exists.
    pub fn retain_display_recovery_power_fence(
        &self,
        dispatch: linura_provider_sdk::ComponentDigest,
    ) -> Result<NativeDisplayPowerFence, String> {
        if dispatch == linura_provider_sdk::ComponentDigest::from_bytes([0; 32]) {
            return Err(unavailable());
        }
        self.require_role(NativeSessionRole::DisplayProtection)?;
        let started = Instant::now();
        let boot = current_boot()?;
        let owner = self.logind_owner(started)?;
        block_on(self.display_power_conditions(&owner, started))?;
        let reply = self.call(
            &owner,
            MANAGER,
            INTERFACE,
            "Inhibit",
            &(
                "sleep:shutdown",
                "Linura",
                inhibitor_reason(&dispatch),
                "block",
            ),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != owner)
            || reply.body().signature().to_string() != "h"
        {
            return Err(unavailable());
        }
        let (fd,): (zbus::zvariant::OwnedFd,) =
            reply.body().deserialize().map_err(|_| unavailable())?;
        let mut fence = NativeDisplayPowerFence {
            dispatch,
            owner,
            boot,
            lease: Lease {
                fd: fd.into(),
                valid: true,
            },
        };
        self.verify_display_power_fence_at(&mut fence, started)?;
        Ok(fence)
    }
    /// Continuity of the original retired descriptor's service and boot. This
    /// does not claim logind has processed its close; absence has its own probe.
    pub fn verify_retired_display_power_lifetime(
        &self,
        fence: &NativeDisplayRetiredPowerFence,
    ) -> Result<(), String> {
        let started = Instant::now();
        if current_boot()? != fence.boot {
            return Err(unavailable());
        }
        block_on(async {
            self.check_power_peers(&fence.owner, started, true).await?;
            self.display_power_conditions(&fence.owner, started).await?;
            if current_boot()? != fence.boot {
                return Err(unavailable());
            }
            self.check_power_peers(&fence.owner, started, false).await
        })
    }
    /// Read-only identity continuity after final Root/native retirement. This
    /// does not assert a power inhibitor, an absent inhibitor, or a quiet power
    /// transition. Pending retirement uses the stricter separate probes above.
    pub fn verify_released_display_power_identity(
        &self,
        fence: &NativeDisplayRetiredPowerFence,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::DisplayProtection)?;
        let started = Instant::now();
        if current_boot()? != fence.boot
            || self.logind_owner(started)? != fence.owner
            || current_boot()? != fence.boot
        {
            return Err(unavailable());
        }
        Ok(())
    }
    /// Read-only independent logind processing of the original descriptor
    /// close. Other scopes may retain their own blockers; they are not ours to
    /// release. A same-PID unrelated scope cannot substitute for this identity.
    pub fn verify_retired_display_recovery_power_fence(
        &self,
        fence: &NativeDisplayRetiredPowerFence,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::DisplayProtection)?;
        let started = Instant::now();
        if current_boot()? != fence.boot || self.logind_owner(started)? != fence.owner {
            return Err(unavailable());
        }
        block_on(self.display_power_conditions(&fence.owner, started))?;
        self.verify_retired_power_absence_at(fence, started)?;
        block_on(self.display_power_conditions(&fence.owner, started))
    }
    /// Fresh scope-specific absence after final completion; no pending
    /// transition protection is claimed or reacquired.
    pub fn verify_released_display_power_absence(
        &self,
        fence: &NativeDisplayRetiredPowerFence,
    ) -> Result<(), String> {
        self.require_role(NativeSessionRole::DisplayProtection)?;
        let started = Instant::now();
        if current_boot()? != fence.boot || self.logind_owner(started)? != fence.owner {
            return Err(unavailable());
        }
        self.verify_retired_power_absence_at(fence, started)
    }
    fn verify_retired_power_absence_at(
        &self,
        fence: &NativeDisplayRetiredPowerFence,
        started: Instant,
    ) -> Result<(), String> {
        let reply = self.call(
            &fence.owner,
            MANAGER,
            INTERFACE,
            "ListInhibitors",
            &(),
            started,
        )?;
        if reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != fence.owner)
            || reply.body().signature().to_string() != "a(ssssuu)"
            || reply.body().len() > 32 * 4096
        {
            return Err(unavailable());
        }
        let rows: Vec<(String, String, String, String, u32, u32)> =
            reply.body().deserialize().map_err(|_| unavailable())?;
        retired_inhibitor_absent(&rows, &fence.dispatch)?;
        if current_boot()? != fence.boot || self.logind_owner(started)? != fence.owner {
            return Err(unavailable());
        }
        Ok(())
    }
    fn verify_display_power_fence_at(
        &self,
        fence: &mut NativeDisplayPowerFence,
        started: Instant,
    ) -> Result<(), String> {
        let result = (|| {
            fence.lease.verify()?;
            if current_boot()? != fence.boot {
                return Err(unavailable());
            }
            // The authenticated connection already drives its own I/O.
            // Park once for the ordered proof instead of taking over the
            // reactor at every batch. Each round still gets fresh replies
            // and a shrinking budget from the original start.
            block_on(async {
                self.check_power_peers(&fence.owner, started, true).await?;
                self.display_power_conditions(&fence.owner, started).await?;
                self.check_power_peers(&fence.owner, started, false).await
            })?;
            if current_boot()? != fence.boot {
                return Err(unavailable());
            }
            fence.lease.verify()
        })();
        if result.is_err() {
            fence.lease.valid = false;
        }
        result
    }
    /// Current bounded revalidation, not reacquisition. Any failed peer, state,
    /// budget or pipe check permanently poisons the original lifetime.
    pub fn verify_display_recovery_power_fence(
        &self,
        fence: &mut NativeDisplayPowerFence,
    ) -> Result<(), String> {
        self.verify_display_power_fence_at(fence, Instant::now())
    }
}

fn retired_inhibitor_absent(
    rows: &[(String, String, String, String, u32, u32)],
    dispatch: &linura_provider_sdk::ComponentDigest,
) -> Result<(), String> {
    if rows.len() > 32
        || rows.iter().any(|(what, who, reason, mode, _, _)| {
            [what, who, reason, mode]
                .iter()
                .any(|text| text.len() > 4096)
        })
    {
        return Err(unavailable());
    }
    let reason = inhibitor_reason(dispatch);
    // Any remaining exact scope, even with another UID/PID or malformed flags,
    // is ambiguity. Do not remove other entries or infer absence from counts.
    if rows.iter().any(|(_, _, why, _, _, _)| why == &reason) {
        return Err(unavailable());
    }
    Ok(())
}

fn not_preparing(
    properties: &std::collections::HashMap<String, zbus::zvariant::OwnedValue>,
) -> Result<(), String> {
    if super::super::property::<bool>(properties, "PreparingForSleep")?
        || super::super::property::<bool>(properties, "PreparingForShutdown")?
    {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
