//! Pin the device in a single unprivileged observer across protected review.
//! Control keeps PrivateDevices. A reply is evidence for one review only.
use super::observation_socket::{connect, receive, send};
use super::{Duration, Instant, ProviderError};
use crate::removable_storage_kernel_device::QuarantinedStorage;
use linura_provider_sdk::ComponentDigest;
use rustix::net::{self, SocketType};
use std::os::fd::{AsFd, OwnedFd};

fn changed() -> ProviderError {
    ProviderError::Unavailable("quarantine review unavailable".into())
}

fn selector(bus: u16, port: u8, stage: u8) -> Result<[u8; 8], ProviderError> {
    if !(1..=999).contains(&bus) || !(1..=31).contains(&port) {
        return Err(changed());
    }
    let mut frame = [0; 8];
    frame[..4].copy_from_slice(b"LQ01");
    frame[4..6].copy_from_slice(&bus.to_be_bytes());
    frame[6] = port;
    frame[7] = stage;
    Ok(frame)
}

fn parse(frame: [u8; 8]) -> Result<(u16, u8), ProviderError> {
    let bus = u16::from_be_bytes([frame[4], frame[5]]);
    let port = frame[6];
    if frame != selector(bus, port, 1)? {
        return Err(changed());
    }
    Ok((bus, port))
}

fn response(request: [u8; 8], generation: ComponentDigest) -> [u8; 72] {
    let mut packet = [0; 72];
    packet[..8].copy_from_slice(&request);
    packet[8..].copy_from_slice(generation.to_hex().as_bytes());
    packet
}

fn exchange(
    fd: &impl AsFd,
    request: [u8; 8],
    deadline: Instant,
) -> Result<ComponentDigest, ProviderError> {
    send(fd, &request, deadline)?;
    let packet = receive::<72>(fd, deadline)?;
    if packet[..8] != request {
        return Err(changed());
    }
    let raw = &packet[8..];
    let id = ComponentDigest::parse_hex(std::str::from_utf8(raw).map_err(|_| changed())?)
        .map_err(|_| changed())?;
    if id == ComponentDigest::from_bytes([0; 32]) || id.to_hex().as_bytes() != raw {
        return Err(changed());
    }
    Ok(id)
}

/// An open observation, never a dispatch credential. The observer retains
/// the actual pins and veto queue. A lost connection consumes the review.
pub struct QuarantineReview {
    fd: OwnedFd,
    generation: ComponentDigest,
    bus: u16,
    port: u8,
}

impl std::fmt::Debug for QuarantineReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineReview").finish_non_exhaustive()
    }
}

impl QuarantineReview {
    pub fn begin(
        bus: u16,
        port: u8,
        deadline: Instant,
    ) -> Result<(Self, ComponentDigest), ProviderError> {
        let request = selector(bus, port, 1)?;
        if Instant::now() >= deadline {
            return Err(changed());
        }
        let fd = connect("/run/linura-storage-quarantine.sock")?;
        let generation = exchange(&fd, request, deadline)?;
        Ok((
            Self {
                fd,
                generation,
                bus,
                port,
            },
            generation,
        ))
    }

    pub fn review(self, deadline: Instant) -> Result<(Self, ComponentDigest), ProviderError> {
        let id = exchange(&self.fd, selector(self.bus, self.port, 2)?, deadline)?;
        if self.generation != id {
            return Err(changed());
        }
        Ok((self, id))
    }

    pub fn finish(self, deadline: Instant) -> Result<(), ProviderError> {
        if self.generation != exchange(&self.fd, selector(self.bus, self.port, 3)?, deadline)? {
            return Err(changed());
        }
        Ok(())
    }
}

/// Service entry point. The dedicated socket is accessible only by the
/// authority account. The observer itself has a distinct dynamic UID.
pub fn observe_quarantine() -> Result<(), ProviderError> {
    let fd = std::io::stdin();
    let uid = rustix::process::getuid();
    if uid.is_root()
        || uid != rustix::process::geteuid()
        || net::sockopt::socket_type(&fd).map_err(|_| changed())? != SocketType::SEQPACKET
    {
        return Err(changed());
    }
    let peer = net::sockopt::socket_peercred(&fd).map_err(|_| changed())?;
    if peer.uid.is_root() || peer.uid == uid || peer.pid.as_raw_pid() <= 1 {
        return Err(changed());
    }
    let first = Instant::now() + Duration::from_secs(2);
    let (bus, port) = parse(receive(&fd, first)?)?;
    let (held, id) = QuarantinedStorage::observe(bus, port, first)?.review()?;
    send(&fd, &response(selector(bus, port, 1)?, id), first)?;
    if receive(&fd, first)? != selector(bus, port, 2)? {
        return Err(changed());
    }
    let (held, reviewed) = held.review()?;
    if reviewed != id {
        return Err(changed());
    }
    send(&fd, &response(selector(bus, port, 2)?, id), first)?;
    // The human interaction has a separate bound. Control still enforces
    // both original clocks. The observer cannot extend either deadline.
    let interaction = Instant::now() + Duration::from_secs(60);
    if receive(&fd, interaction)? != selector(bus, port, 3)? {
        return Err(changed());
    }
    let end = interaction.min(Instant::now() + Duration::from_secs(2));
    held.finish_review(bus, port, end)?;
    send(&fd, &response(selector(bus, port, 3)?, id), end)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replies_cannot_cross_phases_ports_or_insertions() -> Result<(), Box<dyn std::error::Error>> {
        use rustix::net::{AddressFamily, SocketFlags};
        let deadline = Instant::now() + Duration::from_secs(2);
        let generation = ComponentDigest::from_bytes([171; 32]);
        for (stage, port, digest) in [
            (1, 1, generation),
            (3, 1, generation),
            (2, 2, generation),
            (2, 1, ComponentDigest::from_bytes([0; 32])),
            (2, 1, ComponentDigest::from_bytes([1; 32])),
            (2, 1, generation),
        ] {
            let (fd, peer) = net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )?;
            let held = QuarantineReview {
                fd,
                generation,
                bus: 2,
                port: 1,
            };
            send(
                &peer,
                &response(selector(2, port, stage)?, digest),
                deadline,
            )?;
            let result = held.review(deadline);
            assert_eq!(receive::<8>(&peer, deadline)?, selector(2, 1, 2)?);
            if stage == 2 && port == 1 && digest == generation {
                let (held, id) = result?;
                assert_eq!(id, generation);
                drop(peer);
                assert!(held.finish(deadline).is_err());
            } else {
                assert!(result.is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn only_a_canonical_initial_selection_can_start_review() -> Result<(), ProviderError> {
        let first = selector(999, 31, 1)?;
        assert_eq!(parse(first)?, (999, 31));
        for index in (0..4).chain(7..8) {
            let mut bad = first;
            bad[index] ^= 1;
            assert!(parse(bad).is_err());
        }
        for (bus, port) in [(0, 1), (1000, 1), (1, 0), (1, 32)] {
            assert!(selector(bus, port, 1).is_err());
        }
        assert!(parse(selector(1, 1, 3)?).is_err());
        assert!(QuarantineReview::begin(1, 1, Instant::now()).is_err());
        Ok(())
    }
}
