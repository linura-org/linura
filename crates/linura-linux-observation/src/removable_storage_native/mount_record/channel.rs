//! Single-use read-only observation. PID 1 holds the fixed listener. One
//! sandboxed instance keeps the original inode open across the kernel probe.
//! The client supplies only the digest of its independently expected bytes.
use super::super::observation_socket::{connect, receive, send};
use super::{Instant, ProviderError, check_record, stamp, state_file, unknown};
use rustix::net::{self, SocketType};
use std::time::Duration;

pub(super) fn corroborate(
    wanted: [u8; 32],
    deadline: Instant,
    kernel: impl FnOnce() -> Result<(), ProviderError>,
) -> Result<[u8; 32], ProviderError> {
    let fd = connect("/run/linura-storage-record.sock")?;
    send(&fd, &wanted, deadline)?;
    let first = receive::<32>(&fd, deadline)?;
    kernel()?;
    send(&fd, &first, deadline)?;
    if receive::<32>(&fd, deadline)? != first {
        return Err(unknown());
    }
    Ok(first)
}

/// Entry point for the socket-activated observer. A failed match closes
/// the connection. No path, device handle, mount metadata or request
/// identifier is returned or logged.
pub fn observe_mount_record() -> Result<(), ProviderError> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let fd = std::io::stdin();
    if !rustix::process::getuid().is_root()
        || !rustix::process::geteuid().is_root()
        || net::sockopt::socket_type(&fd).map_err(|_| unknown())? != SocketType::SEQPACKET
        || net::sockopt::socket_peercred(&fd)
            .map_err(|_| unknown())?
            .uid
            .is_root()
    {
        return Err(unknown());
    }
    let wanted = receive::<32>(&fd, deadline)?;
    let state = state_file()?;
    let original = stamp(&state)?;
    let first = check_record(&state, &wanted, original)?;
    if stamp(&state)? != original {
        return Err(unknown());
    }
    send(&fd, &first, deadline)?;
    if receive::<32>(&fd, deadline)? != first {
        return Err(unknown());
    }
    let fresh = state_file()?;
    if stamp(&fresh)? != original
        || check_record(&fresh, &wanted, original)? != first
        || stamp(&state)? != original
        || stamp(&fresh)? != original
    {
        return Err(unknown());
    }
    send(&fd, &first, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{SendFlags, SocketFlags};
    #[test]
    fn exact_record_packets_only() -> Result<(), Box<dyn std::error::Error>> {
        let (a, b) = net::socketpair(
            net::AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let deadline = Instant::now() + Duration::from_secs(1);
        for invalid in [&[1; 31][..], &[0; 32], &[1; 33]] {
            net::send(&a, invalid, SendFlags::NOSIGNAL)?;
            assert!(receive::<32>(&b, deadline).is_err());
        }
        send(&a, &[1; 32], deadline)?;
        assert_eq!(receive::<32>(&b, deadline)?, [1; 32]);
        assert!(receive::<32>(&b, Instant::now()).is_err());
        assert!(send(&a, &[1; 32], Instant::now()).is_err());
        Ok(())
    }
}
