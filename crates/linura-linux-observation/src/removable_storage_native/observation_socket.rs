//! Fixed-size packets on PID 1's two private observation sockets. No descriptor
//! passing, reconnection, partial reads or authority-bearing messages.
use super::{Instant, ProviderError};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendFlags, SocketAddrUnix, SocketFlags,
    SocketType,
};
use std::io::IoSliceMut;
use std::os::fd::AsFd;

fn unknown() -> ProviderError {
    ProviderError::Unavailable("storage observation transport unavailable".into())
}

pub(super) fn receive<const N: usize>(
    fd: &impl AsFd,
    deadline: Instant,
) -> Result<[u8; N], ProviderError> {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let timeout = Timespec::try_from(
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(unknown)?,
    )
    .map_err(|_| unknown())?;
    if poll(&mut fds, Some(&timeout)).map_err(|_| unknown())? != 1
        || !fds[0].revents().contains(PollFlags::IN)
    {
        return Err(unknown());
    }
    let mut data = [0; N];
    let read = net::recvmsg(
        fd,
        &mut [IoSliceMut::new(&mut data)],
        &mut RecvAncillaryBuffer::default(),
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(|_| unknown())?;
    if read.bytes != data.len()
        || read
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
        || data == [0; N]
        || Instant::now() >= deadline
    {
        return Err(unknown());
    }
    Ok(data)
}

pub(super) fn send<const N: usize>(
    fd: &impl AsFd,
    data: &[u8; N],
    deadline: Instant,
) -> Result<(), ProviderError> {
    if Instant::now() >= deadline
        || net::send(fd, data, SendFlags::NOSIGNAL | SendFlags::DONTWAIT).map_err(|_| unknown())?
            != data.len()
    {
        return Err(unknown());
    }
    Ok(())
}

pub(super) fn connect(path: &str) -> Result<std::os::fd::OwnedFd, ProviderError> {
    let fd = net::socket_with(
        net::AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| unknown())?;
    let addr = SocketAddrUnix::new(path).map_err(|_| unknown())?;
    net::connect(&fd, &addr).map_err(|_| unknown())?;
    let owner = net::sockopt::socket_peercred(&fd).map_err(|_| unknown())?;
    if !owner.uid.is_root() || !owner.gid.is_root() || owner.pid.as_raw_pid() != 1 {
        return Err(unknown());
    }
    Ok(fd)
}
