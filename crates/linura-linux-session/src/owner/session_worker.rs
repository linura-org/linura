//! Kernel transport for one original-login invocation. Private to native
//! adapters. No address selection, authority, provider or command protocol.
use super::{boot_ms, unix_ms};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendFlags,
    SocketFlags, SocketType, UCred,
};
use rustix::process;
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

const MAX_PACKET: usize = 320;
pub(super) const FLAGS: SocketFlags = SocketFlags::CLOEXEC.union(SocketFlags::NONBLOCK);

pub(super) fn unavailable() -> String {
    "protected session worker unavailable".into()
}
pub(super) fn require(condition: bool) -> Result<(), String> {
    condition.then_some(()).ok_or_else(unavailable)
}
pub(super) fn os<T>(result: rustix::io::Result<T>) -> Result<T, String> {
    result.map_err(|_| unavailable())
}

pub(super) fn socket() -> Result<OwnedFd, String> {
    let fd = os(net::socket_with(
        net::AddressFamily::UNIX,
        SocketType::SEQPACKET,
        FLAGS,
        None,
    ))?;
    os(net::sockopt::set_socket_passcred(&fd, true))?;
    Ok(fd)
}

#[derive(Debug)]
pub(super) struct Window {
    pub(super) deadline: Instant,
    boot: u64,
    wall: u64,
    span: std::cell::Cell<u64>,
    last: std::cell::Cell<(u64, u64)>,
}
impl Window {
    pub(super) fn new(end: Instant) -> Result<Self, String> {
        let boot = boot_ms()?;
        let wall = unix_ms()?;
        let start = Instant::now();
        let deadline = end.min(start + Duration::from_secs(2));
        let span = deadline.saturating_duration_since(start).as_millis() as u64;
        require(span > 0)?;
        Ok(Self {
            deadline,
            boot,
            wall,
            span: std::cell::Cell::new(span),
            last: std::cell::Cell::new((boot, wall)),
        })
    }
    pub(super) fn restrict(&self, exclusive_unix_ms: u64) -> Result<(), String> {
        let span = exclusive_unix_ms.saturating_sub(self.wall);
        self.span.set(self.span.get().min(span));
        self.remaining().map(|_| ())
    }
    pub(super) fn remaining(&self) -> Result<Duration, String> {
        let (boot, wall) = (boot_ms()?, unix_ms()?);
        let last = self.last.get();
        require(boot >= last.0 && wall >= last.1)?;
        self.last.set((boot, wall));
        let elapsed = (boot - self.boot).max(wall - self.wall);
        let remaining =
            self.deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(
                    self.span.get().saturating_sub(elapsed),
                ));
        require(!remaining.is_zero())?;
        Ok(remaining)
    }
    pub(super) fn cutoff(&self) -> Result<(u64, u64), String> {
        let boot = boot_ms()?;
        let wall = unix_ms()?;
        let left = self.remaining()?.as_millis() as u64;
        require(left > 0)?;
        Ok((
            boot.checked_add(left).ok_or_else(unavailable)?,
            wall.checked_add(left).ok_or_else(unavailable)?,
        ))
    }
    pub(super) fn readable(&self, fd: &OwnedFd) -> Result<(), String> {
        let mut fds = [PollFd::new(fd, PollFlags::IN)];
        let timeout = Timespec::try_from(self.remaining()?).map_err(|_| unavailable())?;
        require(os(poll(&mut fds, Some(&timeout)))? == 1)?;
        let ready = fds[0].revents();
        // The last packet may already have been followed by orderly close.
        require(
            ready.contains(PollFlags::IN) && (ready - PollFlags::IN - PollFlags::HUP).is_empty(),
        )?;
        self.remaining()?;
        Ok(())
    }
}

pub(super) fn require_live(process: &OwnedFd) -> Result<(), String> {
    let mut fds = [PollFd::new(process, PollFlags::IN)];
    require(os(poll(&mut fds, Some(&Timespec::default())))? == 0)
}

pub(super) struct Peer {
    fd: OwnedFd,
    pub(super) credentials: UCred,
    process: OwnedFd,
    entry_group: Option<u32>,
}
impl Peer {
    // Transport tests also run as root in disposable CI. Neither test
    // process holds a production entry group or service credential.
    #[cfg(test)]
    pub(super) fn test_process(fd: OwnedFd, expected: u32) -> Result<Self, String> {
        let credentials = os(net::sockopt::socket_peercred(&fd))?;
        require(
            credentials.pid.as_raw_nonzero().get() as u32 == expected
                && credentials.pid != process::getpid()
                && credentials.uid == process::getuid()
                && credentials.gid == process::getgid(),
        )?;
        Ok(Self {
            fd,
            credentials,
            process: os(process::pidfd_open(
                credentials.pid,
                process::PidfdFlags::empty(),
            ))?,
            entry_group: None,
        })
    }

    pub(super) fn pin(fd: OwnedFd, uid: u32, gid: u32, entry: bool) -> Result<Self, String> {
        let credentials = os(net::sockopt::socket_peercred(&fd))?;
        require(
            uid != 0
                && gid != 0
                && credentials.uid.as_raw() == uid
                && credentials.gid.as_raw() == gid
                && credentials.pid != process::getpid(),
        )?;
        let process = os(process::pidfd_open(
            credentials.pid,
            process::PidfdFlags::empty(),
        ))?;
        Ok(Self {
            fd,
            credentials,
            process,
            entry_group: entry.then_some(gid),
        })
    }
    fn live(&self) -> Result<(), String> {
        require_live(&self.process)
    }
    // Between challenge and response the other endpoint must be alive and
    // waiting. Reject pipelined requests, a second spend or hangup.
    pub(super) fn require_waiting(&self, window: &Window) -> Result<(), String> {
        self.live()?;
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        require(os(poll(&mut fds, Some(&Timespec::default())))? == 0)?;
        window.remaining()?;
        Ok(())
    }
    pub(super) fn send(&self, window: &Window, text: &str) -> Result<(), String> {
        self.live()?;
        window.remaining()?;
        require(
            !text.is_empty()
                && text.len() <= MAX_PACKET
                && os(net::send(&self.fd, text.as_bytes(), SendFlags::NOSIGNAL))? == text.len(),
        )?;
        window.remaining()?;
        Ok(())
    }
    pub(super) fn receive(&self, window: &Window) -> Result<String, String> {
        window.readable(&self.fd)?;
        let (text, sender) = packet(&self.fd)?;
        self.live()?;
        window.remaining()?;
        require(
            sender.pid == self.credentials.pid
                && sender.uid == self.credentials.uid
                && match self.entry_group {
                    Some(g) => !sender.gid.is_root() && sender.gid.as_raw() != g,
                    None => sender.gid == self.credentials.gid,
                },
        )?;
        Ok(text)
    }
}

pub(super) fn packet(fd: &OwnedFd) -> Result<(String, UCred), String> {
    let mut data = [0; MAX_PACKET];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = os(net::recvmsg(
        fd,
        &mut [IoSliceMut::new(&mut data)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC,
    ))?;
    require(
        (1..=MAX_PACKET).contains(&received.bytes)
            && !received
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC),
    )?;
    let mut messages = ancillary.drain();
    let Some(RecvAncillaryMessage::ScmCredentials(sender)) = messages.next() else {
        return Err(unavailable());
    };
    require(messages.next().is_none())?;
    let text = std::str::from_utf8(&data[..received.bytes]).map_err(|_| unavailable())?;
    Ok((text.to_owned(), sender))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::SocketAddrUnix;
    use std::os::fd::AsFd;
    use std::process::Command;
    const DONE: &str = "close";
    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    fn pair() -> (OwnedFd, OwnedFd) {
        let (reader, writer) = ok(net::socketpair(
            net::AddressFamily::UNIX,
            SocketType::SEQPACKET,
            FLAGS,
            None,
        ));
        ok(net::sockopt::set_socket_passcred(&reader, true));
        (reader, writer)
    }
    #[test]
    fn packet_is_bounded_and_requires_kernel_credentials_without_rights() {
        let (reader, writer) = pair();
        for invalid in [vec![0xff], vec![1; MAX_PACKET + 1], vec![]] {
            ok(net::send(&writer, &invalid, SendFlags::NOSIGNAL));
            assert!(packet(&reader).is_err());
        }
        let descriptors = [writer.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = net::SendAncillaryBuffer::new(&mut space);
        assert!(ancillary.push(net::SendAncillaryMessage::ScmRights(&descriptors)));
        ok(net::sendmsg(
            &writer,
            &[std::io::IoSlice::new(DONE.as_bytes())],
            &mut ancillary,
            SendFlags::NOSIGNAL,
        ));
        assert!(packet(&reader).is_err());
        ok(net::send(&writer, DONE.as_bytes(), SendFlags::NOSIGNAL));
        let (text, peer) = ok(packet(&reader));
        assert_eq!(text, DONE);
        assert_eq!(peer.pid, process::getpid());
        ok(net::sockopt::set_socket_passcred(&reader, false));
        ok(net::send(&writer, DONE.as_bytes(), SendFlags::NOSIGNAL));
        assert!(packet(&reader).is_err());
    }

    #[test]
    fn boot_wall_and_outer_deadlines_cannot_be_renewed() {
        let (reader, _writer) = pair();
        assert!(Window::new(Instant::now()).is_err());
        let window = ok(Window::new(Instant::now() + Duration::from_millis(20)));
        assert!(window.readable(&reader).is_err());
        assert!(window.cutoff().is_err());
        let window = ok(Window::new(Instant::now() + Duration::from_secs(30)));
        assert!(
            window
                .remaining()
                .is_ok_and(|d| d <= Duration::from_secs(2))
        );
        ok(window.restrict(window.wall + 1000));
        let (boot, wall) = ok(window.cutoff());
        assert!(boot <= window.boot + 1000 && wall <= window.wall + 1000);
        window.last.set((window.boot, u64::MAX));
        assert!(window.cutoff().is_err());
        assert!(window.remaining().is_err());
        window.last.set((u64::MAX, window.wall));
        assert!(window.remaining().is_err());
    }

    #[test]
    fn cross_process_packets_pin_the_actual_sender_and_fail_on_exit() {
        let listener = ok(socket());
        let name = format!("linura.worker.test.{}", std::process::id());
        ok(net::bind(
            &listener,
            &ok(SocketAddrUnix::new_abstract_name(name.as_bytes())),
        ));
        ok(net::listen(&listener, 1));
        // Real AF_UNIX exchange with a disposable unprivileged peer. The child
        // does not acquire the entry group or any Linura service credential.
        let mut child = ok(Command::new("/usr/bin/python3")
            .args([
                "-I",
                "-S",
                "-c",
                r#"
import os, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(4)
s.connect(chr(0) + sys.argv[1])
child = os.fork()
if child == 0:
    s.send(b"forwarded")
    os._exit(0)
assert os.waitpid(child, 0)[1] == 0
s.send(b"identify")
assert s.recv(64) == b"close"
"#,
                &name,
            ])
            .spawn());
        let window = ok(Window::new(Instant::now() + Duration::from_secs(2)));
        ok(window.readable(&listener));
        let fd = ok(net::accept_with(&listener, FLAGS));
        let cred = ok(net::sockopt::socket_peercred(&fd));
        assert_eq!(cred.pid.as_raw_nonzero().get() as u32, child.id());
        assert!(
            Peer::pin(
                ok(rustix::io::dup(&fd)),
                cred.uid.as_raw(),
                cred.gid.as_raw().wrapping_add(1),
                true
            )
            .is_err()
        );
        // Test the kernel transport directly, including on root CI hosts
        // where the production admission intentionally rejects the account.
        let peer = ok(Peer::test_process(fd, child.id()));
        // The descriptor was inherited by a second process under the same
        // UID. SO_PEERCRED alone would accept its first packet.
        assert!(peer.receive(&window).is_err());
        assert_eq!(ok(peer.receive(&window)), "identify");
        ok(peer.send(&window, "close"));
        assert!(ok(child.wait()).success());
        assert!(peer.live().is_err());
        assert!(peer.send(&window, "close").is_err());
    }
}
