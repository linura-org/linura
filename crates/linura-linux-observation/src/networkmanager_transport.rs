//! Dedicated passive NetworkManager transport. Validate the fixed D-Bus header
//! before zbus's standard reader sizes a buffer for the rest of the message.
use super::*;
use async_io::{Async, Timer};
use futures_lite::future;
use rustix::net::{self, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendFlags};
use std::io::{self, IoSliceMut};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use zbus::DynamicType;
use zbus::connection::socket::{ReadHalf, Socket, Split, WriteHalf};
use zbus::export::async_trait::async_trait;
use zbus::export::serde::Serialize;

const FIXED: usize = 16;
const MAX_FIELDS: u32 = 4096;
const MAX_AUTH: usize = 4096;
const METHOD_TIMEOUT: Duration = Duration::from_millis(350);
pub(super) const MAX_BODY: usize = 64 * 1024;
type Stream = Arc<Async<UnixStream>>;

struct ObservationSocket(Async<UnixStream>);

impl Socket for ObservationSocket {
    type ReadHalf = FrameReader;
    type WriteHalf = FrameWriter;

    fn split(self) -> Split<FrameReader, FrameWriter> {
        let stream = Arc::new(self.0);
        Split::new(FrameReader::new(stream.clone()), FrameWriter(stream))
    }
}

// Use the default zbus framing implementation only through this descriptor-free
// reader. Nothing in the observation contract receives Unix file descriptors.
#[derive(Debug)]
struct BytesOnly(Stream);

#[async_trait]
impl ReadHalf for BytesOnly {
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        // A zero-size ancillary buffer discards any transferred descriptors
        // in the kernel. Reject the entire frame on truncation.
        self.0
            .read_with(|socket| {
                let msg = net::recvmsg(
                    socket,
                    &mut [IoSliceMut::new(buf)],
                    &mut RecvAncillaryBuffer::default(),
                    RecvFlags::DONTWAIT,
                )?;
                if msg
                    .flags
                    .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok((msg.bytes, Vec::new()))
            })
            .await
    }
}

#[derive(Debug)]
struct FrameWriter(Stream);

#[async_trait]
impl WriteHalf for FrameWriter {
    async fn sendmsg(&mut self, buf: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
        if !fds.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0
            .write_with(|socket| {
                net::send(socket, buf, SendFlags::DONTWAIT | SendFlags::NOSIGNAL)
                    .map_err(Into::into)
            })
            .await
    }

    fn can_resume_writes(&self) -> bool {
        true
    }

    async fn close(&mut self) -> io::Result<()> {
        self.0.get_ref().shutdown(std::net::Shutdown::Both)
    }
}

#[derive(Debug)]
struct FrameReader {
    bytes: BytesOnly,
    auth_remaining: usize,
}

impl FrameReader {
    fn new(stream: Stream) -> Self {
        Self {
            bytes: BytesOnly(stream),
            auth_remaining: MAX_AUTH,
        }
    }
}

fn check_header(header: &[u8]) -> zbus::Result<()> {
    let order = match header.first() {
        Some(b'l') => u32::from_le_bytes,
        Some(b'B') => u32::from_be_bytes,
        _ => return Err(zbus::Error::InvalidField),
    };
    let word = |offset| {
        header
            .get(offset..offset + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .map(order)
            .ok_or(zbus::Error::InvalidField)
    };
    if header.get(3) != Some(&1) || word(8)? == 0 {
        return Err(zbus::Error::InvalidField);
    }
    // Both ceilings fit even on 32-bit hosts, including the 16-byte fixed
    // header and the eight-byte body alignment padding.
    if word(4)? > MAX_BODY as u32 || word(12)? > MAX_FIELDS {
        return Err(zbus::Error::ExcessData);
    }
    Ok(())
}

#[async_trait]
impl ReadHalf for FrameReader {
    // Authentication can read ahead into Hello or subsequent frames. Preserve
    // those bytes and validate each header even if already fully buffered.
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        if self.auth_remaining == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let limit = buf.len().min(self.auth_remaining);
        let result = self.bytes.recvmsg(&mut buf[..limit]).await?;
        self.auth_remaining -= result.0;
        Ok(result)
    }

    async fn receive_message(
        &mut self,
        seq: u64,
        buffered: &mut Vec<u8>,
        fds: &mut Vec<OwnedFd>,
    ) -> zbus::Result<zbus::Message> {
        if !fds.is_empty() {
            return Err(zbus::Error::InvalidField);
        }
        while buffered.len() < FIXED {
            let mut chunk = [0; FIXED];
            let (count, _) = self
                .bytes
                .recvmsg(&mut chunk[..FIXED - buffered.len()])
                .await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            buffered.extend_from_slice(&chunk[..count]);
        }
        check_header(buffered)?;
        self.bytes.receive_message(seq, buffered, fds).await
    }
}

fn unavailable() -> ProviderError {
    ProviderError::Unavailable(
        "authenticated NetworkManager system bus request unavailable or timed out".into(),
    )
}

const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";
// Linux UAPI linux/nsfs.h, USER_NS_INIT_INO and PID_NS_INIT_INO.
const INITIAL_USER_NS: u64 = 0xefff_fffd;
const INITIAL_PID_NS: u64 = 0xefff_fffc;

fn single_user_mapping(mapping: &str, user: u32) -> bool {
    let mut fields = mapping.split_ascii_whitespace();
    user != 0
        && user != 65534
        && fields.next().and_then(|v| v.parse::<u32>().ok()) == Some(user)
        && fields.next().and_then(|v| v.parse::<u32>().ok()) == Some(user)
        && fields.next() == Some("1")
        && fields.next().is_none()
}

fn trusted_listener(
    pid: i32,
    uid: u32,
    gid: u32,
    user_ns: u64,
    pid_ns: u64,
    service_mapping: bool,
) -> bool {
    if user_ns == INITIAL_USER_NS {
        return uid == 0;
    }
    // A user unit's mount sandbox hides host UID 0. SO_PEERCRED on
    // the socket-activated system bus identifies the original listener.
    // Only host PID 1 on this already connected, fixed-path socket is
    // admissible here. Overflow IDs are never evidence of root identity.
    pid == 1 && pid_ns == INITIAL_PID_NS && service_mapping && uid == 65534 && gid == 65534
}

// The systemd user sandbox may filter openat2 and deny following nsfs
// links. Pin and check each procfs descriptor and read the kernel link
// itself. Never substitute a cached namespace or assume the initial one.
struct ProcTask {
    fd: OwnedFd,
    mount: u64,
}

impl ProcTask {
    fn mount_id(fd: &OwnedFd) -> io::Result<u64> {
        use rustix::fs::{AtFlags, StatxFlags, statx};
        let id = StatxFlags::MNT_ID;
        let info = statx(fd, "", AtFlags::EMPTY_PATH, id)?;
        if info.stx_mask & id.bits() == 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Ok(info.stx_mnt_id)
    }

    fn checked(parent: &OwnedFd, mount: u64, name: &str, flags: OFlags) -> io::Result<OwnedFd> {
        let fd = rustix::fs::openat(parent, name, flags | OFlags::CLOEXEC, Mode::empty())?;
        if Self::mount_id(&fd)? != mount {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(fd)
    }

    fn current() -> io::Result<Self> {
        use rustix::fs::{PROC_SUPER_MAGIC, fstatfs};
        let dir = OFlags::PATH | OFlags::DIRECTORY;
        let proc = open_file_descriptor(
            "/proc",
            dir | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
        if fstatfs(&proc)?.f_type != PROC_SUPER_MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mount = Self::mount_id(&proc)?;
        // Only follow the thread-self directory link inside this procfs.
        let fd = Self::checked(&proc, mount, "thread-self", dir)?;
        Ok(Self { fd, mount })
    }

    fn namespace(&self, name: &str) -> io::Result<u64> {
        let path = OFlags::PATH | OFlags::NOFOLLOW;
        let ns = Self::checked(&self.fd, self.mount, "ns", path | OFlags::DIRECTORY)?;
        let link = Self::checked(&ns, self.mount, name, path)?;
        let label = rustix::fs::readlinkat(&link, "", Vec::new())?;
        namespace_inode(name, label.as_bytes())
    }
}

fn namespace_inode(kind: &str, label: &[u8]) -> io::Result<u64> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let digits = std::str::from_utf8(label)
        .ok()
        .and_then(|v| v.strip_prefix(kind))
        .and_then(|v| v.strip_prefix(":["))
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(invalid)?;
    if digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    digits.parse().map_err(|_| invalid())
}

pub(super) fn network_namespace() -> io::Result<u64> {
    ProcTask::current()?.namespace("net")
}

fn authenticate_listener(stream: &UnixStream) -> io::Result<bool> {
    if stream.peer_addr()?.as_pathname() != Some(Path::new(SYSTEM_BUS)) {
        return Ok(false);
    }
    let peer = net::sockopt::socket_peercred(stream)?;
    let task = ProcTask::current()?;
    let user_ns = task.namespace("user")?;
    let pid_ns = task.namespace("pid")?;
    let service_mapping = if user_ns == INITIAL_USER_NS {
        false
    } else {
        let map = ProcTask::checked(
            &task.fd,
            task.mount,
            "uid_map",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        )?;
        let mut mapping = String::new();
        File::from(map).take(128).read_to_string(&mut mapping)?;
        mapping.len() < 128 && single_user_mapping(&mapping, rustix::process::geteuid().as_raw())
    };
    Ok(trusted_listener(
        peer.pid.as_raw_nonzero().get(),
        peer.uid.as_raw(),
        peer.gid.as_raw(),
        user_ns,
        pid_ns,
        service_mapping,
    ))
}

pub(super) fn connect() -> Result<Connection, ProviderError> {
    let stream = platform_discovery::connect_unix_with_deadline(
        Path::new(SYSTEM_BUS),
        METHOD_TIMEOUT,
        "NetworkManager system bus",
    )
    .map_err(|_| unavailable())?;
    if !authenticate_listener(&stream).map_err(|_| unavailable())? {
        return Err(ProviderError::InvalidState(
            "untrusted system bus peer".into(),
        ));
    }
    let socket = ObservationSocket(Async::new(stream).map_err(|_| unavailable())?);
    let builder = zbus::connection::Builder::socket(socket).method_timeout(METHOD_TIMEOUT);
    platform_discovery::build_dbus_connection_with_deadline(builder, "NetworkManager system bus")
        .map_err(|_| unavailable())
}

impl NetworkSnapshot<'_> {
    pub(super) fn read<B: Serialize + DynamicType>(
        &self,
        destination: &str,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message, ProviderError> {
        let deadline = self.started + NM_SNAPSHOT_MAX_ELAPSED;
        if Instant::now() >= deadline {
            return Err(unavailable());
        }
        let call =
            self.connection
                .call_method(Some(destination), path, Some(interface), method, body);
        let reply = async_io::block_on(future::race(
            async { call.await.map_err(|_| unavailable()) },
            async {
                Timer::at(deadline).await;
                Err(unavailable())
            },
        ))?;
        require_nm_elapsed(self.started)?;
        if reply.header().sender().map(|name| name.as_str()) != Some(destination) {
            return Err(ProviderError::InvalidState(
                "unexpected NetworkManager observation reply sender".into(),
            ));
        }
        networkmanager_native::require_bounded_body(&reply)?;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn procfs_reads_reject_a_different_mount() -> io::Result<()> {
        let task = ProcTask::current()?;
        let denied = ProcTask::checked(
            &task.fd,
            task.mount.wrapping_add(1),
            "ns",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        );
        assert_eq!(
            denied.err().map(|error| error.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        Ok(())
    }

    #[test]
    fn namespace_links_require_the_requested_family_and_canonical_inode() -> io::Result<()> {
        assert_eq!(
            namespace_inode("user", b"user:[4026531837]")?,
            INITIAL_USER_NS
        );
        assert_eq!(namespace_inode("pid", b"pid:[4026531836]")?, INITIAL_PID_NS);
        assert_eq!(namespace_inode("net", b"net:[4026531833]")?, 4_026_531_833);
        for bad in [
            "",
            "pid:[1]",
            "net:[]",
            "net:[0]",
            "net:[01]",
            "net:[+1]",
            "net:[ 7]",
            "net:[-1]",
            "net:[1]x",
            "net:[1]\n",
            "net:[18446744073709551616]",
        ] {
            assert!(namespace_inode("net", bad.as_bytes()).is_err());
        }
        assert!(namespace_inode("net", b"net:[\xff]").is_err());
        Ok(())
    }

    #[test]
    fn only_initial_namespace_init_can_attest_a_hidden_listener() {
        let sandbox = 4_026_532_915;
        assert!(trusted_listener(
            7,
            0,
            0,
            INITIAL_USER_NS,
            INITIAL_PID_NS,
            false
        ));
        assert!(trusted_listener(
            1,
            65534,
            65534,
            sandbox,
            INITIAL_PID_NS,
            true
        ));
        for (pid, uid, gid, user_ns, pid_ns, mapped) in [
            (7, 65534, 65534, sandbox, INITIAL_PID_NS, true),
            (1, 65534, 65534, sandbox, 4_026_533_000, true),
            (1, 65534, 65534, INITIAL_USER_NS, INITIAL_PID_NS, true),
            (1, 65534, 65534, sandbox, INITIAL_PID_NS, false),
            (1, 0, 0, sandbox, INITIAL_PID_NS, true),
            (1, 1000, 1000, sandbox, INITIAL_PID_NS, true),
            (1, 65534, 1000, sandbox, INITIAL_PID_NS, true),
        ] {
            assert!(!trusted_listener(pid, uid, gid, user_ns, pid_ns, mapped));
        }
        assert!(single_user_mapping(" 1000 1000 1\n", 1000));
        for map in [
            "",
            "0 0 4294967295",
            "0 1000 1",
            "1000 0 1",
            "1000 1000 2",
            "1000 1000 1\n0 0 1",
            "1000 1000 1 bad",
        ] {
            assert!(!single_user_mapping(map, 1000));
        }
        assert!(!single_user_mapping("65534 65534 1", 65534));
        assert!(!single_user_mapping("0 0 1", 0));
    }

    #[test]
    fn unnamed_socket_cannot_be_a_system_bus_listener() -> io::Result<()> {
        let (reader, _writer) = UnixStream::pair()?;
        assert!(!authenticate_listener(&reader)?);
        Ok(())
    }

    fn header(big_endian: bool, body: u32, fields: u32) -> Vec<u8> {
        let encode = if big_endian {
            u32::to_be_bytes
        } else {
            u32::to_le_bytes
        };
        let mut bytes = vec![if big_endian { b'B' } else { b'l' }, 2, 0, 1];
        for value in [body, 1, fields] {
            bytes.extend_from_slice(&encode(value));
        }
        bytes
    }

    #[test]
    fn header_budget_includes_both_byte_orders_and_length_extremes() {
        for big in [false, true] {
            assert!(check_header(&header(big, MAX_BODY as u32, MAX_FIELDS)).is_ok());
            for (body, fields) in [
                (0, MAX_FIELDS + 1),
                (MAX_BODY as u32 + 1, 0),
                (u32::MAX, u32::MAX),
            ] {
                assert!(matches!(
                    check_header(&header(big, body, fields)),
                    Err(zbus::Error::ExcessData)
                ));
            }
        }
        for i in [0, 3, 8] {
            let mut bad = header(false, 0, 0);
            bad[i] = 0;
            assert!(check_header(&bad).is_err());
        }
        assert!(check_header(&[b'l'; 15]).is_err());
    }

    fn pair() -> io::Result<(FrameReader, UnixStream)> {
        let (reader, writer) = UnixStream::pair()?;
        Ok((FrameReader::new(Arc::new(Async::new(reader)?)), writer))
    }

    #[test]
    fn observation_socket_refuses_descriptor_transfer_in_both_directions() -> io::Result<()> {
        use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage};
        use std::{io::IoSlice, mem::MaybeUninit, os::fd::AsFd};

        let (mut reader, peer) = pair()?;
        let mut writer = FrameWriter(reader.bytes.0.clone());
        let fds = [peer.as_fd()];
        let denied = async_io::block_on(writer.sendmsg(b"x", &fds));
        assert_eq!(
            denied.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );

        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        let sent = net::sendmsg(
            &peer,
            &[IoSlice::new(b"x")],
            &mut control,
            SendFlags::NOSIGNAL,
        )?;
        assert_eq!(sent, 1);
        let received = async_io::block_on(reader.recvmsg(&mut [0]));
        assert_eq!(
            received.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidData)
        );
        Ok(())
    }

    #[test]
    fn fragmented_excess_is_rejected_without_reading_payload() -> zbus::Result<()> {
        for split in 0..=FIXED {
            let (mut reader, mut writer) = pair()?;
            let frame = header(true, MAX_BODY as u32 + 1, 0);
            let mut buffered = frame[..split].to_vec();
            writer.write_all(&frame[split..])?;
            drop(writer);
            let error = async_io::block_on(reader.receive_message(1, &mut buffered, &mut vec![]));
            // Reading any body would return EOF, not ExcessData.
            assert!(matches!(error, Err(zbus::Error::ExcessData)));
            assert_eq!(buffered, frame);
        }
        Ok(())
    }

    #[test]
    fn valid_split_header_keeps_the_message_intact() -> zbus::Result<()> {
        let message = zbus::Message::method_call("/", "GetNameOwner").build(&(NM_SERVICE,))?;
        for split in 0..=FIXED {
            let (mut reader, mut writer) = pair()?;
            let mut buffered = message.data().bytes()[..split].to_vec();
            writer.write_all(&message.data().bytes()[split..])?;
            drop(writer);
            let accepted =
                async_io::block_on(reader.receive_message(1, &mut buffered, &mut vec![]))?;
            assert_eq!(accepted.data().bytes(), message.data().bytes());
            assert!(buffered.is_empty());
        }
        Ok(())
    }

    #[test]
    fn small_frames_still_enforce_variant_nesting_limits() -> zbus::Result<()> {
        // Encode an ordinary variant and insert nested variant signatures
        // directly on the wire, bypassing the sender's depth checks.
        let message = zbus::Message::method_call("/", "Get").build(&OwnedVariant::from(1u8))?;
        let wire = message.data().bytes();
        let body = wire.len() - message.body().len();
        assert_eq!(&wire[body..], &[1, b'y', 0, 1]);
        for layers in [1, 96] {
            let (mut reader, mut writer) = pair()?;
            let mut frame = wire[..body].to_vec();
            for _ in 0..layers {
                frame.extend_from_slice(&[1, b'v', 0]);
            }
            frame.extend_from_slice(&wire[body..]);
            let len = (frame.len() - body) as u32;
            frame[4..8].copy_from_slice(&len.to_ne_bytes());
            check_header(&frame)?;
            writer.write_all(&frame)?;
            drop(writer);
            let result = async_io::block_on(reader.receive_message(1, &mut vec![], &mut vec![]))
                .and_then(|msg| msg.body().deserialize::<OwnedVariant>());
            if layers == 1 {
                result?;
            } else {
                assert!(matches!(result, Err(zbus::Error::MaxDepthExceeded(_))));
            }
        }
        Ok(())
    }

    #[test]
    fn handshake_read_ahead_cannot_bypass_next_frame_limit() -> zbus::Result<()> {
        let (mut reader, writer) = pair()?;
        drop(writer);
        let message = zbus::Message::method_call("/", "GetId").build(&())?;
        let mut buffered = message.data().bytes().to_vec();
        let bad = header(false, 0, u32::MAX);
        buffered.extend_from_slice(&bad);
        let first = async_io::block_on(reader.receive_message(1, &mut buffered, &mut vec![]))?;
        assert_eq!(first.data().bytes(), message.data().bytes());
        assert_eq!(buffered, bad);
        assert!(matches!(
            async_io::block_on(reader.receive_message(2, &mut buffered, &mut vec![])),
            Err(zbus::Error::ExcessData)
        ));
        Ok(())
    }

    #[test]
    fn auth_and_truncated_streams_fail_closed() -> io::Result<()> {
        let (mut reader, mut writer) = pair()?;
        writer.write_all(&[1; MAX_AUTH + 1])?;
        drop(writer);
        let mut buffer = [0; MAX_AUTH + 1];
        while reader.auth_remaining > 0 {
            let (count, _) = async_io::block_on(reader.recvmsg(&mut buffer))?;
            assert!(count > 0);
        }
        assert!(async_io::block_on(reader.recvmsg(&mut buffer)).is_err());
        assert!(async_io::block_on(reader.receive_message(1, &mut vec![], &mut vec![])).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires a live trusted system bus"]
    fn native_bus_authentication_and_snapshot_deadline() -> Result<(), ProviderError> {
        let observer = NetworkManagerObserver::connect()?;
        let mut probe = observer.snapshot();
        let reply = probe.read(BUS, BUS_PATH, BUS, "GetId", &())?;
        let id: String = reply.body().deserialize().map_err(nm_decode_error)?;
        assert!(linura_core::SystemBusInstanceId::new(id).is_ok());
        probe.started = Instant::now() - NM_SNAPSHOT_MAX_ELAPSED;
        assert!(probe.read(BUS, BUS_PATH, BUS, "GetId", &()).is_err());
        Ok(())
    }
}
