//! Dedicated passive NetworkManager transport. Validate the fixed D-Bus header
//! before zbus's standard reader sizes a buffer for the rest of the message.
use super::*;
use async_io::{Async, Timer};
use futures_lite::future;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use zbus::connection::socket::{ReadHalf, Socket, Split};
use zbus::export::async_trait::async_trait;
use zbus::export::serde::Serialize;
use zbus::zvariant::DynamicType;

const FIXED: usize = 16;
const MAX_FIELDS: u32 = 4096;
const MAX_AUTH: usize = 4096;
const METHOD_TIMEOUT: Duration = Duration::from_millis(350);
pub(super) const MAX_BODY: usize = 64 * 1024;
type Stream = Arc<Async<UnixStream>>;

struct ObservationSocket(Async<UnixStream>);

impl Socket for ObservationSocket {
    type ReadHalf = FrameReader;
    type WriteHalf = Stream;

    fn split(self) -> Split<FrameReader, Stream> {
        let (reader, writer) = self.0.split().take();
        Split::new(FrameReader::new(reader), writer)
    }
}

// Use the default zbus framing implementation only through this descriptor-free
// reader. Nothing in the observation contract receives Unix file descriptors.
#[derive(Debug)]
struct BytesOnly(Stream);

#[async_trait]
impl ReadHalf for BytesOnly {
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        let (count, fds) = self.0.recvmsg(buf).await?;
        if !fds.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok((count, fds))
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

pub(super) fn connect() -> Result<Connection, ProviderError> {
    let stream = platform_discovery::connect_unix_with_deadline(
        Path::new("/run/dbus/system_bus_socket"),
        METHOD_TIMEOUT,
        "NetworkManager system bus",
    )
    .map_err(|_| unavailable())?;
    let peer = rustix::net::sockopt::socket_peercred(&stream).map_err(|_| unavailable())?;
    if peer.uid.as_raw() != 0 {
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
        let call = self.connection.inner().call_method(
            Some(destination),
            path,
            Some(interface),
            method,
            body,
        );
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
        let message = zbus::Message::method_call("/", "GetNameOwner")?.build(&(NM_SERVICE,))?;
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
    fn handshake_read_ahead_cannot_bypass_next_frame_limit() -> zbus::Result<()> {
        let (mut reader, writer) = pair()?;
        drop(writer);
        let message = zbus::Message::method_call("/", "GetId")?.build(&())?;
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
