//! One provider rendezvous inside the already-spent worker dispatch.
//! Only the authenticated broker sender can match the incoming call.
//! The provider never receives a reusable grant, plan or executable payload.
use super::*;
use crate::owner::polkit::storage::storage_method;
use crate::owner::session_worker::packet;

fn commitment(fields: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update(b"linura.storage.ingress.v1\0");
    for field in fields {
        h.update(field.as_bytes());
        h.update([0]);
    }
    ComponentDigest::from_bytes(h.finalize().into()).to_hex()
}

fn rendezvous(receipt: ComponentDigest) -> String {
    commitment(&["worker", &receipt.to_hex()])
}

fn bind_medium(call: String, medium: Option<ComponentDigest>) -> String {
    match medium {
        Some(medium) => commitment(&[&call, &medium.to_hex()]),
        None => call,
    }
}

fn bound_call(call: &str, name: &str, (uid, pid): (u32, u32)) -> String {
    commitment(&[call, name, &uid.to_string(), &pid.to_string()])
}

// The abstract address is public correlation data. The provider checks
// credentials captured by the kernel at listen time, before sending any
// reply. Never reuse this socket for another attempt or a replacement.
pub(super) struct WorkerIngress {
    listener: OwnedFd,
    expected: String,
}

impl WorkerIngress {
    pub(super) fn listen(
        exchange: &Exchange<'_>,
        receipt: ComponentDigest,
        guid: &str,
        witness: &StorageWitness,
        selection: &StorageSelection,
    ) -> Result<Self, String> {
        require(
            exchange.worker == std::process::id()
                && exchange.epoch.uid() == process::getuid().as_raw(),
        )?;
        let name = rendezvous(receipt);
        let address = os(SocketAddrUnix::new_abstract_name(
            format!("linura.storage.worker.v1.{name}").as_bytes(),
        ))?;
        let (path, interface, method) = storage_method(selection)?;
        let call = commitment(&[
            guid,
            &witness.owner,
            exchange.sender,
            path,
            interface,
            method,
        ]);
        let call = bind_medium(call, witness.medium);
        let expected = bound_call(&call, &name, (exchange.epoch.uid(), exchange.worker));
        let listener = socket()?;
        os(net::bind(&listener, &address))?;
        os(net::listen(&listener, 1))?;
        Ok(Self { listener, expected })
    }

    pub(super) fn confirm(self, provider_pid: u32, window: &Window) -> Result<(), String> {
        window.remaining()?;
        // The guard queues this packet before handing the method to UDisks.
        // A successful native reply must never precede its acknowledgement.
        let fd = os(net::accept_with(&self.listener, FLAGS))?;
        let peer = os(net::sockopt::socket_peercred(&fd))?;
        let (reply, source) = packet(&fd)?;
        require(
            peer.uid.is_root()
                && peer.gid.is_root()
                && peer.pid.as_raw_nonzero().get() as u32 == provider_pid
                && source == peer
                && reply == self.expected,
        )?;
        window.remaining()?;
        Ok(())
    }
}

pub(super) struct Ingress<'a> {
    channel: &'a NativeSessionChannel,
    provider: &'a str,
    generation: ComponentDigest,
    medium: Option<ComponentDigest>,
    sender: &'a str,
    worker: (u32, u32),
    fd: OwnedFd,
    expected: String,
}

impl<'a> Ingress<'a> {
    pub(super) fn connect(
        channel: &'a NativeSessionChannel,
        exchange: &Exchange<'a>,
        witness: &'a StorageWitness,
        selection: &StorageSelection,
        window: &Window,
    ) -> Result<Self, String> {
        let guid = channel.connection.server_guid();
        let provider = witness.owner.as_str();
        let (path, interface, method) = storage_method(selection)?;
        let sender = exchange.sender;
        let expected = commitment(&[guid, provider, sender, path, interface, method]);
        let name = format!(
            "/run/linura.storage.ingress.v2.{}",
            commitment(&[guid, provider])
        );
        let address = os(SocketAddrUnix::new(name.as_str()))?;
        window.remaining()?;
        let fd = socket()?;
        os(net::connect(&fd, &address))?;
        let binding = Self {
            channel,
            provider,
            generation: witness.provider_generation,
            medium: witness.medium,
            sender,
            worker: (exchange.epoch.uid(), exchange.worker),
            fd,
            expected: bind_medium(expected, witness.medium),
        };
        binding.check(window)?;
        Ok(binding)
    }

    fn check(&self, window: &Window) -> Result<(), String> {
        let deadline = window.deadline.min(Instant::now() + window.remaining()?);
        let channel = self.channel;
        let started = crate::bus::probe_started_before(deadline)?;
        let peer = os(net::sockopt::socket_peercred(&self.fd))?;
        require(
            peer.uid.is_root()
                && peer.gid.is_root()
                && channel.connection_credentials(self.sender, started)? == self.worker
                && channel.connection_credentials(self.provider, started)?
                    == (0, peer.pid.as_raw_nonzero().get() as u32)
                && channel.storage_instance_before(
                    channel.connection.server_guid(),
                    self.provider,
                    deadline,
                )? == self.generation,
        )?;
        window.remaining()?;
        Ok(())
    }

    pub(super) fn arm(
        mut self,
        receipt: ComponentDigest,
        window: &Window,
    ) -> Result<ArmedIngress<'a>, String> {
        let name = rendezvous(receipt);
        self.expected = bound_call(&self.expected, &name, self.worker);
        let (boot, wall) = window.cutoff()?;
        let prefix = self
            .medium
            .map_or_else(String::new, |m| format!("{} ", m.to_hex()));
        let reply = format!("{prefix}{name} {} {boot} {wall}", self.expected);
        require(
            os(net::send(
                &self.fd,
                reply.as_bytes(),
                net::SendFlags::NOSIGNAL,
            ))? == reply.len(),
        )?;
        window.remaining()?;
        Ok(ArmedIngress(self))
    }
}

pub(super) struct ArmedIngress<'a>(Ingress<'a>);
impl ArmedIngress<'_> {
    pub(super) fn confirm(self, window: &Window) -> Result<(), String> {
        let ingress = self.0;
        window.readable(&ingress.fd)?;
        let (request, source) = packet(&ingress.fd)?;
        let peer = os(net::sockopt::socket_peercred(&ingress.fd))?;
        require(source == peer && request == ingress.expected)?;
        ingress.check(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_ingress_binds_the_actual_senders_and_native_call() {
        let fields = [
            "0123456789abcdef0123456789abcdef",
            ":1.63",
            ":1.72",
            "/org/freedesktop/UDisks2/block_devices/sda1",
            "org.freedesktop.UDisks2.Filesystem",
            "Mount",
        ];
        let expected = commitment(&fields);
        assert_eq!(
            expected,
            "e790aaed53798abcb1e0f489f24c503ec78d47f064b3f266768ff23b14fcca91"
        );
        for i in 0..fields.len() {
            let mut other = fields;
            other[i] = if i == 2 { ":1.73" } else { "different" };
            assert_ne!(expected, commitment(&other));
        }
        assert_ne!(expected, commitment(&fields[..2]));
        let medium = ComponentDigest::parse_hex(
            "2a582d5de70ae1c4c60641e8111bd30cd36e63f296c0ab50e1ceef451f6565b1",
        )
        .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            bind_medium(expected.clone(), Some(medium)),
            "1c324c7d518ee7ede36ab9a224906ca7dd26afcafec5f376aa944f593237a75a"
        );
        let name = rendezvous(ComponentDigest::from_bytes([1; 32]));
        let bound = bound_call(&expected, &name, (1000, 12345));
        assert_eq!(
            bound,
            "62e3f64a10fafca4ff590a45cdc16ae6d798c82b7af73d5ced4b994f8bd7cb1c"
        );
        assert_ne!(bound, bound_call(&expected, &name, (1000, 12346)));
        assert_ne!(bound, bound_call(&expected, &name, (1001, 12345)));
        assert_ne!(
            bound,
            bound_call(
                &expected,
                &rendezvous(ComponentDigest::from_bytes([2; 32])),
                (1000, 12345)
            )
        );
    }
}
