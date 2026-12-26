//! Bind the observed UDisks2 connection to its exact systemd activation.
//! A replacement cannot inherit an old review even when the media survives.
use super::*;

const BUS: &str = "org.freedesktop.UDisks2";
const DAEMON: &str = "udisks2.service";
const OBJECT: &str = "/org/freedesktop/systemd1/unit/udisks2_2eservice";
const FRAGMENT: &str = "/usr/lib/systemd/system/udisks2.service";
const BINARY: &str = "/usr/lib/udisks2/udisksd";
const DENIED: &str = "unverified removable storage provider";

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Instance {
    sender: String,
    manager: String,
    pid: u32,
    invocation: [u8; 16],
}

fn bind(
    peer: (&str, u32, u32),
    manager: &str,
    unit: &Properties,
    service: &Properties,
    immutable: (bool, bool),
) -> Result<Instance, String> {
    let (sender, uid, pid) = peer;
    let invocation: Vec<u8> = array_property(unit, "InvocationID")?;
    let drop_ins: Vec<String> = array_property(unit, "DropInPaths")?;
    let launches: Vec<ExecStart> = array_property(service, "ExecStart")?;
    if uid != 0
        || !(2..=i32::MAX as u32).contains(&pid)
        || sender == manager
        || !unique_name(manager)
        || !unique_name(sender)
        || immutable != (true, true)
        || !drop_ins.is_empty()
        || invocation.iter().all(|v| *v == 0)
        || property::<&str>(unit, "Id")? != DAEMON
        || property::<&str>(unit, "FragmentPath")? != FRAGMENT
        || property::<&str>(unit, "ActiveState")? != "active"
        || property::<&str>(unit, "SubState")? != "running"
        || property::<&str>(service, "Type")? != "dbus"
        || property::<&str>(service, "BusName")? != BUS
        || property::<u32>(service, "MainPID")? != pid
        || !matches!(launches.as_slice(), [(image, args, false, real, mono, 0, 0, child, 0, 0)]
            if image == BINARY && args == &[BINARY] && *real != 0 && *mono != 0 && *child == pid)
    {
        return Err(DENIED.into());
    }
    Ok(Instance {
        sender: sender.into(),
        manager: manager.into(),
        pid,
        invocation: invocation.try_into().map_err(|_| DENIED)?,
    })
}

fn bus_owner(
    channel: &NativeSessionChannel,
    name: &str,
    started: Instant,
) -> Result<String, String> {
    let reply = channel.bus_call("GetNameOwner", &(name,), started)?;
    if !crate::bus::has_output_signature(&reply, "s") {
        return Err(DENIED.into());
    }
    let sender: String = reply.body().deserialize().map_err(|_| DENIED)?;
    if !unique_name(&sender) {
        return Err(DENIED.into());
    }
    Ok(sender)
}

fn pin(slot: &std::sync::OnceLock<Instance>, fresh: Instance) -> Result<(), String> {
    if slot.get_or_init(|| fresh.clone()) != &fresh {
        return Err("pinned UDisks2 invocation replaced".into());
    }
    Ok(())
}

impl Instance {
    fn digest(&self, guid: &str) -> ComponentDigest {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"linura.storage.supervised-udisks.v1\0");
        for field in [guid, &self.sender, &self.manager] {
            h.update((field.len() as u64).to_be_bytes());
            h.update(field.as_bytes());
        }
        h.update(self.pid.to_be_bytes());
        h.update(self.invocation);
        ComponentDigest::from_bytes(h.finalize().into())
    }
}

impl OriginalStorageBus {
    pub(in crate::owner) fn pinned_storage_pid(&self) -> Result<u32, String> {
        self.provider
            .get()
            .map(|instance| instance.pid)
            .ok_or_else(|| DENIED.into())
    }

    pub(super) fn storage_provider(
        &self,
        owner: &str,
        deadline: Instant,
    ) -> Result<ComponentDigest, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        self.check(started)?;
        let fresh = self.channel.storage_instance(owner, started, deadline)?;
        let digest = fresh.digest(self.bus_guid());
        // Never refresh this binding on the same worker connection.
        pin(&self.provider, fresh)?;
        Ok(digest)
    }
}

impl NativeSessionChannel {
    /// Control derives the provider generation independently on its own
    /// authenticated connection. The worker never sends this fact over IPC.
    pub fn storage_instance_before(
        &self,
        guid: &str,
        owner: &str,
        deadline: Instant,
    ) -> Result<ComponentDigest, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        if !matches!(self.role, Some(NativeSessionRole::Control))
            || self.connection.server_guid().as_str() != guid
        {
            return Err(DENIED.into());
        }
        Ok(self
            .storage_instance(owner, started, deadline)?
            .digest(guid))
    }

    fn storage_instance(
        &self,
        owner: &str,
        started: Instant,
        deadline: Instant,
    ) -> Result<Instance, String> {
        let channel = self;
        let manager = bus_owner(channel, SYSTEMD, started)?;
        if bus_owner(channel, BUS, started)? != owner
            || channel.connection_credentials(&manager, started)? != (0, 1)
        {
            return Err(DENIED.into());
        }
        let (uid, pid) = channel.connection_credentials(owner, started)?;
        let lookup = channel.call(
            &manager,
            MANAGER,
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            &(DAEMON,),
            started,
        )?;
        if !crate::bus::has_output_signature(&lookup, "o") {
            return Err(DENIED.into());
        }
        let path: OwnedObjectPath = lookup.body().deserialize().map_err(|_| DENIED)?;
        if path.as_str() != OBJECT {
            return Err(DENIED.into());
        }
        let unit = channel.fixed_properties(
            &manager,
            OBJECT,
            UNIT,
            &[
                "Id",
                "InvocationID",
                "FragmentPath",
                "DropInPaths",
                "ActiveState",
                "SubState",
            ],
            started,
        )?;
        let service = channel.fixed_properties(
            &manager,
            OBJECT,
            SERVICE,
            &["MainPID", "ExecStart", "Type", "BusName"],
            started,
        )?;
        let fresh = bind(
            (owner, uid, pid),
            &manager,
            &unit,
            &service,
            (
                immutable_file(Path::new(FRAGMENT), false),
                immutable_file(Path::new(BINARY), true),
            ),
        )?;
        if bus_owner(channel, BUS, started)? != owner
            || bus_owner(channel, SYSTEMD, started)? != manager
            || channel.connection_credentials(owner, started)? != (uid, pid)
            || Instant::now() >= deadline
            || started.elapsed() >= crate::bus::PROBE_BUDGET
        {
            return Err(DENIED.into());
        }
        Ok(fresh)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Variant;

    fn owned<T: Into<Variant<'static>>>(data: T) -> OwnedVariant {
        OwnedVariant::try_from(data.into()).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn sample() -> (Properties, Properties) {
        let launch: ExecStart = (
            BINARY.into(),
            vec![BINARY.into()],
            false,
            1,
            1,
            0,
            0,
            41,
            0,
            0,
        );
        (
            HashMap::from([
                ("Id".into(), owned(DAEMON)),
                ("FragmentPath".into(), owned(FRAGMENT)),
                ("ActiveState".into(), owned("active")),
                ("SubState".into(), owned("running")),
                ("InvocationID".into(), owned(vec![1_u8; 16])),
                ("DropInPaths".into(), owned(Vec::<String>::new())),
            ]),
            HashMap::from([
                ("MainPID".into(), owned(41_u32)),
                ("ExecStart".into(), owned(vec![launch])),
                ("Type".into(), owned("dbus")),
                ("BusName".into(), owned(BUS)),
            ]),
        )
    }

    #[test]
    fn storage_provider_requires_exact_supervised_invocation() -> Result<(), String> {
        let (unit, service) = sample();
        let peer = (":1.9", 0, 41);
        let manager = ":1.0";
        let read = |u: &Properties, s: &Properties| bind(peer, manager, u, s, (true, true));
        let current = read(&unit, &service)?;
        let slot = std::sync::OnceLock::new();
        assert_ne!(current.digest("a"), current.digest("b"));
        pin(&slot, current.clone())?;
        pin(&slot, read(&unit, &service)?)?;
        for replaced in [
            Instance {
                sender: ":1.10".into(),
                ..current.clone()
            },
            Instance {
                manager: ":1.12".into(),
                ..current.clone()
            },
            Instance {
                pid: 43,
                ..current.clone()
            },
            Instance {
                invocation: [2; 16],
                ..current.clone()
            },
        ] {
            assert_ne!(current.digest("a"), replaced.digest("a"));
            assert_eq!(
                pin(&slot, replaced),
                Err("pinned UDisks2 invocation replaced".into())
            );
            assert!(slot.get() == Some(&current));
        }
        for wrong in [
            (BUS, 0, 41),
            (manager, 0, 41),
            (":1.9", 1000, 41),
            (":1.9", 0, 42),
        ] {
            assert!(bind(wrong, manager, &unit, &service, (true, true)).is_err());
        }
        for files in [(true, false), (false, true)] {
            assert!(bind(peer, manager, &unit, &service, files).is_err());
        }
        for (key, value) in [
            ("Id", owned("other.service")),
            ("InvocationID", owned(vec![0_u8; 16])),
            ("InvocationID", owned(vec![1_u8; 15])),
            ("SubState", owned("dead")),
            ("DropInPaths", owned(vec!["/tmp/override.conf".to_owned()])),
            ("FragmentPath", owned("/tmp/udisks2.service")),
        ] {
            let (mut changed, _) = sample();
            changed.insert(key.into(), value);
            assert!(read(&changed, &service).is_err());
        }
        for (key, value) in [
            ("MainPID", owned(42_u32)),
            ("BusName", owned("org.example.Other")),
            ("Type", owned("simple")),
            ("ExecStart", owned(Vec::<ExecStart>::new())),
        ] {
            let (_, mut changed) = sample();
            changed.insert(key.into(), value);
            assert!(read(&unit, &changed).is_err());
        }
        let launch: ExecStart = (
            BINARY.into(),
            vec![BINARY.into(), "--replace".into()],
            false,
            1,
            1,
            0,
            0,
            41,
            0,
            0,
        );
        let (_, mut changed) = sample();
        changed.insert("ExecStart".into(), owned(vec![launch]));
        assert!(read(&unit, &changed).is_err());
        Ok(())
    }
}
