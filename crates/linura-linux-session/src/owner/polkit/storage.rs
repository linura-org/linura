//! Original-login policy observations. This channel has no service name.
//! The caller cannot choose another bus subject, action string or flags.
use super::*;
mod provider;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoragePolicyAction {
    Mount,
    Unmount,
    Eject,
    PowerOff,
}

impl StoragePolicyAction {
    fn base_action(self) -> Result<&'static str, String> {
        match self {
            Self::Mount => Ok("org.freedesktop.udisks2.filesystem-mount"),
            Self::Unmount => Err("unmount requires independent native mount ownership".into()),
            Self::Eject => Ok("org.freedesktop.udisks2.eject-media"),
            Self::PowerOff => Ok("org.freedesktop.udisks2.power-off-drive"),
        }
    }
}

/// A scoped advisory observation. Even an affirmative response is neither
/// Linura approval nor proof of the contextual action UDisks will select.
#[derive(Debug, Eq, PartialEq)]
pub struct StoragePolicyObservation {
    peers: StoragePeers,
    action: StoragePolicyAction,
}

/// Continuity of the original connection and supervised services. This
/// carries no Polkit result, user approval or native ownership evidence.
#[derive(Debug, Eq, PartialEq)]
pub struct StoragePeers {
    instance: ComponentDigest,
    daemon: AuthenticationDaemonIdentity,
    bus_guid: String,
    sender: String,
    uid: u32,
    pid: u32,
}

impl StoragePolicyObservation {
    pub fn provider_generation(&self) -> ComponentDigest {
        self.peers.provider_generation()
    }
}

impl StoragePeers {
    pub fn provider_generation(&self) -> ComponentDigest {
        self.instance
    }
}

pub struct OriginalStorageBus {
    provider: std::sync::OnceLock<provider::Instance>,
    channel: NativeSessionChannel,
    uid: u32,
    pid: u32,
    sender: String,
}

fn original_user(
    uid: u32,
    pid: u32,
    real: u32,
    effective: u32,
    current: u32,
) -> Result<(), String> {
    if uid == 0 || uid != real || uid != effective || pid <= 1 || pid != current {
        return Err("unverified original storage process".into());
    }
    Ok(())
}

impl std::fmt::Debug for OriginalStorageBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginalStorageBus").finish_non_exhaustive()
    }
}

impl OriginalStorageBus {
    pub fn connect(uid: u32, deadline: Instant) -> Result<Self, String> {
        let connection = crate::connect_original_user_system_bus(
            uid,
            deadline.saturating_duration_since(Instant::now()),
        )?;
        let sender = connection
            .unique_name()
            .ok_or("missing storage subject")?
            .as_str()
            .to_owned();
        let bus = Self {
            provider: std::sync::OnceLock::new(),
            channel: NativeSessionChannel {
                connection,
                role: None,
            },
            uid,
            pid: std::process::id(),
            sender,
        };
        bus.check(crate::bus::probe_started_before(deadline)?)?;
        Ok(bus)
    }

    pub(crate) fn authority(
        &self,
        uid: u32,
        pid: u32,
        deadline: Instant,
    ) -> Result<crate::service::Identity, String> {
        let started = crate::bus::probe_started_before(deadline)?;
        self.check(started)?;
        let identity = self
            .channel
            .trusted_service(NativeSessionRole::Control, started)?;
        if self.uid != uid || identity.pid != pid || Instant::now() >= deadline {
            return Err("unverified storage Control invocation".into());
        }
        Ok(identity)
    }

    pub fn sender(&self) -> &str {
        &self.sender
    }
    pub fn bus_guid(&self) -> &str {
        self.channel.connection.server_guid()
    }

    fn check(&self, started: Instant) -> Result<(), String> {
        original_user(
            self.uid,
            self.pid,
            rustix::process::getuid().as_raw(),
            rustix::process::geteuid().as_raw(),
            std::process::id(),
        )?;
        if self.channel.role.is_some()
            || !unique_name(&self.sender)
            || self.channel.connection_credentials(&self.sender, started)? != (self.uid, self.pid)
        {
            return Err("original storage bus credentials changed".into());
        }
        Ok(())
    }

    /// Check only a base action, without interaction or authorization caching.
    /// The caller pins the graphical session and mount view around this call.
    pub fn inspect_before(
        &self,
        action: StoragePolicyAction,
        expected_owner: &str,
        deadline: Instant,
    ) -> Result<StoragePolicyObservation, String> {
        let action_id = action.base_action()?;
        let peers = self.with_peers(expected_owner, deadline, |daemon, started| {
            let facts = HashMap::from([("name", zbus::Variant::from(self.sender()))]);
            let reply = self.channel.call(
                &daemon.unique_name,
                "/org/freedesktop/PolicyKit1/Authority",
                "org.freedesktop.PolicyKit1.Authority",
                "CheckAuthorization",
                &(
                    ("system-bus-name", facts),
                    action_id,
                    HashMap::<String, String>::new(),
                    0_u32,
                    "",
                ),
                started,
            )?;
            require_existing_permission(&reply, &daemon.unique_name)
        })?;
        Ok(StoragePolicyObservation { peers, action })
    }

    /// UDisks does not check a generic Polkit action for an owner's Unmount.
    /// The caller must corroborate the actual mount independently.
    pub fn unmount_peers_before(
        &self,
        expected_owner: &str,
        deadline: Instant,
    ) -> Result<StoragePeers, String> {
        self.with_peers(expected_owner, deadline, |_, _| Ok(()))
    }

    fn with_peers(
        &self,
        expected_owner: &str,
        deadline: Instant,
        inspect: impl FnOnce(&AuthenticationDaemonIdentity, Instant) -> Result<(), String>,
    ) -> Result<StoragePeers, String> {
        self.storage_provider(expected_owner, deadline)?;
        let started = crate::bus::probe_started_before(deadline)?;
        self.check(started)?;
        let daemon = self.channel.authentication_daemon_started(started)?;
        inspect(&daemon, started)?;
        if self.channel.authentication_daemon_started(started)? != daemon {
            return Err("storage policy owner changed".into());
        }
        self.check(started)?;
        let instance = self.storage_provider(expected_owner, deadline)?;
        if Instant::now() >= deadline {
            return Err("storage policy observation expired".into());
        }
        Ok(StoragePeers {
            instance,
            daemon,
            bus_guid: self.bus_guid().into(),
            sender: self.sender.clone(),
            uid: self.uid,
            pid: self.pid,
        })
    }
}

fn require_existing_permission(reply: &zbus::Message, owner: &str) -> Result<(), String> {
    match policy_result(reply, owner)? {
        (true, false) => Ok(()),
        _ => Err("storage policy requires authentication or refused the subject".into()),
    }
}

impl OriginalStorageBus {
    /// The caller consumed a fresh peer-bound release. Any error including
    /// timeout, malformed reply or disconnection is ambiguous. Never retry.
    pub(in crate::owner) fn invoke_storage(
        &self,
        spend: backlight_worker::StorageSpend<'_>,
    ) -> Result<(u64, Option<String>), String> {
        let (selection, owner, window) = spend.parts();
        let (object, interface, method) = storage_method(selection)?;
        self.storage_provider(
            owner,
            window.deadline.min(Instant::now() + window.remaining()?),
        )?;
        let options = HashMap::from([("auth.no_user_interaction", zbus::Variant::from(true))]);
        let at = unix_ms()?;
        let reply = self.channel.call_with_budget(
            owner,
            object,
            interface,
            method,
            &(options,),
            window.remaining()?,
        )?;
        let point = acknowledge(&reply, owner, selection.action())?;
        self.storage_provider(
            owner,
            window.deadline.min(Instant::now() + window.remaining()?),
        )?;
        window.remaining()?;
        Ok((at, point))
    }
}

pub(in crate::owner) fn storage_method(
    selection: &crate::StorageSelection,
) -> Result<(&str, &'static str, &'static str), String> {
    const FS: &str = "org.freedesktop.UDisks2.Filesystem";
    const DRIVE: &str = "org.freedesktop.UDisks2.Drive";
    match (selection.action(), selection.block()) {
        (StoragePolicyAction::Mount, Some(block)) => Ok((block, FS, "Mount")),
        (StoragePolicyAction::Unmount, Some(block)) => Ok((block, FS, "Unmount")),
        (StoragePolicyAction::Eject, None) => Ok((selection.drive(), DRIVE, "Eject")),
        (StoragePolicyAction::PowerOff, None) => Ok((selection.drive(), DRIVE, "PowerOff")),
        _ => Err("invalid storage target".into()),
    }
}

fn acknowledge(
    reply: &zbus::Message,
    owner: &str,
    action: StoragePolicyAction,
) -> Result<Option<String>, String> {
    const INVALID: &str = "unconfirmed storage outcome";
    crate::bus::require_sender(reply, owner, "storage").map_err(|_| INVALID)?;
    if action == StoragePolicyAction::Mount {
        if reply.body().len() > 4096 || !crate::bus::has_output_signature(reply, "s") {
            return Err(INVALID.into());
        }
        let point = reply.body().deserialize::<String>().map_err(|_| INVALID)?;
        // A D-Bus string has a four-byte length and one terminating NUL.
        // Deserializing just the first value cannot exclude a trailing payload.
        if reply.body().len() != point.len() + 5
            || !point.strip_prefix("/run/media/").is_some_and(|path| {
                let mut parts = path.split('/');
                let safe = |s: &str| {
                    !s.is_empty() && s != "." && s != ".." && !s.chars().any(char::is_control)
                };
                parts.next().is_some_and(safe)
                    && parts.next().is_some_and(safe)
                    && parts.next().is_none()
            })
        {
            return Err(INVALID.into());
        }
        return Ok(Some(point));
    }
    if reply.message_type() != zbus::message::Type::MethodReturn
        || !reply.body().is_empty()
        || reply.primary_header().body_len() != 0
        || !reply.data().fds().is_empty()
        || reply.header().signature() != &zbus::Signature::Unit
    {
        return Err(INVALID.into());
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn storage_policy_never_invents_an_unmount_permission() {
        for (action, suffix) in [
            (StoragePolicyAction::Mount, "filesystem-mount"),
            (StoragePolicyAction::Eject, "eject-media"),
            (StoragePolicyAction::PowerOff, "power-off-drive"),
        ] {
            assert_eq!(
                action.base_action(),
                Ok(format!("org.freedesktop.udisks2.{suffix}").as_str())
            );
        }
        assert!(StoragePolicyAction::Unmount.base_action().is_err());
    }
    #[test]
    fn storage_subject_rejects_root_changed_credentials_and_inherited_connections() {
        assert!(original_user(1000, 7, 1000, 1000, 7).is_ok());
        for (uid, pid, real, effective, current) in [
            (0, 7, 0, 0, 7),
            (1000, 7, 1001, 1000, 7),
            (1000, 7, 1000, 0, 7),
            (1000, 7, 1000, 1000, 8),
            (1000, 1, 1000, 1000, 1),
        ] {
            assert!(original_user(uid, pid, real, effective, current).is_err());
        }
    }
    #[test]
    fn storage_permission_is_never_a_challenge_or_a_foreign_daemon_reply() -> zbus::Result<()> {
        let call = zbus::Message::method_call("/org/linura/Test", "Probe").build(&())?;
        for (allowed, challenge) in [(true, false), (false, true), (false, false), (true, true)] {
            let reply = zbus::Message::method_return(&call.header())
                .sender(":1.57")
                .build(&((allowed, challenge, HashMap::<String, String>::new()),))?;
            assert_eq!(
                require_existing_permission(&reply, ":1.57").is_ok(),
                allowed && !challenge
            );
            assert!(require_existing_permission(&reply, ":1.58").is_err());
        }
        let flat = zbus::Message::method_return(&call.header())
            .sender(":1.57")
            .build(&(true, false, HashMap::<String, String>::new()))?;
        assert!(require_existing_permission(&flat, ":1.57").is_err());
        Ok(())
    }
    #[test]
    fn storage_method_and_ack_are_specific_to_the_selected_object() -> zbus::Result<()> {
        use StoragePolicyAction::*;
        let drive = "/org/freedesktop/UDisks2/drives/usb";
        let block = "/org/freedesktop/UDisks2/block_devices/sda1";
        let call = zbus::Message::method_call("/org/linura/Test", "Probe").build(&())?;
        let reply = || zbus::Message::method_return(&call.header()).sender(":1.57");
        let empty = reply().build(&())?;
        let point = reply().build(&"/run/media/test/usb")?;
        for (action, method) in [
            (Mount, "Mount"),
            (Unmount, "Unmount"),
            (Eject, "Eject"),
            (PowerOff, "PowerOff"),
        ] {
            let fs = matches!(action, Mount | Unmount);
            let selector = crate::StorageSelection::new(action, drive, fs.then_some(block))
                .unwrap_or_else(|_| unreachable!());
            let (path, interface, native) =
                storage_method(&selector).unwrap_or_else(|_| unreachable!());
            assert_eq!(native, method);
            assert_eq!(path, if fs { block } else { drive });
            assert_eq!(
                interface,
                if fs {
                    "org.freedesktop.UDisks2.Filesystem"
                } else {
                    "org.freedesktop.UDisks2.Drive"
                }
            );
            assert_eq!(
                acknowledge(&empty, ":1.57", action).is_ok(),
                action != Mount
            );
            assert_eq!(
                acknowledge(&point, ":1.57", action).is_ok(),
                action == Mount
            );
            assert!(acknowledge(&point, ":1.58", action).is_err());
            assert!(acknowledge(&empty, ":1.58", action).is_err());
            assert!(acknowledge(&reply().build(&true)?, ":1.57", action).is_err());
        }
        assert_eq!(
            acknowledge(&point, ":1.57", Mount),
            Ok(Some("/run/media/test/usb".into()))
        );
        assert_eq!(acknowledge(&empty, ":1.57", Unmount), Ok(None));
        for path in [
            "/",
            "/run/media/x/..",
            "/run/media/./x",
            "/run/media/x//a",
            "/run/media/u/a/b",
            "/run/media/u/a\n",
        ] {
            assert!(acknowledge(&reply().build(&path)?, ":1.57", Mount).is_err());
        }
        Ok(())
    }
}
