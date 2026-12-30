//! Broker-authenticated original login. This is query evidence, never a
//! worker identity, authorization, or a substitute for the provider's caller.
use super::*;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

const INVALID: &str = "network caller is not the pinned original login";

#[derive(Clone)]
pub struct NativeNetworkOrigin {
    pub(super) server_guid: String,
    pub(super) control: String,
    pub(super) sender: String,
    pub(super) pid: u32,
    pub(super) logind: String,
    pub(super) uid: u32,
    pub(super) process: Arc<OwnedFd>,
}

impl std::fmt::Debug for NativeNetworkOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeNetworkOrigin")
            .finish_non_exhaustive()
    }
}

fn require_pid(fd: &OwnedFd, pid: u32) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags, open};
    session_worker::require_live(fd)?;
    let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
    let info = open(
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| INVALID)?;
    if rustix::fs::fstatfs(&info).map_err(|_| INVALID)?.f_type != 0x9fa0 {
        return Err(INVALID.into());
    }
    let mut buffer = String::new();
    fs::File::from(info)
        .take(4097)
        .read_to_string(&mut buffer)
        .map_err(|_| INVALID)?;
    let mut fields = buffer.lines().filter_map(|line| line.strip_prefix("Pid:"));
    if !(2..=i32::MAX as u32).contains(&pid)
        || buffer.len() > 4096
        || !buffer.ends_with('\n')
        || fields.next().map(str::trim) != Some(pid.to_string().as_str())
        || fields.next().is_some()
    {
        return Err(INVALID.into());
    }
    session_worker::require_live(fd)
}

impl NativeNetworkOrigin {
    pub(super) fn matches(&self, uid: u32, manager: &str) -> bool {
        self.uid == uid
            && uid != 0
            && (2..=i32::MAX as u32).contains(&self.pid)
            && canonical_sender(&self.sender)
            && canonical_sender(&self.logind)
            && self.sender != self.logind
            && self.sender != manager
            && self.logind != manager
    }

    pub(super) fn live(&self) -> Result<(), String> {
        require_pid(&self.process, self.pid)
    }
}

fn canonical_sender(name: &str) -> bool {
    name.len() <= 96
        && name.strip_prefix(":1.").is_some_and(|s| {
            !s.is_empty()
                && (s == "0" || !s.starts_with('0'))
                && s.bytes().all(|c| c.is_ascii_digit())
        })
}

impl NativeSessionChannel {
    /// Called only by trusted Control with the original authenticated
    /// transport metadata, never with fields decoded from a client payload
    /// or Actor. The retained broker ProcessFD survives the Polkit exchange.
    pub fn bind_network_origin(
        &self,
        server_guid: &str,
        sender: &str,
        uid: u32,
        pid: u32,
    ) -> Result<NativeNetworkOrigin, String> {
        let started = Instant::now();
        self.require_role_started(NativeSessionRole::Control, started)?;
        let control = self.connection.unique_name().ok_or(INVALID)?.as_str();
        if self.connection.server_guid().as_str() != server_guid
            || !canonical_sender(sender)
            || uid == 0
            || !(2..=i32::MAX as u32).contains(&pid)
            || !canonical_sender(control)
            || control == sender
        {
            return Err(INVALID.into());
        }
        let reply = self.bus_call("GetConnectionCredentials", &(sender,), started)?;
        crate::bus::require_sender(&reply, "org.freedesktop.DBus", "GetConnectionCredentials")
            .map_err(|_| INVALID)?;
        if reply.body().signature() != <Properties as zbus::Type>::SIGNATURE
            || reply.header().unix_fds() != Some(1)
            || reply.data().fds().len() != 1
            || reply.body().len() > 16384
        {
            return Err(INVALID.into());
        }
        let mut credentials: Properties = reply.body().deserialize().map_err(|_| INVALID)?;
        if credentials.len() > 32
            || property::<u32>(&credentials, "UnixUserID")? != uid
            || property::<u32>(&credentials, "ProcessID")? != pid
        {
            return Err(INVALID.into());
        }
        let descriptor = zbus::Fd::try_from(credentials.remove("ProcessFD").ok_or(INVALID)?)
            .map_err(|_| INVALID)?;
        let process: OwnedFd = descriptor.try_into().map_err(|_| INVALID)?;
        require_pid(&process, pid)?;
        let logind: String = self
            .bus_call("GetNameOwner", &("org.freedesktop.login1",), started)?
            .body()
            .deserialize()
            .map_err(|_| INVALID)?;
        if !canonical_sender(&logind)
            || self.connection_credentials(&logind, started)?.0 != 0
            || self.connection_credentials(sender, started)? != (uid, pid)
        {
            return Err(INVALID.into());
        }
        require_pid(&process, pid)?;
        crate::bus::batch_budget(started.elapsed())?;
        Ok(NativeNetworkOrigin {
            server_guid: server_guid.to_owned(),
            control: control.to_owned(),
            sender: sender.to_owned(),
            pid,
            uid,
            logind,
            process: Arc::new(process),
        })
    }

    pub(super) fn require_network_login(
        &self,
        origin: &NativeNetworkOrigin,
        owner: &str,
        path: &OwnedObjectPath,
        started: Instant,
    ) -> Result<(), String> {
        origin.live()?;
        if self.connection.server_guid().as_str() != origin.server_guid
            || self.connection.unique_name().map(|name| name.as_str())
                != Some(origin.control.as_str())
            || owner != origin.logind
            || self.connection_credentials(&origin.sender, started)? != (origin.uid, origin.pid)
        {
            return Err(INVALID.into());
        }
        let actual: OwnedObjectPath = self
            .call(
                owner,
                "/org/freedesktop/login1",
                "org.freedesktop.login1.Manager",
                "GetSessionByPID",
                &(origin.pid,),
                started,
            )?
            .body()
            .deserialize()
            .map_err(|_| INVALID)?;
        if &actual != path {
            return Err(INVALID.into());
        }
        origin.live()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pin_excludes_recycled_foreign_and_exited_callers() {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let mut child = std::process::Command::new("/usr/bin/sleep")
            .arg("3")
            .spawn()
            .unwrap_or_else(|e| unreachable!("{e}"));
        let pid = child.id();
        let process = pidfd_open(
            Pid::from_raw(pid as i32).unwrap_or_else(|| unreachable!()),
            PidfdFlags::empty(),
        )
        .unwrap_or_else(|e| unreachable!("{e}"));
        assert!(require_pid(&process, pid).is_ok());
        assert!(require_pid(&process, std::process::id()).is_err());
        let ordinary = fs::File::open("/dev/null").unwrap_or_else(|e| unreachable!("{e}"));
        assert!(require_pid(&ordinary.into(), pid).is_err());
        assert!(child.kill().is_ok());
        assert!(child.wait().is_ok());
        assert!(require_pid(&process, pid).is_err());
        assert!(canonical_sender(":1.0"));
        for name in [
            ":1.00",
            ":1.",
            ":2.42",
            "org.linura.Authority1",
            ":1.1.1",
            ":1.-1",
        ] {
            assert!(!canonical_sender(name));
        }
    }
}
