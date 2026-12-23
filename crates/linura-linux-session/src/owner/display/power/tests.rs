use super::*;
use rustix::fs::{self, FileType, Mode, OFlags};

fn value<T, E: std::fmt::Debug>(value: Result<T, E>) -> T {
    value.unwrap_or_else(|e| unreachable!("{e:?}"))
}
struct Pipe {
    path: std::path::PathBuf,
    read: OwnedFd,
    write: OwnedFd,
}
impl Pipe {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "linura-display-fence-{}-{label}",
            std::process::id()
        ));
        value(fs::mknodat(
            fs::CWD,
            &path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            fs::makedev(0, 0),
        ));
        let read = value(fs::open(
            &path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ));
        let write = value(fs::open(
            &path,
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ));
        Self { path, read, write }
    }
}
impl Drop for Pipe {
    fn drop(&mut self) {
        value(std::fs::remove_file(&self.path));
    }
}

#[test]
fn loss_of_either_real_fifo_peer_permanently_invalidates_the_lease() {
    for (label, read_end) in [("read", true), ("write", false)] {
        let pipe = Pipe::new(label);
        let retained = value(rustix::io::fcntl_dupfd_cloexec(
            if read_end { &pipe.read } else { &pipe.write },
            3,
        ));
        let mut lease = Lease {
            fd: retained,
            valid: true,
        };
        assert!(lease.verify().is_ok());
        // Close both original ends; only the retained side survives.
        drop(pipe);
        assert!(lease.verify().is_err());
        assert!(!lease.valid);
        assert!(lease.verify().is_err());
    }
}

#[test]
fn unexpected_data_cannot_be_drained_to_revive_a_failed_inhibitor() {
    let pipe = Pipe::new("data");
    let mut lease = Lease {
        fd: value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3)),
        valid: true,
    };
    assert!(lease.verify().is_ok());
    value(rustix::io::write(&pipe.write, b"unexpected"));
    assert!(lease.verify().is_err());
    let mut bytes = [0; 32];
    value(rustix::io::read(&pipe.read, &mut bytes));
    assert!(lease.verify().is_err());
}

#[test]
fn lost_peer_cannot_be_reopened_to_renew_the_original_fifo_lifetime() {
    let mut pipe = Pipe::new("reopen");
    let mut lease = Lease {
        fd: value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3)),
        valid: true,
    };
    assert!(lease.verify().is_ok());
    // A separate read descriptor can observe a writer disconnect/reconnect;
    // it must stay invalid even when a later poll again appears quiet.
    let writer = std::mem::replace(
        &mut pipe.write,
        value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3)),
    );
    drop(writer);
    assert!(lease.verify().is_err());
    let _new_writer = value(fs::open(
        &pipe.path,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ));
    assert!(lease.verify().is_err());
}

#[test]
fn non_fifo_and_non_cloexec_handles_never_become_protection() {
    let regular = value(fs::open(
        "/dev/null",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ));
    assert!(
        Lease {
            fd: regular,
            valid: true
        }
        .verify()
        .is_err()
    );
    let pipe = Pipe::new("flags");
    let fd = value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3));
    value(rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty()));
    let mut lease = Lease { fd, valid: true };
    assert!(lease.verify().is_err());
    value(rustix::io::fcntl_setfd(
        &lease.fd,
        rustix::io::FdFlags::CLOEXEC,
    ));
    assert!(lease.verify().is_err());
}

#[test]
fn preparation_missing_unknown_and_wrong_types_fail_closed() {
    use zbus::zvariant::OwnedValue;
    for (sleep, shutdown) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut fields = std::collections::HashMap::from([
            ("PreparingForSleep".to_owned(), OwnedValue::from(sleep)),
            (
                "PreparingForShutdown".to_owned(),
                OwnedValue::from(shutdown),
            ),
        ]);
        assert_eq!(not_preparing(&fields).is_ok(), !sleep && !shutdown);
        fields.remove("PreparingForSleep");
        assert!(not_preparing(&fields).is_err());
        fields.insert("PreparingForSleep".into(), OwnedValue::from(0u32));
        assert!(not_preparing(&fields).is_err());
    }
    let mut fields =
        std::collections::HashMap::from([("PreparingForSleep".into(), OwnedValue::from(false))]);
    assert!(not_preparing(&fields).is_err());
    fields.insert("PreparingForShutdown".into(), OwnedValue::from(0u32));
    assert!(not_preparing(&fields).is_err());
}

#[test]
fn protection_debug_never_exports_native_owner_boot_or_descriptor() {
    let pipe = Pipe::new("debug");
    let fence = NativeDisplayPowerFence {
        dispatch: linura_provider_sdk::ComponentDigest::from_bytes([1; 32]),
        owner: ":1.42".into(),
        boot: value(linura_core::BootId::new(
            "11111111-1111-4111-8111-111111111111",
        )),
        lease: Lease {
            fd: value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3)),
            valid: true,
        },
    };
    assert_eq!(format!("{fence:?}"), "NativeDisplayPowerFence { .. }");
}

#[test]
fn retired_power_absence_is_scope_bound_and_never_releases_another_owners_inhibitor() {
    let dispatch = linura_provider_sdk::ComponentDigest::from_bytes([1; 32]);
    let other = linura_provider_sdk::ComponentDigest::from_bytes([2; 32]);
    let row = (
        "sleep:shutdown".into(),
        "Linura".into(),
        inhibitor_reason(&dispatch),
        "block".into(),
        0,
        17,
    );
    assert!(retired_inhibitor_absent(&[], &dispatch).is_ok());
    assert!(retired_inhibitor_absent(std::slice::from_ref(&row), &dispatch).is_err());
    assert!(retired_inhibitor_absent(std::slice::from_ref(&row), &other).is_ok());
    let mut foreign_name = row.clone();
    foreign_name.1 = "another caller".into();
    assert!(retired_inhibitor_absent(&[foreign_name], &dispatch).is_err());
    let mut foreign_pid = row.clone();
    foreign_pid.5 += 1;
    assert!(retired_inhibitor_absent(&[foreign_pid], &dispatch).is_err());
    assert!(retired_inhibitor_absent(&vec![row.clone(); 33], &other).is_err());
    let mut oversized = row;
    oversized.0 = "a".repeat(4097);
    assert!(retired_inhibitor_absent(&[oversized], &other).is_err());
    let pipe = Pipe::new("retired");
    let original = NativeDisplayPowerFence {
        dispatch,
        owner: ":1.42".into(),
        boot: value(linura_core::BootId::new(
            "11111111-1111-4111-8111-111111111111",
        )),
        lease: Lease {
            fd: value(rustix::io::fcntl_dupfd_cloexec(&pipe.read, 3)),
            valid: true,
        },
    };
    let descriptor = rustix::fd::AsRawFd::as_raw_fd(&original.lease.fd);
    let retired = original.retire();
    assert_eq!(retired.dispatch, dispatch);
    assert!(std::fs::read_link(format!("/proc/self/fd/{descriptor}")).is_err());
    assert_eq!(
        format!("{retired:?}"),
        "NativeDisplayRetiredPowerFence { .. }"
    );
}

#[test]
fn parked_power_probes_wake_on_a_missing_reply_and_cannot_renew_the_budget() {
    use std::time::Duration;

    // The calling thread does not poll the I/O reactor. The same timer used
    // by a live credentials batch must still wake it on a silent peer.
    let remaining = Duration::from_millis(5);
    let started = Instant::now();
    let result = block_on(collect_batch(
        vec![std::future::pending()],
        started + remaining,
        "GetNameOwner",
        |reply| reply.map_err(NativeCallError::label),
    ));
    assert!(result.is_err());
    assert!(started.elapsed() >= remaining);
    let elapsed = crate::bus::PROBE_BUDGET - remaining + started.elapsed();
    assert!(batch_budget(elapsed).is_err());
}

#[test]
fn retained_power_batches_require_both_names_and_the_original_root_connection()
-> Result<(), zbus::Error> {
    use std::collections::HashMap;
    use zbus::{Message, zvariant::OwnedValue};
    let call = Message::method_call("/org/freedesktop/DBus", "GetNameOwner")?.build(&())?;
    let name = |sender: &str, owner: &str| {
        Message::method_return(&call.header())?
            .sender(sender)?
            .build(&(owner,))
    };
    let credentials = |sender: &str, uid: u32, pid: Option<u32>| {
        let mut fields = HashMap::from([("UnixUserID", OwnedValue::from(uid))]);
        if let Some(pid) = pid {
            fields.insert("ProcessID", OwnedValue::from(pid));
        }
        Message::method_return(&call.header())?
            .sender(sender)?
            .build(&fields)
    };
    let service = name(BUS, ":1.31")?;
    let login = name(BUS, ":1.42")?;
    let root = credentials(BUS, 0, Some(99))?;
    let check = |replies| require_power_peers(Some(":1.31"), ":1.42", replies);
    value(check(vec![service.clone(), login.clone(), root.clone()]));
    value(require_power_peers(
        None,
        ":1.42",
        vec![login.clone(), root.clone()],
    ));
    for wrong in [
        credentials(BUS, 1000, Some(99))?,
        credentials(BUS, 0, None)?,
        credentials(":1.42", 0, Some(99))?,
        name(BUS, ":1.42")?,
    ] {
        assert!(check(vec![service.clone(), login.clone(), wrong.clone()]).is_err());
        assert!(require_power_peers(None, ":1.42", vec![login.clone(), wrong]).is_err());
    }
    for wrong in [
        name(BUS, ":1.43")?,
        name(":1.42", ":1.42")?,
        name(BUS, "org.freedesktop.login1")?,
        Message::method_return(&call.header())?
            .sender(BUS)?
            .build(&42_u32)?,
    ] {
        assert!(check(vec![service.clone(), wrong.clone(), root.clone()]).is_err());
        assert!(require_power_peers(None, ":1.42", vec![wrong, root.clone()]).is_err());
    }
    assert!(check(vec![login.clone(), service.clone(), root.clone()]).is_err());
    assert!(check(vec![login.clone(), root.clone()]).is_err());
    assert!(check(vec![name(BUS, ":1.32")?, login.clone(), root.clone()]).is_err());
    assert!(require_power_peers(None, ":1.42", vec![service, login, root]).is_err());
    Ok(())
}
