//! Disposable guest only. A one-request metadata observer with no service,
//! effect port, filesystem path argument or persistent installation.
#![forbid(unsafe_code)]
use linura_linux_observation::removable_storage_namespace::{
    MountNamespaceIdentity, ProcessScope, RawReference, observe_raw_reference,
};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

fn confined(status: &str) -> bool {
    // CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE for procfs access checks.
    // The guest supervisor separately denies tracing and memory syscalls.
    let caps = (1_u64 << 2) | (1_u64 << 19);
    let value = |key: &str, radix| {
        let mut fields = status.lines().filter_map(|line| line.strip_prefix(key));
        let result = u64::from_str_radix(fields.next()?.trim(), radix).ok()?;
        fields.next().is_none().then_some(result)
    };
    ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"]
        .iter()
        .all(|k| value(k, 16) == Some(caps))
        && value("NoNewPrivs:", 10) == Some(1)
        && value("Seccomp:", 10) == Some(2)
}

fn main() -> Result<(), &'static str> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let deny = "independent observation unavailable";
    if std::env::args_os().len() != 1
        || rustix::process::getuid().is_root()
        || rustix::process::getuid() != rustix::process::geteuid()
        || !confined(&std::fs::read_to_string("/proc/self/status").map_err(|_| deny)?)
    {
        return Err(deny);
    }
    let mut input = [0u8; 48];
    let mut reader = std::io::stdin().lock();
    reader.read_exact(&mut input).map_err(|_| deny)?;
    if reader.read(&mut [0]).map_err(|_| deny)? != 0 {
        return Err(deny);
    }
    let mut fields = input.as_chunks::<8>().0.iter().copied();
    let mut next = || {
        fields
            .next()
            .map(u64::from_be_bytes)
            .filter(|v| *v != 0)
            .ok_or(deny)
    };
    let subject = ProcessScope {
        pid: u32::try_from(next()?).map_err(|_| deny)?,
        start_ticks: next()?,
        namespace: MountNamespaceIdentity {
            device: next()?,
            inode: next()?,
        },
    };
    let ns = std::fs::metadata("/proc/thread-self/ns/mnt").map_err(|_| deny)?;
    if (ns.dev(), ns.ino()) == (subject.namespace.device, subject.namespace.inode) {
        return Err(deny);
    }
    let result = observe_raw_reference(subject, next()?, next()?, deadline).map_err(|_| deny)?;
    let byte = match result {
        RawReference::Observed => b'R',
        RawReference::NotObservedInSubject => b'0',
    };
    std::io::stdout().write_all(&[byte]).map_err(|_| deny)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_capabilities_and_sandbox_are_required() {
        let status = "CapInh: 80004\nCapPrm: 80004\nCapEff: 80004\nCapBnd: 80004\nCapAmb: 80004\nNoNewPrivs: 1\nSeccomp: 2\n";
        assert!(confined(status));
        for other in [
            status.replace("80004", "80005"),
            status.replace("80004", "4"),
            status.replace("Seccomp: 2", "Seccomp: 0"),
            status.replace("NoNewPrivs: 1", "NoNewPrivs: 0"),
            format!("{status}CapEff: 80004\n"),
        ] {
            assert!(!confined(&other));
        }
    }
}
