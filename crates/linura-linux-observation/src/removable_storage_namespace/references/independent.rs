//! Cross-namespace metadata only. Never enter another namespace or duplicate
//! a foreign descriptor. An absent reference in one process is not exclusion.
use super::super::{MountNamespaceIdentity, ProcessMountPin};
use super::{
    BTreeMap, Devices, Instant, MAX_GROUP_REFERENCES, OwnedFd, ProviderError, Reference,
    check_time, descriptor_table, kernel_entry, process_tasks, task_identity, thread_ids, unknown,
};
use crate::removable_storage_kernel_device::PinnedAttribute;
use rustix::fs::{self, OFlags};

/// A selector for corroboration only. The supervisor must pin the intended
/// subject independently through the exchange. No part is authorization.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ProcessScope {
    pub pid: u32,
    pub start_ticks: u64,
    pub namespace: MountNamespaceIdentity,
}

impl std::fmt::Debug for ProcessScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessScope").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawReference {
    Observed,
    NotObservedInSubject,
}

type TaskTable = BTreeMap<u32, (u64, BTreeMap<u32, Reference>)>;

impl ProcessScope {
    fn check(&self, pin: &ProcessMountPin, deadline: Instant) -> Result<(), ProviderError> {
        check_time(deadline)?;
        if self.pid != pin.pid
            || self.start_ticks != pin.start
            || self.namespace != pin.current()?
        {
            return Err(unknown());
        }
        pin.mounts.require_quiet()
    }

    fn sample(&self, tasks: &OwnedFd, deadline: Instant) -> Result<TaskTable, ProviderError> {
        let ids = thread_ids(tasks, self.pid, deadline)?;
        let mut budget = MAX_GROUP_REFERENCES;
        let mut result = BTreeMap::new();
        // Keep only identity metadata for equality and conflict checks.
        // The worker has a separate, stricter view including mappings.
        let empty = Devices::new();
        for &tid in &ids {
            check_time(deadline)?;
            let dir = kernel_entry(tasks, &tid.to_string(), OFlags::DIRECTORY)?;
            let start = task_identity(&dir, tid, self.namespace)?;
            if tid == self.pid && start != self.start_ticks {
                return Err(unknown());
            }
            let table = descriptor_table(&dir, &empty, deadline)?;
            budget = budget.checked_sub(table.len()).ok_or_else(unknown)?;
            if task_identity(&dir, tid, self.namespace)? != start {
                return Err(unknown());
            }
            result.insert(tid, (start, table));
        }
        if thread_ids(tasks, self.pid, deadline)? != ids {
            return Err(unknown());
        }
        Ok(result)
    }
}

fn compare(
    first: &TaskTable,
    second: &TaskTable,
    device: u64,
) -> Result<RawReference, ProviderError> {
    if first.is_empty() || first != second {
        return Err(unknown());
    }
    let target = (fs::major(device), fs::minor(device));
    if first
        .values()
        .any(|(_, fds)| fds.values().any(|r| r.block == Some(target)))
    {
        Ok(RawReference::Observed)
    } else {
        Ok(RawReference::NotObservedInSubject)
    }
}

/// Corroborate a reference to one physical whole disk in one pinned task
/// group. This cannot vouch for other devices, processes or future opens.
pub fn observe_raw_reference(
    subject: ProcessScope,
    device: u64,
    disk_sequence: u64,
    deadline: Instant,
) -> Result<RawReference, ProviderError> {
    check_time(deadline)?;
    let disk = PinnedAttribute::whole_disk(device, disk_sequence)?;
    let pin = ProcessMountPin::pin(subject.pid)?;
    subject.check(&pin, deadline)?;
    let (_process, tasks) = process_tasks(subject.pid)?;
    let first = subject.sample(&tasks, deadline)?;
    subject.check(&pin, deadline)?;
    let second = subject.sample(&tasks, deadline)?;
    let result = compare(&first, &second, device)?;
    disk.check()?;
    subject.check(&pin, deadline)?;
    check_time(deadline)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn only_a_stable_raw_reference_matches_even_in_a_nonleader() {
        let table = |dev| {
            BTreeMap::from([
                (8, (45, BTreeMap::new())),
                (
                    9,
                    (
                        46,
                        BTreeMap::from([(
                            3,
                            Reference {
                                mount: 3,
                                inode: 4,
                                backing: (8, 16),
                                block: dev,
                            },
                        )]),
                    ),
                ),
            ])
        };
        let disk = fs::makedev(8, 16);
        let matching = table(Some((8, 16)));
        assert_eq!(
            compare(&matching, &matching, disk),
            Ok(RawReference::Observed)
        );
        for other in [table(None), table(Some((8, 17)))] {
            assert_eq!(
                compare(&other, &other, disk),
                Ok(RawReference::NotObservedInSubject)
            );
            assert!(compare(&matching, &other, disk).is_err());
        }
        assert!(compare(&BTreeMap::new(), &BTreeMap::new(), disk).is_err());
    }

    #[test]
    fn subject_pin_rejects_replaced_and_expired_scope() -> Result<(), ProviderError> {
        let pin = ProcessMountPin::pin(std::process::id())?;
        let scope = ProcessScope {
            pid: pin.pid,
            start_ticks: pin.start,
            namespace: pin.current()?,
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        scope.check(&pin, deadline)?;
        assert!(scope.check(&pin, Instant::now()).is_err());
        for selector in [
            ProcessScope {
                pid: scope.pid + 1,
                ..scope
            },
            ProcessScope {
                start_ticks: scope.start_ticks + 1,
                ..scope
            },
            ProcessScope {
                namespace: MountNamespaceIdentity {
                    inode: scope.namespace.inode ^ 1,
                    ..scope.namespace
                },
                ..scope
            },
        ] {
            assert!(selector.check(&pin, deadline).is_err());
        }
        Ok(())
    }
}
