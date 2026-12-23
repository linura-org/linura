//! Fixed bounded access to retained original protection. Waiting for an
//! existing observation never reacquires a witness or renews an authorization.
use event_listener::{Event, Listener};
use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

pub(super) const BUDGET: Duration = Duration::from_secs(2);
const UNAVAILABLE: &str = "original protection is unavailable";
const EXPIRED: &str = "original protection access timed out";

#[derive(Debug, Default)]
pub(super) struct ProtectionLock<T> {
    value: Mutex<T>,
    released: Event,
}

impl<T> ProtectionLock<T> {
    pub(super) fn new(value: T) -> Self {
        Self {
            value: Mutex::new(value),
            released: Event::new(),
        }
    }

    fn guard<'a>(&'a self, value: MutexGuard<'a, T>) -> ProtectionGuard<'a, T> {
        ProtectionGuard {
            value: Some(value),
            released: &self.released,
        }
    }

    pub(super) fn try_lock(&self) -> Result<ProtectionGuard<'_, T>, &'static str> {
        self.value
            .try_lock()
            .map(|value| self.guard(value))
            .map_err(|_| UNAVAILABLE)
    }
}

pub(super) struct ProtectionGuard<'a, T> {
    value: Option<MutexGuard<'a, T>>,
    released: &'a Event,
}

impl<T> Deref for ProtectionGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value.as_deref().unwrap_or_else(|| unreachable!())
    }
}

impl<T> DerefMut for ProtectionGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.value.as_deref_mut().unwrap_or_else(|| unreachable!())
    }
}

impl<T> Drop for ProtectionGuard<'_, T> {
    fn drop(&mut self) {
        // Release and propagate std::Mutex poisoning before waking waiters.
        drop(self.value.take());
        // A notified waiter can reach its deadline before the next try_lock.
        // Give every registered waiter a chance to retry under its own deadline.
        self.released.notify(usize::MAX);
    }
}

pub(super) fn acquire<T>(
    retained: &ProtectionLock<T>,
    budget: Duration,
) -> Result<ProtectionGuard<'_, T>, &'static str> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or("protection clock unavailable")?;
    let mut listener: Option<event_listener::EventListener> = None;
    loop {
        if Instant::now() >= deadline {
            return Err(EXPIRED);
        }
        match retained.value.try_lock() {
            Ok(value) => {
                let guard = retained.guard(value);
                return if Instant::now() < deadline {
                    Ok(guard)
                } else {
                    Err(EXPIRED)
                };
            }
            Err(TryLockError::Poisoned(_)) => return Err(UNAVAILABLE),
            Err(TryLockError::WouldBlock) => match listener.take() {
                // Register before trying again, so a release between the
                // failed acquisition and the wait cannot be lost.
                None => listener = Some(retained.released.listen()),
                Some(registered) => {
                    if registered.wait_deadline(deadline).is_none() {
                        return Err(EXPIRED);
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn a_waiter_expiring_after_notification_cannot_strand_another_waiter() {
        let retained = ProtectionLock::new(1);
        let guard = retained.try_lock().unwrap_or_else(|_| unreachable!());
        let first = retained.released.listen();
        let second = retained.released.listen();
        drop(guard);

        // The first waiter consumes its notification, then misses its deadline
        // before retrying the mutex. There will be no further unlock.
        assert!(first.discard());
        assert!(second.discard());
        assert!(retained.try_lock().is_ok());
    }

    #[test]
    fn contention_waits_for_the_same_fresh_object_without_resetting_the_budget() {
        let retained = Arc::new(ProtectionLock::new(1));
        let guard = retained.try_lock().unwrap_or_else(|_| unreachable!());
        let probe = retained.clone();
        let worker = std::thread::spawn(move || {
            let mut value =
                acquire(&probe, Duration::from_secs(1)).unwrap_or_else(|_| unreachable!());
            assert_eq!(*value, 2);
            *value = 3;
        });
        // A same-thread conflicting access must be bounded, never deadlock.
        assert!(acquire(&retained, Duration::from_millis(5)).is_err());
        let mut guard = guard;
        *guard = 2;
        drop(guard);
        worker.join().unwrap_or_else(|_| unreachable!());
        assert_eq!(
            *acquire(&retained, Duration::from_secs(1)).unwrap_or_else(|_| unreachable!()),
            3
        );
        assert!(acquire(&retained, Duration::ZERO).is_err());
    }

    #[test]
    fn a_poisoned_release_wakes_a_waiter_to_refuse_access() {
        let retained = Arc::new(ProtectionLock::new(1));
        let ready = Arc::new(Barrier::new(2));
        let peer = Arc::clone(&retained);
        let peer_ready = Arc::clone(&ready);
        let waiter = std::thread::spawn(move || {
            peer_ready.wait();
            acquire(&peer, Duration::from_secs(2)).err()
        });
        let result = std::panic::catch_unwind(|| {
            let _guard = retained.try_lock().unwrap_or_else(|_| unreachable!());
            ready.wait();
            std::panic::resume_unwind(Box::new(()));
        });
        assert!(result.is_err());
        assert_eq!(
            waiter.join().unwrap_or_else(|_| unreachable!()),
            Some(UNAVAILABLE)
        );
    }
}
