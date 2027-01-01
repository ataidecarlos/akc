use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::clock::{Clock, Deadline};
use crate::crypto::KEY_LEN;

pub const APPROVAL_DURATION: Duration = Duration::from_secs(8 * 60 * 60);

struct Approval {
    project_id: [u8; 16],
    key: Zeroizing<[u8; KEY_LEN]>,
    deadline: Deadline,
}

pub struct ApprovedProject {
    pub id: [u8; 16],
    pub key: Zeroizing<[u8; KEY_LEN]>,
}

struct StoreInner {
    approvals: HashMap<String, Approval>,
    generation: u64,
}

pub struct ApprovalStore {
    inner: Mutex<StoreInner>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(StoreInner {
                approvals: HashMap::new(),
                generation: 0,
            }),
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, StoreInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn generation(&self) -> u64 {
        self.lock_inner().generation
    }

    /// Grants only if `lock` has not run since the approval request arrived. Checking the generation
    /// and inserting happen under the same store lock so a concurrent `lock` either wins completely
    /// (the key is dropped here) or happens after the grant and then clears it.
    pub fn grant_if_generation(
        &self,
        project: String,
        project_id: [u8; 16],
        key: Zeroizing<[u8; KEY_LEN]>,
        deadline: Deadline,
        expected_generation: u64,
    ) -> bool {
        let mut inner = self.lock_inner();
        if inner.generation != expected_generation {
            return false;
        }
        inner.approvals.insert(
            project,
            Approval {
                project_id,
                key,
                deadline,
            },
        );
        true
    }

    /// Drops every expired key immediately. Called periodically by the daemon, not only on use.
    pub fn purge_expired(&self, clock: &dyn Clock) -> usize {
        let mut inner = self.lock_inner();
        let before = inner.approvals.len();
        inner
            .approvals
            .retain(|_, approval| !approval.deadline.expired(clock));
        before - inner.approvals.len()
    }

    pub fn get_approval(&self, project: &str, clock: &dyn Clock) -> Option<ApprovedProject> {
        let mut inner = self.lock_inner();
        let expired = inner
            .approvals
            .get(project)
            .is_some_and(|approval| approval.deadline.expired(clock));
        if expired {
            inner.approvals.remove(project);
            return None;
        }
        inner
            .approvals
            .get(project)
            .map(|approval| ApprovedProject {
                id: approval.project_id,
                key: Zeroizing::new(*approval.key),
            })
    }

    pub fn rekey_approval(
        &self,
        project: &str,
        project_id: &[u8; 16],
        old_key: &[u8; KEY_LEN],
        new_key: Zeroizing<[u8; KEY_LEN]>,
    ) -> bool {
        let mut inner = self.lock_inner();
        let Some(approval) = inner.approvals.get_mut(project) else {
            return false;
        };
        if approval.project_id != *project_id || *approval.key != *old_key {
            return false;
        }
        approval.key = new_key;
        true
    }

    pub fn status(&self, clock: &dyn Clock) -> Vec<(String, u64)> {
        self.purge_expired(clock);
        let inner = self.lock_inner();
        let mut items: Vec<(String, u64)> = inner
            .approvals
            .iter()
            .filter_map(|(project, approval)| {
                let remaining = approval.deadline.remaining(clock)?;
                let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
                Some((project.clone(), secs))
            })
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        items
    }

    pub fn lock(&self) {
        let mut inner = self.lock_inner();
        inner.approvals.clear();
        inner.generation = inner.generation.wrapping_add(1);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock_inner().approvals.len()
    }
}

impl Default for ApprovalStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Small non-blocking concurrency limiter used for approval requests and connections.
pub struct Slots {
    capacity: usize,
    in_use: AtomicUsize,
}

pub struct SlotGuard {
    slots: Arc<Slots>,
}

impl Slots {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            in_use: AtomicUsize::new(0),
        })
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<SlotGuard> {
        let mut current = self.in_use.load(Ordering::Acquire);
        loop {
            if current >= self.capacity {
                return None;
            }
            match self.in_use.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(SlotGuard {
                        slots: Arc::clone(self),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.slots.in_use.fetch_sub(1, Ordering::Release);
    }
}

const DELAY_STEPS_SECS: [u64; 6] = [1, 2, 4, 8, 16, 30];

pub struct Backoff {
    failures: AtomicU64,
    next_allowed_micros: AtomicU64,
}

impl Backoff {
    pub fn new() -> Self {
        Self {
            failures: AtomicU64::new(0),
            next_allowed_micros: AtomicU64::new(0),
        }
    }

    pub fn delay_for_failures(failures: u64) -> Duration {
        if failures == 0 {
            return Duration::ZERO;
        }
        let index = usize::try_from(failures.saturating_sub(1))
            .unwrap_or(usize::MAX)
            .min(DELAY_STEPS_SECS.len() - 1);
        Duration::from_secs(DELAY_STEPS_SECS[index])
    }

    pub fn wait_time(&self, now: Duration) -> Duration {
        let next = Duration::from_micros(self.next_allowed_micros.load(Ordering::SeqCst));
        next.checked_sub(now).unwrap_or(Duration::ZERO)
    }

    pub fn record_failure(&self, now: Duration) -> Duration {
        let failures = self.failures.fetch_add(1, Ordering::SeqCst) + 1;
        let delay = Self::delay_for_failures(failures);
        let next = now
            .saturating_add(delay)
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        self.next_allowed_micros.store(next, Ordering::SeqCst);
        delay
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::SeqCst);
        self.next_allowed_micros.store(0, Ordering::SeqCst);
    }

    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::SeqCst)
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::SystemTime;

    use super::*;

    struct TestClock {
        wall: SystemTime,
        mono: Duration,
    }

    impl Clock for TestClock {
        fn wall_now(&self) -> SystemTime {
            self.wall
        }

        fn monotonic_now(&self) -> Duration {
            self.mono
        }
    }

    fn store_with_key() -> (ApprovalStore, TestClock) {
        let clock = TestClock {
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000),
            mono: Duration::from_secs(100),
        };
        let store = ApprovalStore::new();
        let deadline = Deadline::after(&clock, APPROVAL_DURATION);
        let generation = store.generation();
        assert!(store.grant_if_generation(
            "web".into(),
            [3u8; 16],
            Zeroizing::new([7u8; KEY_LEN]),
            deadline,
            generation,
        ));
        (store, clock)
    }

    #[test]
    fn approval_survives_until_deadline_then_is_dropped_without_use() {
        let (store, mut clock) = store_with_key();
        assert_eq!(store.len(), 1);
        assert!(store.get_approval("web", &clock).is_some());
        clock.mono += APPROVAL_DURATION - Duration::from_secs(1);
        assert_eq!(store.purge_expired(&clock), 0);
        assert_eq!(store.len(), 1);
        clock.mono += Duration::from_secs(1);
        assert_eq!(store.purge_expired(&clock), 1);
        assert_eq!(store.len(), 0);
        assert!(store.get_approval("web", &clock).is_none());
    }

    #[test]
    fn status_remaining_uses_earlier_deadline() {
        let (store, mut clock) = store_with_key();
        clock.wall += Duration::from_secs(3 * 60 * 60);
        let status = store.status(&clock);
        assert_eq!(status.len(), 1);
        let (project, remaining) = &status[0];
        assert_eq!(project, "web");
        assert_eq!(*remaining, 5 * 60 * 60);
    }

    #[test]
    fn lock_wipes_every_approval_and_refuses_older_generation() {
        let (store, clock) = store_with_key();
        let old_generation = store.generation();
        let deadline = Deadline::after(&clock, APPROVAL_DURATION);
        assert!(store.grant_if_generation(
            "infra".into(),
            [4u8; 16],
            Zeroizing::new([9u8; KEY_LEN]),
            deadline,
            old_generation,
        ));
        assert_eq!(store.len(), 2);
        store.lock();
        assert_eq!(store.len(), 0);
        assert!(store.get_approval("web", &clock).is_none());
        assert!(store.get_approval("infra", &clock).is_none());

        // An approval that arrived before `lock` must not be grantable after it.
        let new_generation = store.generation();
        assert_ne!(old_generation, new_generation);
        assert!(!store.grant_if_generation(
            "web".into(),
            [5u8; 16],
            Zeroizing::new([1u8; KEY_LEN]),
            deadline,
            old_generation,
        ));
        assert_eq!(store.len(), 0);
        assert!(store.grant_if_generation(
            "web".into(),
            [6u8; 16],
            Zeroizing::new([2u8; KEY_LEN]),
            deadline,
            new_generation,
        ));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn rekey_updates_key_and_keeps_deadline_unless_locked() {
        let (store, mut clock) = store_with_key();
        let before = store.status(&clock);
        let old_key = store.get_approval("web", &clock).unwrap().key;
        assert!(store.rekey_approval("web", &[3u8; 16], &old_key, Zeroizing::new([8u8; KEY_LEN]),));
        let rekeyed = store.get_approval("web", &clock).unwrap();
        assert_eq!(*rekeyed.key, [8u8; KEY_LEN]);
        let after = store.status(&clock);
        assert_eq!(before, after);
        assert!(
            !store.rekey_approval("web", &[3u8; 16], &old_key, Zeroizing::new([9u8; KEY_LEN]),)
        );
        store.lock();
        assert!(!store.rekey_approval(
            "web",
            &[3u8; 16],
            &[8u8; KEY_LEN],
            Zeroizing::new([9u8; KEY_LEN]),
        ));
        assert!(store.get_approval("web", &clock).is_none());
        clock.mono += Duration::from_secs(1);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn slots_refuse_above_capacity_and_release_on_drop() {
        let slots = Slots::new(2);
        let first = slots.try_acquire().unwrap();
        let second = slots.try_acquire().unwrap();
        assert!(slots.try_acquire().is_none());
        drop(first);
        let third = slots.try_acquire().unwrap();
        assert!(slots.try_acquire().is_none());
        drop(second);
        drop(third);
        assert!(slots.try_acquire().is_some());
    }

    #[test]
    fn expiry_also_respected_on_get_even_before_purge_thread_runs() {
        let (store, mut clock) = store_with_key();
        clock.wall += APPROVAL_DURATION;
        assert!(store.get_approval("web", &clock).is_none());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn backoff_grows_caps_at_30_seconds_and_resets_on_success() {
        let backoff = Backoff::new();
        let mut now = Duration::ZERO;
        let expected = [1u64, 2, 4, 8, 16, 30, 30, 30];
        for (i, secs) in expected.into_iter().enumerate() {
            let delay = backoff.record_failure(now);
            assert_eq!(delay, Duration::from_secs(secs), "failure {}", i + 1);
            assert_eq!(backoff.wait_time(now), Duration::from_secs(secs));
            assert_eq!(
                backoff.wait_time(now + Duration::from_secs(secs)),
                Duration::ZERO
            );
            now += Duration::from_secs(secs);
        }
        backoff.record_success();
        assert_eq!(backoff.wait_time(now), Duration::ZERO);
        assert_eq!(
            backoff.record_failure(now),
            Duration::from_secs(1),
            "success must reset the delay"
        );
    }

    #[test]
    fn backoff_after_waiting_out_delay_is_the_longer_one() {
        let backoff = Backoff::new();
        let start = Duration::from_secs(10);
        assert_eq!(backoff.record_failure(start), Duration::from_secs(1));
        let waited = start + backoff.wait_time(start);
        assert_eq!(backoff.wait_time(waited), Duration::ZERO);
        assert_eq!(
            backoff.record_failure(waited),
            Duration::from_secs(2),
            "the next wrong guess after a failed restore must get the longer delay"
        );
    }

    #[test]
    fn backoff_delay_is_held_not_per_connection() {
        let backoff = Arc::new(Backoff::new());
        let now = Duration::from_secs(10);
        backoff.record_failure(now);
        let other = Arc::clone(&backoff);
        assert_eq!(
            other.wait_time(now + Duration::from_millis(250)),
            Duration::from_millis(750)
        );
    }
}
