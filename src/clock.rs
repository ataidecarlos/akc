use std::time::{Duration, Instant, SystemTime};

pub trait Clock: Send + Sync {
    fn wall_now(&self) -> SystemTime;
    fn monotonic_now(&self) -> Duration;
}

pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic_now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Deadline that expires at the earlier of a wall-clock and a monotonic instant.
#[derive(Clone, Copy, Debug)]
pub struct Deadline {
    wall: SystemTime,
    monotonic: Duration,
}

impl Deadline {
    pub fn after(clock: &dyn Clock, duration: Duration) -> Self {
        let wall = clock
            .wall_now()
            .checked_add(duration)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let monotonic = clock.monotonic_now().saturating_add(duration);
        Self { wall, monotonic }
    }

    pub fn expired(&self, clock: &dyn Clock) -> bool {
        clock.wall_now() >= self.wall || clock.monotonic_now() >= self.monotonic
    }

    pub fn remaining(&self, clock: &dyn Clock) -> Option<Duration> {
        if self.expired(clock) {
            return None;
        }
        let wall_remaining = self
            .wall
            .duration_since(clock.wall_now())
            .unwrap_or(Duration::ZERO);
        let monotonic_remaining = self
            .monotonic
            .checked_sub(clock.monotonic_now())
            .unwrap_or(Duration::ZERO);
        Some(wall_remaining.min(monotonic_remaining))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct FakeClock {
        wall: Mutex<SystemTime>,
        monotonic: Mutex<Duration>,
    }

    impl FakeClock {
        fn new() -> Self {
            Self {
                wall: Mutex::new(SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)),
                monotonic: Mutex::new(Duration::ZERO),
            }
        }

        fn advance_wall(&self, delta: Duration) {
            let mut wall = self.wall.lock().unwrap();
            *wall += delta;
        }

        fn rewind_wall(&self, delta: Duration) {
            let mut wall = self.wall.lock().unwrap();
            *wall -= delta;
        }

        fn advance_monotonic(&self, delta: Duration) {
            let mut mono = self.monotonic.lock().unwrap();
            *mono += delta;
        }
    }

    impl Clock for FakeClock {
        fn wall_now(&self) -> SystemTime {
            *self.wall.lock().unwrap()
        }

        fn monotonic_now(&self) -> Duration {
            *self.monotonic.lock().unwrap()
        }
    }

    const DURATION: Duration = Duration::from_secs(8 * 60 * 60);

    #[test]
    fn not_expired_until_both_reach_deadline() {
        let clock = FakeClock::new();
        let deadline = Deadline::after(&clock, DURATION);
        assert!(!deadline.expired(&clock));
        assert_eq!(deadline.remaining(&clock), Some(DURATION));

        clock.advance_wall(Duration::from_secs(60));
        clock.advance_monotonic(Duration::from_secs(60));
        assert_eq!(
            deadline.remaining(&clock),
            Some(DURATION - Duration::from_secs(60))
        );
    }

    #[test]
    fn clock_forward_shortens_remaining_and_expires() {
        let clock = FakeClock::new();
        let deadline = Deadline::after(&clock, DURATION);
        clock.advance_wall(DURATION + Duration::from_secs(1));
        assert!(deadline.expired(&clock));
        assert_eq!(deadline.remaining(&clock), None);
    }

    #[test]
    fn clock_back_does_not_extend_monotonic_deadline() {
        let clock = FakeClock::new();
        let deadline = Deadline::after(&clock, DURATION);
        clock.rewind_wall(Duration::from_secs(3600));
        clock.advance_monotonic(DURATION - Duration::from_secs(10));
        assert_eq!(deadline.remaining(&clock), Some(Duration::from_secs(10)));
        clock.advance_monotonic(Duration::from_secs(11));
        assert!(deadline.expired(&clock));
    }

    #[test]
    fn monotonic_forward_expires_even_if_clock_moves_back() {
        let clock = FakeClock::new();
        let deadline = Deadline::after(&clock, DURATION);
        clock.rewind_wall(Duration::from_secs(10_000));
        clock.advance_monotonic(DURATION);
        assert!(deadline.expired(&clock));
    }

    #[test]
    fn wall_clock_back_at_start_takes_earlier_remaining_of_both() {
        let clock = FakeClock::new();
        let deadline = Deadline::after(&clock, DURATION);
        clock.rewind_wall(Duration::from_secs(5 * 60 * 60));
        // Wall deadline is now 13h away, monotonic is still 8h away.
        assert_eq!(deadline.remaining(&clock), Some(DURATION));
        clock.advance_wall(Duration::from_secs(2 * 60 * 60));
        // Wall is now 11h away; monotonic is still 8h away.
        assert_eq!(deadline.remaining(&clock), Some(DURATION));
    }
}
