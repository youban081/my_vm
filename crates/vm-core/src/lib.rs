//! Pure models only. A state transition is not authorization to execute a guest.
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    EmptyRange,
    AddressOverflow,
    OutOfBounds,
    InvalidLimits,
    InvalidTransition,
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for Error {}

/// Nonempty half-open guest physical address range. Never a host pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestRange {
    start: u64,
    end: u64,
}

impl GuestRange {
    pub fn new(start: u64, length: u64) -> Result<Self, Error> {
        if length == 0 {
            return Err(Error::EmptyRange);
        }
        let end = start.checked_add(length).ok_or(Error::AddressOverflow)?;
        Ok(Self { start, end })
    }

    pub fn checked_offset(self, address: u64, length: u64) -> Result<u64, Error> {
        let request = Self::new(address, length)?;
        if request.start < self.start || request.end > self.end {
            return Err(Error::OutOfBounds);
        }
        Ok(address - self.start)
    }
}

/// Initial single-vCPU development ceiling, not yet enforced by an OS worker.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory_mib: u32,
    pub vcpus: u8,
    pub wall_seconds: u32,
    pub event_capacity: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory_mib: 16,
            vcpus: 1,
            wall_seconds: 30,
            event_capacity: 1024,
        }
    }
}

impl Limits {
    pub fn validate(self) -> Result<Self, Error> {
        if !(16..=512).contains(&self.memory_mib)
            || self.vcpus != 1
            || !(1..=300).contains(&self.wall_seconds)
            || !(1..=4096).contains(&self.event_capacity)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Created,
    Ready,
    Running,
    Paused,
    Stopping,
    Discarding,
    Discarded,
    Quarantined,
}

/// The runtime must additionally gate transitions on real backend evidence.
/// Serialized through &mut self; this model does not manage any OS resources.
#[derive(Debug)]
pub struct Lifecycle {
    state: State,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            state: State::Created,
        }
    }
}

impl Lifecycle {
    pub fn state(&self) -> State {
        self.state
    }

    pub fn transition(&mut self, next: State) -> Result<(), Error> {
        use State::*;
        let allowed = matches!(
            (self.state, next),
            (Created, Ready | Discarding | Quarantined)
                | (Ready, Running | Discarding | Quarantined)
                | (Running, Paused | Stopping | Quarantined)
                | (Paused, Running | Stopping | Quarantined)
                | (Stopping, Discarding | Quarantined)
                | (Discarding, Discarded | Quarantined)
        );
        if !allowed {
            return Err(Error::InvalidTransition);
        }
        self.state = next;
        Ok(())
    }
}

/// Deliberately no public boolean override for unfinished isolation mechanisms.
/// Replace with supervisor-owned, session-bound evidence when implemented.
pub fn launch_blockers() -> &'static [&'static str] {
    &[
        "general analysis is unavailable; the separate experimental Linux input is limited to 64 KiB",
        "the disposable guest supports only a minimal Ubuntu userspace and bounded storage",
        "production account provisioning and independent security review are incomplete",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_reject_overflow_empty_and_boundary_crossings() {
        assert_eq!(GuestRange::new(u64::MAX, 1), Err(Error::AddressOverflow));
        assert_eq!(GuestRange::new(0, 0), Err(Error::EmptyRange));
        let ram = GuestRange::new(0x1000, 0x1000).unwrap();
        assert_eq!(ram.checked_offset(0x1000, 0x1000), Ok(0));
        assert_eq!(ram.checked_offset(0x1fff, 1), Ok(0xfff));
        assert_eq!(ram.checked_offset(0x2000, 1), Err(Error::OutOfBounds));
        assert_eq!(ram.checked_offset(0xfff, 1), Err(Error::OutOfBounds));
        assert_eq!(ram.checked_offset(0x1fff, 2), Err(Error::OutOfBounds));
        assert_eq!(ram.checked_offset(u64::MAX, 2), Err(Error::AddressOverflow));
    }

    #[test]
    fn invalid_limits_are_rejected() {
        assert!(Limits::default().validate().is_ok());
        for limits in [
            Limits {
                memory_mib: 0,
                ..Limits::default()
            },
            Limits {
                memory_mib: 513,
                ..Limits::default()
            },
            Limits {
                vcpus: 2,
                ..Limits::default()
            },
            Limits {
                wall_seconds: 0,
                ..Limits::default()
            },
            Limits {
                wall_seconds: 301,
                ..Limits::default()
            },
            Limits {
                event_capacity: 4097,
                ..Limits::default()
            },
        ] {
            assert!(limits.validate().is_err());
        }
    }

    #[test]
    fn lifecycle_rejects_skipped_cleanup_and_terminal_reuse() {
        let mut vm = Lifecycle::default();
        assert_eq!(vm.transition(State::Running), Err(Error::InvalidTransition));
        assert_eq!(vm.state(), State::Created);
        for next in [
            State::Ready,
            State::Running,
            State::Paused,
            State::Running,
            State::Stopping,
            State::Discarding,
            State::Discarded,
        ] {
            vm.transition(next).unwrap();
        }
        for next in [
            State::Created,
            State::Ready,
            State::Running,
            State::Discarding,
        ] {
            assert!(vm.transition(next).is_err());
        }
    }

    #[test]
    fn uncertain_disposal_quarantines_and_blocks_reuse() {
        let mut vm = Lifecycle::default();
        vm.transition(State::Discarding).unwrap();
        vm.transition(State::Quarantined).unwrap();
        assert!(vm.transition(State::Ready).is_err());
        assert!(vm.transition(State::Discarded).is_err());
    }

    #[test]
    fn unfinished_runtime_cannot_be_approved() {
        assert!(!launch_blockers().is_empty());
    }
}
