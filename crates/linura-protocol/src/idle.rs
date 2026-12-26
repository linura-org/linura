//! Own-login advisory reports only. Neither type is a grant or an effect request.
use linura_core::SessionEpoch;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeIdleStatus {
    pub epoch: SessionEpoch,
    pub seat: String,
    pub idle_hint: bool,
    pub changed_monotonic_us: u64,
}

impl NativeIdleStatus {
    pub fn validate(&self) -> Result<(), String> {
        if self.epoch.uid() == 0
            || self.seat.is_empty()
            || self.seat.len() > 64
            || matches!(self.seat.as_str(), "auto" | "self" | "current")
            || !self
                .seat
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            || ((self.idle_hint || self.changed_monotonic_us != 0)
                && self.changed_monotonic_us < self.epoch.created_monotonic_us())
        {
            return Err("invalid native idle diagnostic".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdleAdvisoryPreference {
    pub seconds: u32,
    pub revision: u64,
}

impl IdleAdvisoryPreference {
    pub fn validate_seconds(seconds: u32) -> Result<(), String> {
        if !(60..=3600).contains(&seconds) || !seconds.is_multiple_of(60) {
            return Err("advisory threshold must be one to sixty whole minutes".into());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        Self::validate_seconds(self.seconds)?;
        if self.revision > i64::MAX as u64 || (self.revision == 0 && self.seconds != 300) {
            return Err("invalid advisory threshold or revision".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_core::ResourceId;

    #[test]
    fn idle_reports_bind_seat_and_original_login_time() -> Result<(), Box<dyn std::error::Error>> {
        let epoch = SessionEpoch::from_resource(&ResourceId::new(
            "session:epoch:11111111-1111-4111-8111-111111111111:1000:c2:42",
        )?)?;
        let mut status = NativeIdleStatus {
            epoch,
            seat: "seat0".into(),
            idle_hint: false,
            changed_monotonic_us: 0,
        };
        status.validate()?;
        status.idle_hint = true;
        assert!(status.validate().is_err());
        status.changed_monotonic_us = 41;
        assert!(status.validate().is_err());
        status.changed_monotonic_us = 42;
        status.validate()?;
        for seat in ["", "self", "seat 0", "seat0\n", &"x".repeat(65)] {
            status.seat = seat.into();
            assert!(status.validate().is_err());
        }
        Ok(())
    }

    #[test]
    fn idle_default_is_unique_and_bounds_are_exact() {
        for (seconds, revision) in [(0, 1), (61, 1), (3601, 1), (600, 0), (300, u64::MAX)] {
            assert!(
                IdleAdvisoryPreference { seconds, revision }
                    .validate()
                    .is_err()
            );
        }
        for (seconds, revision) in [(60, 1), (300, 0), (3600, i64::MAX as u64)] {
            assert!(
                IdleAdvisoryPreference { seconds, revision }
                    .validate()
                    .is_ok()
            );
        }
    }
}
