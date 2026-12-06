//! Handles reading and interpreting the time of day from the system.
//!
//! Times are local, but do not respect a daylight saving time transition that occurs while the
//! server is running.

// Note: The DST transition issue is because `localtime_r` is called once at construction to cache
// the offset from UTC followed by a UTC-based `clock_gettime` call with each subsequent read.
//
// Alternatives not chosen and why, in case motivations change in the future:
// - Calling `localtime_r` every time would mean the time is always correct even across DST
//   transitions, but it reads the `TZ` environment variable internally, creating a data race if
//   another thread modifies the environment concurrently. Covering that case twice a year would not
//   be worth the cost given that the server is not meant to be running somewhere 24/7.
// - Using only UTC or offsets from a startup time of zero would sidestep the problem, but would
//   sacrifice readability for unnecessary robustness.
// - Using `jiff` or `chrono` would be the "real" solution, but would go against the project's
//   philosophy of hand-rolling a lesser but sufficient version for learning and demonstration
//   purposes.

use {
    std::{io, mem, time::Duration},
    typenet_utils::{
        error::{TraceableResult, ensure},
        sys::should_return_0,
        try_ops::TryAdd as _,
    },
};

/// A clock that reads the current local time of day.
///
/// Reads the system's wall clock directly, so it agrees with other tools that do the same (such as
/// `tcpdump`), including when NTP adjusts the clock. However, the local time zone's offset from UTC
/// is fixed at construction, so if a daylight saving time transition happens while the clock is in
/// use, subsequent times are off by the size of the transition until the clock is reconstructed.
#[derive(Clone, Copy)]
pub struct LocalClock {
    utc_offset_secs: i64,
}

impl LocalClock {
    /// Creates a clock using the local time zone's current offset from UTC, including any daylight
    /// saving time adjustment in effect at the moment.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the current time or the local time zone's offset could not be determined.
    #[expect(unsafe_code, reason = "libc call to convert a UTC time to local time")]
    pub fn new() -> TraceableResult<Self> {
        // SAFETY: All fields of `tm` have valid all-zero bit patterns (including `tm_zone`, a
        // pointer for which null is valid).
        let mut tm: libc::tm = unsafe { mem::zeroed() };

        let unix_secs = Self::realtime_now()?.tv_sec;

        ensure(
            // SAFETY: `&raw const unix_secs` is a valid, aligned pointer to an initialized
            // `time_t`, and `&raw mut tm` is a valid, aligned, writable pointer to an owned `tm`
            // on the stack.
            //
            // `localtime_r` may also read the `TZ` environment variable, which would be a data
            // race if another thread modified the environment concurrently. Rust makes modifying
            // the environment `unsafe` so that the modifying code is responsible for ruling out
            // concurrent readers like this one, and nothing in this crate modifies the
            // environment. Additionally, the server binary constructs its clock before spawning
            // any worker threads.
            !unsafe { libc::localtime_r(&raw const unix_secs, &raw mut tm) }.is_null(),
            io::Error::last_os_error,
        )?;

        Ok(Self { utc_offset_secs: to_rust_i64(tm.tm_gmtoff) })
    }

    /// Reads the current local time of day as a duration since local midnight.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the current time could not be read or converted.
    pub(crate) fn time_of_day(self) -> TraceableResult<Duration> {
        let now = Self::realtime_now()?;
        self.since_local_midnight(to_rust_i64(now.tv_sec), to_rust_i64(now.tv_nsec))
    }

    /// Reads the current wall clock time as seconds and nanoseconds since the Unix epoch in UTC.
    #[expect(unsafe_code, reason = "libc call to read the realtime clock")]
    fn realtime_now() -> io::Result<libc::timespec> {
        // SAFETY: All fields of `timespec` have valid all-zero bit patterns.
        let mut ts: libc::timespec = unsafe { mem::zeroed() };

        // SAFETY: `CLOCK_REALTIME` is a valid clock ID, and `&raw mut ts` is a valid, aligned,
        // writable pointer to an owned `timespec` on the stack.
        should_return_0(unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &raw mut ts) })?;

        Ok(ts)
    }

    /// Computes the local time of day as a duration since local midnight given `secs` and `nanos`
    /// since the Unix epoch.
    fn since_local_midnight(self, secs: i64, nanos: i64) -> TraceableResult<Duration> {
        const SECS_PER_DAY: i64 = 60 * 60 * 24;

        Ok(Duration::new(
            secs.try_add(self.utc_offset_secs)?
                .rem_euclid(SECS_PER_DAY)
                .try_into()?,
            nanos.try_into()?,
        ))
    }
}

/// Converts `x` into a Rust `i64`.
///
/// Although C `long` and `time_t` are both already `i64` on every mainstream 64-bit Linux ABI, this
/// improves portability because one or both of them may be `i32` on more obscure platforms.
fn to_rust_i64(x: impl Into<i64>) -> i64 { x.into() }

#[cfg(test)]
mod tests {
    use {
        super::*,
        pretty_assertions::{assert_eq, assert_matches},
    };

    /// Converts hours and minutes to seconds at compile time.
    const fn hr_min_to_sec<const H: i64, const M: i64>() -> i64 { const { H * 60 * 60 + M * 60 } }

    /// An arbitrary midnight in UTC (exactly 20,000 days after the Unix epoch).
    const UTC_MIDNIGHT: i64 = 20_000 * hr_min_to_sec::<24, 0>();

    #[test]
    fn matches_utc_with_zero_offset() -> TraceableResult {
        let clock = LocalClock { utc_offset_secs: 0 };

        assert_eq!(
            clock.since_local_midnight(UTC_MIDNIGHT + 3725, 7_000_000)?,
            Duration::new(3725, 7_000_000),
        );

        Ok(())
    }

    #[test]
    fn wraps_past_midnight_with_positive_offset() -> TraceableResult {
        // 23:30 UTC in UTC+9 is 08:30 the next day
        let clock = LocalClock { utc_offset_secs: hr_min_to_sec::<9, 0>() };

        assert_eq!(
            clock.since_local_midnight(UTC_MIDNIGHT + hr_min_to_sec::<23, 30>(), 0)?,
            Duration::from_mins(8 * 60 + 30),
        );

        Ok(())
    }

    #[test]
    fn wraps_before_midnight_with_negative_offset() -> TraceableResult {
        // 00:30 UTC in UTC-8 is 16:30 the previous day
        let clock = LocalClock { utc_offset_secs: hr_min_to_sec::<-8, 0>() };

        assert_eq!(
            clock.since_local_midnight(UTC_MIDNIGHT + hr_min_to_sec::<0, 30>(), 0)?,
            Duration::from_mins(16 * 60 + 30)
        );

        Ok(())
    }

    #[test]
    fn wrapping_before_epoch_is_valid() -> TraceableResult {
        // 00:30 UTC on the day of the Unix epoch in UTC-8 is 16:30 the previous day, in 1969
        let clock = LocalClock { utc_offset_secs: hr_min_to_sec::<-8, 0>() };

        assert_eq!(
            clock.since_local_midnight(hr_min_to_sec::<0, 30>(), 0)?,
            Duration::from_mins(16 * 60 + 30)
        );

        Ok(())
    }

    #[test]
    fn err_on_overflow() {
        let clock = LocalClock { utc_offset_secs: 1 };

        assert_matches!(
            clock.since_local_midnight(i64::MAX, 0),
            Err(e) if e.to_string().contains("overflowed"),
        );
    }
}
