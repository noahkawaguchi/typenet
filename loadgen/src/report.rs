use {
    crate::worker::ConnectionOutcome,
    std::{fmt, time::Duration},
    typenet_utils::error::TraceableResult,
};

pub(crate) struct Report {
    pub attempted: usize,
    pub verified: usize,
    pub mismatched: usize,
    pub errored: usize,
    pub bytes_transferred: usize,
    pub wall_time: Duration,
    pub throughput_bytes_per_sec: Option<f64>,
    pub p50: Option<Duration>,
    pub p95: Option<Duration>,
    pub p99: Option<Duration>,
    pub max: Option<Duration>,
    pub server_cpu: Option<Duration>,
    pub server_cpu_pct_of_wall: Option<f64>,
}

impl Report {
    /// Aggregates per-connection outcomes into success/mismatch/error counts, throughput, and
    /// latency percentiles, and relates `server_cpu` (if measured) to `wall_time`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if computing a latency percentile fails (which should never happen).
    #[expect(
        clippy::cast_precision_loss,
        reason = "throughput reporting only needs approximate precision"
    )]
    pub(crate) fn summarize(
        outcomes: &[TraceableResult<ConnectionOutcome>],
        wall_time: Duration,
        server_cpu: Option<Duration>,
    ) -> TraceableResult<Self> {
        let mismatched = outcomes
            .iter()
            .filter(|outcome| outcome.as_ref().is_ok_and(|o| !o.verified))
            .count();

        let errored = outcomes.iter().filter(|outcome| outcome.is_err()).count();

        let successes = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().ok())
            .filter(|outcome| outcome.verified)
            .collect::<Vec<_>>();

        let bytes_transferred = successes
            .iter()
            .fold(0usize, |acc, outcome| acc.saturating_add(outcome.bytes_echoed));

        let mut latencies = successes
            .iter()
            .map(|outcome| outcome.round_trip)
            .collect::<Vec<_>>();

        latencies.sort_unstable();

        let (p50, p95, p99, max) = if latencies.is_empty() {
            (None, None, None, None)
        } else {
            (
                Some(percentile(&latencies, 50)?),
                Some(percentile(&latencies, 95)?),
                Some(percentile(&latencies, 99)?),
                latencies.last().copied(),
            )
        };

        let wall_secs = wall_time.as_secs_f64();

        let throughput_bytes_per_sec =
            (wall_secs > 0.0).then(|| bytes_transferred as f64 / wall_secs);

        let server_cpu_pct_of_wall = (wall_secs > 0.0)
            .then(|| server_cpu.map(|cpu| cpu.as_secs_f64() / wall_secs * 100.0))
            .flatten();

        Ok(Self {
            attempted: outcomes.len(),
            verified: successes.len(),
            mismatched,
            errored,
            bytes_transferred,
            wall_time,
            throughput_bytes_per_sec,
            p50,
            p95,
            p99,
            max,
            server_cpu,
            server_cpu_pct_of_wall,
        })
    }
}

/// Returns the `pct`-th percentile (0-100) of `sorted` by the nearest-rank method, which must be
/// non-empty and already sorted ascending.
///
/// # Errors
///
/// Returns `Err` if `sorted` is empty or the computed index is out of range. (Neither should happen
/// given the constraints above.)
fn percentile(sorted: &[Duration], pct: usize) -> TraceableResult<Duration> {
    let n = sorted.len();

    let index = n.saturating_mul(pct).div_ceil(100).saturating_sub(1);

    sorted
        .get(index)
        .copied()
        .ok_or_else(|| format!("index {index} out of range for {n} latencies").into())
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Attempted connections : {}", self.attempted)?;
        writeln!(f, "Verified echoes       : {}", self.verified)?;
        writeln!(f, "Mismatched echoes     : {}", self.mismatched)?;
        writeln!(f, "Connection errors     : {}", self.errored)?;
        writeln!(f)?;
        writeln!(f, "Bytes transferred     : {}", self.bytes_transferred)?;
        writeln!(f, "Wall time             : {}", fmt_duration(Some(self.wall_time)))?;
        writeln!(f, "Server CPU time       : {}", fmt_duration(self.server_cpu))?;
        writeln!(f, "Server CPU / wall     : {}", fmt_percent(self.server_cpu_pct_of_wall))?;
        writeln!(f, "Throughput            : {}", fmt_throughput(self.throughput_bytes_per_sec))?;
        writeln!(f)?;
        writeln!(f, "Latency p50           : {}", fmt_duration(self.p50))?;
        writeln!(f, "Latency p95           : {}", fmt_duration(self.p95))?;
        writeln!(f, "Latency p99           : {}", fmt_duration(self.p99))?;
        writeln!(f, "Latency max           : {}", fmt_duration(self.max))
    }
}

fn fmt_throughput(bytes_per_sec: Option<f64>) -> String {
    bytes_per_sec.map_or_else(|| "n/a".to_owned(), |b| format!("{:.2} MB/s", b / 1_000_000.0))
}

fn fmt_duration(duration: Option<Duration>) -> String {
    duration.map_or_else(|| "n/a".to_owned(), |d| format!("{d:?}"))
}

fn fmt_percent(percent: Option<f64>) -> String {
    percent.map_or_else(|| "n/a".to_owned(), |p| format!("{p:.1}%"))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        pretty_assertions::{assert_eq, assert_matches},
    };

    /// A connection outcome whose echo was verified if `verified` is `true`.
    const fn outcome(verified: bool, bytes_echoed: usize, round_trip_ms: u64) -> ConnectionOutcome {
        ConnectionOutcome {
            verified,
            bytes_echoed,
            round_trip: Duration::from_millis(round_trip_ms),
        }
    }

    /// Converts each of `millis` to a `Duration`.
    fn durations(millis: impl IntoIterator<Item = u64>) -> Vec<Duration> {
        millis.into_iter().map(Duration::from_millis).collect()
    }

    /// Returns the 50th, 95th, and 99th percentiles of `sorted` in milliseconds.
    fn p50_p95_p99_ms(sorted: &[Duration]) -> TraceableResult<[u128; 3]> {
        Ok([
            percentile(sorted, 50)?.as_millis(),
            percentile(sorted, 95)?.as_millis(),
            percentile(sorted, 99)?.as_millis(),
        ])
    }

    #[test]
    fn single_sample_is_every_percentile() {
        assert_eq!(p50_p95_p99_ms(&durations([7])), Ok([7, 7, 7]));
    }

    #[test]
    fn tail_percentiles_of_two_samples_are_the_slower_one() {
        assert_eq!(p50_p95_p99_ms(&durations([10, 30])), Ok([10, 30, 30]));
    }

    #[test]
    fn percentiles_of_ten_samples_round_up_to_the_next_rank() {
        // p95 of 10 samples is rank 9.5, which rounds up to rank 10 (the slowest)
        assert_eq!(p50_p95_p99_ms(&durations(1..=10)), Ok([5, 10, 10]));
    }

    #[test]
    fn percentiles_of_one_hundred_samples_match_their_rank() {
        assert_eq!(p50_p95_p99_ms(&durations(1..=100)), Ok([50, 95, 99]));
    }

    #[test]
    fn zeroth_percentile_is_the_fastest_sample() {
        assert_eq!(percentile(&durations([10, 20, 30]), 0), Ok(Duration::from_millis(10)));
    }

    #[test]
    fn percentile_of_no_samples_is_an_error() {
        assert_matches!(percentile(&[], 50), Err(e) if e.to_string().contains("out of range"));
    }

    #[test]
    fn counts_outcomes_separately_and_measures_only_verified_ones() -> TraceableResult {
        let report = Report::summarize(
            &[
                Ok(outcome(true, 1_000, 10)),
                Ok(outcome(false, 999, 1)),
                Err("connection refused".into()),
                Ok(outcome(true, 3_000, 30)),
            ],
            Duration::from_secs(1),
            None,
        )?;

        assert_eq!(report.attempted, 4);
        assert_eq!(report.verified, 2);
        assert_eq!(report.mismatched, 1);
        assert_eq!(report.errored, 1);
        assert_eq!(report.bytes_transferred, 4_000, "mismatched bytes should not count");
        assert_eq!(
            report.max,
            Some(Duration::from_millis(30)),
            "the faster mismatched round trip should not count"
        );

        Ok(())
    }

    #[test]
    fn no_verified_outcomes_gives_no_latencies() -> TraceableResult {
        let report = Report::summarize(
            &[Ok(outcome(false, 10, 5)), Err("connection reset".into())],
            Duration::from_secs(1),
            None,
        )?;

        assert_eq!((report.p50, report.p95, report.p99, report.max), (None, None, None, None));

        Ok(())
    }

    #[test]
    fn zero_wall_time_gives_no_rates() -> TraceableResult {
        let report = Report::summarize(
            &[Ok(outcome(true, 1_000, 10))],
            Duration::ZERO,
            Some(Duration::from_millis(5)),
        )?;

        assert_eq!(report.throughput_bytes_per_sec, None, "should not divide by zero");
        assert_eq!(report.server_cpu_pct_of_wall, None, "should not divide by zero");

        Ok(())
    }

    #[test]
    fn displays_each_field_on_its_correct_row() {
        // Every field has a distinct value so that printing a field on the wrong row would fail
        let report = Report {
            attempted: 6,
            verified: 3,
            mismatched: 2,
            errored: 1,
            bytes_transferred: 4_000_000,
            wall_time: Duration::from_secs(2),
            throughput_bytes_per_sec: Some(2_000_000.0),
            p50: Some(Duration::from_millis(10)),
            p95: Some(Duration::from_millis(20)),
            p99: Some(Duration::from_millis(30)),
            max: Some(Duration::from_millis(40)),
            server_cpu: Some(Duration::from_millis(500)),
            server_cpu_pct_of_wall: Some(25.0),
        };

        assert_eq!(
            report.to_string(),
            "Attempted connections : 6\n\
             Verified echoes       : 3\n\
             Mismatched echoes     : 2\n\
             Connection errors     : 1\n\
             \n\
             Bytes transferred     : 4000000\n\
             Wall time             : 2s\n\
             Server CPU time       : 500ms\n\
             Server CPU / wall     : 25.0%\n\
             Throughput            : 2.00 MB/s\n\
             \n\
             Latency p50           : 10ms\n\
             Latency p95           : 20ms\n\
             Latency p99           : 30ms\n\
             Latency max           : 40ms\n"
        );
    }

    #[test]
    fn displays_unavailable_values_as_n_a() {
        let report = Report {
            attempted: 0,
            verified: 0,
            mismatched: 0,
            errored: 0,
            bytes_transferred: 0,
            wall_time: Duration::ZERO,
            throughput_bytes_per_sec: None,
            p50: None,
            p95: None,
            p99: None,
            max: None,
            server_cpu: None,
            server_cpu_pct_of_wall: None,
        };

        assert_eq!(
            report.to_string(),
            "Attempted connections : 0\n\
             Verified echoes       : 0\n\
             Mismatched echoes     : 0\n\
             Connection errors     : 0\n\
             \n\
             Bytes transferred     : 0\n\
             Wall time             : 0ns\n\
             Server CPU time       : n/a\n\
             Server CPU / wall     : n/a\n\
             Throughput            : n/a\n\
             \n\
             Latency p50           : n/a\n\
             Latency p95           : n/a\n\
             Latency p99           : n/a\n\
             Latency max           : n/a\n"
        );
    }
}
