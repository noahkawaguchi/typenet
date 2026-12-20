use {
    crate::{config::Config, sys::time::LocalClock},
    std::{
        fmt::{self, Write as _},
        io::{self, Write as _},
        num::{NonZeroUsize, Wrapping},
        ops::AddAssign,
        str::FromStr,
        sync::Mutex,
        time::Duration,
    },
    typenet_stack::{
        direction::{Direction, Out},
        display::PrettyProtocol as _,
        engine::PacketOutcome,
        ipv4_packet::Ipv4Packet,
    },
    typenet_utils::error::{TraceableError, TraceableResult},
};

/// Packet statistics shared across all workers, accumulated only at the end for the final report as
/// each worker's logger is dropped.
static GLOBAL_STATS: Mutex<PktStats> = Mutex::new(PktStats::manual_default());

/// Reports statistics about global packet totals to stdout if the log level allows.
pub fn report_totals(config: &Config) {
    if config.log_level >= LogLevel::ServerInfo {
        println!(
            "\n{}",
            GLOBAL_STATS.lock().unwrap_or_else(|e| {
                eprintln!("global logger stats mutex poisoned: {e}");
                e.into_inner()
            })
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[cfg_attr(test, derive(Debug))]
#[repr(u8)]
pub(crate) enum LogLevel {
    /// No logging to stdout, but unexpected errors are still reported to stderr.
    Silent = 0,

    /// Information about the server overall, but nothing for individual packets.
    ServerInfo = 1,

    /// Minimal indicators for each packet with no details.
    PktQuiet = 2,

    /// Packet header details but only payload lengths and whether they are UTF-8.
    PktDetails = 3,

    /// Packet header details and payload content.
    #[default]
    PktFull = 4,
}

impl FromStr for LogLevel {
    type Err = TraceableError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "0" => Ok(Self::Silent),
            "1" => Ok(Self::ServerInfo),
            "2" => Ok(Self::PktQuiet),
            "3" => Ok(Self::PktDetails),
            "4" => Ok(Self::PktFull),
            other => {
                Err(format!("log level must be a digit between 0 and 4 inclusive, got {other}")
                    .into())
            }
        }
    }
}

impl From<LogLevel> for u8 {
    fn from(value: LogLevel) -> Self { value as Self }
}

/// Wrapper struct for displaying a time of day (the duration since midnight).
struct TimeOfDay(Duration);

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0.as_secs();
        let (mins, sub_min_secs) = (secs / 60, secs % 60);
        let (hrs, sub_hr_mins) = (mins / 60, mins % 60);

        // Note: Millisecond precision is the highest meaningful precision level unless reading the
        // clock is moved outside the logger. Since the clock is read at the time of logging rather
        // than the exact time of the event, its value is approximate. At millisecond precision,
        // this is acceptable because the difference usually rounds to zero, and TCP timers like
        // RTO use milliseconds anyway.
        write!(f, "{hrs:02}:{sub_hr_mins:02}:{sub_min_secs:02}.{:03}", self.0.subsec_millis())
    }
}

pub(crate) struct Logger {
    /// The level of output for logging.
    level: LogLevel,

    /// The clock for timestamping log records with the local time of day.
    clock: LocalClock,

    /// Identifies which worker thread this logger belongs to.
    worker_id: NonZeroUsize,

    /// Accumulates output for one logical record so it can be written to stdout in a single locked
    /// write and can't be interleaved with another worker thread's output.
    buf: String,

    /// Counters for packet statistics local to the worker thread this logger belongs to.
    stats: PktStats,
}

impl Drop for Logger {
    /// Flushes any buffered output to stdout and adds the packet statistics of `self` to the global
    /// total, reporting any errors to stderr.
    fn drop(&mut self) {
        if let Err(e) = self.flush() {
            eprintln!("failed to flush logger output for worker {}: {e}", self.worker_id);
        }

        *GLOBAL_STATS.lock().unwrap_or_else(|e| {
            eprintln!("global logger stats mutex poisoned: {e}");
            e.into_inner()
        }) += self.stats;
    }
}

impl Logger {
    pub(crate) const fn new(level: LogLevel, clock: LocalClock, worker_id: NonZeroUsize) -> Self {
        Self { level, clock, worker_id, buf: String::new(), stats: PktStats::manual_default() }
    }

    /// Reads the current local time of day for display.
    fn now(&self) -> TraceableResult<TimeOfDay> { self.clock.time_of_day().map(TimeOfDay) }

    /// Writes and clears any output buffered since the last call to `flush` in a single locked
    /// write so it can't be interleaved with another worker thread's output.
    fn flush(&mut self) -> TraceableResult {
        if !self.buf.is_empty() {
            let mut stdout = io::stdout().lock();
            stdout.write_all(self.buf.as_bytes())?;
            stdout.flush()?;
            self.buf.clear();
        }

        Ok(())
    }

    /// If the log level allows, buffers a log of information about the server, then flushes the
    /// buffer.
    pub(crate) fn server_info(&mut self, msg: impl fmt::Display) -> TraceableResult {
        if self.level >= LogLevel::ServerInfo {
            writeln!(self.buf, "[w{} {}] {msg}", self.worker_id, self.now()?)?;
            self.flush()?;
        }

        Ok(())
    }

    /// If and how the log level allows, buffers a log of an exchange (incoming packet and optional
    /// reply), then flushes the buffer.
    pub(crate) fn exchange(&mut self, outcome: &PacketOutcome) -> TraceableResult {
        self.divider()?;

        self.pkt_received()?;
        self.pkt_io(&outcome.incoming)?;

        if self.level >= LogLevel::PktDetails {
            self.buf.push('\n');
        }

        match &outcome.reply {
            None => {
                if self.level >= LogLevel::PktDetails {
                    self.buf.push_str("<no reply>\n");
                }
            }

            Some(reply) => {
                self.pkt_sent(false)?;
                self.pkt_io(reply)?;
            }
        }

        self.divider()?;
        self.flush()
    }

    /// If and how the log level allows, buffers a log of a single packet transmission not in reply
    /// to an incoming packet, then flushes the buffer. For the more verbose log levels, labels it
    /// as a retransmission if `retransmission` is `true`.
    pub(crate) fn non_reply_transmission(
        &mut self,
        pkt: &Ipv4Packet<Out>,
        retransmission: bool,
    ) -> TraceableResult {
        self.divider()?;
        self.pkt_sent(retransmission)?;
        self.pkt_io(pkt)?;
        self.divider()?;
        self.flush()
    }

    /// Buffers a log of an error handling a packet if the log level allows.
    pub(crate) fn pkt_err(&mut self, msg: impl fmt::Display) -> TraceableResult {
        self.stats.errors += 1;

        match self.level {
            LogLevel::Silent | LogLevel::ServerInfo => {}
            LogLevel::PktQuiet => self.buf.push('✗'),
            LogLevel::PktDetails | LogLevel::PktFull => self.buffer_with_prefix(msg)?,
        }

        Ok(())
    }

    /// Buffers a log of receipt or transmission of a packet if and how the log level allows.
    fn pkt_io<D: Direction>(&mut self, pkt: &Ipv4Packet<'_, D>) -> TraceableResult {
        if self.level >= LogLevel::PktDetails {
            writeln!(self.buf, "{pkt}\n{}", pkt.pretty_payload(self.level == LogLevel::PktFull))?;
        }

        Ok(())
    }

    /// Buffers a log of the fact of receiving a packet (not the packet itself) if and how the log
    /// level allows.
    fn pkt_received(&mut self) -> TraceableResult {
        self.stats.received += 1;

        match self.level {
            LogLevel::Silent | LogLevel::ServerInfo => {}
            LogLevel::PktQuiet => self.buf.push('↓'),
            LogLevel::PktDetails | LogLevel::PktFull => {
                self.buffer_with_prefix("packet received")?;
            }
        }

        Ok(())
    }

    /// Buffers a log of the fact of sending a packet (not the packet itself) if and how the log
    /// level allows.
    fn pkt_sent(&mut self, retransmission: bool) -> TraceableResult {
        if retransmission {
            self.stats.retransmissions += 1;
        } else {
            self.stats.sent += 1;
        }

        match self.level {
            LogLevel::Silent | LogLevel::ServerInfo => {}
            LogLevel::PktQuiet => self.buf.push(if retransmission { '↻' } else { '↑' }),
            LogLevel::PktDetails | LogLevel::PktFull => {
                self.buffer_with_prefix(format_args!(
                    "packet sent{}",
                    if retransmission { " (retransmission)" } else { "" }
                ))?;
            }
        }

        Ok(())
    }

    /// Buffers a visual divider if and how the log level allows.
    fn divider(&mut self) -> TraceableResult {
        match self.level {
            LogLevel::Silent | LogLevel::ServerInfo => {}
            LogLevel::PktQuiet => self.buf.push(' '),
            LogLevel::PktDetails | LogLevel::PktFull => writeln!(self.buf, "{:-<80}", "")?,
        }

        Ok(())
    }

    /// Buffers `msg` prefixed with the worker ID and packet counter of `self` and the current time.
    fn buffer_with_prefix(&mut self, msg: impl fmt::Display) -> TraceableResult {
        writeln!(
            self.buf,
            "[w{worker} #{pkt} {time}] {msg}",
            worker = self.worker_id,
            pkt = self.stats.total(),
            time = self.now()?
        )?;

        Ok(())
    }
}

/// Confirms at compile time that the `Wrapping<u128>` fields of `PktStats` cannot realistically
/// wrap.
#[expect(
    clippy::assertions_on_constants,
    reason = "prove that sending and receiving 1 trillion packets every microsecond for 1 \
              trillion years would not overflow `u128`"
)]
const _: () =
    assert!(u128::MAX > 1_000_000 * 60 * 60 * 24 * 366 * 1_000_000_000_000 * 1_000_000_000_000 * 2);

/// Counters for packet statistics.
#[derive(Clone, Copy)]
struct PktStats {
    /// Packets sent, excluding retransmissions.
    sent: Wrapping<u128>,

    /// Packets received, excluding errors and ignored packets.
    received: Wrapping<u128>,

    /// Repeat transmissions of previously sent packets. (Counts the same packet multiple times if
    /// retransmitted multiple times.)
    retransmissions: Wrapping<u128>,

    /// Packets that generated errors or were ignored.
    errors: Wrapping<u128>,
}

impl PktStats {
    /// Constructs a `Self` like `Default::default()`, but usable in a const context. Should be
    /// replaced with real `Default` once const traits are stabilized.
    const fn manual_default() -> Self {
        Self {
            sent: Wrapping(0),
            received: Wrapping(0),
            retransmissions: Wrapping(0),
            errors: Wrapping(0),
        }
    }

    /// Returns the total number of packets sent and received, including retransmissions and errors.
    fn total(&self) -> Wrapping<u128> {
        self.sent + self.received + self.retransmissions + self.errors
    }
}

impl AddAssign for PktStats {
    fn add_assign(&mut self, rhs: Self) {
        self.sent += rhs.sent;
        self.received += rhs.received;
        self.retransmissions += rhs.retransmissions;
        self.errors += rhs.errors;
    }
}

impl fmt::Display for PktStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Packets sent (excluding retransmissions)    : {}", self.sent)?;
        writeln!(f, "Retransmissions                             : {}", self.retransmissions)?;
        writeln!(f, "Packets received (excluding errors/ignored) : {}", self.received)?;
        writeln!(f, "Errors/ignored                              : {}", self.errors)?;
        writeln!(f, "Total packets sent/received                 : {}", self.total())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        pretty_assertions::{assert_eq, assert_matches},
    };

    #[test]
    fn log_level_parses_each_digit_to_the_level_with_that_value() {
        for value in 0..=4 {
            assert_eq!(value.to_string().parse::<LogLevel>().map(u8::from), Ok(value));
        }
    }

    #[test]
    fn log_level_parsing_ignores_surrounding_whitespace() {
        assert_eq!(" 3\n".parse::<LogLevel>().map(u8::from), Ok(3));
    }

    #[test]
    fn log_level_parsing_rejects_anything_but_an_ascii_digit_from_0_to_4() {
        for s in ["5", "-1", "02", "1 2", "x", "", "  ", "１"] {
            assert_matches!(
                s.parse::<LogLevel>(),
                Err(e) if e.to_string().contains("log level must be"),
                "{s:?} should be rejected"
            );
        }
    }

    #[test]
    fn displays_midnight_as_all_zeros() {
        assert_eq!(TimeOfDay(Duration::ZERO).to_string(), "00:00:00.000");
    }

    #[test]
    fn zero_pads_each_component() {
        assert_eq!(TimeOfDay(Duration::new(3725, 7_000_000)).to_string(), "01:02:05.007");
    }

    #[test]
    fn truncates_sub_millisecond_precision_instead_of_rounding() {
        assert_eq!(TimeOfDay(Duration::new(59, 999_999_999)).to_string(), "00:00:59.999");
    }

    #[test]
    fn displays_last_millisecond_before_midnight() {
        assert_eq!(TimeOfDay(Duration::new(86_399, 999_000_000)).to_string(), "23:59:59.999");
    }
}
