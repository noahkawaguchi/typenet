use {
    crate::{
        application::ServerApp,
        config::Config,
        logger::Logger,
        sys::{ShutdownStage, poll::PollOutcome, time::LocalClock},
    },
    std::{
        io::{self, Read, Write},
        num::NonZeroUsize,
        os::fd::AsFd,
        time::{Duration, Instant},
    },
    typenet_stack::{
        ETHERNET_MTU,
        direction::Out,
        engine::{Engine, OutgoingTcpPkts, ShutdownOutcome},
        ipv4_packet::Ipv4Packet,
    },
    typenet_utils::{error::TraceableResult, try_ops::TryGet as _},
};

/// Reads and writes IPv4 packets to and from `device`, maintaining TCP connection state, responding
/// to payloads as necessary, and logging processed data if and how the log level allows.
///
/// When polling `device` with `poll_readable` is interrupted or returns [`PollOutcome::Shutdown`],
/// reacts according to the stage `shutdown_check` returns. At [`ShutdownStage::Graceful`],
/// actively closes all established TCP connections and waits up to `config.grace_period` for them
/// to finish before returning. At [`ShutdownStage::Forced`], aborts all remaining connections and
/// returns immediately. The `bool` passed to `poll_readable` is whether graceful shutdown has
/// already begun on this thread.
///
/// Maintains its own logger identified by `worker_id` with timestamps read from `clock`.
///
/// # Errors
///
/// Returns `Err` for errors related to packet I/O, but logs and continues for errors related to
/// parsing and replying to individual packets.
pub fn run<D, P, S>(
    device: &mut D,
    poll_readable: P,
    shutdown_check: S,
    config: &Config,
    clock: LocalClock,
    worker_id: NonZeroUsize,
) -> TraceableResult
where
    D: Read + Write + AsFd,
    P: Fn(&D, Option<Duration>, bool) -> io::Result<PollOutcome>,
    S: Fn() -> ShutdownStage,
{
    let mut logger = Logger::new(config.log_level, clock, worker_id);

    logger.server_info(format_args!(
        "waiting for packets on TUN device {} (Ctrl+C to stop)",
        config.tun_name
    ))?;

    Server {
        write_buf: [0u8; ETHERNET_MTU],
        engine: Engine::new(
            config.app,
            config.initial_rto,
            config.max_retries,
            config.tcp_listen_ports.clone(),
            config.grace_period,
        ),
        logger,
        device,
        poll_readable,
        shutdown_check,
        draining: false,
    }
    .run()
}

struct Server<'a, D, P, S> {
    write_buf: [u8; ETHERNET_MTU],
    engine: Engine<ServerApp>,
    logger: Logger,
    device: &'a mut D,
    poll_readable: P,
    shutdown_check: S,

    /// Whether this thread has already begun graceful shutdown. Used to switch from polling the
    /// graceful eventfd to polling the forced eventfd.
    ///
    /// (The graceful eventfd stays readable forever, so continuing to poll it would make `poll()`
    /// always return immediately and the loop would spin.)
    draining: bool,
}

impl<D, P, S> Server<'_, D, P, S>
where
    D: Read + Write + AsFd,
    P: Fn(&D, Option<Duration>, bool) -> io::Result<PollOutcome>,
    S: Fn() -> ShutdownStage,
{
    fn run(&mut self) -> TraceableResult {
        let mut read_buf = [0u8; ETHERNET_MTU];

        loop {
            let poll_result = (self.poll_readable)(
                self.device,
                self.engine.poll_timeout(Instant::now()),
                self.draining,
            );

            // Read the clock once per wakeup so that everything the engine does in response to this
            // wakeup shares the same notion of the current time
            let now = Instant::now();

            match poll_result {
                // If `poll()` was interrupted and returned `EINTR`, react to whatever shutdown
                // stage has been reached, re-polling if that doesn't lead to an exit
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if self.handle_shutdown_interrupt(now)? {
                        break Ok(());
                    }
                }

                Err(e) => break Err(e.into()),

                // Some other worker thread received a shutdown signal's `EINTR` -> same reaction
                // as if this thread had received it
                Ok(PollOutcome::Shutdown) => {
                    if self.handle_shutdown_interrupt(now)? {
                        break Ok(());
                    }
                }

                // Grace period ended with connections left -> abort them and forcefully exit
                Ok(PollOutcome::Timeout) if self.engine.grace_period_elapsed(now) => {
                    break self.abort_all("grace period elapsed");
                }

                // A retransmit deadline elapsed -> retransmit all expired segments
                Ok(PollOutcome::Timeout) => {
                    for retransmission in self.engine.make_retransmissions(now) {
                        let pkt = retransmission?;
                        self.send_pkt(&pkt)?;
                        self.logger.non_reply_transmission(&pkt, true)?;
                    }
                }

                // The device became readable within the timeout -> regular read and reply. If the
                // watched graceful or forced eventfd also became readable, check for shutdown after
                // handling the packet.
                Ok(poll_outcome @ (PollOutcome::Readable | PollOutcome::Both)) => {
                    // Unlike `poll()`, `read()` here never needs to watch an eventfd because it
                    // only ever runs once this fd is readable, and since each worker thread owns
                    // its own queue fd exclusively, that data is still there
                    let bytes_read = match self.device.read(&mut read_buf) {
                        // If `read()` was interrupted and returned `EINTR`, react to whatever
                        // shutdown stage has been reached, re-polling if that doesn't lead to an
                        // exit
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            if self.handle_shutdown_interrupt(now)? {
                                break Ok(());
                            }

                            continue;
                        }

                        Err(e) => break Err(e.into()),
                        Ok(n) => n,
                    };

                    match self
                        .engine
                        .handle_packet(now, read_buf.try_get(..bytes_read)?)
                    {
                        Err(e) => self.logger.pkt_err(e)?,

                        Ok(pkt_outcome) => {
                            if let Some(reply) = &pkt_outcome.reply {
                                self.send_pkt(reply)?;
                            }

                            self.logger.exchange(&pkt_outcome)?;
                        }
                    }

                    if poll_outcome == PollOutcome::Both && self.handle_shutdown_interrupt(now)? {
                        break Ok(());
                    }

                    if self.engine.draining_complete() {
                        self.logger
                            .server_info("all connections closed within grace period, exiting")?;

                        break Ok(());
                    }
                }
            }
        }
    }

    /// Reacts to a possible shutdown interrupt, either an `EINTR` directly on this thread or an
    /// eventfd becoming readable after a signal arrived on a different thread. Reads the current
    /// shutdown stage to decide whether the interrupt was unrelated, begins graceful shutdown, or
    /// forces an exit. Performs any resulting I/O, returning whether to exit immediately.
    fn handle_shutdown_interrupt(&mut self, now: Instant) -> TraceableResult<bool> {
        match (self.shutdown_check)() {
            ShutdownStage::Running => Ok(false), // Interrupt unrelated to shutdown

            ShutdownStage::Forced => self
                .abort_all("second shutdown signal received")
                .map(|()| true),

            ShutdownStage::Graceful => {
                self.draining = true;

                Ok(match self.engine.handle_shutdown(now)? {
                    ShutdownOutcome::AlreadyDraining => false,

                    ShutdownOutcome::BeganDraining { to_send } => {
                        self.logger.server_info(format_args!(
                            "shutdown signal received, closing {} connection(s) (Ctrl+C again to \
                             abort)...",
                            self.engine.connection_count()
                        ))?;

                        self.send_shutdown_pkts(to_send)?;

                        false
                    }

                    ShutdownOutcome::NothingToDrain { to_send } => {
                        self.logger.server_info(
                            "shutdown signal received with no connections to drain, exiting",
                        )?;

                        self.send_shutdown_pkts(to_send)?;

                        true
                    }
                })
            }
        }
    }

    /// Aborts all remaining connections and sends the resulting RSTs, after logging that `trigger`
    /// caused a forced exit. The caller should exit right after this returns.
    fn abort_all(&mut self, trigger: &str) -> TraceableResult {
        self.logger.server_info(format_args!(
            "{trigger} with {} remaining connection(s), aborting and forcefully exiting",
            self.engine.connection_count()
        ))?;

        let resets = self.engine.abort_all();
        self.send_shutdown_pkts(resets)
    }

    /// Sends and logs each packet in `to_send`, none of which are replies to incoming packets or
    /// retransmissions. Stops at the first `Err`, whether from `to_send` itself or from sending.
    fn send_shutdown_pkts(&mut self, to_send: OutgoingTcpPkts) -> TraceableResult {
        for pkt_res in to_send {
            let pkt = pkt_res?;
            self.send_pkt(&pkt)?;
            self.logger.non_reply_transmission(&pkt, false)?;
        }

        Ok(())
    }

    /// Writes the protocol-specific header and payload of `outgoing` into the write buffer,
    /// prefixed with an IPv4 header, then writes the resulting packet to the device.
    fn send_pkt(&mut self, outgoing: &Ipv4Packet<Out>) -> TraceableResult {
        outgoing.write_into(&mut self.write_buf)?;

        self.device
            .write_all(self.write_buf.try_get(..outgoing.total_len().into())?)
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    mod forced_shutdown;
    mod graceful_shutdown;
    mod interrupt;
    mod mocks;
    mod pkt_handling;
    mod propagate;
    mod retransmit;

    use {
        super::*,
        crate::logger::LogLevel,
        mocks::*,
        pretty_assertions::assert_matches,
        std::cell::{Cell, RefCell},
        typenet_stack::{TcpConnections, TcpSegment},
    };

    /// A zero grace period, meaning the shutdown deadline is set to the time of the wakeup that
    /// begins draining. Since the clock never goes backward, the following wakeup is already at or
    /// past the deadline, allowing tests to force the "grace period elapsed" exit deterministically
    /// without sleeping.
    const IMMEDIATE_GRACE_PERIOD: Duration = Duration::ZERO;

    /// A grace period of one year, more than long enough that it cannot plausibly elapse between
    /// two nearby `Instant::now()` calls. Deliberately not `Duration::MAX` because adding that to
    /// `Instant::now()` overflows and is itself a different error case.
    const ONE_YEAR_GRACE_PERIOD: Duration = Duration::from_hours(24 * 365);

    /// Builds and runs a test server, bypassing regular construction so tests can seed
    /// `tcp_connections` with pre-established connections.
    fn run_test_server(
        tcp_connections: TcpConnections,
        device: &mut MockDevice,
        poll_readable: impl Fn(&MockDevice, Option<Duration>, bool) -> io::Result<PollOutcome>,
        shutdown_check: impl Fn() -> ShutdownStage,
        shutdown_grace_period: Duration,
    ) -> TraceableResult {
        Server {
            write_buf: [0u8; ETHERNET_MTU],
            engine: Engine::test_new(ServerApp::Echo, tcp_connections, shutdown_grace_period),
            logger: Logger::new(LogLevel::Silent, LocalClock::new()?, NonZeroUsize::MIN),
            device,
            poll_readable,
            shutdown_check,
            draining: false,
        }
        .run()
    }
}
