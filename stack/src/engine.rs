pub use crate::protocol::tcp::TcpListenPorts;
use {
    crate::{
        application::Application,
        direction::{In, Out},
        ipv4_packet::Ipv4Packet,
        protocol::tcp::{TcpConnections, TcpSegment},
    },
    std::{
        time::{Duration, Instant},
        vec,
    },
    typenet_utils::{error::TraceableResult, try_ops::TryAdd as _},
};

/// The result of handling one incoming packet, including the parsed packet ready to be logged and a
/// reply if one is required.
#[cfg_attr(test, derive(Debug))]
pub struct PacketOutcome<'a> {
    pub incoming: Ipv4Packet<'a, In>,
    pub reply: Option<Ipv4Packet<'a, Out>>,
}

/// The result of deciding how to react to a shutdown signal.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum ShutdownOutcome {
    /// A previous call already started draining, so nothing new needs to happen.
    AlreadyDraining,

    /// This was the first call to result in active close, and at least one connection is still
    /// closing.
    BeganDraining { to_send: OutgoingTcpPkts },

    /// This was the first call to result in active close, and no connection needed to finish
    /// closing, but some may have been aborted with segments that still need to be sent.
    NothingToDrain { to_send: OutgoingTcpPkts },
}

/// Outgoing TCP segments, each wrapped in an IPv4 packet only as it is iterated over.
///
/// All connection state changes are complete by the time `Self` exists, so stopping early or at a
/// failed conversion never leaves connection state partially updated.
#[cfg_attr(test, derive(Debug))]
pub struct OutgoingTcpPkts(vec::IntoIter<TcpSegment<Out>>);

impl OutgoingTcpPkts {
    pub(crate) fn new(segments: Vec<TcpSegment<Out>>) -> Self { Self(segments.into_iter()) }
}

impl Iterator for OutgoingTcpPkts {
    type Item = TraceableResult<Ipv4Packet<'static, Out>>;

    fn next(&mut self) -> Option<Self::Item> { self.0.next().map(TryFrom::try_from) }

    fn size_hint(&self) -> (usize, Option<usize>) { self.0.size_hint() }
}

#[cfg(test)]
impl PartialEq for OutgoingTcpPkts {
    /// Compares only the segments not yet iterated over.
    fn eq(&self, other: &Self) -> bool { self.0.as_slice() == other.0.as_slice() }
}

#[cfg(test)]
impl Eq for OutgoingTcpPkts {}

/// Owns all protocol state (currently just TCP connections) and decision logic, independent of any
/// I/O.
///
/// Callers drive `Self` by feeding in incoming packets and timer/shutdown events along with the
/// current time, and are responsible for performing raw byte I/O, reading the clock, and waiting no
/// longer than the result of [`Self::poll_timeout`] before calling back in. `Self` never reads the
/// clock internally, so its behavior is fully determined by its inputs.
pub struct Engine<A: Application> {
    app: A,
    tcp_connections: TcpConnections,
    shutdown_grace_period: Duration,

    /// Deadline that bounds how long to wait for established connections to finish closing before
    /// giving up unconditionally. Set once a shutdown signal starts active close.
    shutdown_deadline: Option<Instant>,
}

impl<A: Application> Engine<A> {
    #[must_use]
    pub fn new(
        app: A,
        initial_rto: Duration,
        max_retries: u8,
        tcp_listen_ports: TcpListenPorts,
        shutdown_grace_period: Duration,
    ) -> Self {
        Self {
            app,
            tcp_connections: TcpConnections::new(initial_rto, max_retries, tcp_listen_ports),
            shutdown_grace_period,
            shutdown_deadline: None,
        }
    }

    /// Builds a `Self` directly from `tcp_connections`, bypassing regular construction so tests
    /// (including those outside this module) can use seeded connections.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn test_new(
        app: A,
        tcp_connections: TcpConnections,
        shutdown_grace_period: Duration,
    ) -> Self {
        Self { app, tcp_connections, shutdown_grace_period, shutdown_deadline: None }
    }

    /// The number of tracked connections (currently TCP is the only protocol with tracked state).
    #[must_use]
    pub fn connection_count(&self) -> usize { self.tcp_connections.len() }

    /// Parses `data` as an IPv4 header and protocol-specific header and payload, returning the
    /// incoming packet parsed into structs ready to be logged, and a reply if one is required. Any
    /// reply that needs retransmission tracking is recorded as sent at `now`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the packet cannot be parsed or the reply cannot be created.
    pub fn handle_packet<'a>(
        &mut self,
        now: Instant,
        data: &'a [u8],
    ) -> TraceableResult<PacketOutcome<'a>> {
        let incoming = Ipv4Packet::parse(data).map_err(|e| format!("skipping packet: {e}"))?;

        let reply = incoming
            .create_reply(now, &mut self.app, &mut self.tcp_connections)
            .map_err(|e| format!("error creating reply: {e}"))?;

        Ok(PacketOutcome { incoming, reply })
    }

    /// Returns all segments due for retransmission at `now`, updating their retry counts and
    /// deadlines or dropping the connection entirely if retries are exhausted.
    pub fn make_retransmissions(&mut self, now: Instant) -> OutgoingTcpPkts {
        OutgoingTcpPkts::new(self.tcp_connections.make_retransmissions(now))
    }

    /// Immediately removes all connections, returning a RST for each connection that needs one so
    /// that peers are not left with half-open connections.
    pub fn abort_all(&mut self) -> OutgoingTcpPkts {
        OutgoingTcpPkts::new(self.tcp_connections.abort_all())
    }

    /// Decides how to react to a shutdown signal at time `now`. If not already draining, initiates
    /// active close of all established connections and aborts all connections still mid-handshake.
    ///
    /// # Errors
    ///
    /// Returns `Err` for arithmetic overflow in the shutdown timer.
    pub fn handle_shutdown(&mut self, now: Instant) -> TraceableResult<ShutdownOutcome> {
        Ok(if self.shutdown_deadline.is_some() {
            ShutdownOutcome::AlreadyDraining
        } else {
            let to_send = OutgoingTcpPkts::new(self.tcp_connections.close_all(now));

            if self.tcp_connections.closing_in_progress() {
                self.shutdown_deadline = Some(now.try_add(self.shutdown_grace_period)?);
                ShutdownOutcome::BeganDraining { to_send }
            } else {
                ShutdownOutcome::NothingToDrain { to_send }
            }
        })
    }

    /// Computes how long to block when polling, which is the time remaining until the earlier of
    /// the shutdown deadline and the next pending retransmission, or if neither is set, returns
    /// `None` to block indefinitely.
    #[must_use]
    pub fn poll_timeout(&self, now: Instant) -> Option<Duration> {
        [self.shutdown_deadline, self.tcp_connections.next_retransmit_deadline(now)]
            .into_iter()
            .flatten()
            .min()
            .map(|deadline| deadline.saturating_duration_since(now))
    }

    /// Returns whether `now` has reached or passed the shutdown deadline if there is one, or
    /// `false` if there is no deadline.
    #[must_use]
    pub fn grace_period_elapsed(&self, now: Instant) -> bool {
        self.shutdown_deadline
            .is_some_and(|deadline| deadline <= now)
    }

    /// Returns whether a shutdown is in progress and there are no connections currently mid-close.
    #[must_use]
    pub fn draining_complete(&self) -> bool {
        self.shutdown_deadline.is_some() && !self.tcp_connections.closing_in_progress()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            ETHERNET_MTU,
            application::TestApp,
            ipv4_header::Ipv4Header,
            protocol::{
                Encode as _, icmp_echo::IcmpEchoMsg, tcp::TcpSegment, test_utils::encode_test_pkt,
                udp::UdpDatagram,
            },
        },
        pretty_assertions::assert_matches,
        typenet_utils::try_ops::TryGet as _,
    };

    /// An arbitrary nonzero grace period of one year that can be used by tests that don't care
    /// about shutdown timing. Since tests pass the current time explicitly, the nonzero value only
    /// matters so that deadline arithmetic tests can tell "deadline = now + grace" apart from
    /// "deadline = now".
    const ONE_YEAR_GRACE_PERIOD: Duration = Duration::from_hours(24 * 365);

    /// Builds an `Engine` from `tcp_connections` with a one-year grace period that can be used by
    /// tests that don't care about shutdown timing.
    fn test_engine(tcp_connections: TcpConnections) -> Engine<TestApp> {
        Engine::test_new(TestApp, tcp_connections, ONE_YEAR_GRACE_PERIOD)
    }

    mod handle_packet {
        use super::*;

        #[test]
        fn ipv4_parse_error_is_skipped() {
            assert_matches!(
                test_engine(TcpConnections::default()).handle_packet(Instant::now(), &[0u8; 5]),
                Err(e) if e.to_string().contains("skipping packet")
                    && e.to_string().contains("IPv4")
            );
        }

        #[test]
        fn ipv4_ok_but_tcp_parse_error_is_skipped() -> TraceableResult {
            // A valid IPv4 header claiming a 4-byte TCP payload (far too short), so IPv4 parsing
            // succeeds while TCP parsing fails.

            let fixture = TcpSegment::CLIENT_SYN;
            let mut buf = [0u8; ETHERNET_MTU];

            let ipv4_hdr =
                Ipv4Header::test_try_new_incoming(fixture.proto(), fixture.get_ip_pair(), 4)?;
            ipv4_hdr.test_write_into_incoming(&mut buf);

            assert_matches!(
                test_engine(TcpConnections::default())
                    .handle_packet(Instant::now(), buf.try_get(..ipv4_hdr.total_len.into())?),
                Err(e) if e.to_string().contains("skipping packet") && e.to_string().contains("TCP")
            );

            Ok(())
        }

        #[test]
        fn syn_parses_and_produces_a_reply() -> TraceableResult {
            let bytes = TcpSegment::CLIENT_SYN.encode_test_pkt()?;

            assert_matches!(
                test_engine(TcpConnections::default()).handle_packet(Instant::now(), &bytes),
                Ok(PacketOutcome { reply: Some(_), incoming: _ })
            );

            Ok(())
        }

        #[test]
        fn handshake_ack_parses_and_produces_no_reply() -> TraceableResult {
            let bytes = TcpSegment::CLIENT_ACK_COMPLETING_HANDSHAKE.encode_test_pkt()?;

            assert_matches!(
                test_engine(TcpConnections::default().with_syn_rcv())
                    .handle_packet(Instant::now(), &bytes),
                Ok(PacketOutcome { reply: None, incoming: _ })
            );

            Ok(())
        }

        #[test]
        fn icmp_echo_request_parses_and_produces_a_reply() -> TraceableResult {
            let bytes = encode_test_pkt(&IcmpEchoMsg::CLIENT_ECHO_REQUEST)?;

            assert_matches!(
                test_engine(TcpConnections::default()).handle_packet(Instant::now(), &bytes),
                Ok(PacketOutcome { reply: Some(_), incoming: _ })
            );

            Ok(())
        }

        #[test]
        fn udp_datagram_parses_and_produces_a_reply() -> TraceableResult {
            let bytes = encode_test_pkt(&UdpDatagram::CLIENT_DGRAM)?;

            assert_matches!(
                test_engine(TcpConnections::default()).handle_packet(Instant::now(), &bytes),
                Ok(PacketOutcome { reply: Some(_), incoming: _ })
            );

            Ok(())
        }
    }

    mod outgoing_tcp_pkts {
        use {
            super::*,
            pretty_assertions::{assert_eq, assert_ne},
        };

        #[test]
        fn converts_each_segment_into_an_ipv4_packet_in_order() -> TraceableResult {
            let pkts = OutgoingTcpPkts::new(vec![
                TcpSegment::SERVER_SYN_ACK,
                TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE,
            ]);

            assert_eq!(pkts.size_hint(), (2, Some(2)));

            assert_eq!(
                pkts.collect::<TraceableResult<Vec<_>>>()?,
                [
                    TcpSegment::SERVER_SYN_ACK.try_into()?,
                    TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE.try_into()?
                ]
            );

            Ok(())
        }

        #[test]
        fn equality_compares_only_segments_not_yet_iterated_over() {
            let mut partly_consumed = OutgoingTcpPkts::new(vec![
                TcpSegment::SERVER_SYN_ACK,
                TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE,
            ]);

            let remaining = OutgoingTcpPkts::new(vec![TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE]);

            assert_ne!(partly_consumed, remaining);
            partly_consumed.next();
            assert_eq!(partly_consumed, remaining);
        }
    }

    mod make_retransmissions {
        use {super::*, pretty_assertions::assert_eq};

        #[test]
        fn forwards_due_segments_from_tcp_connections() -> TraceableResult {
            let mut engine =
                test_engine(TcpConnections::test_new(Duration::ZERO, 5).with_syn_rcv());

            assert_eq!(
                engine
                    .make_retransmissions(Instant::now())
                    .collect::<TraceableResult<Vec<_>>>()?,
                [TcpSegment::SERVER_SYN_ACK.try_into()?]
            );

            Ok(())
        }
    }

    mod abort_all {
        use {super::*, pretty_assertions::assert_eq};

        #[test]
        fn forwards_rst_from_tcp_connections_and_leaves_no_connections() -> TraceableResult {
            let mut engine = test_engine(TcpConnections::default().after_handshake());
            engine.handle_shutdown(Instant::now())?; // -> FIN-WAIT-1, draining

            assert_eq!(
                engine.abort_all().collect::<TraceableResult<Vec<_>>>()?,
                [TcpSegment::SERVER_RST_ABORTING_FIN_WAIT_1.try_into()?]
            );
            assert_eq!(engine.connection_count(), 0);
            assert!(engine.draining_complete(), "nothing should be left closing after abort");

            Ok(())
        }

        #[test]
        fn no_connections_forwards_nothing() {
            assert_eq!(
                test_engine(TcpConnections::default())
                    .abort_all()
                    .collect::<TraceableResult<_>>(),
                Ok(Vec::new())
            );
        }
    }

    mod handle_shutdown {
        use {super::*, pretty_assertions::assert_eq};

        #[test]
        fn no_connections_reports_nothing_to_drain_and_does_not_set_deadline() -> TraceableResult {
            let mut engine = test_engine(TcpConnections::default());

            assert_eq!(
                engine.handle_shutdown(Instant::now())?,
                ShutdownOutcome::NothingToDrain { to_send: OutgoingTcpPkts::new(Vec::new()) }
            );
            assert_eq!(engine.shutdown_deadline, None);

            Ok(())
        }

        #[test]
        fn syn_rcv_conn_is_aborted_without_draining_or_setting_deadline() -> TraceableResult {
            let mut engine = test_engine(TcpConnections::default().with_syn_rcv());

            assert_eq!(
                engine.handle_shutdown(Instant::now())?,
                ShutdownOutcome::NothingToDrain {
                    to_send: OutgoingTcpPkts::new(vec![
                        TcpSegment::SERVER_RST_ACK_ABORTING_SYN_RCV
                    ])
                }
            );
            assert_eq!(engine.shutdown_deadline, None);

            Ok(())
        }

        #[test]
        fn established_connection_begins_draining_and_sets_deadline() -> TraceableResult {
            let mut engine = test_engine(TcpConnections::default().after_handshake());
            let now = Instant::now();

            assert_eq!(
                engine.handle_shutdown(now)?,
                ShutdownOutcome::BeganDraining {
                    to_send: OutgoingTcpPkts::new(vec![
                        TcpSegment::SERVER_FIN_ACK_INITIATING_CLOSE
                    ])
                }
            );

            assert_eq!(engine.shutdown_deadline, Some(now.try_add(ONE_YEAR_GRACE_PERIOD)?));

            Ok(())
        }

        #[test]
        fn second_call_reports_already_draining_without_resending_or_moving_deadline()
        -> TraceableResult {
            let mut engine = test_engine(TcpConnections::default().after_handshake());
            let now = Instant::now();
            engine.handle_shutdown(now)?;

            let expected_deadline = now.try_add(ONE_YEAR_GRACE_PERIOD)?;

            assert_eq!(
                engine.handle_shutdown(now + Duration::from_secs(5))?,
                ShutdownOutcome::AlreadyDraining
            );

            assert_eq!(engine.shutdown_deadline, Some(expected_deadline));

            Ok(())
        }

        #[test]
        fn overflowing_deadline_errors_instead_of_panicking() {
            let mut engine = Engine::test_new(
                TestApp,
                TcpConnections::default().after_handshake(),
                Duration::MAX,
            );

            assert_matches!(
                engine.handle_shutdown(Instant::now()),
                Err(e) if e.to_string().contains("overflowed")
            );
        }
    }

    mod poll_timeout {
        use {super::*, pretty_assertions::assert_eq};

        #[test]
        fn neither_deadline_gives_no_timeout() {
            assert_eq!(test_engine(TcpConnections::default()).poll_timeout(Instant::now()), None);
        }

        #[test]
        fn shutdown_deadline_alone_gives_duration() -> TraceableResult {
            const GRACE_PERIOD: Duration = Duration::from_secs(10);

            let now = Instant::now();
            let mut engine = test_engine(TcpConnections::default());
            engine.shutdown_deadline = Some(now.try_add(GRACE_PERIOD)?);

            assert_eq!(engine.poll_timeout(now), Some(GRACE_PERIOD));

            Ok(())
        }

        #[test]
        fn pending_retransmission_alone_gives_duration() {
            const INITIAL_RTO: Duration = Duration::from_millis(750);

            let now = Instant::now();

            let engine = test_engine(
                TcpConnections::test_new(INITIAL_RTO, 5).with_syn_rcv_and_pkt_last_sent(now),
            );

            assert_eq!(engine.poll_timeout(now), Some(INITIAL_RTO));
        }

        #[test]
        fn reply_retransmit_deadline_is_timed_from_packet_handling() -> TraceableResult {
            const INITIAL_RTO: Duration = Duration::from_millis(750);

            let t0 = Instant::now();
            let mut engine = test_engine(TcpConnections::test_new(INITIAL_RTO, 5));

            // Records a pending SYN-ACK reply
            engine.handle_packet(t0, &TcpSegment::CLIENT_SYN.encode_test_pkt()?)?;

            assert_eq!(engine.poll_timeout(t0), Some(INITIAL_RTO));
            assert_eq!(
                engine.poll_timeout(t0 + Duration::from_millis(250)),
                Some(Duration::from_millis(500)),
                "the deadline should stay fixed relative to when the packet was handled"
            );

            Ok(())
        }

        #[test]
        fn fin_retransmit_deadline_is_timed_from_shutdown_handling() -> TraceableResult {
            const INITIAL_RTO: Duration = Duration::from_millis(750);

            let t0 = Instant::now();
            let mut engine =
                test_engine(TcpConnections::test_new(INITIAL_RTO, 5).after_handshake());
            engine.handle_shutdown(t0)?; // -> FIN-WAIT-1, FIN-ACK pending

            assert_eq!(engine.poll_timeout(t0), Some(INITIAL_RTO));
            assert_eq!(
                engine.poll_timeout(t0 + Duration::from_millis(250)),
                Some(Duration::from_millis(500)),
                "the deadline should stay fixed relative to when shutdown was handled"
            );

            Ok(())
        }

        #[test]
        fn earlier_retransmit_deadline_taken_over_later_shutdown_deadline() -> TraceableResult {
            const INITIAL_RTO: Duration = Duration::from_millis(250);

            let now = Instant::now();

            let mut engine = test_engine(
                TcpConnections::test_new(INITIAL_RTO, 5).with_syn_rcv_and_pkt_last_sent(now),
            );
            engine.shutdown_deadline = Some(now.try_add(Duration::from_secs(30))?);

            assert_eq!(
                engine.poll_timeout(now),
                Some(INITIAL_RTO),
                "the near-term retransmit deadline should win the `min`, not the far future \
                 shutdown deadline"
            );

            Ok(())
        }

        #[test]
        fn earlier_shutdown_deadline_taken_over_later_retransmit_deadline() -> TraceableResult {
            const GRACE_PERIOD: Duration = Duration::from_millis(250);

            let now = Instant::now();

            let mut engine =
                test_engine(TcpConnections::test_new(Duration::from_secs(30), 5).with_syn_rcv());
            engine.shutdown_deadline = Some(now.try_add(GRACE_PERIOD)?);

            assert_eq!(
                engine.poll_timeout(now),
                Some(GRACE_PERIOD),
                "the near-term shutdown deadline should win the `min`, not the far future \
                 retransmit deadline"
            );

            Ok(())
        }

        #[test]
        fn past_deadline_saturates_to_zero() -> TraceableResult {
            let now = Instant::now();
            let mut engine = test_engine(TcpConnections::default());

            engine.shutdown_deadline = Some(
                now.checked_sub(Duration::from_secs(10))
                    .ok_or("underflow")?,
            );

            assert_eq!(engine.poll_timeout(now), Some(Duration::ZERO));

            Ok(())
        }
    }

    mod grace_period_elapsed {
        use super::*;

        #[test]
        fn not_elapsed_with_no_deadline() {
            assert!(!test_engine(TcpConnections::default()).grace_period_elapsed(Instant::now()));
        }

        #[test]
        fn not_elapsed_before_deadline() -> TraceableResult {
            let now = Instant::now();
            let mut engine = test_engine(TcpConnections::default());
            engine.shutdown_deadline = Some(now.try_add(Duration::from_secs(10))?);

            assert!(!engine.grace_period_elapsed(now));

            Ok(())
        }

        #[test]
        fn elapsed_past_deadline() -> TraceableResult {
            let now = Instant::now();
            let mut engine = test_engine(TcpConnections::default());

            engine.shutdown_deadline = Some(
                now.checked_sub(Duration::from_secs(10))
                    .ok_or("underflow")?,
            );

            assert!(engine.grace_period_elapsed(now));

            Ok(())
        }

        #[test]
        fn elapsed_at_deadline() {
            let now = Instant::now();
            let mut engine = test_engine(TcpConnections::default());
            engine.shutdown_deadline = Some(now);

            assert!(engine.grace_period_elapsed(now));
        }
    }

    mod draining_complete {
        use super::*;

        #[test]
        fn false_with_no_deadline_and_nothing_closing() {
            assert!(!test_engine(TcpConnections::default()).draining_complete());
        }

        #[test]
        fn false_with_no_deadline_but_something_closing() {
            let mut tcp_connections = TcpConnections::default().after_handshake();
            tcp_connections.close_all_now();
            assert!(!test_engine(tcp_connections).draining_complete());
        }

        #[test]
        fn false_with_deadline_but_still_closing() {
            let mut tcp_connections = TcpConnections::default().after_handshake();
            tcp_connections.close_all_now();

            let mut engine = test_engine(tcp_connections);
            engine.shutdown_deadline = Some(Instant::now());

            assert!(!engine.draining_complete());
        }

        #[test]
        fn true_with_deadline_and_nothing_closing() {
            let mut engine = test_engine(TcpConnections::default());
            engine.shutdown_deadline = Some(Instant::now());
            assert!(engine.draining_complete());
        }
    }
}
