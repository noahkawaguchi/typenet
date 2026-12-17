use {
    crate::{
        direction::Out,
        protocol::tcp::{
            connections::RtoConfig,
            flags::TcpFlags,
            payload::LenOrDefault as _,
            send_info::SendInfo,
            seq_space::{SeqOffset, SeqPoint},
        },
    },
    std::time::Instant,
};

/// A sent segment that consumed sequence numbers and hasn't yet been acknowledged.
#[cfg_attr(test, derive(Debug, Clone))]
pub(super) struct PendingSegment {
    /// The values and data the segment was sent with, frozen at send time.
    send_info: SendInfo,

    /// The sequence number one past the last byte/flag consumed by the segment (`seq_num +
    /// consumed`, e.g. `seq_num + 1` for a SYN/FIN, `seq_num + payload.len()` for data). Compared
    /// against an incoming `ack_num` to tell whether the segment has been fully acknowledged.
    end_seq: SeqPoint<Out>,

    /// The last time at which the segment was sent.
    last_sent_at: Instant,

    /// The number of times the segment has been retransmitted.
    retries: u8,
}

impl PendingSegment {
    /// Creates a new unacked segment eligible for retransmission, covering the sequence numbers
    /// consumed by the segment.
    pub(super) fn new(send_info: SendInfo, sent_at: Instant) -> Self {
        let end_seq = send_info.seq_num
            // Any SYN/FIN consumes a single phantom byte
            + SeqOffset::new(match send_info.flags {
                TcpFlags::Syn | TcpFlags::SynAck | TcpFlags::FinAck => 1,
                TcpFlags::Ack | TcpFlags::Rst | TcpFlags::RstAck => 0,
            })
            // A payload consumes the number of bytes in the payload
            + send_info.payload.len_or_default();

        Self { send_info, end_seq, last_sent_at: sent_at, retries: 0 }
    }

    /// Returns the time at which the segment is due for retransmission using exponential backoff,
    /// or `None` if the deadline overflowed `Instant` (should be extremely unlikely in normal use).
    /// Callers should treat `None` as already due so that a pending segment cannot get stuck never
    /// being due.
    pub(super) fn time_due(&self, rto_config: &RtoConfig) -> Option<Instant> {
        // Make the RTO saturate at `Duration::MAX`, or "about 584,942,417,355 years" (standard
        // library docs), then clamp to the real acceptable range.
        let rto = rto_config
            .initial
            .saturating_mul(2u32.saturating_pow(self.retries.into()))
            .clamp(rto_config.min, rto_config.max);

        self.last_sent_at.checked_add(rto)
    }

    /// Returns whether the segment is due for retransmission at `now`, counting an overflowed
    /// deadline (very unlikely) as due.
    pub(super) fn is_due(&self, now: Instant, rto_config: &RtoConfig) -> bool {
        self.time_due(rto_config).is_none_or(|due| due <= now)
    }

    /// Returns whether the segment is fully covered by `ack_num`.
    pub(super) fn is_covered_by(&self, ack_num: SeqPoint<Out>) -> bool {
        self.end_seq.precedes_or_eq(ack_num)
    }

    /// Returns whether the segment has been retried at least `max_retries` times.
    pub(super) const fn exhausted_retries(&self, max_retries: u8) -> bool {
        self.retries >= max_retries
    }

    /// Clones the segment's `SendInfo` for retransmission and records that it is being
    /// retransmitted `now`.
    pub(super) fn retransmit_info(&mut self, now: Instant) -> SendInfo {
        self.retries = self.retries.saturating_add(1);
        self.last_sent_at = now;
        self.send_info.clone()
    }

    /// Returns a reference to the segment's `SendInfo` without recording a retransmission.
    #[cfg(test)]
    pub(super) const fn peek_info(&self) -> &SendInfo { &self.send_info }
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::protocol::tcp::TcpPayload, pretty_assertions::assert_eq,
        std::time::Duration, typenet_utils::error::TraceableResult,
    };

    /// An RTO config whose deadline always overflows `Instant`.
    const OVERFLOWING_RTO: RtoConfig =
        RtoConfig { initial: Duration::MAX, min: Duration::ZERO, max: Duration::MAX };

    /// Creates a pending data segment sent at `sent_at`.
    fn test_pending_seg(sent_at: Instant) -> TraceableResult<PendingSegment> {
        TcpPayload::from_test_str("Hello").map(|payload| {
            PendingSegment::new(
                SendInfo {
                    seq_num: SeqPoint::new(42),
                    ack_num: SeqPoint::new(24),
                    flags: TcpFlags::Ack,
                    payload,
                },
                sent_at,
            )
        })
    }

    #[test]
    fn clamps_rto() -> TraceableResult {
        let now = Instant::now();
        let pending = test_pending_seg(now)?;

        assert_eq!(
            pending.time_due(&RtoConfig {
                initial: Duration::MAX,
                min: Duration::ZERO,
                max: Duration::from_secs(10)
            }),
            Some(now + Duration::from_secs(10))
        );

        assert_eq!(
            pending.time_due(&RtoConfig {
                initial: Duration::ZERO,
                min: Duration::from_secs(2),
                max: Duration::MAX
            }),
            Some(now + Duration::from_secs(2))
        );

        Ok(())
    }

    #[test]
    fn deadline_doubles_with_each_retransmission() -> TraceableResult {
        let rto_config =
            RtoConfig { initial: Duration::from_secs(1), min: Duration::ZERO, max: Duration::MAX };

        let t0 = Instant::now();
        let mut pending = test_pending_seg(t0)?;
        assert_eq!(pending.time_due(&rto_config), Some(t0 + Duration::from_secs(1)));

        let t1 = t0 + Duration::from_secs(1);
        pending.retransmit_info(t1);
        assert_eq!(pending.time_due(&rto_config), Some(t1 + Duration::from_secs(2)));

        let t2 = t1 + Duration::from_secs(2);
        pending.retransmit_info(t2);
        assert_eq!(pending.time_due(&rto_config), Some(t2 + Duration::from_secs(4)));

        Ok(())
    }

    #[test]
    fn becomes_due_exactly_at_deadline() -> TraceableResult {
        let rto_config =
            RtoConfig { initial: Duration::from_secs(1), min: Duration::ZERO, max: Duration::MAX };

        let sent_at = Instant::now();
        let deadline = sent_at + Duration::from_secs(1);
        let pending = test_pending_seg(sent_at)?;

        assert!(!pending.is_due(sent_at, &rto_config), "not due when just sent");
        assert!(
            !pending.is_due(sent_at + Duration::from_nanos(999_999_999), &rto_config),
            "not due just before deadline"
        );
        assert!(pending.is_due(deadline, &rto_config), "due exactly at deadline");
        assert!(
            pending.is_due(deadline + Duration::from_secs(1), &rto_config),
            "still due after deadline"
        );

        Ok(())
    }

    #[test]
    fn overflowed_deadline_is_reported_as_absent() {
        assert_eq!(
            test_pending_seg(Instant::now()).map(|seg| seg.time_due(&OVERFLOWING_RTO)),
            Ok(None)
        );
    }

    #[test]
    fn overflowed_deadline_counts_as_due_immediately() -> TraceableResult {
        let now = Instant::now();

        assert!(
            test_pending_seg(now)?.is_due(now, &OVERFLOWING_RTO),
            "a segment whose deadline overflowed should never get stuck as not due"
        );

        Ok(())
    }
}
