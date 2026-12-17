#[cfg_attr(
    not(feature = "test-utils"),
    expect(unreachable_pub, reason = "only exported with the `test-utils` feature")
)]
pub use connections::TcpConnections;
pub use connections::TcpListenPorts;

mod connections;
mod flags;
mod payload;
mod pending_segment;
mod reassembly;
mod send_info;
mod seq_space;
mod state;

#[cfg(any(test, feature = "test-utils"))]
mod test_utils;

use {
    crate::{
        application::Application,
        direction::{Direction, In, Out},
        display::{PrettyPayload, PrettyProtocol, WithThousandsSeparators as _},
        endpoint::Port,
        ipv4_header::Ipv4AddrPair,
        protocol::{
            Encode, Protocol, pseudo_hdr_cksum,
            tcp::{
                connections::ConnKey,
                flags::TcpFlags,
                payload::{LenOrDefault as _, TcpPayload},
                send_info::SendInfo,
                seq_space::{SeqOffset, SeqPoint},
            },
        },
    },
    std::{fmt, time::Instant},
    typenet_utils::{
        error::{TraceableResult, ensure},
        try_ops::{TryAdd as _, TryGet as _, TryGetMut as _},
    },
};

/// The minimum number of bytes in a TCP header (no options).
const TCP_HDR_MIN_LEN: u8 = 20;

/// The minimum valid value for the data offset field (the minimum TCP header length in 32-bit
/// words).
const MIN_DATA_OFFSET: u8 = TCP_HDR_MIN_LEN / 4;

/// The single phantom byte consumed by SYN in the outgoing stream.
const SYN_BYTE_OUT: SeqOffset<u32, Out> = SeqOffset::new(1);

/// The single phantom byte consumed by FIN in the outgoing stream.
const FIN_BYTE_OUT: SeqOffset<u32, Out> = SeqOffset::new(1);

/// The single phantom byte consumed by SYN in the incoming stream.
const SYN_BYTE_IN: SeqOffset<u32, In> = SeqOffset::new(1);

/// The single phantom byte consumed by FIN in the incoming stream.
const FIN_BYTE_IN: SeqOffset<u32, In> = SeqOffset::new(1);

/// Manages TCP headers, data, and reply logic.
///
/// Field definitions below from RFC 9293, Section 3.1. The segment flows in direction `D`, so
/// fields parameterized by `D` are based on the sender's ISN, while fields parameterized by
/// `D::Rev` are based on the receiver's ISN.
#[cfg_attr(any(test, feature = "test-utils"), derive(Debug, PartialEq, Eq, Clone))]
pub struct TcpSegment<D: Direction> {
    /// Not a part of the TCP header, but required for connection state and checksum calculation.
    ip_pair: Ipv4AddrPair<D>,

    /// The source port, which must be nonzero, since port 0 is reserved (RFC 6335, Section 6).
    src_port: Port<D::Src>,

    /// The destination port, which must be nonzero, since port 0 is reserved (RFC 6335, Section
    /// 6).
    dst_port: Port<D::Dst>,

    /// "The sequence number of the first data octet in this segment (except when the SYN flag is
    /// set). If SYN is set, the sequence number is the initial sequence number (ISN) and the first
    /// data octet is ISN+1."
    seq_num: SeqPoint<D>,

    /// "If the ACK control bit is set, this field contains the value of the next sequence number
    /// the sender of the segment is expecting to receive. Once a connection is established, this
    /// is always sent."
    ack_num: SeqPoint<D::Rev>,

    flags: TcpFlags,

    /// "The number of data octets beginning with the one indicated in the acknowledgment field
    /// that the sender of this segment is willing to accept."
    window: SeqOffset<u16, D::Rev>,

    payload: Option<TcpPayload>,
}

impl TcpSegment<In> {
    /// Parses `data` as an incoming TCP header and payload.
    pub(crate) fn parse(data: &[u8], ip_pair: Ipv4AddrPair<In>) -> TraceableResult<Self> {
        Self::inner_parse(data, ip_pair)
    }

    /// Creates a TCP header and payload for replying to `self` at time `now`, or returns `Ok(None)`
    /// for no reply, updating connection state accordingly.
    pub(crate) fn create_reply(
        &self,
        now: Instant,
        app: &mut impl Application,
        connections: &mut TcpConnections,
    ) -> TraceableResult<Option<TcpSegment<Out>>> {
        let key = ConnKey {
            client_ip: self.ip_pair.src,
            client_port: self.src_port,
            server_ip: self.ip_pair.dst,
            server_port: self.dst_port,
        };

        SendInfo::decide_reply(now, app, self, key, connections).map(|maybe_send_info| {
            maybe_send_info.map(|send_info| TcpSegment::from_key_and_info(key, send_info))
        })
    }

    /// Calls `create_reply` with `TestApp`, the current time, and `connections` for tests that
    /// don't care about retransmission timing.
    #[cfg(test)]
    fn create_test_reply(
        &self,
        connections: &mut TcpConnections,
    ) -> TraceableResult<Option<TcpSegment<Out>>> {
        self.create_test_reply_at(Instant::now(), connections)
    }

    /// Calls `create_reply` with `TestApp`, `now`, and `connections`.
    #[cfg(test)]
    fn create_test_reply_at(
        &self,
        now: Instant,
        connections: &mut TcpConnections,
    ) -> TraceableResult<Option<TcpSegment<Out>>> {
        use crate::application::TestApp;

        self.create_reply(now, &mut TestApp, connections)
    }
}

impl TcpSegment<Out> {
    /// "This represents the sequence numbers the local (receiving) TCP endpoint is willing to
    /// receive... segments overlapping the range RCV.NXT to RCV.NXT + RCV.WND - 1 carry acceptable
    /// data or control" (RFC 9293, Section 4).
    ///
    /// Currently left at max for simplicity, since backpressure tied to how fast the application
    /// actually consumes data is unimplemented. However, RCV.WND could be used in the future to
    /// bound the growth of the reassembly and send buffers, for example throttling the peer's
    /// sending rate if they keep sending more data than they are willing to receive in an echo
    /// application.
    const RCV_WND: SeqOffset<u16, In> = SeqOffset::new(u16::MAX);

    /// Creates a segment from the server to the client of the connection identified by `key`.
    fn from_key_and_info(
        ConnKey { client_ip, client_port, server_ip, server_port }: ConnKey,
        SendInfo { seq_num, ack_num, flags, payload }: SendInfo,
    ) -> Self {
        Self {
            ip_pair: Ipv4AddrPair::new(server_ip, client_ip),
            src_port: server_port,
            dst_port: client_port,
            seq_num,
            ack_num,
            flags,
            window: Self::RCV_WND,
            payload,
        }
    }
}

impl Encode<Out> for TcpSegment<Out> {
    fn write_into(&self, buf: &mut [u8]) -> TraceableResult { self.inner_write_into(buf) }
    fn proto(&self) -> Protocol { Protocol::Tcp }
    fn get_ip_pair(&self) -> Ipv4AddrPair<Out> { self.ip_pair }
    fn proto_len(&self) -> TraceableResult<u16> { self.inner_proto_len() }
}

impl<D: Direction> TcpSegment<D> {
    /// Parses `data` as a TCP header and payload, which could be incoming or outgoing.
    ///
    /// Outgoing is for tests only. Only incoming should be exposed in production code.
    fn inner_parse(data: &[u8], ip_pair: Ipv4AddrPair<D>) -> TraceableResult<Self> {
        let tcp_hdr = data
            .first_chunk::<{ TCP_HDR_MIN_LEN as usize }>()
            .ok_or_else(|| format!("too short for TCP header ({} bytes)", data.len()))?;

        ensure(pseudo_hdr_cksum(data, ip_pair, Protocol::Tcp)? == 0, || "invalid TCP checksum")?;

        let data_offset = tcp_hdr[12] >> 4;

        ensure(data_offset >= MIN_DATA_OFFSET, || {
            format!("TCP data offset must be at least {MIN_DATA_OFFSET}, got {data_offset}")
        })?;

        Ok(Self {
            ip_pair,
            src_port: Port::new(u16::from_be_bytes([tcp_hdr[0], tcp_hdr[1]]))
                .ok_or("invalid TCP source port 0")?,
            dst_port: Port::new(u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]))
                .ok_or("invalid TCP destination port 0")?,
            seq_num: SeqPoint::new(u32::from_be_bytes([
                tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7],
            ])),
            ack_num: SeqPoint::new(u32::from_be_bytes([
                tcp_hdr[8],
                tcp_hdr[9],
                tcp_hdr[10],
                tcp_hdr[11],
            ])),
            flags: tcp_hdr[13].try_into()?,
            window: SeqOffset::new(u16::from_be_bytes([tcp_hdr[14], tcp_hdr[15]])),
            payload: data
                .split_at_checked(usize::from(data_offset) * 4) // Convert 32-bit words to bytes
                .ok_or_else(|| "TCP data shorter than its data offset".into())
                .and_then(|(_, payload)| TcpPayload::try_from_iter(payload.iter().copied()))?,
        })
    }

    /// Copies data from `self` to write the protocol-specific header and payload into `buf`, which
    /// could be incoming or outgoing, returning the number of bytes written.
    ///
    /// Incoming is for tests only. Only outgoing should be exposed in production code.
    fn inner_write_into(&self, buf: &mut [u8]) -> TraceableResult {
        // Source and destination ports
        buf.try_get_mut(..2)?
            .copy_from_slice(&self.src_port.to_be_bytes());
        buf.try_get_mut(2..4)?
            .copy_from_slice(&self.dst_port.to_be_bytes());

        // Sequence number
        buf.try_get_mut(4..8)?
            .copy_from_slice(&self.seq_num.to_be_bytes());

        // Acknowledgment number
        buf.try_get_mut(8..12)?
            .copy_from_slice(&self.ack_num.to_be_bytes());

        // Data offset in upper 4 bits, reserved zeros in lower 4 bits
        *buf.try_get_mut(12)? = MIN_DATA_OFFSET << 4;

        // Flags
        *buf.try_get_mut(13)? = self.flags.into();

        // Window size for flow control
        buf.try_get_mut(14..16)?
            .copy_from_slice(&self.window.to_be_bytes());

        // Checksum at bytes 16-17 calculated later with pseudo-header

        // Urgent pointer
        buf.try_get_mut(18..20)?.copy_from_slice(&[0x00, 0x00]);

        // Copy the application's payload into the reply, if any
        let tcp_len = self.inner_proto_len()?;
        if let Some(payload) = &self.payload {
            buf.try_get_mut(TCP_HDR_MIN_LEN.into()..tcp_len.into())?
                .copy_from_slice(payload.as_bytes());
        }

        // Zero out checksum field before calculating checksum
        buf.try_get_mut(16..18)?.copy_from_slice(&[0x00, 0x00]);

        let tcp_cksum =
            pseudo_hdr_cksum(buf.try_get(..tcp_len.into())?, self.ip_pair, Protocol::Tcp)?;

        buf.try_get_mut(16..18)?
            .copy_from_slice(&tcp_cksum.to_be_bytes());

        Ok(())
    }

    fn inner_proto_len(&self) -> TraceableResult<u16> {
        // TCP segment length = minimum TCP header length (20 bytes) + payload length (0+ bytes)
        u16::from(TCP_HDR_MIN_LEN).try_add(self.payload.len_or_default())
    }
}

impl<D: Direction> PrettyProtocol for TcpSegment<D> {
    fn pretty_payload(&self, include_content: bool) -> PrettyPayload<'_> {
        PrettyPayload {
            data: self.payload.as_ref().map_or_default(TcpPayload::as_bytes),
            include_content,
        }
    }
}

impl<D: Direction> fmt::Display for TcpSegment<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TCP | {} -> {} | seq={} ack={} win={} | {}",
            self.src_port,
            self.dst_port,
            self.seq_num.with_thousands_separators(),
            self.ack_num.with_thousands_separators(),
            self.window.with_thousands_separators(),
            self.flags
        )
    }
}

#[cfg(test)]
mod tests {
    mod active_close;
    mod close_robustness;
    mod data;
    mod establish;
    mod flow_control;
    mod issue_abort;
    mod listen;
    mod parse;
    mod passive_close;
    mod receive_rst;
    mod retransmit;
    mod simultaneous_close;
    mod stray_syn;
    mod window;
    mod write;

    pub(super) use test_utils::*;
    use {
        super::*,
        crate::{
            ETHERNET_MTU,
            application::ShoutingTestApp,
            endpoint::Remote,
            ipv4_header::Ipv4Header,
            protocol::{
                tcp::{
                    connections::TcpListenPorts,
                    reassembly::TcpReassembly,
                    state::{
                        CloseWait, Closing, ConnData, ConnState, Established, FinWait1, FinWait2,
                        LastAck, SynReceived, SyncedState, TcpState, WindowState,
                    },
                },
                test_utils::{IP_PAIR_IN, IP_PAIR_OUT},
            },
        },
        pretty_assertions::assert_matches,
        std::{collections::HashSet, time::Duration},
    };
}
