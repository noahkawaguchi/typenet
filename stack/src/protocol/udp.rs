use {
    crate::{
        application::Application,
        direction::{Direction, In, Out},
        display::{PrettyPayload, PrettyProtocol},
        endpoint::Port,
        ipv4_header::Ipv4AddrPair,
        protocol::{Encode, Protocol, pseudo_hdr_cksum},
    },
    std::{borrow::Cow, fmt},
    typenet_utils::{
        error::{TraceableResult, ensure},
        try_ops::{TryAdd as _, TryGet as _, TryGetMut as _},
    },
};

/// The number of bytes in a UDP header.
const UDP_HDR_LEN: u16 = 8;

/// Manages UDP headers, data, and reply logic flowing in direction `D`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct UdpDatagram<'a, D: Direction> {
    /// Not a part of the UDP header, but required for checksum calculation.
    ip_pair: Ipv4AddrPair<D>,

    /// "Source Port is an optional field, when meaningful, it indicates the port of the sending
    /// process, and may be assumed to be the port to which a reply should be addressed in the
    /// absence of any other information. If not used, a value of zero is inserted" (RFC 768).
    ///
    /// `None` when not used.
    src_port: Option<Port<D::Src>>,

    /// The destination port, which is required and must be nonzero, since port 0 is reserved (RFC
    /// 6335, Section 6).
    dst_port: Port<D::Dst>,

    payload: Cow<'a, [u8]>,
}

impl<'a> UdpDatagram<'a, In> {
    /// Parses `data` as a UDP header and payload.
    pub(crate) fn parse(data: &'a [u8], ip_pair: Ipv4AddrPair<In>) -> TraceableResult<Self> {
        let (udp_hdr, payload) = data
            .split_first_chunk::<{ UDP_HDR_LEN as usize }>()
            .ok_or_else(|| format!("too short for UDP header ({} bytes)", data.len()))?;

        // A receiver should not treat a checksum field of all zeros as invalid because it means the
        // sender chose not to compute one (RFC 768, RFC 1122, Section 4.1.3.4).
        ensure(
            u16::from_be_bytes([udp_hdr[6], udp_hdr[7]]) == 0
                || pseudo_hdr_cksum(data, ip_pair, Protocol::Udp)? == 0,
            || "invalid UDP checksum",
        )?;

        Ok(Self {
            ip_pair,
            src_port: Port::new(u16::from_be_bytes([udp_hdr[0], udp_hdr[1]])),
            dst_port: Port::new(u16::from_be_bytes([udp_hdr[2], udp_hdr[3]]))
                .ok_or("invalid UDP destination port 0")?,
            payload: Cow::Borrowed(payload),
        })
    }

    /// Creates a UDP header and payload for replying to `self` according to `app`, or returns
    /// `None` if the sender expects no reply.
    pub(crate) fn create_reply(&self, app: &mut impl Application) -> Option<UdpDatagram<'a, Out>> {
        self.src_port.map(|reply_dst| UdpDatagram {
            ip_pair: self.ip_pair.swapped(),
            src_port: Some(self.dst_port),
            dst_port: reply_dst,
            payload: app.handle_udp(self.payload.clone()),
        })
    }
}

impl Encode<Out> for UdpDatagram<'_, Out> {
    fn write_into(&self, buf: &mut [u8]) -> TraceableResult { self.inner_write_into(buf) }
    fn proto(&self) -> Protocol { Protocol::Udp }
    fn get_ip_pair(&self) -> Ipv4AddrPair<Out> { self.ip_pair }
    fn proto_len(&self) -> TraceableResult<u16> { self.inner_proto_len() }
}

impl<D: Direction> UdpDatagram<'_, D> {
    /// Copies data from `self` to write the UDP header and payload into `buf`, which could be
    /// incoming or outgoing.
    ///
    /// Incoming is for tests only. Only outgoing should be exposed in production code.
    fn inner_write_into(&self, buf: &mut [u8]) -> TraceableResult {
        // Source and destination ports, with an unused source port written as zero
        buf.try_get_mut(..2)?
            .copy_from_slice(&self.src_port.map_or_default(Port::to_be_bytes));
        buf.try_get_mut(2..4)?
            .copy_from_slice(&self.dst_port.to_be_bytes());

        let udp_len = self.inner_proto_len()?;
        buf.try_get_mut(4..6)?
            .copy_from_slice(&udp_len.to_be_bytes());

        // Checksum at bytes 6-7 calculated later with pseudo-header

        // Copy the application's payload
        buf.try_get_mut(UDP_HDR_LEN.into()..udp_len.into())?
            .copy_from_slice(&self.payload);

        // Zero out checksum field before calculating checksum
        buf.try_get_mut(6..8)?.copy_from_slice(&[0x00, 0x00]);

        let udp_cksum =
            pseudo_hdr_cksum(buf.try_get(..udp_len.into())?, self.ip_pair, Protocol::Udp)?;

        // A computed checksum of 0 must be transmitted as 0xFFFF because a checksum field of all
        // zeros means the sender chose not to compute one (RFC 768, RFC 1122, Section 4.1.3.4).
        buf.try_get_mut(6..8)?
            .copy_from_slice(&if udp_cksum == 0 { 0xFFFF } else { udp_cksum }.to_be_bytes());

        Ok(())
    }

    fn inner_proto_len(&self) -> TraceableResult<u16> {
        // UDP length: fixed UDP header length (8 bytes) + length of echo payload
        UDP_HDR_LEN.try_add(self.payload.len().try_into()?)
    }
}

impl<D: Direction> PrettyProtocol for UdpDatagram<'_, D> {
    fn pretty_payload(&self, include_content: bool) -> PrettyPayload<'_> {
        PrettyPayload { data: &self.payload, include_content }
    }
}

impl<D: Direction> fmt::Display for UdpDatagram<'_, D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UDP | ")?;

        if let Some(src) = self.src_port {
            fmt::Display::fmt(&src, f)
        } else {
            f.write_str("none")
        }?;

        write!(f, " -> {}", self.dst_port)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            ETHERNET_MTU,
            application::{ShoutingTestApp, TestApp},
            protocol::test_consts::{IP_PAIR_IN, IP_PAIR_OUT},
        },
        pretty_assertions::{assert_eq, assert_matches},
    };

    impl UdpDatagram<'_, In> {
        /// A datagram from client port 1234 to server port 53 carrying the payload `"Hello!!!"`,
        /// which should generate a reply.
        pub(crate) const CLIENT_DGRAM: Self = Self {
            ip_pair: IP_PAIR_IN,
            src_port: Some(Port::comptime_new::<1234>()),
            dst_port: Port::comptime_new::<53>(),
            payload: Cow::Borrowed(b"Hello!!!"),
        };
    }

    impl Encode<In> for UdpDatagram<'_, In> {
        fn write_into(&self, buf: &mut [u8]) -> TraceableResult { self.inner_write_into(buf) }
        fn proto(&self) -> Protocol { Protocol::Udp }
        fn get_ip_pair(&self) -> Ipv4AddrPair<In> { self.ip_pair }
        fn proto_len(&self) -> TraceableResult<u16> { self.inner_proto_len() }
    }

    #[test]
    fn correctly_parses_valid_datagram() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 16] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x35,              // Dest port: 53 (DNS)
            0x00, 0x10,              // Length: 16 (8 byte header + 8 byte payload)
            0xA1, 0xB0,              // Checksum (valid for this datagram and IP pair)
            0x48, 0x65, 0x6C, 0x6C,  // Payload: "Hell"
            0x6F, 0x21, 0x21, 0x21,  // Payload: "o!!!"
        ];

        let dgram = UdpDatagram::parse(&DATA, IP_PAIR_IN)?;

        assert_eq!(dgram.src_port, Some(Port::comptime_new::<1234>()));
        assert_eq!(dgram.dst_port, Port::comptime_new::<53>());
        assert_eq!(dgram.payload.as_ref(), b"Hello!!!");

        Ok(())
    }

    #[test]
    fn parsing_fails_when_too_short() {
        const DATA: [u8; 3] = [0x04, 0xD2, 0x00]; // Only 3 bytes

        assert_matches!(
            UdpDatagram::parse(&DATA, IP_PAIR_IN),
            Err(e) if e.to_string().contains("too short")
        );
    }

    #[test]
    fn parsing_fails_on_invalid_nonzero_checksum() {
        #[rustfmt::skip]
        const DATA: [u8; 16] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x35,              // Dest port: 53 (DNS)
            0x00, 0x10,              // Length: 16 (8 byte header + 8 byte payload)
            0xBE, 0xEF,              // Checksum (wrong, should be 0xA1B0)
            0x48, 0x65, 0x6C, 0x6C,  // Payload: "Hell"
            0x6F, 0x21, 0x21, 0x21,  // Payload: "o!!!"
        ];

        assert_matches!(
            UdpDatagram::parse(&DATA, IP_PAIR_IN),
            Err(e) if e.to_string().contains("checksum")
        );
    }

    #[test]
    fn parsing_fails_on_zero_destination_port() {
        #[rustfmt::skip]
        const DATA: [u8; 8] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x00,              // Dest port: 0 (reserved, never a valid destination)
            0x00, 0x08,              // Length: 8 (header only, no payload)
            0x00, 0x00,              // Checksum: all zeros means sender didn't compute one
        ];

        assert_matches!(
            UdpDatagram::parse(&DATA, IP_PAIR_IN),
            Err(e) if e.to_string().contains("destination port")
        );
    }

    #[test]
    fn parsing_accepts_zero_checksum_as_not_computed() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 16] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x35,              // Dest port: 53 (DNS)
            0x00, 0x10,              // Length: 16 (8 byte header + 8 byte payload)
            0x00, 0x00,              // Checksum: all zeros means sender didn't compute one
            0x48, 0x65, 0x6C, 0x6C,  // Payload: "Hell"
            0x6F, 0x21, 0x21, 0x21,  // Payload: "o!!!"
        ];

        let dgram = UdpDatagram::parse(&DATA, IP_PAIR_IN)?;

        assert_eq!(dgram.src_port, Some(Port::comptime_new::<1234>()));
        assert_eq!(dgram.dst_port, Port::comptime_new::<53>());
        assert_eq!(dgram.payload.as_ref(), b"Hello!!!");

        Ok(())
    }

    #[test]
    fn parsing_handles_empty_payload() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 8] = [
            0x1F, 0x90,              // Source port: 8080
            0x00, 0x50,              // Dest port: 80
            0x00, 0x08,              // Length: 8 (header only, no payload)
            0xCB, 0xFB,              // Checksum (valid for this datagram and IP pair)
        ];

        let dgram = UdpDatagram::parse(&DATA, IP_PAIR_IN)?;

        assert_eq!(dgram.src_port, Some(Port::comptime_new::<8080>()));
        assert_eq!(dgram.dst_port, Port::comptime_new::<80>());
        assert_eq!(dgram.payload.len(), 0);

        Ok(())
    }

    #[test]
    fn extracts_ports_correctly() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 12] = [
            0xFF, 0xFF,              // Source port: 65535 (max)
            0x00, 0x01,              // Dest port: 1 (min non-zero)
            0x00, 0x0C,              // Length: 12
            0x03, 0xF9,              // Checksum (valid for this datagram and IP pair)
            0x74, 0x65, 0x73, 0x74,  // Payload: "test"
        ];

        let dgram = UdpDatagram::parse(&DATA, IP_PAIR_IN)?;

        assert_eq!(dgram.src_port, Some(Port::comptime_new::<65535>()));
        assert_eq!(dgram.dst_port, Port::comptime_new::<1>());

        Ok(())
    }

    #[test]
    fn transmits_all_ones_when_computed_cksum_is_zero() -> TraceableResult {
        // Payload `[0xE6, 0xB5]` results in a pseudo-header checksum of 0x0000 for IP addresses
        // 10.0.0.1 and 10.0.0.2 (in either order) and ports 1234 and 80 (in either order).
        // However, 0xFFFF must be transmitted instead of 0x0000.

        const DGRAM: UdpDatagram<Out> = UdpDatagram {
            ip_pair: IP_PAIR_OUT,
            src_port: Some(Port::comptime_new::<1234>()),
            dst_port: Port::comptime_new::<80>(),
            payload: Cow::Borrowed(&[0xE6, 0xB5]),
        };

        let mut buf = [0u8; ETHERNET_MTU];
        DGRAM.write_into(&mut buf)?;

        assert_eq!(&buf[6..8], &[0xFF, 0xFF]);

        Ok(())
    }

    #[test]
    fn creates_valid_echo_reply() -> TraceableResult {
        #[rustfmt::skip]
        const REQUEST: [u8; 16] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x35,              // Dest port: 53
            0x00, 0x10,              // Length: 16
            0xA1, 0xB0,              // Checksum (valid for this datagram and IP pair)
            0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x21, 0x21,  // Payload: "Hello!!!"
        ];

        let dgram = UdpDatagram::parse(&REQUEST, IP_PAIR_IN)?;
        let mut reply_buf = [0u8; ETHERNET_MTU];
        let reply = dgram.create_reply(&mut TestApp).ok_or("expected a reply")?;
        reply.write_into(&mut reply_buf[20..])?;

        // IPs should be swapped
        assert_eq!(reply.get_ip_pair(), IP_PAIR_IN.swapped());

        // Verify UDP header at offset 20
        assert_eq!(&reply_buf[20..22], &[0x00, 0x35]); // Source port: 53 (swapped)
        assert_eq!(&reply_buf[22..24], &[0x04, 0xD2]); // Dest port: 1234 (swapped)
        assert_eq!(&reply_buf[24..26], &[0x00, 0x10]); // Length: 16

        // Verify payload echoed
        assert_eq!(&reply_buf[28..36], b"Hello!!!");

        // Verify UDP length
        assert_eq!(reply.proto_len()?, 8 + 8);

        // Verify checksum
        assert_eq!(pseudo_hdr_cksum(&reply_buf[20..36], IP_PAIR_IN, Protocol::Udp)?, 0);

        Ok(())
    }

    #[test]
    fn no_reply_if_no_source_port() -> TraceableResult {
        // A source port of zero means the sender expects no reply (RFC 768)

        #[rustfmt::skip]
        const REQUEST: [u8; 16] = [
            0x00, 0x00,              // Source port: 0 (not used)
            0x00, 0x35,              // Dest port: 53
            0x00, 0x10,              // Length: 16
            0x00, 0x00,              // Checksum: all zeros means sender didn't compute one
            0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x21, 0x21,  // Payload: "Hello!!!"
        ];

        let dgram = UdpDatagram::parse(&REQUEST, IP_PAIR_IN)?;

        assert_eq!(dgram.create_reply(&mut TestApp), None);

        Ok(())
    }

    #[test]
    fn reply_payload_is_what_the_application_returns_not_just_echo() -> TraceableResult {
        #[rustfmt::skip]
        const REQUEST: [u8; 16] = [
            0x04, 0xD2,              // Source port: 1234
            0x00, 0x35,              // Dest port: 53
            0x00, 0x10,              // Length: 16
            0xA1, 0xB0,              // Checksum (valid for this datagram and IP pair)
            0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0x21, 0x21,  // Payload: "Hello!!!"
        ];

        let dgram = UdpDatagram::parse(&REQUEST, IP_PAIR_IN)?;
        let reply = dgram
            .create_reply(&mut ShoutingTestApp)
            .ok_or("expected a reply")?;

        assert_eq!(reply.payload.as_ref(), b"HELLO!!!");

        Ok(())
    }
}
