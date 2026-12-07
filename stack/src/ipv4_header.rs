use {
    crate::{
        ETHERNET_MTU, checksum,
        direction::{Direction, In, Out},
        endpoint::Addr,
        protocol::Protocol,
    },
    std::{fmt, marker::PhantomData},
    typenet_utils::{
        error::{TraceableResult, ensure},
        try_ops::TryAdd as _,
    },
};

/// The minimum number of bytes in an IPv4 header (no options) as a `u8`.
const IPV4_HDR_MIN_LEN_U8: u8 = 20;

/// The minimum number of bytes in an IPv4 header (no options) as a `usize`.
const IPV4_HDR_MIN_LEN_USIZE: usize = IPV4_HDR_MIN_LEN_U8 as usize;

/// The minimum valid value for the Internet Header Length field (the minimum IPv4 header length in
/// 32-bit words).
const MIN_IHL: u8 = IPV4_HDR_MIN_LEN_U8 / 4;

/// A pair of source and destination IPv4 addresses for traffic flowing in direction `D`.
#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "test-utils"), derive(Debug, PartialEq, Eq))]
pub(crate) struct Ipv4AddrPair<D: Direction> {
    pub src: Addr<D::Src>,
    pub dst: Addr<D::Dst>,
    phantom: PhantomData<D>,
}

impl<D: Direction> Ipv4AddrPair<D> {
    pub(crate) const fn new(src: Addr<D::Src>, dst: Addr<D::Dst>) -> Self {
        Self { src, dst, phantom: PhantomData }
    }

    pub(crate) const fn swapped(self) -> Ipv4AddrPair<D::Rev> {
        Ipv4AddrPair { src: self.dst, dst: self.src, phantom: PhantomData }
    }
}

impl<D: Direction> fmt::Display for Ipv4AddrPair<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", self.src, self.dst)
    }
}

/// Manages IPv4 header fields for a packet flowing in direction `D`.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct Ipv4Header<D: Direction> {
    pub total_len: u16,
    pub protocol: Protocol,
    pub ip_pair: Ipv4AddrPair<D>,
}

impl Ipv4Header<In> {
    /// Parses `data` as an incoming IPv4 packet, returning the header fields and a slice starting
    /// at the beginning of the payload.
    pub(crate) fn parse(data: &[u8]) -> TraceableResult<(Self, &[u8])> { Self::inner_parse(data) }
}

impl Ipv4Header<Out> {
    /// The length in bytes of an IPv4 header for a reply packet (no options).
    pub(crate) const REPLY_HDR_LEN: usize = IPV4_HDR_MIN_LEN_USIZE;

    /// Creates an outgoing IPv4 header with the given `protocol` and `ip_pair`. Total length is the
    /// length of the IPv4 header + `proto_len`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if adding `proto_len` to the IPv4 header length overflows `u16`.
    pub(crate) fn try_new(
        protocol: Protocol,
        ip_pair: Ipv4AddrPair<Out>,
        proto_len: u16,
    ) -> TraceableResult<Self> {
        Self::inner_try_new(protocol, ip_pair, proto_len)
    }

    /// Writes an outgoing IPv4 header into `buf`, copying the header data from `self`.
    pub(crate) fn write_into(&self, buf: &mut [u8; ETHERNET_MTU]) { self.inner_write_into(buf); }
}

impl<D: Direction> Ipv4Header<D> {
    /// Parses `data` as an IPv4 packet that could be incoming or outgoing, returning the header
    /// fields and a slice starting at the beginning of the payload.
    ///
    /// Outgoing is for tests only. Only incoming should be exposed in production code.
    fn inner_parse(data: &[u8]) -> TraceableResult<(Self, &[u8])> {
        let ip_hdr = data
            .first_chunk::<IPV4_HDR_MIN_LEN_USIZE>()
            .ok_or_else(|| format!("too short for IPv4 header ({} bytes)", data.len()))?;

        // Must be IPv4
        match ip_hdr[0] >> 4 {
            4 => {}
            6 => return Err("IPv6 packet".into()),
            version => return Err(format!("unexpected IP version {version}").into()),
        }

        let ihl = ip_hdr[0] & 0xF;

        ensure(ihl >= MIN_IHL, || format!("IHL must be at least {MIN_IHL}, got {ihl}"))?;

        // Checksum includes options even though this implementation doesn't do anything with them
        let (cksum_data, payload) = data
            .split_at_checked(usize::from(ihl) * 4) // Convert 32-bit words to bytes
            .ok_or("IPv4 data shorter than its IHL")?;

        ensure(checksum::calculate(cksum_data) == 0, || "invalid IPv4 header checksum")?;

        Ok((
            Self {
                total_len: u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]),
                protocol: ip_hdr[9].try_into()?,
                ip_pair: Ipv4AddrPair::new(
                    Addr::new(ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]),
                    Addr::new(ip_hdr[16], ip_hdr[17], ip_hdr[18], ip_hdr[19]),
                ),
            },
            payload,
        ))
    }

    /// Creates an IPv4 header with the given `protocol` and `ip_pair`, which could be incoming or
    /// outgoing. Total length is the length of the IPv4 header + `proto_len`.
    ///
    /// Incoming is for tests only. Only outgoing should be exposed in production code.
    ///
    /// # Errors
    ///
    /// Returns `Err` if adding `proto_len` to the IPv4 header length overflows `u16`.
    fn inner_try_new(
        protocol: Protocol,
        ip_pair: Ipv4AddrPair<D>,
        proto_len: u16,
    ) -> TraceableResult<Self> {
        u16::from(IPV4_HDR_MIN_LEN_U8)
            .try_add(proto_len)
            .map(|total_len| Self { total_len, protocol, ip_pair })
    }

    /// Writes an IPv4 header that could be incoming or outgoing into `buf`, copying the header data
    /// from `self`.
    ///
    /// Incoming is for tests only. Only outgoing should be exposed in production code.
    fn inner_write_into(&self, buf: &mut [u8; ETHERNET_MTU]) {
        // IP header (no options, 20 bytes)
        buf[0] = 0x40 | MIN_IHL; // Version 4, IHL 5 (20 bytes)
        buf[1] = 0x00; // DSCP/ECN
        buf[2..4].copy_from_slice(&self.total_len.to_be_bytes()); // Total length
        buf[4..6].copy_from_slice(&[0x00, 0x00]); // Identification
        buf[6..8].copy_from_slice(&[0x40, 0x00]); // Flags + Fragment offset (Don't Fragment)
        buf[8] = 64; // TTL
        buf[9] = self.protocol.into(); // Protocol

        // Clear IP header checksum field before recalculating
        buf[10..12].copy_from_slice(&[0x00, 0x00]);

        buf[12..16].copy_from_slice(&self.ip_pair.src.octets());
        buf[16..20].copy_from_slice(&self.ip_pair.dst.octets());

        // Recalculate IP header checksum (covers only the IP header, always 20 bytes for replies)
        let ip_cksum = checksum::calculate(&buf[..IPV4_HDR_MIN_LEN_USIZE]);
        buf[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    }
}

impl<D: Direction> fmt::Display for Ipv4Header<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IPv4 | {} bytes total | {} | {}", self.total_len, self.protocol, self.ip_pair)
    }
}

#[cfg(any(test, feature = "test-utils"))]
mod test_impls {
    use super::*;

    impl Ipv4Header<Out> {
        /// Parses `data` as an outgoing IPv4 packet, returning the header fields and a slice
        /// starting at the beginning of the payload.
        ///
        /// This is a test-only version because an outgoing header would never be parsed from bytes
        /// in production.
        pub(crate) fn test_parse_outgoing(data: &[u8]) -> TraceableResult<(Self, &[u8])> {
            Self::inner_parse(data)
        }
    }

    impl Ipv4Header<In> {
        /// Creates an incoming IPv4 header with the given `protocol` and `ip_pair`. Total length
        /// is the length of the IPv4 header + `proto_len`.
        ///
        /// This is a test-only version because an incoming header would never be constructed in
        /// production (only parsed from bytes).
        ///
        /// # Errors
        ///
        /// Returns `Err` if adding `proto_len` to the IPv4 header length overflows `u16`.
        pub(crate) fn test_try_new_incoming(
            protocol: Protocol,
            ip_pair: Ipv4AddrPair<In>,
            proto_len: u16,
        ) -> TraceableResult<Self> {
            Self::inner_try_new(protocol, ip_pair, proto_len)
        }

        /// Writes an incoming IPv4 header into `buf`, copying the header data from `self`.
        ///
        /// This is a test-only version because an incoming header would never be encoded into
        /// bytes in production.
        pub(crate) fn test_write_into_incoming(&self, buf: &mut [u8; ETHERNET_MTU]) {
            self.inner_write_into(buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        pretty_assertions::{assert_eq, assert_matches},
    };

    #[test]
    fn correctly_parses_valid_pkt() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 20] = [
            0x45, 0x00, 0x00, 0x3C,  // Version 4, IHL 5, TOS 0, Total Length 60
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0xA6, 0x4D,  // TTL 64, Protocol 6 (TCP), Checksum
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        let (hdr, payload) = Ipv4Header::parse(&DATA)?;

        assert_eq!(hdr.total_len, 60);
        assert_eq!(hdr.protocol, Protocol::Tcp);
        assert_eq!(hdr.ip_pair.src, Addr::new(192, 168, 1, 100));
        assert_eq!(hdr.ip_pair.dst, Addr::new(172, 16, 10, 12));
        assert_eq!(payload, &DATA[20..]);

        Ok(())
    }

    #[test]
    fn ignores_options_when_parsing() -> TraceableResult {
        #[rustfmt::skip]
        const DATA: [u8; 28] = [
            0x46, 0x00, 0x00, 0x1C,  // Version 4, IHL 6, TOS 0, Total Length 28
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0x11, 0x69,  // TTL 64, Protocol 6 (TCP), Checksum
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
            0x94, 0x04, 0x00, 0x00,  // Option: Router Alert
            0xDE, 0xAD, 0xBE, 0xEF,  // Payload
        ];

        let (hdr, payload) = Ipv4Header::parse(&DATA)?;

        assert_eq!(hdr.total_len, 28);
        assert_eq!(hdr.protocol, Protocol::Tcp);
        assert_eq!(hdr.ip_pair.src, Addr::new(192, 168, 1, 100));
        assert_eq!(hdr.ip_pair.dst, Addr::new(172, 16, 10, 12));
        assert_eq!(payload, &[0xDE, 0xAD, 0xBE, 0xEF]);

        Ok(())
    }

    #[test]
    fn parsing_fails_if_too_short() {
        const DATA: [u8; 3] = [0x45, 0x00, 0x00]; // Only 3 bytes
        assert_matches!(Ipv4Header::parse(&DATA), Err(e) if e.to_string().contains("too short"));
    }

    #[test]
    fn parsing_fails_on_invalid_cksum() {
        #[rustfmt::skip]
        const DATA: [u8; 20] = [
            0x45, 0x00, 0x00, 0x3C,  // Version 4, IHL 5, TOS 0, Total Length 60
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0x00, 0x00,  // TTL 64, Protocol 6 (TCP), Checksum (wrong, should be 0xA64D)
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        assert_matches!(Ipv4Header::parse(&DATA), Err(e) if e.to_string().contains("checksum"));
    }

    #[test]
    fn parsing_fails_if_ihl_too_small() {
        #[rustfmt::skip]
        const DATA: [u8; 20] = [
            0x43, 0x00, 0x00, 0x14,  // Version 4, IHL 3 (below the minimum of 5), Total Length 20
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0x20, 0x9F,  // TTL 64, Protocol 6 (TCP), Checksum (valid for 12 bytes only)
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        assert_matches!(
            Ipv4Header::parse(&DATA),
            Err(e) if e.to_string().contains("IHL must be at least")
        );
    }

    #[test]
    fn parsing_fails_if_shorter_than_ihl() {
        #[rustfmt::skip]
        const DATA: [u8; 20] = [
            0x46, 0x00, 0x00, 0x18,  // Version 4, IHL 6 (24 bytes, but only 20 present)
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0xA5, 0x71,  // TTL 64, Protocol 6 (TCP), Checksum (valid for 20 bytes)
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        assert_matches!(
            Ipv4Header::parse(&DATA),
            Err(e) if e.to_string().contains("shorter than its IHL")
        );
    }

    #[test]
    fn parsing_fails_if_ipv6() {
        #[rustfmt::skip]
        const DATA: [u8; 24] = [
            0x60, 0x00, 0x00, 0x00,  // Version 6 (IPv6), not 4
            0x00, 0x14, 0x06, 0x40,
            0x20, 0x01, 0x0D, 0xB8,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x01,
        ];

        assert_matches!(Ipv4Header::parse(&DATA), Err(e) if e.to_string().contains("IPv6"));
    }

    #[test]
    fn parsing_fails_if_neither_ipv4_nor_ipv6() {
        #[rustfmt::skip]
        const DATA: [u8; 20] = [
            0x55, 0x00, 0x00, 0x3C,  // Version 5 (unassigned), IHL 5, TOS 0, Total Length 60
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x06, 0x96, 0x4D,  // TTL 64, Protocol 6 (TCP), Checksum
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        assert_matches!(Ipv4Header::parse(&DATA), Err(e) if e.to_string().contains("IP version 5"));
    }

    #[test]
    fn creates_valid_ipv4_hdr_for_reply() -> TraceableResult {
        #[rustfmt::skip]
        const REQUEST: [u8; 20] = [
            0x45, 0x00, 0x00, 0x3C,  // Version 4, IHL 5, TOS 0, Total Length 60
            0x1C, 0x46, 0x40, 0x00,  // ID, Flags, Fragment Offset
            0x40, 0x11, 0xA6, 0x42,  // TTL 64, Protocol 17 (UDP), Checksum
            192, 168, 1, 100,        // Source IP: 192.168.1.100
            172, 16, 10, 12,         // Dest IP: 172.16.10.12
        ];

        let (hdr, _) = Ipv4Header::parse(&REQUEST)?;
        let mut reply = [0u8; ETHERNET_MTU];
        let proto_len = 48 - 20; // Total length - IPv4 reply header length
        let reply_hdr = Ipv4Header::try_new(hdr.protocol, hdr.ip_pair.swapped(), proto_len)?;
        reply_hdr.write_into(&mut reply);
        assert_eq!(reply_hdr.total_len, 48);

        // Verify IPv4 header fields
        assert_eq!(reply[0], 0x45); // Version 4, IHL 5
        assert_eq!(reply[1], 0x00); // DSCP/ECN
        assert_eq!(&reply[2..4], &[0x00, 0x30]); // Total length: 48
        assert_eq!(&reply[4..6], &[0x00, 0x00]); // Identification: 0
        assert_eq!(&reply[6..8], &[0x40, 0x00]); // Flags: Don't Fragment
        assert_eq!(reply[8], 64); // TTL: 64
        assert_eq!(reply[9], 0x11); // Protocol: 17 (UDP)

        // Verify IPs are swapped
        assert_eq!(&reply[12..16], &[172, 16, 10, 12]); // Source (was dest)
        assert_eq!(&reply[16..20], &[192, 168, 1, 100]); // Dest (was source)

        // Verify IP header checksum is valid
        assert_eq!(checksum::calculate(&reply[..20]), 0);

        Ok(())
    }
}
