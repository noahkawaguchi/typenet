pub(crate) mod icmp_echo;
pub(crate) mod tcp;
pub(crate) mod udp;

use {
    crate::{
        ETHERNET_MTU, checksum, direction::Direction, display::PrettyProtocol,
        ipv4_header::Ipv4AddrPair,
    },
    std::fmt,
    typenet_utils::{
        error::{TraceableError, TraceableResult},
        try_ops::{TryGet as _, TryGetMut as _},
    },
};

/// Pretty protocol-handling types that can also be encoded into a byte buffer for traffic flowing
/// in direction `D`.
pub(crate) trait Encode<D: Direction>: PrettyProtocol {
    /// Copies data from `self` to write the protocol-specific header and payload into `buf`.
    ///
    /// # Errors
    ///
    /// Returns `Err` if `buf` is not long enough or arithmetic overflow occurs.
    fn write_into(&self, buf: &mut [u8]) -> TraceableResult;

    /// Returns the protocol of `self`.
    fn proto(&self) -> Protocol;

    /// Returns the pair of IPv4 addresses of `self`.
    fn get_ip_pair(&self) -> Ipv4AddrPair<D>;

    /// Returns the number of bytes in `self`, including the protocol-specific header and payload.
    ///
    /// # Errors
    ///
    /// Returns `Err` if arithmetic overflow occurs.
    fn proto_len(&self) -> TraceableResult<u16>;
}

/// Calculates the TCP/UDP checksum of the pseudo-header + `data`. `data` should cover the TCP/UDP
/// header and payload. Does not zero out the checksum field inside the header of `data` before
/// calculating.
fn pseudo_hdr_cksum<D: Direction>(
    data: &[u8],
    ip_pair: Ipv4AddrPair<D>,
    protocol: Protocol,
) -> TraceableResult<u16> {
    /// The number of bytes in a TCP/UDP pseudo-header.
    const PSEUDO_HDR_LEN: usize = 12;

    let proto_len = u16::try_from(data.len())?;
    let cksum_len = PSEUDO_HDR_LEN + usize::from(proto_len);

    let mut cksum_data = [0u8; PSEUDO_HDR_LEN + ETHERNET_MTU];
    cksum_data[0..4].copy_from_slice(&ip_pair.src.octets());
    cksum_data[4..8].copy_from_slice(&ip_pair.dst.octets());
    // Byte 8 is reserved padding for alignment
    cksum_data[9] = protocol.into();
    cksum_data[10..12].copy_from_slice(&proto_len.to_be_bytes());
    cksum_data
        .try_get_mut(PSEUDO_HDR_LEN..cksum_len)?
        .copy_from_slice(data);

    Ok(checksum::calculate(cksum_data.try_get(..cksum_len)?))
}

#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[repr(u8)]
pub enum Protocol {
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
}

impl TryFrom<u8> for Protocol {
    type Error = TraceableError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        const ICMP: u8 = Protocol::Icmp as u8;
        const TCP: u8 = Protocol::Tcp as u8;
        const UDP: u8 = Protocol::Udp as u8;

        match value {
            ICMP => Ok(Self::Icmp),
            TCP => Ok(Self::Tcp),
            UDP => Ok(Self::Udp),
            other => Err(format!("unsupported protocol {other}").into()),
        }
    }
}

impl From<Protocol> for u8 {
    fn from(value: Protocol) -> Self { value as Self }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub(crate) mod test_utils {
    use {
        crate::{
            ETHERNET_MTU,
            direction::In,
            endpoint::Addr,
            ipv4_header::{Ipv4AddrPair, Ipv4Header},
            protocol::Encode,
        },
        typenet_utils::{error::TraceableResult, try_ops::TryGet as _},
    };

    /// A pair of IP addresses going from 10.0.0.2 to 10.0.0.1 in the incoming direction.
    pub(super) const IP_PAIR_IN: Ipv4AddrPair<In> =
        Ipv4AddrPair::new(Addr::new(10, 0, 0, 2), Addr::new(10, 0, 0, 1));

    /// A pair of IP addresses going from 10.0.0.1 to 10.0.0.2 in the outgoing direction.
    #[cfg(test)]
    pub(super) const IP_PAIR_OUT: Ipv4AddrPair<crate::direction::Out> = IP_PAIR_IN.swapped();

    /// Encodes `msg` into a full incoming IPv4 packet for testing purposes.
    ///
    /// This is test only because an incoming message would never be encoded into bytes in
    /// production.
    ///
    /// # Errors
    ///
    /// Returns `Err` if encoding `msg` results in more than `ETHERNET_MTU` bytes or if arithmetic
    /// overflow occurs.
    pub(crate) fn encode_test_pkt(msg: &impl Encode<In>) -> TraceableResult<Vec<u8>> {
        let mut buf = [0u8; ETHERNET_MTU];
        msg.write_into(&mut buf[Ipv4Header::REPLY_HDR_LEN..])?;

        let ipv4_hdr =
            Ipv4Header::test_try_new_incoming(msg.proto(), msg.get_ip_pair(), msg.proto_len()?)?;

        ipv4_hdr.test_write_into_incoming(&mut buf);

        Ok(buf.try_get(..ipv4_hdr.total_len.into())?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use {super::*, pretty_assertions::assert_matches};

    #[test]
    fn rejects_unsupported_protocol_number() {
        assert_matches!(
            Protocol::try_from(2), // IGMP
            Err(e) if e.to_string().contains("unsupported protocol 2")
        );
    }
}
