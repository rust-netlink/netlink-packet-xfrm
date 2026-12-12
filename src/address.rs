// SPDX-License-Identifier: MIT

use std::{
    fmt,
    mem::size_of,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub(crate) const XFRM_ADDRESS_LEN: usize = 16;

/// An address in the XFRM netlink wire format.
///
/// The kernel uses a 16-byte buffer for both IPv4 and IPv6 addresses. IPv4
/// addresses are stored in the first four bytes and the remaining bytes are
/// zero. The buffer is not always accompanied by an address family, so the
/// crate keeps it as-is instead of converting to [`IpAddr`] automatically.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default, Hash)]
#[non_exhaustive]
pub struct XfrmAddress {
    /// Raw 16-byte address buffer.
    ///
    /// For IPv4 addresses only the first four bytes are meaningful; the rest
    /// are zero.
    pub addr: [u8; XFRM_ADDRESS_LEN],
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct AddressBuffer {
    addr: [u8; XFRM_ADDRESS_LEN],
}

impl XfrmAddress {
    /// Parse an address from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AddressBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AddressBuffer>(),
                )
            })?;
        Ok(Self { addr: raw.addr })
    }

    /// Return the address as an IPv4 address.
    ///
    /// Only the first four bytes of the raw buffer are used.
    pub fn to_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.addr[0], self.addr[1], self.addr[2], self.addr[3])
    }

    /// Return the address as an IPv6 address.
    pub fn to_ipv6(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.addr)
    }

    /// Build an address from an IPv4 address.
    pub fn from_ipv4(ip: &Ipv4Addr) -> XfrmAddress {
        let mut addr_bytes: [u8; XFRM_ADDRESS_LEN] = [0; XFRM_ADDRESS_LEN];
        addr_bytes[0] = ip.octets()[0];
        addr_bytes[1] = ip.octets()[1];
        addr_bytes[2] = ip.octets()[2];
        addr_bytes[3] = ip.octets()[3];
        XfrmAddress { addr: addr_bytes }
    }

    /// Build an address from an IPv6 address.
    pub fn from_ipv6(ip: &Ipv6Addr) -> XfrmAddress {
        XfrmAddress { addr: ip.octets() }
    }

    /// Build an address from either an IPv4 or IPv6 address.
    pub fn from_ip(ip: &IpAddr) -> XfrmAddress {
        match ip {
            IpAddr::V4(v4) => Self::from_ipv4(v4),
            IpAddr::V6(v6) => Self::from_ipv6(v6),
        }
    }
}

impl fmt::Display for XfrmAddress {
    /// Format the address using the same heuristic as the XFRM wire format.
    ///
    /// If all bytes after the first four are zero the value is treated as an
    /// IPv4 address, otherwise it is treated as an IPv6 address. This makes
    /// the all-zero address format as `0.0.0.0`; format the result of
    /// [`XfrmAddress::to_ipv6`] directly if the IPv6 unspecified address is
    /// required.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.addr[4..].iter().all(|byte| *byte == 0) {
            self.to_ipv4().fmt(f)
        } else {
            self.to_ipv6().fmt(f)
        }
    }
}

impl FromStr for XfrmAddress {
    type Err = AddrParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_ip(&IpAddr::from_str(value)?))
    }
}

impl From<IpAddr> for XfrmAddress {
    fn from(value: IpAddr) -> Self {
        Self::from_ip(&value)
    }
}

impl From<Ipv4Addr> for XfrmAddress {
    fn from(value: Ipv4Addr) -> Self {
        Self::from_ipv4(&value)
    }
}

impl From<Ipv6Addr> for XfrmAddress {
    fn from(value: Ipv6Addr) -> Self {
        Self::from_ipv6(&value)
    }
}

impl From<&XfrmAddress> for AddressBuffer {
    fn from(value: &XfrmAddress) -> Self {
        Self { addr: value.addr }
    }
}

impl Emitable for XfrmAddress {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AddressBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
