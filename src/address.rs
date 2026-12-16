// SPDX-License-Identifier: MIT

use std::{
    mem::size_of,
    net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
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
    /// Create an address from its raw 16-byte XFRM representation.
    pub const fn new(addr: [u8; XFRM_ADDRESS_LEN]) -> Self {
        Self { addr }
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
}

impl Parseable<[u8]> for XfrmAddress {
    /// Parse an address from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AddressBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AddressBuffer>(),
                )
            })?;
        Ok(Self { addr: raw.addr })
    }
}

impl FromStr for XfrmAddress {
    type Err = AddrParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(IpAddr::from_str(value)?))
    }
}

impl From<IpAddr> for XfrmAddress {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(v4) => Self::from(v4),
            IpAddr::V6(v6) => Self::from(v6),
        }
    }
}

impl From<Ipv4Addr> for XfrmAddress {
    fn from(value: Ipv4Addr) -> Self {
        let mut addr = [0; XFRM_ADDRESS_LEN];
        addr[..4].copy_from_slice(&value.octets());
        Self { addr }
    }
}

impl From<Ipv6Addr> for XfrmAddress {
    fn from(value: Ipv6Addr) -> Self {
        Self {
            addr: value.octets(),
        }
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
