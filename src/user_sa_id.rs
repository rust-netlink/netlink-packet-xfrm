// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    protocol_from_u8, protocol_to_u8, IpProtocol, XfrmAddress, XFRM_ADDRESS_LEN,
};

const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;
/// The fixed `xfrm_usersa_id` payload used to identify a state.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserSaId {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Security Parameter Index in host byte order.
    pub spi: u32,
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
    /// IPsec protocol, or [`crate::IPSEC_PROTO_ANY`] to match AH, ESP
    /// and IPComp. The zero protocol matches every protocol.
    pub proto: IpProtocol,
}

impl Default for XfrmUserSaId {
    fn default() -> Self {
        Self {
            daddr: XfrmAddress::default(),
            spi: 0,
            family: 0,
            // Preserve the historical wire default of zero.
            proto: IpProtocol::from(0u8),
        }
    }
}

pub(crate) const XFRM_USER_SA_ID_LEN: usize = 24;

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
pub(crate) struct UserSaIdBuffer {
    daddr: [u8; XFRM_ADDRESS_LEN],
    spi: u32,
    family: u16,
    proto: u8,
    padding: [u8; 1],
}

impl XfrmUserSaId {
    /// Parse a state identifier from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserSaIdBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserSaIdBuffer>(),
                )
            })?;
        let daddr = XfrmAddress::parse(&raw.daddr[..])
            .context("failed to parse daddr")?;
        Ok(Self {
            daddr,
            spi: u32::from_be(raw.spi),
            family: raw.family,
            proto: protocol_from_u8(raw.proto),
        })
    }
}

impl TryFrom<&XfrmUserSaId> for UserSaIdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserSaId) -> Result<Self, Self::Error> {
        Ok(Self {
            daddr: value.daddr.addr,
            spi: value.spi.to_be(),
            family: value.family,
            proto: protocol_to_u8(value.proto)?,
            padding: [0; 1],
        })
    }
}

impl Emitable for XfrmUserSaId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserSaIdBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmUserSaId {
    fn family(&mut self, addr: &IpAddr) {
        if addr.is_ipv4() {
            self.family = AF_INET;
        } else if addr.is_ipv6() {
            self.family = AF_INET6;
        }
    }
    /// Set the destination address and update the address family.
    pub fn destination(&mut self, addr: &IpAddr) {
        self.daddr = XfrmAddress::from_ip(addr);
        self.family(addr);
    }
}
