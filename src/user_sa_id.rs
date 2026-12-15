// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    protocol_from_u8, protocol_to_u8, IpProtocol, XfrmAddress,
    XfrmAddressFamily, XFRM_ADDRESS_LEN,
};

/// The fixed `xfrm_usersa_id` payload used to identify a state.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserSaId {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Security Parameter Index in host byte order.
    pub spi: u32,
    /// Address family.
    pub family: XfrmAddressFamily,
    /// IPsec protocol, or [`crate::IPSEC_PROTO_ANY`] to match AH, ESP
    /// and IPComp. The zero protocol matches every protocol.
    pub protocol: IpProtocol,
}

impl Default for XfrmUserSaId {
    fn default() -> Self {
        Self {
            daddr: XfrmAddress::default(),
            spi: 0,
            family: XfrmAddressFamily::Unspec,
            // Preserve the historical wire default of zero.
            protocol: IpProtocol::from(0u8),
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
    /// Create a state identifier from its fields.
    pub fn new(
        daddr: XfrmAddress,
        spi: u32,
        family: XfrmAddressFamily,
        protocol: IpProtocol,
    ) -> Self {
        Self {
            daddr,
            spi,
            family,
            protocol,
        }
    }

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
            family: XfrmAddressFamily::from(raw.family),
            protocol: protocol_from_u8(raw.proto),
        })
    }
}

impl TryFrom<&XfrmUserSaId> for UserSaIdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserSaId) -> Result<Self, Self::Error> {
        Ok(Self {
            daddr: value.daddr.addr,
            spi: value.spi.to_be(),
            family: value.family.into(),
            proto: protocol_to_u8(value.protocol)?,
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
    fn family(&mut self, addr: IpAddr) {
        self.family = addr.into();
    }
    /// Set the destination address and update the address family.
    pub fn set_destination(&mut self, addr: impl Into<IpAddr>) {
        let addr = addr.into();
        self.daddr = XfrmAddress::from_ip(addr);
        self.family(addr);
    }
}
