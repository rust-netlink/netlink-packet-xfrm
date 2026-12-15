// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    protocol_from_u8, protocol_to_u8, IpProtocol, XfrmAddress, XFRM_ADDRESS_LEN,
};
/// An XFRM state identifier.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmId {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Security Parameter Index in host byte order.
    pub spi: u32,
    /// IPsec protocol, usually [`IpProtocol::Esp`] or [`IpProtocol::Ah`].
    ///
    /// [`crate::IPSEC_PROTO_ANY`] matches AH, ESP and IPComp, while the
    /// zero protocol matches every protocol.
    pub protocol: IpProtocol,
}

impl Default for XfrmId {
    fn default() -> Self {
        Self {
            daddr: XfrmAddress::default(),
            spi: 0,
            // Preserve the historical wire default of zero.
            protocol: IpProtocol::from(0u8),
        }
    }
}

pub(crate) const XFRM_ID_LEN: usize = 24;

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
pub(crate) struct IdBuffer {
    daddr: [u8; XFRM_ADDRESS_LEN],
    spi: u32,
    proto: u8,
    padding: [u8; 3],
}

impl XfrmId {
    /// Create an XFRM state identifier from its fields.
    pub fn new(daddr: XfrmAddress, spi: u32, protocol: IpProtocol) -> Self {
        Self {
            daddr,
            spi,
            protocol,
        }
    }

    /// Parse an XFRM state identifier from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = IdBuffer::ref_from_prefix(payload).map_err(|_| {
            DecodeError::buffer_too_small(payload.len(), size_of::<IdBuffer>())
        })?;
        let daddr = XfrmAddress::parse(&raw.daddr[..])
            .context("failed to parse XfrmAddress in XfrmId")?;
        Ok(Self {
            daddr,
            spi: u32::from_be(raw.spi),
            protocol: protocol_from_u8(raw.proto),
        })
    }
}

impl TryFrom<&XfrmId> for IdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmId) -> Result<Self, Self::Error> {
        Ok(Self {
            daddr: value.daddr.addr,
            spi: value.spi.to_be(),
            proto: protocol_to_u8(value.protocol)?,
            padding: [0; 3],
        })
    }
}

impl Emitable for XfrmId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = IdBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
