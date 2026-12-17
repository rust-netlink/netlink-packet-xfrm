// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{XfrmAddress, XfrmStateProtocol, XFRM_ADDRESS_LEN};
/// An XFRM state identifier.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmId {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Security Parameter Index in host byte order.
    pub spi: u32,
    /// Transform protocol identifying the state.
    pub protocol: XfrmStateProtocol,
}

impl Default for XfrmId {
    fn default() -> Self {
        Self {
            daddr: XfrmAddress::default(),
            spi: 0,
            protocol: XfrmStateProtocol::Unspec,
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
    /// Create an XFRM state identifier.
    ///
    /// `XfrmId` does not store an address family. The structure that
    /// contains it carries the family.
    pub fn new(
        daddr: impl Into<IpAddr>,
        spi: u32,
        protocol: XfrmStateProtocol,
    ) -> Self {
        Self {
            daddr: XfrmAddress::from(daddr.into()),
            spi,
            protocol,
        }
    }
}

impl Parseable<[u8]> for XfrmId {
    /// Parse an XFRM state identifier from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = IdBuffer::ref_from_prefix(payload).map_err(|_| {
            DecodeError::buffer_too_small(payload.len(), size_of::<IdBuffer>())
        })?;
        let daddr = XfrmAddress::parse(&raw.daddr[..])
            .context("failed to parse XfrmAddress in XfrmId")?;
        Ok(Self {
            daddr,
            spi: u32::from_be(raw.spi),
            protocol: XfrmStateProtocol::from(raw.proto),
        })
    }
}

impl TryFrom<&XfrmId> for IdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmId) -> Result<Self, Self::Error> {
        Ok(Self {
            daddr: value.daddr.addr,
            spi: value.spi.to_be(),
            proto: value.protocol.into(),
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
