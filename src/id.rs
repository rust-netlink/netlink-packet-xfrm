// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{XfrmAddress, XFRM_ADDRESS_LEN};
/// An XFRM state identifier.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmId {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Security Parameter Index in host byte order.
    pub spi: u32,
    /// IPsec protocol, usually `IPPROTO_ESP` or `IPPROTO_AH`.
    pub proto: u8,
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
            proto: raw.proto,
        })
    }
}

impl From<&XfrmId> for IdBuffer {
    fn from(value: &XfrmId) -> Self {
        Self {
            daddr: value.daddr.addr,
            spi: value.spi.to_be(),
            proto: value.proto,
            padding: [0; 3],
        }
    }
}

impl Emitable for XfrmId {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = IdBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
