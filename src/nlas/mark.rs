// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// A firewall mark value and mask.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmMark {
    /// Mark value.
    pub value: u32,
    /// Mark mask.
    pub mask: u32,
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
pub(crate) struct MarkBuffer {
    value: u32,
    mask: u32,
}

impl XfrmMark {
    /// Create a mark from its value and mask.
    pub fn new(value: u32, mask: u32) -> Self {
        Self { value, mask }
    }
}

impl Parseable<[u8]> for XfrmMark {
    /// Parse a mark from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = MarkBuffer::ref_from_prefix(payload).map_err(|_| {
            DecodeError::buffer_too_small(
                payload.len(),
                size_of::<MarkBuffer>(),
            )
        })?;
        Ok(Self {
            value: raw.value,
            mask: raw.mask,
        })
    }
}

impl From<&XfrmMark> for MarkBuffer {
    fn from(value: &XfrmMark) -> Self {
        Self {
            value: value.value,
            mask: value.mask,
        }
    }
}

impl Emitable for XfrmMark {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = MarkBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
