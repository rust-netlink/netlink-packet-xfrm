// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// SAD hash table information.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmSadHInfo {
    /// Number of hash buckets.
    pub sadhcnt: u32,
    /// Maximum number of hash buckets.
    pub sadhmcnt: u32,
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
pub(crate) struct SadHInfoBuffer {
    sadhcnt: u32,
    sadhmcnt: u32,
}

impl XfrmSadHInfo {
    /// Create SAD hash table information from its fields.
    pub fn new(sadhcnt: u32, sadhmcnt: u32) -> Self {
        Self { sadhcnt, sadhmcnt }
    }
}

impl Parseable<[u8]> for XfrmSadHInfo {
    /// Parse SAD hash table information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            SadHInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SadHInfoBuffer>(),
                )
            })?;
        Ok(Self {
            sadhcnt: raw.sadhcnt,
            sadhmcnt: raw.sadhmcnt,
        })
    }
}

impl From<&XfrmSadHInfo> for SadHInfoBuffer {
    fn from(value: &XfrmSadHInfo) -> Self {
        Self {
            sadhcnt: value.sadhcnt,
            sadhmcnt: value.sadhmcnt,
        }
    }
}

impl Emitable for XfrmSadHInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SadHInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
