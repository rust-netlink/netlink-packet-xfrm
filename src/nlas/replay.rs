// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// Replay window state.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmReplay {
    /// Last sequence number used for outbound packets.
    pub oseq: u32,
    /// Highest sequence number received on inbound packets.
    pub seq: u32,
    /// Replay bitmap.
    pub bitmap: u32,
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
pub(crate) struct ReplayBuffer {
    oseq: u32,
    seq: u32,
    bitmap: u32,
}

impl XfrmReplay {
    /// Create replay state from its fields.
    pub fn new(oseq: u32, seq: u32, bitmap: u32) -> Self {
        Self { oseq, seq, bitmap }
    }
}

impl Parseable<[u8]> for XfrmReplay {
    /// Parse replay state from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            ReplayBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<ReplayBuffer>(),
                )
            })?;
        Ok(Self {
            oseq: raw.oseq,
            seq: raw.seq,
            bitmap: raw.bitmap,
        })
    }
}

impl From<&XfrmReplay> for ReplayBuffer {
    fn from(value: &XfrmReplay) -> Self {
        Self {
            oseq: value.oseq,
            seq: value.seq,
            bitmap: value.bitmap,
        }
    }
}

impl Emitable for XfrmReplay {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = ReplayBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
