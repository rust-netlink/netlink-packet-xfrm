// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, EmitWriter, Emitable,
    EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Extended sequence number replay window state.
#[derive(Debug, Clone, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmReplayEsn {
    /// Length of the replay bitmap in bits.
    pub bmp_len: u32,
    /// Highest received sequence number.
    pub oseq: u32,
    /// Sequence number of the next expected packet.
    pub seq: u32,
    /// High 32 bits of the highest received sequence number.
    pub oseq_hi: u32,
    /// High 32 bits of the next expected sequence number.
    pub seq_hi: u32,
    /// Replay window size.
    pub replay_window: u32,
    /// Replay bitmap words.
    pub bmp: Vec<u32>,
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
pub(crate) struct ReplayEsnBuffer {
    bmp_len: u32,
    oseq: u32,
    seq: u32,
    oseq_hi: u32,
    seq_hi: u32,
    replay_window: u32,
}

impl XfrmReplayEsn {
    /// Parse extended replay state from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, bmp) =
            ReplayEsnBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<ReplayEsnBuffer>(),
                )
            })?;
        if !bmp.len().is_multiple_of(4) {
            return Err(DecodeError::from("invalid ReplayEsnBuffer bmp"));
        }
        let bmp = bmp
            .as_chunks::<4>()
            .0
            .iter()
            .map(|word| parse_u32(word))
            .collect::<Result<Vec<u32>, DecodeError>>()?;

        Ok(Self {
            bmp_len: raw.bmp_len,
            oseq: raw.oseq,
            seq: raw.seq,
            oseq_hi: raw.oseq_hi,
            seq_hi: raw.seq_hi,
            replay_window: raw.replay_window,
            bmp,
        })
    }
}

impl From<&XfrmReplayEsn> for ReplayEsnBuffer {
    fn from(value: &XfrmReplayEsn) -> Self {
        Self {
            bmp_len: value.bmp_len,
            oseq: value.oseq,
            seq: value.seq,
            oseq_hi: value.oseq_hi,
            seq_hi: value.seq_hi,
            replay_window: value.replay_window,
        }
    }
}

impl Emitable for XfrmReplayEsn {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = ReplayEsnBuffer::from(self);
        let _header_len = size_of::<ReplayEsnBuffer>();
        append_bytes(out, raw.as_bytes());
        for v in self.bmp.iter() {
            append_u32(out, *v);
        }
        Ok(())
    }
}
