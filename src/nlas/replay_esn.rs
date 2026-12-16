// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, EmitWriter, Emitable,
    EncodeError, EncodeErrorKind, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const XFRMA_REPLAY_ESN_MAX_BITS: usize = 4096;
const XFRM_REPLAY_ESN_MAX_BMP_WORDS: u32 =
    (XFRMA_REPLAY_ESN_MAX_BITS / (u32::BITS as usize)) as u32;

/// Extended sequence number replay window state.
#[derive(Debug, Clone, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmReplayEsn {
    /// Number of 32-bit words in the replay bitmap.
    ///
    /// The kernel stores the count of `u32` entries in `bmp`, not a bit
    /// count. A non-zero value with an empty `bmp` represents the
    /// header-only request form accepted by the kernel.
    pub bmp_len: u32,
    /// Low 32 bits of the last outbound sequence number.
    pub oseq: u32,
    /// Low 32 bits of the highest received inbound sequence number.
    pub seq: u32,
    /// High 32 bits of the last outbound sequence number.
    pub oseq_hi: u32,
    /// High 32 bits of the highest received inbound sequence number.
    pub seq_hi: u32,
    /// Replay window size.
    pub replay_window: u32,
    /// Replay bitmap words.
    ///
    /// This may be empty for the kernel's header-only request form.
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

fn validate_bmp(bmp_len: u32, bmp_words: usize) -> Result<(), &'static str> {
    if bmp_len > XFRM_REPLAY_ESN_MAX_BMP_WORDS {
        return Err("XFRMA_REPLAY_ESN_VAL bitmap length exceeds 128 words");
    }
    if bmp_words != 0 && bmp_words != bmp_len as usize {
        return Err("XFRMA_REPLAY_ESN_VAL bitmap length does not match bmp_len");
    }
    Ok(())
}

impl XfrmReplayEsn {
    /// Create extended replay state from its fields.
    ///
    /// The bitmap length is validated against `bmp` and the kernel's
    /// 128-word limit.
    pub fn new(
        bmp_len: u32,
        oseq: u32,
        seq: u32,
        oseq_hi: u32,
        seq_hi: u32,
        replay_window: u32,
        bmp: Vec<u32>,
    ) -> Result<Self, EncodeError> {
        validate_bmp(bmp_len, bmp.len()).map_err(|msg| {
            EncodeError::new(EncodeErrorKind::InvalidValue, msg)
        })?;
        Ok(Self {
            bmp_len,
            oseq,
            seq,
            oseq_hi,
            seq_hi,
            replay_window,
            bmp,
        })
    }
}

impl Parseable<[u8]> for XfrmReplayEsn {
    /// Parse extended replay state from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
        validate_bmp(raw.bmp_len, bmp.len()).map_err(DecodeError::from)?;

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
        validate_bmp(self.bmp_len, self.bmp.len()).map_err(|msg| {
            EncodeError::new(EncodeErrorKind::InvalidValue, msg)
        })?;
        let raw = ReplayEsnBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        for v in self.bmp.iter() {
            append_u32(out, *v);
        }
        Ok(())
    }
}
