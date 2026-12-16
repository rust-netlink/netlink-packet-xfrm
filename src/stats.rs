// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// XFRM replay and integrity statistics.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmStats {
    /// Replay window size.
    pub replay_window: u32,
    /// Number of replayed packets.
    pub replay: u32,
    /// Number of packets that failed integrity checks.
    pub integrity_failed: u32,
}

pub(crate) const XFRM_STATS_LEN: usize = 12;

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
pub(crate) struct StatsBuffer {
    replay_window: u32,
    replay: u32,
    integrity_failed: u32,
}

impl XfrmStats {
    /// Create statistics from their fields.
    pub fn new(replay_window: u32, replay: u32, integrity_failed: u32) -> Self {
        Self {
            replay_window,
            replay,
            integrity_failed,
        }
    }
}

impl Parseable<[u8]> for XfrmStats {
    /// Parse statistics from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = StatsBuffer::ref_from_prefix(payload).map_err(|_| {
            DecodeError::buffer_too_small(
                payload.len(),
                size_of::<StatsBuffer>(),
            )
        })?;
        Ok(Self {
            replay_window: raw.replay_window,
            replay: raw.replay,
            integrity_failed: raw.integrity_failed,
        })
    }
}

impl From<&XfrmStats> for StatsBuffer {
    fn from(value: &XfrmStats) -> Self {
        Self {
            replay_window: value.replay_window,
            replay: value.replay,
            integrity_failed: value.integrity_failed,
        }
    }
}

impl Emitable for XfrmStats {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = StatsBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
