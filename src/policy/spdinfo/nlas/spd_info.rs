// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// SPD counters.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmSpdInfo {
    /// Inbound policy count.
    pub incnt: u32,
    /// Outbound policy count.
    pub outcnt: u32,
    /// Forward policy count.
    pub fwdcnt: u32,
    /// Inbound policy selection count.
    pub inscnt: u32,
    /// Outbound policy selection count.
    pub outscnt: u32,
    /// Forward policy selection count.
    pub fwdscnt: u32,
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
pub(crate) struct SpdInfoBuffer {
    incnt: u32,
    outcnt: u32,
    fwdcnt: u32,
    inscnt: u32,
    outscnt: u32,
    fwdscnt: u32,
}

impl XfrmSpdInfo {
    /// Create SPD counters from their fields.
    pub fn new(
        incnt: u32,
        outcnt: u32,
        fwdcnt: u32,
        inscnt: u32,
        outscnt: u32,
        fwdscnt: u32,
    ) -> Self {
        Self {
            incnt,
            outcnt,
            fwdcnt,
            inscnt,
            outscnt,
            fwdscnt,
        }
    }
}

impl Parseable<[u8]> for XfrmSpdInfo {
    /// Parse SPD counters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            SpdInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SpdInfoBuffer>(),
                )
            })?;
        Ok(Self {
            incnt: raw.incnt,
            outcnt: raw.outcnt,
            fwdcnt: raw.fwdcnt,
            inscnt: raw.inscnt,
            outscnt: raw.outscnt,
            fwdscnt: raw.fwdscnt,
        })
    }
}

impl From<&XfrmSpdInfo> for SpdInfoBuffer {
    fn from(value: &XfrmSpdInfo) -> Self {
        Self {
            incnt: value.incnt,
            outcnt: value.outcnt,
            fwdcnt: value.fwdcnt,
            inscnt: value.inscnt,
            outscnt: value.outscnt,
            fwdscnt: value.fwdscnt,
        }
    }
}

impl Emitable for XfrmSpdInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SpdInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// SPD hash table information.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmSpdHInfo {
    /// Number of hash buckets.
    pub spdhcnt: u32,
    /// Maximum number of hash buckets.
    pub spdhmcnt: u32,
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
pub(crate) struct SpdHInfoBuffer {
    spdhcnt: u32,
    spdhmcnt: u32,
}

impl XfrmSpdHInfo {
    /// Create SPD hash table information from its fields.
    pub fn new(spdhcnt: u32, spdhmcnt: u32) -> Self {
        Self { spdhcnt, spdhmcnt }
    }
}

impl Parseable<[u8]> for XfrmSpdHInfo {
    /// Parse SPD hash table information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            SpdHInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SpdHInfoBuffer>(),
                )
            })?;
        Ok(Self {
            spdhcnt: raw.spdhcnt,
            spdhmcnt: raw.spdhmcnt,
        })
    }
}

impl From<&XfrmSpdHInfo> for SpdHInfoBuffer {
    fn from(value: &XfrmSpdHInfo) -> Self {
        Self {
            spdhcnt: value.spdhcnt,
            spdhmcnt: value.spdhmcnt,
        }
    }
}

impl Emitable for XfrmSpdHInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SpdHInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// SPD hash threshold.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmSpdHThresh {
    /// Left threshold bits.
    pub lbits: u8,
    /// Right threshold bits.
    pub rbits: u8,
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
pub(crate) struct SpdHThreshBuffer {
    lbits: u8,
    rbits: u8,
}

impl XfrmSpdHThresh {
    /// Create an SPD hash threshold from its fields.
    pub fn new(lbits: u8, rbits: u8) -> Self {
        Self { lbits, rbits }
    }
}

impl Parseable<[u8]> for XfrmSpdHThresh {
    /// Parse an SPD hash threshold from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            SpdHThreshBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SpdHThreshBuffer>(),
                )
            })?;
        Ok(Self {
            lbits: raw.lbits,
            rbits: raw.rbits,
        })
    }
}

impl From<&XfrmSpdHThresh> for SpdHThreshBuffer {
    fn from(value: &XfrmSpdHThresh) -> Self {
        Self {
            lbits: value.lbits,
            rbits: value.rbits,
        }
    }
}

impl Emitable for XfrmSpdHThresh {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SpdHThreshBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
