// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    append_u32, parse_u32, DecodeError, Emitable, EncodeError, ErrorContext,
    Parseable,
};

use crate::{
    policy::spdinfo::{nlas::VecSpdInfoAttrs, SpdInfoAttrs},
    split_fixed,
};
/// An `XFRM_MSG_NEWSPDINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct NewSpdInfoMessage {
    /// SPD info flags.
    pub flags: u32,
    /// SPD info attributes.
    pub nlas: Vec<SpdInfoAttrs>,
}

impl Emitable for NewSpdInfoMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for NewSpdInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, tail) = split_fixed(buf, header_len)?;
        let flags = parse_u32(header)
            .context("failed to parse policy new SPD info message flags")?;
        Ok(Self {
            flags,
            nlas: VecSpdInfoAttrs::parse(tail)
                .context("failed to parse policy new SPD info message NLAs")?
                .0,
        })
    }
}

/// An `XFRM_MSG_GETSPDINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct GetSpdInfoMessage {
    /// SPD info flags.
    pub flags: u32,
}

impl Emitable for GetSpdInfoMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        Ok(())
    }
}

impl Parseable<[u8]> for GetSpdInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, _) = split_fixed(buf, header_len)?;
        Ok(Self {
            flags: parse_u32(header)
                .context("failed to parse policy get SPD info message flags")?,
        })
    }
}
