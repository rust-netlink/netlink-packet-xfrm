// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    append_u32, parse_u32, DecodeError, EmitWriter, Emitable, EncodeError,
    ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute,
    policy::spdinfo::{nlas::VecXfrmSpdInfoAttribute, XfrmSpdInfoAttribute},
    split_fixed_with_padding, XfrmAttribute,
};
/// An `XFRM_MSG_NEWSPDINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmNewSpdInfoMessage {
    /// SPD info flags.
    pub flags: u32,
    /// SPD info attributes.
    pub attributes: Vec<XfrmSpdInfoAttribute>,
}

impl XfrmNewSpdInfoMessage {
    /// Create an SPD info message from its flags.
    pub fn new(flags: u32) -> Self {
        Self {
            flags,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmNewSpdInfoMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmNewSpdInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let flags = parse_u32(header)
            .context("failed to parse policy new SPD info message flags")?;
        Ok(Self {
            flags,
            attributes: VecXfrmSpdInfoAttribute::parse(tail)
                .context("failed to parse policy new SPD info message NLAs")?
                .0,
        })
    }
}

/// An `XFRM_MSG_GETSPDINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmGetSpdInfoMessage {
    /// SPD info flags.
    pub flags: u32,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmGetSpdInfoMessage {
    /// Create an SPD info query from its flags.
    pub fn new(flags: u32) -> Self {
        Self {
            flags,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmGetSpdInfoMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmGetSpdInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        Ok(Self {
            flags: parse_u32(header)
                .context("failed to parse policy get SPD info message flags")?,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse policy get SPD info message NLAs")?
                .0,
        })
    }
}
