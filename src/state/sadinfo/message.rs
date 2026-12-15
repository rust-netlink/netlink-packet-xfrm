// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    append_u32, parse_u32, DecodeError, EmitWriter, Emitable, EncodeError,
    ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute,
    split_fixed_with_padding,
    state::sadinfo::{nlas::VecXfrmSadInfoAttribute, XfrmSadInfoAttribute},
    XfrmAttribute,
};
/// An `XFRM_MSG_NEWSADINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmNewSadInfoMessage {
    /// SAD info flags.
    pub flags: u32,
    /// SAD info attributes.
    pub attributes: Vec<XfrmSadInfoAttribute>,
}

impl XfrmNewSadInfoMessage {
    /// Create a SAD info message from its flags.
    pub fn new(flags: u32) -> Self {
        Self {
            flags,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmNewSadInfoMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmNewSadInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let flags = parse_u32(header)
            .context("failed to parse state new SAD info message flags")?;
        Ok(Self {
            flags,
            attributes: VecXfrmSadInfoAttribute::parse(tail)
                .context("failed to parse state new SAD info message NLAs")?
                .0,
        })
    }
}

/// An `XFRM_MSG_GETSADINFO` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmGetSadInfoMessage {
    /// SAD info flags.
    pub flags: u32,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmGetSadInfoMessage {
    /// Create a SAD info query from its flags.
    pub fn new(flags: u32) -> Self {
        Self {
            flags,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmGetSadInfoMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, self.flags);
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmGetSadInfoMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u32>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        Ok(Self {
            flags: parse_u32(header)
                .context("failed to parse state get SAD info message flags")?,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse state get SAD info message NLAs")?
                .0,
        })
    }
}
