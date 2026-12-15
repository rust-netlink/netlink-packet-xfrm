// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed_with_padding, UserMappingBuffer, XfrmUserMapping};
/// An `XFRM_MSG_MAPPING` NAT-T mapping notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmMappingMessage {
    /// Details of the mapping change.
    pub mapping: XfrmUserMapping,
}

impl XfrmMappingMessage {
    /// Create a mapping message from the fixed-size mapping information.
    pub fn new(mapping: XfrmUserMapping) -> Self {
        Self { mapping }
    }
}

impl Emitable for XfrmMappingMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.mapping.emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmMappingMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserMappingBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        if !tail.is_empty() {
            return Err(DecodeError::from(
                "unexpected trailing bytes in XFRM_MSG_MAPPING message",
            ));
        }
        let mapping = XfrmUserMapping::parse(header)
            .context("failed to parse monitor mapping message info")?;
        Ok(Self { mapping })
    }
}
