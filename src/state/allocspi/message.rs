// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserSpiInfoBuffer,
    XfrmAttribute, XfrmUserSpiInfo,
};
/// An `XFRM_MSG_ALLOCSPI` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmAllocSpiMessage {
    /// SPI allocation parameters.
    pub spi_info: XfrmUserSpiInfo,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmAllocSpiMessage {
    /// Create an SPI allocation request from its fixed-size SPI info.
    pub fn new(spi_info: XfrmUserSpiInfo) -> Self {
        Self {
            spi_info,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmAllocSpiMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.spi_info.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmAllocSpiMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSpiInfoBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let spi_info = XfrmUserSpiInfo::parse(header)
            .context("failed to parse state allocspi message spi info")?;
        Ok(Self {
            spi_info,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse state allocspi message NLAs")?
                .0,
        })
    }
}
