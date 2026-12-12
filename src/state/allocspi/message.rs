// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserSpiInfo,
    UserSpiInfoBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_ALLOCSPI` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct AllocSpiMessage {
    /// SPI allocation parameters.
    pub spi_info: UserSpiInfo,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for AllocSpiMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.spi_info.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for AllocSpiMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSpiInfoBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let spi_info = UserSpiInfo::parse(header)
            .context("failed to parse state allocspi message spi info")?;
        Ok(Self {
            spi_info,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse state allocspi message NLAs")?
                .0,
        })
    }
}
