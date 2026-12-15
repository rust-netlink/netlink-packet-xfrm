// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserExpireBuffer,
    XfrmAttribute, XfrmUserExpire,
};
/// An `XFRM_MSG_EXPIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmExpireMessage {
    /// Details of the expired state.
    pub expire: XfrmUserExpire,
    /// Additional attributes such as `XFRMA_MARK` and `XFRMA_IF_ID`.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmExpireMessage {
    /// Create an expire message from the fixed-size expiration information.
    pub fn new(expire: XfrmUserExpire) -> Self {
        Self {
            expire,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmExpireMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.expire.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmExpireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserExpireBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let expire = XfrmUserExpire::parse(header)
            .context("failed to parse monitor expire message info")?;
        Ok(Self {
            expire,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor expire message NLAs")?
                .0,
        })
    }
}
