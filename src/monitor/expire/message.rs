// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserExpire,
    UserExpireBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_EXPIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct ExpireMessage {
    /// Details of the expired state.
    pub expire: UserExpire,
    /// Additional attributes such as `XFRMA_MARK` and `XFRMA_IF_ID`.
    pub nlas: Vec<XfrmAttribute>,
}

impl ExpireMessage {
    /// Create an expire message from the fixed-size expiration information.
    pub fn new(expire: UserExpire) -> Self {
        Self {
            expire,
            nlas: Vec::new(),
        }
    }
}

impl Emitable for ExpireMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.expire.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for ExpireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserExpireBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let expire = UserExpire::parse(header)
            .context("failed to parse monitor expire message info")?;
        Ok(Self {
            expire,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor expire message NLAs")?
                .0,
        })
    }
}
