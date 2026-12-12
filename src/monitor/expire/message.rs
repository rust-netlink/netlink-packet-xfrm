// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed, UserExpire, UserExpireBuffer};
/// An `XFRM_MSG_EXPIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct ExpireMessage {
    /// Details of the expired state.
    pub expire: UserExpire,
}

impl Emitable for ExpireMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.expire.emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for ExpireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserExpireBuffer>();
        let (header, _) = split_fixed(buf, header_len)?;
        let expire = UserExpire::parse(header)
            .context("failed to parse monitor expire message info")?;
        Ok(Self { expire })
    }
}
