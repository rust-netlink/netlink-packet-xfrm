// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyExpire,
    UserPolicyExpireBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_POLEXPIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct PolicyExpireMessage {
    /// Details of the expired policy.
    pub expire: UserPolicyExpire,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for PolicyExpireMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.expire.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for PolicyExpireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyExpireBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let expire = UserPolicyExpire::parse(header)
            .context("failed to parse monitor policy expire message info")?;
        Ok(Self {
            expire,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor policy expire message NLAs")?
                .0,
        })
    }
}
