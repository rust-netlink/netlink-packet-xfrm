// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyExpireBuffer,
    XfrmAttribute, XfrmUserPolicyExpire,
};
/// An `XFRM_MSG_POLEXPIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmPolicyExpireMessage {
    /// Details of the expired policy.
    pub expire: XfrmUserPolicyExpire,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmPolicyExpireMessage {
    /// Create a policy expire notification from its fixed-size payload.
    pub fn new(expire: XfrmUserPolicyExpire) -> Self {
        Self {
            expire,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmPolicyExpireMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.expire.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmPolicyExpireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyExpireBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let expire = XfrmUserPolicyExpire::parse(header)
            .context("failed to parse monitor policy expire message info")?;
        Ok(Self {
            expire,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor policy expire message NLAs")?
                .0,
        })
    }
}
