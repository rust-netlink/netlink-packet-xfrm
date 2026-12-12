// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    append_nlmsg_padding, nlas::VecXfrmAttribute, split_fixed_with_padding,
    UserPolicyDefaultBuffer, XfrmAttribute, XfrmUserPolicyDefault,
};
/// An `XFRM_MSG_SETDEFAULT` or `XFRM_MSG_GETDEFAULT` request or response.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmDefaultMessage {
    /// Default policy values.
    pub user_policy: XfrmUserPolicyDefault,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl XfrmDefaultMessage {
    /// Create a default policy message from the policy values.
    pub fn new(user_policy: XfrmUserPolicyDefault) -> Self {
        Self {
            user_policy,
            nlas: Vec::new(),
        }
    }
}

impl Emitable for XfrmDefaultMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let header_len = size_of::<UserPolicyDefaultBuffer>();
        self.user_policy.emit(out)?;
        append_nlmsg_padding(out, header_len);
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmDefaultMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyDefaultBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_policy = XfrmUserPolicyDefault::parse(header)
            .context("failed to parse policy default message user policy")?;
        Ok(Self {
            user_policy,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse policy default message NLAs")?
                .0,
        })
    }
}
