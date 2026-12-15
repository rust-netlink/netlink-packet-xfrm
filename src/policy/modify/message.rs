// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyInfoBuffer,
    XfrmAttribute, XfrmUserPolicyInfo,
};
/// An `XFRM_MSG_NEWPOLICY` or `XFRM_MSG_UPDPOLICY` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmPolicyModifyMessage {
    /// Security policy description.
    pub user_policy_info: XfrmUserPolicyInfo,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmPolicyModifyMessage {
    /// Create a policy create or update request from its policy info.
    pub fn new(user_policy_info: XfrmUserPolicyInfo) -> Self {
        Self {
            user_policy_info,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmPolicyModifyMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.user_policy_info.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmPolicyModifyMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyInfoBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_policy_info = XfrmUserPolicyInfo::parse(header).context(
            "failed to parse policy modify message user policy info",
        )?;
        Ok(Self {
            user_policy_info,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse policy modify message NLAs")?
                .0,
        })
    }
}
