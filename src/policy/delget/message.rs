// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyIdBuffer,
    XfrmAttribute, XfrmUserPolicyId,
};
/// An `XFRM_MSG_DELPOLICY` or `XFRM_MSG_GETPOLICY` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmPolicyDelGetMessage {
    /// Identifier of the security policy.
    pub user_policy_id: XfrmUserPolicyId,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmPolicyDelGetMessage {
    /// Create a policy delete or query request from its identifier.
    pub fn new(user_policy_id: XfrmUserPolicyId) -> Self {
        Self {
            user_policy_id,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmPolicyDelGetMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.user_policy_id.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmPolicyDelGetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_policy_id = XfrmUserPolicyId::parse(header)
            .context("failed to parse policy delget message user policy id")?;
        Ok(Self {
            user_policy_id,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse policy delget message NLAs")?
                .0,
        })
    }
}
