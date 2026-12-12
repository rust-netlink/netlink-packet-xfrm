// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyId,
    UserPolicyIdBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_DELPOLICY` or `XFRM_MSG_GETPOLICY` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct PolicyDelGetMessage {
    /// Identifier of the security policy.
    pub user_policy_id: UserPolicyId,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for PolicyDelGetMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_policy_id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for PolicyDelGetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_policy_id = UserPolicyId::parse(header)
            .context("failed to parse policy delget message user policy id")?;
        Ok(Self {
            user_policy_id,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse policy delget message NLAs")?
                .0,
        })
    }
}
