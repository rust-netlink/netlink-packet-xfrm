// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserPolicyIdBuffer,
    XfrmAttribute, XfrmUserPolicyId,
};
/// An `XFRM_MSG_MIGRATE` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmMigrateMessage {
    /// Identifier of the policy to migrate.
    pub user_policy_id: XfrmUserPolicyId,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for XfrmMigrateMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_policy_id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmMigrateMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_policy_id = XfrmUserPolicyId::parse(header)
            .context("failed to parse migrate message user policy id")?;
        Ok(Self {
            user_policy_id,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor migrate message NLAs")?
                .0,
        })
    }
}
