// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttrs, split_fixed, UserPolicyInfo, UserPolicyInfoBuffer,
    XfrmAttrs,
};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct ModifyMessage {
    pub user_policy_info: UserPolicyInfo,
    pub nlas: Vec<XfrmAttrs>,
}

impl Emitable for ModifyMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_policy_info.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for ModifyMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyInfoBuffer>();
        let (header, tail) = split_fixed(buf, header_len)?;
        let user_policy_info = UserPolicyInfo::parse(header).context(
            "failed to parse policy modify message user policy info",
        )?;
        Ok(Self {
            user_policy_info,
            nlas: VecXfrmAttrs::parse(tail)
                .context("failed to parse policy modify message NLAs")?
                .0,
        })
    }
}
