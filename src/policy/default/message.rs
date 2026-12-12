// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed, UserPolicyDefault, UserPolicyDefaultBuffer};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct DefaultMessage {
    pub user_policy: UserPolicyDefault,
}

impl Emitable for DefaultMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_policy.emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for DefaultMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyDefaultBuffer>();
        let (header, _) = split_fixed(buf, header_len)?;
        let user_policy = UserPolicyDefault::parse(header)
            .context("failed to parse policy default message user policy")?;
        Ok(Self { user_policy })
    }
}
