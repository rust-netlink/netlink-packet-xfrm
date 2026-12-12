// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{split_fixed, UserPolicyDefault, UserPolicyDefaultBuffer};
/// An `XFRM_MSG_SETDEFAULT` or `XFRM_MSG_GETDEFAULT` request or response.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct DefaultMessage {
    /// Default policy values.
    pub user_policy: UserPolicyDefault,
    /// Bytes following the fixed-size `xfrm_userpolicy_default` structure.
    ///
    /// The kernel includes one padding byte in some GETDEFAULT responses.
    /// Keeping those bytes allows the message to round-trip byte-for-byte.
    pub trailing: Vec<u8>,
}

impl DefaultMessage {
    /// Create a default policy message from the policy values.
    pub fn new(user_policy: UserPolicyDefault) -> Self {
        Self {
            user_policy,
            trailing: Vec::new(),
        }
    }

    /// Return the bytes that follow the fixed-size user policy structure.
    pub fn trailing(&self) -> &[u8] {
        &self.trailing
    }
}

impl Emitable for DefaultMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_policy.emit(out)?;
        append_bytes(out, &self.trailing);
        Ok(())
    }
}

impl Parseable<[u8]> for DefaultMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserPolicyDefaultBuffer>();
        let (header, trailing) = split_fixed(buf, header_len)?;
        let user_policy = UserPolicyDefault::parse(header)
            .context("failed to parse policy default message user policy")?;
        Ok(Self {
            user_policy,
            trailing: trailing.to_vec(),
        })
    }
}
