// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserPolicyDefault {
    pub input: u8,
    pub forward: u8,
    pub output: u8,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct UserPolicyDefaultBuffer {
    input: u8,
    forward: u8,
    output: u8,
}

pub const XFRM_USERPOLICY_UNSPEC: u8 = 0;
pub const XFRM_USERPOLICY_BLOCK: u8 = 1;
pub const XFRM_USERPOLICY_ACCEPT: u8 = 2;

impl UserPolicyDefault {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = UserPolicyDefaultBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyDefaultBuffer>(),
                )
            })?;
        Ok(Self {
            input: raw.input,
            forward: raw.forward,
            output: raw.output,
        })
    }
}

impl From<&UserPolicyDefault> for UserPolicyDefaultBuffer {
    fn from(value: &UserPolicyDefault) -> Self {
        Self {
            input: value.input,
            forward: value.forward,
            output: value.output,
        }
    }
}

impl Emitable for UserPolicyDefault {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserPolicyDefaultBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
