// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// The fixed `xfrm_userpolicy_default` payload.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserPolicyDefault {
    /// Default action for inbound traffic, one of the `XFRM_USERPOLICY_*`
    /// constants.
    pub input: u8,
    /// Default action for forwarded traffic.
    pub forward: u8,
    /// Default action for outbound traffic.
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

/// No default action was specified.
pub const XFRM_USERPOLICY_UNSPEC: u8 = 0;
/// Block traffic by default.
pub const XFRM_USERPOLICY_BLOCK: u8 = 1;
/// Accept traffic by default.
pub const XFRM_USERPOLICY_ACCEPT: u8 = 2;

impl UserPolicyDefault {
    /// Parse default policy values from their netlink payload.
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
