// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// An `XFRMA_POLICY_TYPE` policy type attribute.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserPolicyType {
    /// Policy type, one of the `XFRM_POLICY_TYPE_*` constants.
    pub ptype: u8,
    /// Reserved field.
    pub reserved1: u16,
    /// Reserved field.
    pub reserved2: u8,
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
pub(crate) struct UserPolicyTypeBuffer {
    ptype: u8,
    padding1: [u8; 1],
    reserved1: u16,
    reserved2: u8,
    padding2: [u8; 1],
}

/// Main policy type.
pub const XFRM_POLICY_TYPE_MAIN: u8 = 0;
/// Sub-policy type.
pub const XFRM_POLICY_TYPE_SUB: u8 = 1;
/// Maximum valid policy type plus one.
pub const XFRM_POLICY_TYPE_MAX: u8 = 2;
/// Wildcard policy type.
pub const XFRM_POLICY_TYPE_ANY: u8 = 255;

impl UserPolicyType {
    /// Parse a policy type from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserPolicyTypeBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyTypeBuffer>(),
                )
            })?;
        Ok(Self {
            ptype: raw.ptype,
            reserved1: raw.reserved1,
            reserved2: raw.reserved2,
        })
    }
}

impl From<&UserPolicyType> for UserPolicyTypeBuffer {
    fn from(value: &UserPolicyType) -> Self {
        Self {
            ptype: value.ptype,
            padding1: [0; 1],
            reserved1: value.reserved1,
            reserved2: value.reserved2,
            padding2: [0; 1],
        }
    }
}

impl Emitable for UserPolicyType {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserPolicyTypeBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
