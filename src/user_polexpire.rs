// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    UserPolicyInfoBuffer, XfrmUserPolicyInfo, XFRM_USER_POLICY_INFO_LEN,
};
/// The fixed `xfrm_user_polexpire` payload of a policy expire notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserPolicyExpire {
    /// The expired policy.
    pub pol: XfrmUserPolicyInfo,
    /// Non-zero for a hard expiration, zero for a soft expiration.
    pub hard: u8,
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
pub(crate) struct UserPolicyExpireBuffer {
    pol: [u8; XFRM_USER_POLICY_INFO_LEN],
    hard: u8,
    padding: [u8; 7],
}

impl XfrmUserPolicyExpire {
    /// Parse policy expiration information from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = UserPolicyExpireBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyExpireBuffer>(),
                )
            })?;
        let pol = XfrmUserPolicyInfo::parse(&raw.pol[..])
            .context("failed to parse user policy info")?;
        Ok(Self {
            pol,
            hard: raw.hard,
        })
    }
}

impl From<&XfrmUserPolicyExpire> for UserPolicyExpireBuffer {
    fn from(value: &XfrmUserPolicyExpire) -> Self {
        let mut pol = [0u8; XFRM_USER_POLICY_INFO_LEN];
        pol.copy_from_slice(UserPolicyInfoBuffer::from(&value.pol).as_bytes());
        Self {
            pol,
            hard: value.hard,
            padding: [0; 7],
        }
    }
}

impl Emitable for XfrmUserPolicyExpire {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserPolicyExpireBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
