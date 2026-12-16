// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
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
    pub policy: XfrmUserPolicyInfo,
    /// Whether the expiration is hard instead of soft.
    pub hard: bool,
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
    /// Create policy expiration information from its fields.
    pub fn new(policy: XfrmUserPolicyInfo, hard: bool) -> Self {
        Self { policy, hard }
    }
}

impl Parseable<[u8]> for XfrmUserPolicyExpire {
    /// Parse policy expiration information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = UserPolicyExpireBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyExpireBuffer>(),
                )
            })?;
        let policy = XfrmUserPolicyInfo::parse(&raw.pol[..])
            .context("failed to parse user policy info")?;
        Ok(Self {
            policy,
            hard: raw.hard != 0,
        })
    }
}

impl TryFrom<&XfrmUserPolicyExpire> for UserPolicyExpireBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserPolicyExpire) -> Result<Self, Self::Error> {
        let mut pol = [0u8; XFRM_USER_POLICY_INFO_LEN];
        pol.copy_from_slice(
            UserPolicyInfoBuffer::try_from(&value.policy)?.as_bytes(),
        );
        Ok(Self {
            pol,
            hard: u8::from(value.hard),
            padding: [0; 7],
        })
    }
}

impl Emitable for XfrmUserPolicyExpire {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserPolicyExpireBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
