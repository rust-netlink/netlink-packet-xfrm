// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// An `XFRMA_POLICY_TYPE` policy type attribute.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserPolicyType {
    /// Policy type.
    pub policy_type: XfrmPolicyType,
    reserved1: u16,
    reserved2: u8,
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

const XFRM_POLICY_TYPE_MAIN: u8 = 0;
const XFRM_POLICY_TYPE_SUB: u8 = 1;
const XFRM_POLICY_TYPE_ANY: u8 = 255;

/// Type of an XFRM policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmPolicyType {
    /// Main policy type.
    #[default]
    Main,
    /// Sub-policy type.
    Sub,
    /// Wildcard policy type.
    Any,
    /// A policy type unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmPolicyType {
    fn from(value: u8) -> Self {
        match value {
            XFRM_POLICY_TYPE_MAIN => Self::Main,
            XFRM_POLICY_TYPE_SUB => Self::Sub,
            XFRM_POLICY_TYPE_ANY => Self::Any,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmPolicyType> for u8 {
    fn from(value: XfrmPolicyType) -> Self {
        match value {
            XfrmPolicyType::Main => XFRM_POLICY_TYPE_MAIN,
            XfrmPolicyType::Sub => XFRM_POLICY_TYPE_SUB,
            XfrmPolicyType::Any => XFRM_POLICY_TYPE_ANY,
            XfrmPolicyType::Other(value) => value,
        }
    }
}

impl XfrmUserPolicyType {
    /// Create a policy type attribute from its value.
    pub fn new(policy_type: XfrmPolicyType) -> Self {
        Self {
            policy_type,
            ..Self::default()
        }
    }
}

impl Parseable<[u8]> for XfrmUserPolicyType {
    /// Parse a policy type from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserPolicyTypeBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyTypeBuffer>(),
                )
            })?;
        Ok(Self {
            policy_type: XfrmPolicyType::from(raw.ptype),
            reserved1: raw.reserved1,
            reserved2: raw.reserved2,
        })
    }
}

impl From<&XfrmUserPolicyType> for UserPolicyTypeBuffer {
    fn from(value: &XfrmUserPolicyType) -> Self {
        Self {
            ptype: value.policy_type.into(),
            padding1: [0; 1],
            reserved1: value.reserved1,
            reserved2: value.reserved2,
            padding2: [0; 1],
        }
    }
}

impl Emitable for XfrmUserPolicyType {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserPolicyTypeBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
