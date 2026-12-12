// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// The fixed `xfrm_userpolicy_default` payload.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserPolicyDefault {
    /// Default action for inbound traffic.
    pub input: XfrmUserPolicyDefaultAction,
    /// Default action for forwarded traffic.
    pub forward: XfrmUserPolicyDefaultAction,
    /// Default action for outbound traffic.
    pub output: XfrmUserPolicyDefaultAction,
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

const XFRM_USERPOLICY_UNSPEC: u8 = 0;
const XFRM_USERPOLICY_BLOCK: u8 = 1;
const XFRM_USERPOLICY_ACCEPT: u8 = 2;

/// Default action for XFRM policy traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmUserPolicyDefaultAction {
    /// No default action was specified.
    #[default]
    Unspec,
    /// Block traffic by default.
    Block,
    /// Accept traffic by default.
    Accept,
    /// An action unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmUserPolicyDefaultAction {
    fn from(value: u8) -> Self {
        match value {
            XFRM_USERPOLICY_UNSPEC => Self::Unspec,
            XFRM_USERPOLICY_BLOCK => Self::Block,
            XFRM_USERPOLICY_ACCEPT => Self::Accept,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmUserPolicyDefaultAction> for u8 {
    fn from(value: XfrmUserPolicyDefaultAction) -> Self {
        match value {
            XfrmUserPolicyDefaultAction::Unspec => XFRM_USERPOLICY_UNSPEC,
            XfrmUserPolicyDefaultAction::Block => XFRM_USERPOLICY_BLOCK,
            XfrmUserPolicyDefaultAction::Accept => XFRM_USERPOLICY_ACCEPT,
            XfrmUserPolicyDefaultAction::Other(value) => value,
        }
    }
}

impl XfrmUserPolicyDefault {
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
            input: XfrmUserPolicyDefaultAction::from(raw.input),
            forward: XfrmUserPolicyDefaultAction::from(raw.forward),
            output: XfrmUserPolicyDefaultAction::from(raw.output),
        })
    }
}

impl From<&XfrmUserPolicyDefault> for UserPolicyDefaultBuffer {
    fn from(value: &XfrmUserPolicyDefault) -> Self {
        Self {
            input: value.input.into(),
            forward: value.forward.into(),
            output: value.output.into(),
        }
    }
}

impl Emitable for XfrmUserPolicyDefault {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserPolicyDefaultBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
