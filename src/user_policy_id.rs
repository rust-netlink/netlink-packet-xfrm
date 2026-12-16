// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    SelectorBuffer, XfrmPolicyDirection, XfrmSelector, XFRM_SELECTOR_LEN,
};
/// The fixed `xfrm_userpolicy_id` payload used to identify a policy.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserPolicyId {
    /// Policy selector.
    pub selector: XfrmSelector,
    /// Policy index.
    pub index: u32,
    /// Policy direction.
    pub direction: XfrmPolicyDirection,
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
pub(crate) struct UserPolicyIdBuffer {
    selector: [u8; XFRM_SELECTOR_LEN],
    index: u32,
    direction: u8,
    padding: [u8; 3],
}

impl XfrmUserPolicyId {
    /// Create a policy identifier from its fields.
    pub fn new(
        selector: XfrmSelector,
        index: u32,
        direction: XfrmPolicyDirection,
    ) -> Self {
        Self {
            selector,
            index,
            direction,
        }
    }
}

impl Parseable<[u8]> for XfrmUserPolicyId {
    /// Parse a policy identifier from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserPolicyIdBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyIdBuffer>(),
                )
            })?;
        let selector = XfrmSelector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        Ok(Self {
            selector,
            index: raw.index,
            direction: XfrmPolicyDirection::from(raw.direction),
        })
    }
}

impl TryFrom<&XfrmUserPolicyId> for UserPolicyIdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserPolicyId) -> Result<Self, Self::Error> {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector.copy_from_slice(
            SelectorBuffer::try_from(&value.selector)?.as_bytes(),
        );
        Ok(Self {
            selector,
            index: value.index,
            direction: value.direction.into(),
            padding: [0; 3],
        })
    }
}

impl Emitable for XfrmUserPolicyId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserPolicyIdBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
