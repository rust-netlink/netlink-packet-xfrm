// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, IdBuffer, SelectorBuffer, UserPolicyInfoBuffer, XfrmAddress,
    XfrmId, XfrmSelector, XfrmUserPolicyInfo, XFRM_ADDRESS_LEN, XFRM_ID_LEN,
    XFRM_SELECTOR_LEN, XFRM_USER_POLICY_INFO_LEN,
};
/// The fixed `xfrm_user_acquire` payload of an acquire notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserAcquire {
    /// State identifier the kernel wants to acquire.
    pub id: XfrmId,
    /// Source address.
    pub saddr: XfrmAddress,
    /// Selector of the triggering packet.
    pub selector: XfrmSelector,
    /// Policy that triggered the acquire.
    pub policy: XfrmUserPolicyInfo,
    /// Allowed authentication algorithms.
    pub aalgos: u32,
    /// Allowed encryption algorithms.
    pub ealgos: u32,
    /// Allowed compression algorithms.
    pub calgos: u32,
    /// Sequence number.
    pub seq: u32,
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
pub(crate) struct UserAcquireBuffer {
    id: [u8; XFRM_ID_LEN],
    saddr: [u8; XFRM_ADDRESS_LEN],
    selector: [u8; XFRM_SELECTOR_LEN],
    policy: [u8; XFRM_USER_POLICY_INFO_LEN],
    aalgos: u32,
    ealgos: u32,
    calgos: u32,
    seq: u32,
}

impl XfrmUserAcquire {
    /// Create acquire information from its fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: XfrmId,
        saddr: XfrmAddress,
        selector: XfrmSelector,
        policy: XfrmUserPolicyInfo,
        aalgos: u32,
        ealgos: u32,
        calgos: u32,
        seq: u32,
    ) -> Self {
        Self {
            id,
            saddr,
            selector,
            policy,
            aalgos,
            ealgos,
            calgos,
            seq,
        }
    }
}

impl Parseable<[u8]> for XfrmUserAcquire {
    /// Parse acquire information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserAcquireBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserAcquireBuffer>(),
                )
            })?;
        let id = XfrmId::parse(&raw.id[..]).context("failed to parse id")?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse saddr")?;
        let selector = XfrmSelector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        let policy = XfrmUserPolicyInfo::parse(&raw.policy[..])
            .context("failed to parse policy")?;
        Ok(Self {
            id,
            saddr,
            selector,
            policy,
            aalgos: raw.aalgos,
            ealgos: raw.ealgos,
            calgos: raw.calgos,
            seq: raw.seq,
        })
    }
}

impl TryFrom<&XfrmUserAcquire> for UserAcquireBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserAcquire) -> Result<Self, Self::Error> {
        let mut id = [0u8; XFRM_ID_LEN];
        id.copy_from_slice(IdBuffer::try_from(&value.id)?.as_bytes());
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector.copy_from_slice(
            SelectorBuffer::try_from(&value.selector)?.as_bytes(),
        );
        let mut policy = [0u8; XFRM_USER_POLICY_INFO_LEN];
        policy.copy_from_slice(
            UserPolicyInfoBuffer::try_from(&value.policy)?.as_bytes(),
        );
        Ok(Self {
            id,
            saddr,
            selector,
            policy,
            aalgos: value.aalgos,
            ealgos: value.ealgos,
            calgos: value.calgos,
            seq: value.seq,
        })
    }
}

impl Emitable for XfrmUserAcquire {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserAcquireBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
