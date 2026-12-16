// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    SelectorBuffer, UserSaIdBuffer, XfrmAddress, XfrmAddressFamily, XfrmMark,
    XfrmSelector, XfrmUserSaId, XFRM_ADDRESS_LEN, XFRM_SELECTOR_LEN,
    XFRM_USER_SA_ID_LEN,
};

const XFRM_MIGRATE_STATE_CLEAR_OFFLOAD: u32 = 1;
const XFRM_MIGRATE_STATE_UPDATE_H2H_SEL: u32 = 2;

bitflags! {
    /// Flags controlling `XFRM_MSG_MIGRATE_STATE` behaviour.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmMigrateStateFlags: u32 {
        /// Do not inherit hardware offload from the existing SA.
        const ClearOffload = XFRM_MIGRATE_STATE_CLEAR_OFFLOAD;
        /// Derive the new host-to-host selector from the new addresses.
        const UpdateH2hSelector = XFRM_MIGRATE_STATE_UPDATE_H2H_SEL;
        const _ = !0;
    }
}

/// Fixed-size payload of `XFRM_MSG_MIGRATE_STATE`.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserMigrateState {
    /// Identifier of the state to migrate.
    pub id: XfrmUserSaId,
    /// New destination address.
    pub new_daddr: XfrmAddress,
    /// New source address.
    pub new_saddr: XfrmAddress,
    /// Mark of the old state.
    pub old_mark: XfrmMark,
    /// New selector.
    pub new_selector: XfrmSelector,
    /// New request ID (`reqid`).
    pub new_reqid: u32,
    /// Flags controlling the migration.
    pub flags: XfrmMigrateStateFlags,
    /// Address family of the new addresses.
    pub new_family: XfrmAddressFamily,
    reserved: u16,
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
pub(crate) struct UserMigrateStateBuffer {
    id: [u8; XFRM_USER_SA_ID_LEN],
    new_daddr: [u8; XFRM_ADDRESS_LEN],
    new_saddr: [u8; XFRM_ADDRESS_LEN],
    old_mark_value: u32,
    old_mark_mask: u32,
    new_sel: [u8; XFRM_SELECTOR_LEN],
    new_reqid: u32,
    flags: u32,
    new_family: u16,
    reserved: u16,
}

impl XfrmUserMigrateState {
    /// Create migrate-state parameters for the state identified by `id`.
    ///
    /// Use the `with_*` builders to set the new addresses, selector, request
    /// ID, mark and flags.
    pub fn new(id: XfrmUserSaId) -> Self {
        Self {
            id,
            ..Self::default()
        }
    }

    /// Set the new source address and the new address family.
    ///
    /// The new source and destination addresses should use the same family.
    pub fn with_new_source(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.new_saddr = XfrmAddress::from(addr);
        self.new_family = addr.into();
        self
    }

    /// Set the new destination address and the new address family.
    ///
    /// The new source and destination addresses should use the same family.
    pub fn with_new_destination(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.new_daddr = XfrmAddress::from(addr);
        self.new_family = addr.into();
        self
    }

    /// Set the mark of the old state.
    pub fn with_old_mark(mut self, mark: XfrmMark) -> Self {
        self.old_mark = mark;
        self
    }

    /// Set the new selector.
    pub fn with_new_selector(mut self, selector: XfrmSelector) -> Self {
        self.new_selector = selector;
        self
    }

    /// Set the new request ID (`reqid`).
    pub fn with_new_reqid(mut self, reqid: u32) -> Self {
        self.new_reqid = reqid;
        self
    }

    /// Set the flags controlling the migration.
    pub fn with_flags(mut self, flags: XfrmMigrateStateFlags) -> Self {
        self.flags = flags;
        self
    }
}

impl Parseable<[u8]> for XfrmUserMigrateState {
    /// Parse migrate-state parameters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) = UserMigrateStateBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserMigrateStateBuffer>(),
                )
            })?;
        let id = XfrmUserSaId::parse(&raw.id[..])
            .context("failed to parse migrate state id")?;
        let new_daddr = XfrmAddress::parse(&raw.new_daddr[..])
            .context("failed to parse migrate state new_daddr")?;
        let new_saddr = XfrmAddress::parse(&raw.new_saddr[..])
            .context("failed to parse migrate state new_saddr")?;
        let new_selector = XfrmSelector::parse(&raw.new_sel[..])
            .context("failed to parse migrate state new_selector")?;
        Ok(Self {
            id,
            new_daddr,
            new_saddr,
            old_mark: XfrmMark {
                value: raw.old_mark_value,
                mask: raw.old_mark_mask,
            },
            new_selector,
            new_reqid: raw.new_reqid,
            flags: XfrmMigrateStateFlags::from_bits_retain(raw.flags),
            new_family: XfrmAddressFamily::from(raw.new_family),
            reserved: raw.reserved,
        })
    }
}

impl TryFrom<&XfrmUserMigrateState> for UserMigrateStateBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserMigrateState) -> Result<Self, Self::Error> {
        let mut id = [0u8; XFRM_USER_SA_ID_LEN];
        id.copy_from_slice(UserSaIdBuffer::try_from(&value.id)?.as_bytes());
        let mut new_sel = [0u8; XFRM_SELECTOR_LEN];
        new_sel.copy_from_slice(
            SelectorBuffer::try_from(&value.new_selector)?.as_bytes(),
        );
        Ok(Self {
            id,
            new_daddr: value.new_daddr.addr,
            new_saddr: value.new_saddr.addr,
            old_mark_value: value.old_mark.value,
            old_mark_mask: value.old_mark.mask,
            new_sel,
            new_reqid: value.new_reqid,
            flags: value.flags.bits(),
            new_family: value.new_family.into(),
            reserved: value.reserved,
        })
    }
}

impl Emitable for XfrmUserMigrateState {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserMigrateStateBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
