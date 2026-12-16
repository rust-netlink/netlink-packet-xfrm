// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, UserSaIdBuffer, XfrmAddress, XfrmUserSaId, XFRM_ADDRESS_LEN,
    XFRM_USER_SA_ID_LEN,
};
/// The fixed `xfrm_user_mapping` payload of a NAT-T mapping notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserMapping {
    /// Identifier of the security association.
    pub id: XfrmUserSaId,
    /// Replay request ID.
    pub reqid: u32,
    /// Previous source address.
    pub old_saddr: XfrmAddress,
    /// New source address.
    pub new_saddr: XfrmAddress,
    /// Old source port in host byte order.
    pub old_sport: u16,
    /// New source port in host byte order.
    pub new_sport: u16,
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
pub(crate) struct UserMappingBuffer {
    id: [u8; XFRM_USER_SA_ID_LEN],
    reqid: u32,
    old_saddr: [u8; XFRM_ADDRESS_LEN],
    new_saddr: [u8; XFRM_ADDRESS_LEN],
    old_sport: u16,
    new_sport: u16,
}

impl XfrmUserMapping {
    /// Create mapping information from its fields.
    pub fn new(
        id: XfrmUserSaId,
        reqid: u32,
        old_saddr: XfrmAddress,
        new_saddr: XfrmAddress,
        old_sport: u16,
        new_sport: u16,
    ) -> Self {
        Self {
            id,
            reqid,
            old_saddr,
            new_saddr,
            old_sport,
            new_sport,
        }
    }
}

impl Parseable<[u8]> for XfrmUserMapping {
    /// Parse mapping information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserMappingBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserMappingBuffer>(),
                )
            })?;
        let id = XfrmUserSaId::parse(&raw.id[..])
            .context("failed to parse user sa id")?;
        let old_saddr = XfrmAddress::parse(&raw.old_saddr[..])
            .context("failed to parse old saddr")?;
        let new_saddr = XfrmAddress::parse(&raw.new_saddr[..])
            .context("failed to parse new saddr")?;
        Ok(Self {
            id,
            reqid: raw.reqid,
            old_saddr,
            new_saddr,
            old_sport: u16::from_be(raw.old_sport),
            new_sport: u16::from_be(raw.new_sport),
        })
    }
}

impl TryFrom<&XfrmUserMapping> for UserMappingBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserMapping) -> Result<Self, Self::Error> {
        let mut id = [0u8; XFRM_USER_SA_ID_LEN];
        id.copy_from_slice(UserSaIdBuffer::try_from(&value.id)?.as_bytes());
        let mut old_saddr = [0u8; XFRM_ADDRESS_LEN];
        old_saddr
            .copy_from_slice(AddressBuffer::from(&value.old_saddr).as_bytes());
        let mut new_saddr = [0u8; XFRM_ADDRESS_LEN];
        new_saddr
            .copy_from_slice(AddressBuffer::from(&value.new_saddr).as_bytes());
        Ok(Self {
            id,
            reqid: value.reqid,
            old_saddr,
            new_saddr,
            old_sport: value.old_sport.to_be(),
            new_sport: value.new_sport.to_be(),
        })
    }
}

impl Emitable for XfrmUserMapping {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserMappingBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
