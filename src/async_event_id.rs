// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    Address, AddressBuffer, UserSaId, UserSaIdBuffer, XFRM_ADDRESS_LEN,
    XFRM_USER_SA_ID_LEN,
};
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct AsyncEventId {
    pub sa_id: UserSaId,
    pub saddr: Address,
    pub flags: u32,
    pub reqid: u32,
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
pub(crate) struct AsyncEventIdBuffer {
    sa_id: [u8; XFRM_USER_SA_ID_LEN],
    saddr: [u8; XFRM_ADDRESS_LEN],
    flags: u32,
    reqid: u32,
}

pub const XFRM_AE_UNSPEC: u32 = 0;
pub const XFRM_AE_RTHR: u32 = 1;
pub const XFRM_AE_RVAL: u32 = 2;
pub const XFRM_AE_LVAL: u32 = 4;
pub const XFRM_AE_ETHR: u32 = 8;
pub const XFRM_AE_CR: u32 = 16;
pub const XFRM_AE_CE: u32 = 32;
pub const XFRM_AE_CU: u32 = 64;

impl AsyncEventId {
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AsyncEventIdBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AsyncEventIdBuffer>(),
                )
            })?;
        let sa_id =
            UserSaId::parse(&raw.sa_id[..]).context("failed to parse sa_id")?;
        let saddr =
            Address::parse(&raw.saddr[..]).context("failed to parse saddr")?;
        Ok(Self {
            sa_id,
            saddr,
            flags: raw.flags,
            reqid: raw.reqid,
        })
    }
}

impl From<&AsyncEventId> for AsyncEventIdBuffer {
    fn from(value: &AsyncEventId) -> Self {
        let mut sa_id = [0u8; XFRM_USER_SA_ID_LEN];
        sa_id.copy_from_slice(UserSaIdBuffer::from(&value.sa_id).as_bytes());
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        Self {
            sa_id,
            saddr,
            flags: value.flags,
            reqid: value.reqid,
        }
    }
}

impl Emitable for AsyncEventId {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = AsyncEventIdBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
