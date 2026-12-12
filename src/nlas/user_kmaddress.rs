// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{Address, AddressBuffer, XFRM_ADDRESS_LEN};
/// Key manager local and remote addresses.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserKmAddress {
    /// Local address.
    pub local: Address,
    /// Remote address.
    pub remote: Address,
    /// Reserved field.
    pub reserved: u32,
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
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
pub(crate) struct UserKmAddressBuffer {
    local: [u8; XFRM_ADDRESS_LEN],
    remote: [u8; XFRM_ADDRESS_LEN],
    reserved: u32,
    family: u16,
    padding: [u8; 2],
}

impl UserKmAddress {
    /// Parse key manager addresses from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserKmAddressBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserKmAddressBuffer>(),
                )
            })?;
        let local = Address::parse(&raw.local[..])
            .context("failed to parse local address")?;
        let remote = Address::parse(&raw.remote[..])
            .context("failed to parse remote address")?;
        Ok(Self {
            local,
            remote,
            reserved: raw.reserved,
            family: raw.family,
        })
    }
}

impl From<&UserKmAddress> for UserKmAddressBuffer {
    fn from(value: &UserKmAddress) -> Self {
        let mut local = [0u8; XFRM_ADDRESS_LEN];
        local.copy_from_slice(AddressBuffer::from(&value.local).as_bytes());
        let mut remote = [0u8; XFRM_ADDRESS_LEN];
        remote.copy_from_slice(AddressBuffer::from(&value.remote).as_bytes());
        Self {
            local,
            remote,
            reserved: value.reserved,
            family: value.family,
            padding: [0; 2],
        }
    }
}

impl Emitable for UserKmAddress {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserKmAddressBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
