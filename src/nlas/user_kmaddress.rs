// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{AddressBuffer, XfrmAddress, XfrmAddressFamily, XFRM_ADDRESS_LEN};
/// Key manager local and remote addresses.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserKmAddress {
    /// Local address.
    pub local: XfrmAddress,
    /// Remote address.
    pub remote: XfrmAddress,
    reserved: u32,
    /// Address family.
    pub family: XfrmAddressFamily,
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

impl XfrmUserKmAddress {
    /// Create key manager addresses from local and remote IP addresses.
    ///
    /// The address family is derived from the addresses. Returns an error
    /// if `local` and `remote` use different address families.
    pub fn new(
        local: impl Into<IpAddr>,
        remote: impl Into<IpAddr>,
    ) -> Result<Self, EncodeError> {
        let local = local.into();
        let remote = remote.into();
        if local.is_ipv4() != remote.is_ipv4() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "local and remote addresses use different families",
            ));
        }
        Ok(Self {
            local: XfrmAddress::from(local),
            remote: XfrmAddress::from(remote),
            family: XfrmAddressFamily::from(local),
            ..Self::default()
        })
    }
}

impl Parseable<[u8]> for XfrmUserKmAddress {
    /// Parse key manager addresses from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserKmAddressBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserKmAddressBuffer>(),
                )
            })?;
        let local = XfrmAddress::parse(&raw.local[..])
            .context("failed to parse local address")?;
        let remote = XfrmAddress::parse(&raw.remote[..])
            .context("failed to parse remote address")?;
        Ok(Self {
            local,
            remote,
            reserved: raw.reserved,
            family: XfrmAddressFamily::from(raw.family),
        })
    }
}

impl From<&XfrmUserKmAddress> for UserKmAddressBuffer {
    fn from(value: &XfrmUserKmAddress) -> Self {
        let mut local = [0u8; XFRM_ADDRESS_LEN];
        local.copy_from_slice(AddressBuffer::from(&value.local).as_bytes());
        let mut remote = [0u8; XFRM_ADDRESS_LEN];
        remote.copy_from_slice(AddressBuffer::from(&value.remote).as_bytes());
        Self {
            local,
            remote,
            reserved: value.reserved,
            family: value.family.into(),
            padding: [0; 2],
        }
    }
}

impl Emitable for XfrmUserKmAddress {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserKmAddressBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
