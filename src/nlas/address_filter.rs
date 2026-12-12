// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{AddressBuffer, XfrmAddress, XFRM_ADDRESS_LEN};

const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;
/// Source and destination address filter used by dump requests.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmAddressFilter {
    /// Source address.
    pub saddr: XfrmAddress,
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
    /// Source prefix length.
    pub splen: u8,
    /// Destination prefix length.
    pub dplen: u8,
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
pub(crate) struct AddressFilterBuffer {
    saddr: [u8; XFRM_ADDRESS_LEN],
    daddr: [u8; XFRM_ADDRESS_LEN],
    family: u16,
    splen: u8,
    dplen: u8,
}

impl XfrmAddressFilter {
    /// Parse an address filter from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AddressFilterBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AddressFilterBuffer>(),
                )
            })?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse saddr address")?;
        let daddr = XfrmAddress::parse(&raw.daddr[..])
            .context("failed to parse daddr address")?;
        Ok(Self {
            saddr,
            daddr,
            family: raw.family,
            splen: raw.splen,
            dplen: raw.dplen,
        })
    }
}

impl From<&XfrmAddressFilter> for AddressFilterBuffer {
    fn from(value: &XfrmAddressFilter) -> Self {
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        let mut daddr = [0u8; XFRM_ADDRESS_LEN];
        daddr.copy_from_slice(AddressBuffer::from(&value.daddr).as_bytes());
        Self {
            saddr,
            daddr,
            family: value.family,
            splen: value.splen,
            dplen: value.dplen,
        }
    }
}

impl Emitable for XfrmAddressFilter {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AddressFilterBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmAddressFilter {
    fn family(&mut self, addr: &IpAddr) {
        if addr.is_ipv4() {
            self.family = AF_INET;
        } else if addr.is_ipv6() {
            self.family = AF_INET6;
        }
    }

    /// Set the source prefix.
    pub fn source_prefix(&mut self, addr: &IpAddr, prefixlen: u8) {
        self.saddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.splen = 0;
        } else {
            self.splen = prefixlen;
        }
        self.family(addr);
    }

    /// Set the destination prefix.
    pub fn destination_prefix(&mut self, addr: &IpAddr, prefixlen: u8) {
        self.daddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.dplen = 0;
        } else {
            self.dplen = prefixlen;
        }
        self.family(addr);
    }
}
