// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    selector::validate_prefixes, AddressBuffer, XfrmAddress, XfrmAddressFamily,
    XFRM_ADDRESS_LEN,
};

/// Source and destination address filter used by dump requests.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmAddressFilter {
    /// Source address.
    pub saddr: XfrmAddress,
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Address family.
    pub family: XfrmAddressFamily,
    /// Source prefix length.
    pub prefixlen_s: u8,
    /// Destination prefix length.
    pub prefixlen_d: u8,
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
    /// Create an address filter from a source and destination prefix.
    ///
    /// Both addresses must use the same address family, and the prefix
    /// lengths must fit that family, as the kernel requires. The family is
    /// derived from the addresses. An unspecified address gets a prefix
    /// length of zero.
    pub fn new(
        saddr: impl Into<IpAddr>,
        prefixlen_s: u8,
        daddr: impl Into<IpAddr>,
        prefixlen_d: u8,
    ) -> Result<Self, EncodeError> {
        let saddr = saddr.into();
        let daddr = daddr.into();
        validate_prefixes(saddr, prefixlen_s, daddr, prefixlen_d)?;
        Ok(Self::default()
            .with_source_prefix(saddr, prefixlen_s)
            .with_destination_prefix(daddr, prefixlen_d))
    }
}

impl Parseable<[u8]> for XfrmAddressFilter {
    /// Parse an address filter from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            family: XfrmAddressFamily::from(raw.family),
            prefixlen_s: raw.splen,
            prefixlen_d: raw.dplen,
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
            family: value.family.into(),
            splen: value.prefixlen_s,
            dplen: value.prefixlen_d,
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
    fn family(&mut self, addr: IpAddr) {
        self.family = addr.into();
    }

    /// Set the source prefix.
    pub fn with_source_prefix(
        mut self,
        addr: impl Into<IpAddr>,
        prefixlen: u8,
    ) -> Self {
        let addr = addr.into();
        self.saddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.prefixlen_s = 0;
        } else {
            self.prefixlen_s = prefixlen;
        }
        self.family(addr);
        self
    }

    /// Set the destination prefix.
    pub fn with_destination_prefix(
        mut self,
        addr: impl Into<IpAddr>,
        prefixlen: u8,
    ) -> Self {
        let addr = addr.into();
        self.daddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.prefixlen_d = 0;
        } else {
            self.prefixlen_d = prefixlen;
        }
        self.family(addr);
        self
    }
}
