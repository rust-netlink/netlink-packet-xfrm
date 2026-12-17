// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, XfrmAddress, XfrmAddressFamily, XfrmMode, XfrmStateProtocol,
    XFRM_ADDRESS_LEN,
};
/// One state migration entry of an `XFRMA_MIGRATE` attribute.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserMigrate {
    /// Old destination address.
    pub old_daddr: XfrmAddress,
    /// Old source address.
    pub old_saddr: XfrmAddress,
    /// New destination address.
    pub new_daddr: XfrmAddress,
    /// New source address.
    pub new_saddr: XfrmAddress,
    /// Transform protocol of the state being migrated.
    pub protocol: XfrmStateProtocol,
    /// XFRM mode.
    pub mode: XfrmMode,
    reserved: u16,
    /// Request ID (`reqid`).
    pub reqid: u32,
    /// Address family of the old addresses.
    pub old_family: XfrmAddressFamily,
    /// Address family of the new addresses.
    pub new_family: XfrmAddressFamily,
}

impl Default for XfrmUserMigrate {
    fn default() -> Self {
        Self {
            old_daddr: XfrmAddress::default(),
            old_saddr: XfrmAddress::default(),
            new_daddr: XfrmAddress::default(),
            new_saddr: XfrmAddress::default(),
            protocol: XfrmStateProtocol::Unspec,
            mode: XfrmMode::default(),
            reserved: 0,
            reqid: 0,
            old_family: XfrmAddressFamily::Unspec,
            new_family: XfrmAddressFamily::Unspec,
        }
    }
}

pub(crate) const XFRM_USER_MIGRATE_LEN: usize = 76;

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
pub(crate) struct UserMigrateBuffer {
    old_daddr: [u8; XFRM_ADDRESS_LEN],
    old_saddr: [u8; XFRM_ADDRESS_LEN],
    new_daddr: [u8; XFRM_ADDRESS_LEN],
    new_saddr: [u8; XFRM_ADDRESS_LEN],
    proto: u8,
    mode: u8,
    reserved: u16,
    reqid: u32,
    old_family: u16,
    new_family: u16,
}

impl XfrmUserMigrate {
    /// Set the old source address and the old address family.
    ///
    /// The old source and destination addresses should use the same family.
    pub fn with_old_source(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.old_saddr = XfrmAddress::from(addr);
        self.old_family = addr.into();
        self
    }

    /// Set the old destination address and the old address family.
    ///
    /// The old source and destination addresses should use the same family.
    pub fn with_old_destination(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.old_daddr = XfrmAddress::from(addr);
        self.old_family = addr.into();
        self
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

    /// Set the transform protocol of the state being migrated.
    pub fn with_protocol(mut self, protocol: XfrmStateProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the XFRM mode of the state being migrated.
    pub fn with_mode(mut self, mode: XfrmMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the request ID (`reqid`) of the state being migrated.
    pub fn with_reqid(mut self, reqid: u32) -> Self {
        self.reqid = reqid;
        self
    }
}

impl Parseable<[u8]> for XfrmUserMigrate {
    /// Parse migration parameters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserMigrateBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserMigrateBuffer>(),
                )
            })?;
        let old_daddr = XfrmAddress::parse(&raw.old_daddr[..])
            .context("failed to parse old_daddr address")?;
        let old_saddr = XfrmAddress::parse(&raw.old_saddr[..])
            .context("failed to parse old_saddr address")?;
        let new_daddr = XfrmAddress::parse(&raw.new_daddr[..])
            .context("failed to parse new_daddr address")?;
        let new_saddr = XfrmAddress::parse(&raw.new_saddr[..])
            .context("failed to parse new_saddr address")?;
        Ok(Self {
            old_daddr,
            old_saddr,
            new_daddr,
            new_saddr,
            protocol: XfrmStateProtocol::from(raw.proto),
            mode: XfrmMode::from(raw.mode),
            reserved: raw.reserved,
            reqid: raw.reqid,
            old_family: XfrmAddressFamily::from(raw.old_family),
            new_family: XfrmAddressFamily::from(raw.new_family),
        })
    }
}

impl TryFrom<&XfrmUserMigrate> for UserMigrateBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserMigrate) -> Result<Self, Self::Error> {
        let mut old_daddr = [0u8; XFRM_ADDRESS_LEN];
        old_daddr
            .copy_from_slice(AddressBuffer::from(&value.old_daddr).as_bytes());
        let mut old_saddr = [0u8; XFRM_ADDRESS_LEN];
        old_saddr
            .copy_from_slice(AddressBuffer::from(&value.old_saddr).as_bytes());
        let mut new_daddr = [0u8; XFRM_ADDRESS_LEN];
        new_daddr
            .copy_from_slice(AddressBuffer::from(&value.new_daddr).as_bytes());
        let mut new_saddr = [0u8; XFRM_ADDRESS_LEN];
        new_saddr
            .copy_from_slice(AddressBuffer::from(&value.new_saddr).as_bytes());
        Ok(Self {
            old_daddr,
            old_saddr,
            new_daddr,
            new_saddr,
            proto: value.protocol.into(),
            mode: value.mode.into(),
            reserved: value.reserved,
            reqid: value.reqid,
            old_family: value.old_family.into(),
            new_family: value.new_family.into(),
        })
    }
}

impl Emitable for XfrmUserMigrate {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserMigrateBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
