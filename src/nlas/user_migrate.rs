// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    protocol_from_u8, protocol_to_u8, AddressBuffer, IpProtocol, XfrmAddress,
    XfrmAddressFamily, XfrmMode, XFRM_ADDRESS_LEN,
};
/// An `XFRMA_MIGRATE` migration attribute.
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
    /// IPsec protocol, or [`crate::IPSEC_PROTO_ANY`].
    pub protocol: IpProtocol,
    /// XFRM mode.
    pub mode: XfrmMode,
    reserved: u16,
    /// Replay request ID.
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
            // Preserve the historical wire default of zero.
            protocol: IpProtocol::from(0u8),
            mode: XfrmMode::default(),
            reserved: 0,
            reqid: 0,
            old_family: XfrmAddressFamily::Unspec,
            new_family: XfrmAddressFamily::Unspec,
        }
    }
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
    /// Create migration parameters from their fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        old_daddr: XfrmAddress,
        old_saddr: XfrmAddress,
        new_daddr: XfrmAddress,
        new_saddr: XfrmAddress,
        protocol: IpProtocol,
        mode: XfrmMode,
        reqid: u32,
        old_family: XfrmAddressFamily,
        new_family: XfrmAddressFamily,
    ) -> Self {
        Self {
            old_daddr,
            old_saddr,
            new_daddr,
            new_saddr,
            protocol,
            mode,
            reqid,
            old_family,
            new_family,
            ..Self::default()
        }
    }

    /// Parse migration parameters from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            protocol: protocol_from_u8(raw.proto),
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
            proto: protocol_to_u8(value.protocol)?,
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
