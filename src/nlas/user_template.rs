// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, IdBuffer, IpProtocol, XfrmAddress, XfrmId, XfrmMode,
    XfrmPolicyShare, XFRM_ADDRESS_LEN, XFRM_ID_LEN,
};

const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;
/// An `XFRMA_TMPL` policy template.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserTemplate {
    /// Template state identifier.
    pub id: XfrmId,
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
    /// Template source address.
    pub saddr: XfrmAddress,
    /// Replay request ID.
    pub reqid: u32,
    /// XFRM mode.
    pub mode: XfrmMode,
    /// Sharing mode.
    pub share: XfrmPolicyShare,
    /// Non-zero if the template is optional.
    pub optional: u8,
    /// Allowed authentication algorithms.
    pub aalgos: u32,
    /// Allowed encryption algorithms.
    pub ealgos: u32,
    /// Allowed compression algorithms.
    pub calgos: u32,
}

pub(crate) const XFRM_USER_TEMPLATE_LEN: usize = 64;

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
pub(crate) struct UserTemplateBuffer {
    id: [u8; XFRM_ID_LEN],
    family: u16,
    padding1: [u8; 2],
    saddr: [u8; XFRM_ADDRESS_LEN],
    reqid: u32,
    mode: u8,
    share: u8,
    optional: u8,
    padding2: [u8; 1],
    aalgos: u32,
    ealgos: u32,
    calgos: u32,
}

impl Default for XfrmUserTemplate {
    fn default() -> Self {
        XfrmUserTemplate {
            id: XfrmId::default(),
            family: 0,
            saddr: XfrmAddress::default(),
            reqid: 0,
            mode: XfrmMode::Transport,
            share: XfrmPolicyShare::Any,
            optional: 0,
            aalgos: u32::MAX,
            ealgos: u32::MAX,
            calgos: u32::MAX,
        }
    }
}

impl XfrmUserTemplate {
    /// Parse a policy template from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserTemplateBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserTemplateBuffer>(),
                )
            })?;
        let id = XfrmId::parse(&raw.id[..])
            .context("failed to parse XfrmId in XfrmUserTemplate")?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse XfrmAddress in XfrmUserTemplate")?;
        Ok(Self {
            id,
            family: raw.family,
            saddr,
            reqid: raw.reqid,
            mode: XfrmMode::from(raw.mode),
            share: XfrmPolicyShare::from(raw.share),
            optional: raw.optional,
            aalgos: raw.aalgos,
            ealgos: raw.ealgos,
            calgos: raw.calgos,
        })
    }
}

impl TryFrom<&XfrmUserTemplate> for UserTemplateBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserTemplate) -> Result<Self, Self::Error> {
        let mut id = [0u8; XFRM_ID_LEN];
        id.copy_from_slice(IdBuffer::try_from(&value.id)?.as_bytes());
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        Ok(Self {
            id,
            family: value.family,
            padding1: [0; 2],
            saddr,
            reqid: value.reqid,
            mode: value.mode.into(),
            share: value.share.into(),
            optional: value.optional,
            padding2: [0; 1],
            aalgos: value.aalgos,
            ealgos: value.ealgos,
            calgos: value.calgos,
        })
    }
}

impl Emitable for XfrmUserTemplate {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserTemplateBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmUserTemplate {
    fn family(&mut self, addr: &IpAddr) {
        if addr.is_ipv4() {
            self.family = AF_INET;
        } else if addr.is_ipv6() {
            self.family = AF_INET6;
        }
    }

    /// Sets the source address. Automatically sets the
    /// family to AF_INET or AF_INET6 depending on the type of
    /// the address. The source and destination addresses
    /// should be the same type.
    pub fn source(&mut self, addr: &IpAddr) {
        self.saddr = XfrmAddress::from_ip(addr);
        self.family(addr);
    }

    /// Sets the destination address. Automatically sets the
    /// family to AF_INET or AF_INET6 depending on the type of
    /// the address. The source and destination addresses
    /// should be the same type.
    pub fn destination(&mut self, addr: &IpAddr) {
        self.id.daddr = XfrmAddress::from_ip(addr);
        self.family(addr);
    }

    /// Set the transform protocol.
    ///
    /// Typical values are [`IpProtocol::Esp`], [`IpProtocol::Ah`],
    /// [`IpProtocol::Comp`], IPv6 extension header protocols represented by
    /// [`IpProtocol::Other`], and [`crate::IPSEC_PROTO_ANY`].
    pub fn protocol(&mut self, proto: IpProtocol) {
        self.id.proto = proto;
    }

    /// Sets the transform mode.
    pub fn mode(&mut self, mode: XfrmMode) {
        self.mode = mode;
    }

    /// Sets the SPI.
    pub fn spi(&mut self, spi: u32) {
        self.id.spi = spi;
    }

    /// Set true to make the use of this template optional.
    /// The default is false (required).
    pub fn optional(&mut self, optional: bool) {
        self.optional = if optional { 1 } else { 0 };
    }

    /// Sets the replay request ID.
    pub fn reqid(&mut self, reqid: u32) {
        self.reqid = reqid;
    }
}
