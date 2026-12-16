// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, IdBuffer, XfrmAddress, XfrmAddressFamily, XfrmId, XfrmMode,
    XfrmPolicyShare, XfrmStateProtocol, XFRM_ADDRESS_LEN, XFRM_ID_LEN,
};

/// An `XFRMA_TMPL` policy template.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserTemplate {
    /// Template state identifier.
    pub id: XfrmId,
    /// Address family.
    pub family: XfrmAddressFamily,
    /// Template source address.
    pub saddr: XfrmAddress,
    /// Replay request ID.
    pub reqid: u32,
    /// XFRM mode.
    pub mode: XfrmMode,
    /// Sharing mode.
    pub share: XfrmPolicyShare,
    /// Whether the template is optional.
    pub optional: bool,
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
            family: XfrmAddressFamily::Unspec,
            saddr: XfrmAddress::default(),
            reqid: 0,
            mode: XfrmMode::Transport,
            share: XfrmPolicyShare::Any,
            optional: false,
            aalgos: u32::MAX,
            ealgos: u32::MAX,
            calgos: u32::MAX,
        }
    }
}

impl XfrmUserTemplate {
    /// Create a policy template from its fields.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: XfrmId,
        family: XfrmAddressFamily,
        saddr: XfrmAddress,
        reqid: u32,
        mode: XfrmMode,
        share: XfrmPolicyShare,
        optional: bool,
        aalgos: u32,
        ealgos: u32,
        calgos: u32,
    ) -> Self {
        Self {
            id,
            family,
            saddr,
            reqid,
            mode,
            share,
            optional,
            aalgos,
            ealgos,
            calgos,
        }
    }
}

impl Parseable<[u8]> for XfrmUserTemplate {
    /// Parse a policy template from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            family: XfrmAddressFamily::from(raw.family),
            saddr,
            reqid: raw.reqid,
            mode: XfrmMode::from(raw.mode),
            share: XfrmPolicyShare::from(raw.share),
            optional: raw.optional != 0,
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
            family: value.family.into(),
            padding1: [0; 2],
            saddr,
            reqid: value.reqid,
            mode: value.mode.into(),
            share: value.share.into(),
            optional: u8::from(value.optional),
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
    fn family(&mut self, addr: IpAddr) {
        self.family = addr.into();
    }

    /// Set the source address and update the address family.
    ///
    /// The family is set to `XfrmAddressFamily::Inet` or
    /// `XfrmAddressFamily::Inet6` from the address. The source and
    /// destination addresses should use the same family.
    pub fn with_source(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.saddr = XfrmAddress::from_ip(addr);
        self.family(addr);
        self
    }

    /// Set the destination address and update the address family.
    ///
    /// The family is set to `XfrmAddressFamily::Inet` or
    /// `XfrmAddressFamily::Inet6` from the address. The source and
    /// destination addresses should use the same family.
    pub fn with_destination(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.id.daddr = XfrmAddress::from_ip(addr);
        self.family(addr);
        self
    }

    /// Set the transform protocol.
    ///
    /// Typical values are [`XfrmStateProtocol::Esp`],
    /// [`XfrmStateProtocol::Ah`], [`XfrmStateProtocol::Comp`],
    /// [`XfrmStateProtocol::Routing`] and
    /// [`XfrmStateProtocol::DestinationOptions`].
    pub fn with_protocol(mut self, protocol: XfrmStateProtocol) -> Self {
        self.id.protocol = protocol;
        self
    }

    /// Set the transform mode.
    pub fn with_mode(mut self, mode: XfrmMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the SPI.
    pub fn with_spi(mut self, spi: u32) -> Self {
        self.id.spi = spi;
        self
    }

    /// Set whether the template is optional.
    ///
    /// The default is `false` (required).
    pub fn with_optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    /// Set the replay request ID.
    pub fn with_reqid(mut self, reqid: u32) -> Self {
        self.reqid = reqid;
        self
    }
}
