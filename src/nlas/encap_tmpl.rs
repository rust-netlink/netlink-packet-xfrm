// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{AddressBuffer, XfrmAddress, XFRM_ADDRESS_LEN};
/// UDP or TCP encapsulation parameters.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmEncapTmpl {
    /// Encapsulation type.
    pub encap_type: XfrmEncapType,
    /// Encapsulation source port in host byte order.
    pub encap_sport: u16,
    /// Encapsulation destination port in host byte order.
    pub encap_dport: u16,
    /// Original address for the encapsulation.
    pub encap_oa: XfrmAddress,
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
pub(crate) struct EncapTmplBuffer {
    encap_type: u16,
    encap_sport: u16,
    encap_dport: u16,
    padding: [u8; 2],
    encap_oa: [u8; XFRM_ADDRESS_LEN],
}

const UDP_ENCAP_ESPINUDP_NON_IKE: u16 = 1;
const UDP_ENCAP_ESPINUDP: u16 = 2;
const TCP_ENCAP_ESPINTCP: u16 = 7;

/// Type of XFRM encapsulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmEncapType {
    /// No encapsulation type was specified.
    #[default]
    Unspec,
    /// ESP in UDP without IKE (`UDP_ENCAP_ESPINUDP_NON_IKE`, iproute2
    /// `espinudp-nonike`).
    EspInUdpNonIke,
    /// ESP in UDP (`UDP_ENCAP_ESPINUDP`, iproute2 `espinudp`).
    EspInUdp,
    /// ESP in TCP (`TCP_ENCAP_ESPINTCP`, iproute2 `espintcp`).
    EspInTcp,
    /// An encapsulation type unknown to this crate.
    Other(u16),
}

impl From<u16> for XfrmEncapType {
    fn from(value: u16) -> Self {
        match value {
            0 => Self::Unspec,
            UDP_ENCAP_ESPINUDP_NON_IKE => Self::EspInUdpNonIke,
            UDP_ENCAP_ESPINUDP => Self::EspInUdp,
            TCP_ENCAP_ESPINTCP => Self::EspInTcp,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmEncapType> for u16 {
    fn from(value: XfrmEncapType) -> Self {
        match value {
            XfrmEncapType::Unspec => 0,
            XfrmEncapType::EspInUdpNonIke => UDP_ENCAP_ESPINUDP_NON_IKE,
            XfrmEncapType::EspInUdp => UDP_ENCAP_ESPINUDP,
            XfrmEncapType::EspInTcp => TCP_ENCAP_ESPINTCP,
            XfrmEncapType::Other(value) => value,
        }
    }
}

impl XfrmEncapTmpl {
    /// Create encapsulation parameters.
    ///
    /// The arguments follow iproute2 `encap ENCAP-TYPE SPORT DPORT OADDR`.
    /// Ports are in host byte order.
    pub fn new(
        encap_type: XfrmEncapType,
        encap_sport: u16,
        encap_dport: u16,
        encap_oa: impl Into<IpAddr>,
    ) -> Self {
        Self {
            encap_type,
            encap_sport,
            encap_dport,
            encap_oa: XfrmAddress::from(encap_oa.into()),
        }
    }
}

impl Parseable<[u8]> for XfrmEncapTmpl {
    /// Parse encapsulation parameters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            EncapTmplBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<EncapTmplBuffer>(),
                )
            })?;
        let encap_oa = XfrmAddress::parse(&raw.encap_oa[..])
            .context("failed to parse oa address")?;
        Ok(Self {
            encap_type: XfrmEncapType::from(raw.encap_type),
            encap_sport: u16::from_be(raw.encap_sport),
            encap_dport: u16::from_be(raw.encap_dport),
            encap_oa,
        })
    }
}

impl From<&XfrmEncapTmpl> for EncapTmplBuffer {
    fn from(value: &XfrmEncapTmpl) -> Self {
        let mut encap_oa = [0u8; XFRM_ADDRESS_LEN];
        encap_oa
            .copy_from_slice(AddressBuffer::from(&value.encap_oa).as_bytes());
        Self {
            encap_type: value.encap_type.into(),
            encap_sport: value.encap_sport.to_be(),
            encap_dport: value.encap_dport.to_be(),
            padding: [0; 2],
            encap_oa,
        }
    }
}

impl Emitable for XfrmEncapTmpl {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = EncapTmplBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
