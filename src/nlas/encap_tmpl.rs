// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{Address, AddressBuffer, XFRM_ADDRESS_LEN};
/// UDP or TCP encapsulation parameters.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct EncapTmpl {
    /// Encapsulation type, one of the `UDP_ENCAP_*` or `TCP_ENCAP_*`
    /// constants.
    pub encap_type: u16,
    /// Encapsulation source port in host byte order.
    pub encap_sport: u16,
    /// Encapsulation destination port in host byte order.
    pub encap_dport: u16,
    /// Original address for the encapsulation.
    pub encap_oa: Address,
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

/// UDP encapsulation for ESP in UDP without IKE.
pub const UDP_ENCAP_ESPINUDP_NON_IKE: u16 = 1;
/// UDP encapsulation for ESP in UDP.
pub const UDP_ENCAP_ESPINUDP: u16 = 2;
/// TCP encapsulation for ESP in TCP.
pub const TCP_ENCAP_ESPINTCP: u16 = 7;

impl EncapTmpl {
    /// Parse encapsulation parameters from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            EncapTmplBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<EncapTmplBuffer>(),
                )
            })?;
        let encap_oa = Address::parse(&raw.encap_oa[..])
            .context("failed to parse oa address")?;
        Ok(Self {
            encap_type: raw.encap_type,
            encap_sport: u16::from_be(raw.encap_sport),
            encap_dport: u16::from_be(raw.encap_dport),
            encap_oa,
        })
    }
}

impl From<&EncapTmpl> for EncapTmplBuffer {
    fn from(value: &EncapTmpl) -> Self {
        let mut encap_oa = [0u8; XFRM_ADDRESS_LEN];
        encap_oa
            .copy_from_slice(AddressBuffer::from(&value.encap_oa).as_bytes());
        Self {
            encap_type: value.encap_type,
            encap_sport: value.encap_sport.to_be(),
            encap_dport: value.encap_dport.to_be(),
            padding: [0; 2],
            encap_oa,
        }
    }
}

impl Emitable for EncapTmpl {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = EncapTmplBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
