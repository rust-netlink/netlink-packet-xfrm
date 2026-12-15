// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    protocol_from_u8, protocol_to_u8, IpProtocol, XfrmAddress,
    XfrmAddressFamily, XFRM_ADDRESS_LEN,
};

/// An XFRM selector.
///
/// A selector describes which packets an SA or policy applies to. All
/// addresses and port fields use host byte order; the conversion to network
/// byte order is performed when the value is emitted.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmSelector {
    /// Destination address.
    pub daddr: XfrmAddress,
    /// Source address.
    pub saddr: XfrmAddress,
    /// Destination port in host byte order.
    pub dport: u16,
    /// Destination port mask in host byte order.
    pub dport_mask: u16,
    /// Source port in host byte order.
    pub sport: u16,
    /// Source port mask in host byte order.
    pub sport_mask: u16,
    /// Address family.
    pub family: XfrmAddressFamily,
    /// Destination prefix length.
    pub prefixlen_d: u8,
    /// Source prefix length.
    pub prefixlen_s: u8,
    /// IP protocol number, or [`crate::IPSEC_PROTO_ANY`] to match any
    /// IPsec protocol. The zero protocol matches every protocol.
    pub protocol: IpProtocol,
    /// Interface index, or zero to match any interface.
    pub ifindex: i32,
    /// UID of the socket that created the selector, or zero.
    pub user: u32,
}

impl Default for XfrmSelector {
    fn default() -> Self {
        Self {
            daddr: XfrmAddress::default(),
            saddr: XfrmAddress::default(),
            dport: 0,
            dport_mask: 0,
            sport: 0,
            sport_mask: 0,
            family: XfrmAddressFamily::Unspec,
            prefixlen_d: 0,
            prefixlen_s: 0,
            // Preserve the historical wire default of zero. In XFRM, zero
            // matches every protocol.
            protocol: IpProtocol::from(0u8),
            ifindex: 0,
            user: 0,
        }
    }
}

impl std::hash::Hash for XfrmSelector {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.daddr.hash(state);
        self.saddr.hash(state);
        self.dport.hash(state);
        self.dport_mask.hash(state);
        self.sport.hash(state);
        self.sport_mask.hash(state);
        self.family.hash(state);
        self.prefixlen_d.hash(state);
        self.prefixlen_s.hash(state);
        i32::from(self.protocol).hash(state);
        self.ifindex.hash(state);
        self.user.hash(state);
    }
}

pub(crate) const XFRM_SELECTOR_LEN: usize = 56;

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
pub(crate) struct SelectorBuffer {
    daddr: [u8; XFRM_ADDRESS_LEN],
    saddr: [u8; XFRM_ADDRESS_LEN],
    dport: u16,
    dport_mask: u16,
    sport: u16,
    sport_mask: u16,
    family: u16,
    prefixlen_d: u8,
    prefixlen_s: u8,
    proto: u8,
    padding: [u8; 3],
    ifindex: i32,
    user: u32,
}

impl XfrmSelector {
    /// Parse this value from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            SelectorBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SelectorBuffer>(),
                )
            })?;
        let daddr = XfrmAddress::parse(&raw.daddr[..])
            .context("failed to parse daddr")?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse saddr")?;
        Ok(Self {
            daddr,
            saddr,
            dport: u16::from_be(raw.dport),
            dport_mask: u16::from_be(raw.dport_mask),
            sport: u16::from_be(raw.sport),
            sport_mask: u16::from_be(raw.sport_mask),
            family: XfrmAddressFamily::from(raw.family),
            prefixlen_d: raw.prefixlen_d,
            prefixlen_s: raw.prefixlen_s,
            protocol: protocol_from_u8(raw.proto),
            ifindex: raw.ifindex,
            user: raw.user,
        })
    }
}

impl TryFrom<&XfrmSelector> for SelectorBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmSelector) -> Result<Self, Self::Error> {
        Ok(Self {
            daddr: value.daddr.addr,
            saddr: value.saddr.addr,
            dport: value.dport.to_be(),
            dport_mask: value.dport_mask.to_be(),
            sport: value.sport.to_be(),
            sport_mask: value.sport_mask.to_be(),
            family: value.family.into(),
            prefixlen_d: value.prefixlen_d,
            prefixlen_s: value.prefixlen_s,
            proto: protocol_to_u8(value.protocol)?,
            padding: [0; 3],
            ifindex: value.ifindex,
            user: value.user,
        })
    }
}

impl Emitable for XfrmSelector {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SelectorBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmSelector {
    /// Create a selector from a source and destination prefix.
    ///
    /// Both addresses must use the same address family. The family and
    /// prefix lengths are derived from the addresses. An unspecified address
    /// gets a prefix length of zero, matching the behavior of the kernel
    /// helper macros.
    pub fn new(
        saddr: impl Into<IpAddr>,
        prefixlen_s: u8,
        daddr: impl Into<IpAddr>,
        prefixlen_d: u8,
    ) -> Result<Self, DecodeError> {
        let saddr = saddr.into();
        let daddr = daddr.into();
        if saddr.is_ipv4() != daddr.is_ipv4() {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                "source and destination addresses use different families",
            ));
        }
        let max_prefix = if saddr.is_ipv4() { 32 } else { 128 };
        if prefixlen_s > max_prefix || prefixlen_d > max_prefix {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                format!(
                    "selector prefix length exceeds {max_prefix} for this \
                     address family"
                ),
            ));
        }
        let mut selector = Self::default();
        selector.set_source_prefix(saddr, prefixlen_s);
        selector.set_destination_prefix(daddr, prefixlen_d);
        Ok(selector)
    }

    /// Set the selector protocol.
    pub fn with_protocol(mut self, protocol: IpProtocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// Set the source port and match the full port range.
    pub fn with_source_port(mut self, port: u16) -> Self {
        self.sport = port;
        self.sport_mask = u16::MAX;
        self
    }

    /// Set the destination port and match the full port range.
    pub fn with_destination_port(mut self, port: u16) -> Self {
        self.dport = port;
        self.dport_mask = u16::MAX;
        self
    }

    /// Set the interface index.
    pub fn with_ifindex(mut self, ifindex: i32) -> Self {
        self.ifindex = ifindex;
        self
    }

    /// Set the selector user ID.
    pub fn with_user(mut self, user: u32) -> Self {
        self.user = user;
        self
    }

    fn family(&mut self, addr: IpAddr) {
        self.family = addr.into();
    }

    /// Set the source prefix.
    pub fn set_source_prefix(
        &mut self,
        addr: impl Into<IpAddr>,
        prefixlen: u8,
    ) {
        let addr = addr.into();
        self.saddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.prefixlen_s = 0;
        } else {
            self.prefixlen_s = prefixlen;
        }
        self.family(addr);
    }

    /// Set the destination prefix.
    pub fn set_destination_prefix(
        &mut self,
        addr: impl Into<IpAddr>,
        prefixlen: u8,
    ) {
        let addr = addr.into();
        self.daddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.prefixlen_d = 0;
        } else {
            self.prefixlen_d = prefixlen;
        }
        self.family(addr);
    }
}
