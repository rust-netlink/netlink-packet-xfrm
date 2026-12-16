// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{XfrmAddress, XfrmAddressFamily, XfrmIpProtocol, XFRM_ADDRESS_LEN};

/// An XFRM selector.
///
/// A selector describes which packets an SA or policy applies to. All
/// addresses and port fields use host byte order; the conversion to network
/// byte order is performed when the value is emitted.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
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
    /// Packet protocol to match, or [`XfrmIpProtocol::Wildcard`].
    pub protocol: XfrmIpProtocol,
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
            protocol: XfrmIpProtocol::Wildcard,
            ifindex: 0,
            user: 0,
        }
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

impl Parseable<[u8]> for XfrmSelector {
    /// Parse this value from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            protocol: XfrmIpProtocol::from(raw.proto),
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
            proto: u8::try_from(value.protocol)?,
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

/// Check that a source and destination prefix pair is valid for one address
/// family.
pub(crate) fn validate_prefixes(
    saddr: IpAddr,
    prefixlen_s: u8,
    daddr: IpAddr,
    prefixlen_d: u8,
) -> Result<(), EncodeError> {
    if saddr.is_ipv4() != daddr.is_ipv4() {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            "source and destination addresses use different families",
        ));
    }
    let max_prefix = if saddr.is_ipv4() { 32 } else { 128 };
    if prefixlen_s > max_prefix || prefixlen_d > max_prefix {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "prefix length exceeds {max_prefix} for this address family"
            ),
        ));
    }
    Ok(())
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
    ) -> Result<Self, EncodeError> {
        let saddr = saddr.into();
        let daddr = daddr.into();
        validate_prefixes(saddr, prefixlen_s, daddr, prefixlen_d)?;
        let selector = Self::default()
            .with_source_prefix(saddr, prefixlen_s)
            .with_destination_prefix(daddr, prefixlen_d);
        Ok(selector)
    }

    /// Set the selector protocol.
    ///
    /// Accepts an [`XfrmIpProtocol`], an [`IpProtocol`](crate::IpProtocol), or
    /// a wire protocol number. Wire value `0` becomes
    /// [`XfrmIpProtocol::Wildcard`].
    pub fn with_protocol(
        mut self,
        protocol: impl Into<XfrmIpProtocol>,
    ) -> Self {
        self.protocol = protocol.into();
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
