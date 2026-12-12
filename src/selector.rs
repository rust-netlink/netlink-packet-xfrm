// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, Emitable, EncodeError,
    ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{XfrmAddress, XFRM_ADDRESS_LEN};

const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;

/// IP protocol number for ICMP.
pub const IPPROTO_ICMP: u8 = libc::IPPROTO_ICMP as u8;
/// IP protocol number for TCP.
pub const IPPROTO_TCP: u8 = libc::IPPROTO_TCP as u8;
/// IP protocol number for UDP.
pub const IPPROTO_UDP: u8 = libc::IPPROTO_UDP as u8;
/// IP protocol number for DCCP.
pub const IPPROTO_DCCP: u8 = libc::IPPROTO_DCCP as u8;
/// IP protocol number for GRE.
pub const IPPROTO_GRE: u8 = libc::IPPROTO_GRE as u8;
/// IP protocol number for ICMPv6.
pub const IPPROTO_ICMPV6: u8 = libc::IPPROTO_ICMPV6 as u8;
/// IP protocol number for SCTP.
pub const IPPROTO_SCTP: u8 = libc::IPPROTO_SCTP as u8;
/// IP protocol number for Mobility Header.
pub const IPPROTO_MH: u8 = libc::IPPROTO_MH as u8;
/// IP protocol number for IPv6 routing headers.
pub const IPPROTO_ROUTING: u8 = libc::IPPROTO_ROUTING as u8;
/// IP protocol number for ESP.
pub const IPPROTO_ESP: u8 = libc::IPPROTO_ESP as u8;
/// IP protocol number for AH.
pub const IPPROTO_AH: u8 = libc::IPPROTO_AH as u8;
/// IP protocol number for IPv6 destination options.
pub const IPPROTO_DSTOPTS: u8 = libc::IPPROTO_DSTOPTS as u8;
/// IP protocol number for IPComp.
pub const IPPROTO_COMP: u8 = libc::IPPROTO_COMP as u8;
/// Wildcard value matching any IPsec protocol.
pub const IPSEC_PROTO_ANY: u8 = u8::MAX;

/// An XFRM selector.
///
/// A selector describes which packets an SA or policy applies to. All
/// addresses and port fields use host byte order; the conversion to network
/// byte order is performed when the value is emitted.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default, Hash)]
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
    /// Address family (`AF_INET` or `AF_INET6`).
    pub family: u16,
    /// Destination prefix length.
    pub prefixlen_d: u8,
    /// Source prefix length.
    pub prefixlen_s: u8,
    /// IP protocol number, or [`IPSEC_PROTO_ANY`] to match any protocol.
    pub proto: u8,
    /// Interface index, or zero to match any interface.
    pub ifindex: i32,
    /// UID of the socket that created the selector, or zero.
    pub user: u32,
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
            family: raw.family,
            prefixlen_d: raw.prefixlen_d,
            prefixlen_s: raw.prefixlen_s,
            proto: raw.proto,
            ifindex: raw.ifindex,
            user: raw.user,
        })
    }
}

impl From<&XfrmSelector> for SelectorBuffer {
    fn from(value: &XfrmSelector) -> Self {
        Self {
            daddr: value.daddr.addr,
            saddr: value.saddr.addr,
            dport: value.dport.to_be(),
            dport_mask: value.dport_mask.to_be(),
            sport: value.sport.to_be(),
            sport_mask: value.sport_mask.to_be(),
            family: value.family,
            prefixlen_d: value.prefixlen_d,
            prefixlen_s: value.prefixlen_s,
            proto: value.proto,
            padding: [0; 3],
            ifindex: value.ifindex,
            user: value.user,
        }
    }
}

impl Emitable for XfrmSelector {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = SelectorBuffer::from(self);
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
        saddr: IpAddr,
        prefixlen_s: u8,
        daddr: IpAddr,
        prefixlen_d: u8,
    ) -> Result<Self, DecodeError> {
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
        selector.source_prefix(&saddr, prefixlen_s);
        selector.destination_prefix(&daddr, prefixlen_d);
        Ok(selector)
    }

    /// Set the selector protocol.
    pub fn with_protocol(mut self, proto: u8) -> Self {
        self.proto = proto;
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
            self.prefixlen_s = 0;
        } else {
            self.prefixlen_s = prefixlen;
        }
        self.family(addr);
    }

    /// Set the destination prefix.
    pub fn destination_prefix(&mut self, addr: &IpAddr, prefixlen: u8) {
        self.daddr = XfrmAddress::from_ip(addr);

        if addr.is_unspecified() {
            self.prefixlen_d = 0;
        } else {
            self.prefixlen_d = prefixlen;
        }
        self.family(addr);
    }
}
