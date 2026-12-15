// SPDX-License-Identifier: MIT

use std::net::IpAddr;

/// Address family used by XFRM netlink structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmAddressFamily {
    /// Unspecified address family.
    #[default]
    Unspec,
    /// IPv4 address family (`AF_INET`).
    Inet,
    /// IPv6 address family (`AF_INET6`).
    Inet6,
    /// An address family unknown to this crate.
    Other(u16),
}

impl From<u16> for XfrmAddressFamily {
    fn from(value: u16) -> Self {
        if value == libc::AF_UNSPEC as u16 {
            Self::Unspec
        } else if value == libc::AF_INET as u16 {
            Self::Inet
        } else if value == libc::AF_INET6 as u16 {
            Self::Inet6
        } else {
            Self::Other(value)
        }
    }
}

impl From<XfrmAddressFamily> for u16 {
    fn from(value: XfrmAddressFamily) -> Self {
        match value {
            XfrmAddressFamily::Unspec => libc::AF_UNSPEC as u16,
            XfrmAddressFamily::Inet => libc::AF_INET as u16,
            XfrmAddressFamily::Inet6 => libc::AF_INET6 as u16,
            XfrmAddressFamily::Other(value) => value,
        }
    }
}

impl From<IpAddr> for XfrmAddressFamily {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(_) => Self::Inet,
            IpAddr::V6(_) => Self::Inet6,
        }
    }
}
