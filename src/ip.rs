// SPDX-License-Identifier: MIT

use std::hash::{Hash, Hasher};

pub use netlink_packet_core::IpProtocol;
use netlink_packet_core::{EncodeError, EncodeErrorKind};

const XFRM_PROTO_ROUTING: u8 = 43;
const XFRM_PROTO_ESP: u8 = 50;
const XFRM_PROTO_AH: u8 = 51;
const XFRM_PROTO_DSTOPTS: u8 = 60;
const XFRM_PROTO_COMP: u8 = 108;

/// A packet protocol used by an XFRM selector.
///
/// XFRM uses wire value `0` to match every packet protocol. Nonzero values
/// match exactly, including `255`, which denotes [`IpProtocol::Raw`] in a
/// selector. Use [`XfrmStateFilterProtocol`] where `255` has the kernel's
/// IPsec wildcard meaning.
///
/// `Protocol(IpProtocol::from(0))` is equal to [`XfrmIpProtocol::Wildcard`]
/// because both have the same wire value.
#[derive(Debug, Clone, Copy, Eq, Default)]
#[non_exhaustive]
pub enum XfrmIpProtocol {
    /// Match every packet protocol (`0`).
    #[default]
    Wildcard,
    /// Match one exact packet protocol.
    Protocol(IpProtocol),
}

impl XfrmIpProtocol {
    fn wire_value(self) -> i32 {
        match self {
            Self::Wildcard => 0,
            Self::Protocol(protocol) => i32::from(protocol),
        }
    }
}

impl PartialEq for XfrmIpProtocol {
    fn eq(&self, other: &Self) -> bool {
        self.wire_value() == other.wire_value()
    }
}

impl Hash for XfrmIpProtocol {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.wire_value().hash(state);
    }
}

impl From<u8> for XfrmIpProtocol {
    fn from(value: u8) -> Self {
        if value == 0 {
            Self::Wildcard
        } else {
            Self::Protocol(IpProtocol::from(value))
        }
    }
}

impl From<IpProtocol> for XfrmIpProtocol {
    fn from(protocol: IpProtocol) -> Self {
        if i32::from(protocol) == 0 {
            Self::Wildcard
        } else {
            Self::Protocol(protocol)
        }
    }
}

impl TryFrom<XfrmIpProtocol> for u8 {
    type Error = EncodeError;

    fn try_from(protocol: XfrmIpProtocol) -> Result<Self, Self::Error> {
        match protocol {
            XfrmIpProtocol::Wildcard => Ok(0),
            XfrmIpProtocol::Protocol(protocol) => protocol_to_u8(protocol),
        }
    }
}

/// A concrete XFRM state or policy-template transform protocol.
///
/// These protocols identify the transform in an [`XfrmId`](crate::XfrmId) or
/// [`XfrmUserSaId`](crate::XfrmUserSaId). Wire value `0` is an unspecified
/// placeholder and is not a wildcard at this position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmStateProtocol {
    /// Unspecified wire value (`0`), not valid for a concrete state.
    #[default]
    Unspec,
    /// Authentication Header (`IPPROTO_AH`).
    Ah,
    /// Encapsulating Security Payload (`IPPROTO_ESP`).
    Esp,
    /// IP Payload Compression (`IPPROTO_COMP`).
    Comp,
    /// IPv6 routing header (`IPPROTO_ROUTING`).
    Routing,
    /// IPv6 destination options (`IPPROTO_DSTOPTS`).
    DestinationOptions,
    /// A transform protocol unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmStateProtocol {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Unspec,
            XFRM_PROTO_AH => Self::Ah,
            XFRM_PROTO_ESP => Self::Esp,
            XFRM_PROTO_COMP => Self::Comp,
            XFRM_PROTO_ROUTING => Self::Routing,
            XFRM_PROTO_DSTOPTS => Self::DestinationOptions,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmStateProtocol> for u8 {
    fn from(protocol: XfrmStateProtocol) -> Self {
        match protocol {
            XfrmStateProtocol::Unspec => 0,
            XfrmStateProtocol::Ah => XFRM_PROTO_AH,
            XfrmStateProtocol::Esp => XFRM_PROTO_ESP,
            XfrmStateProtocol::Comp => XFRM_PROTO_COMP,
            XfrmStateProtocol::Routing => XFRM_PROTO_ROUTING,
            XfrmStateProtocol::DestinationOptions => XFRM_PROTO_DSTOPTS,
            XfrmStateProtocol::Other(value) => value,
        }
    }
}

/// A protocol filter used when listing or flushing XFRM states.
///
/// Wire value `0` matches every state protocol, while `255` matches the
/// IPsec protocols AH, ESP and IPComp. Other values match one exact
/// transform protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmStateFilterProtocol {
    /// Match every state protocol (`0`).
    #[default]
    Wildcard,
    /// Match AH, ESP and IPComp (`255`, kernel `IPSEC_PROTO_ANY`).
    IpsecAny,
    /// Match Authentication Header (`IPPROTO_AH`).
    Ah,
    /// Match Encapsulating Security Payload (`IPPROTO_ESP`).
    Esp,
    /// Match IP Payload Compression (`IPPROTO_COMP`).
    Comp,
    /// Match IPv6 routing headers (`IPPROTO_ROUTING`).
    Routing,
    /// Match IPv6 destination options (`IPPROTO_DSTOPTS`).
    DestinationOptions,
    /// Match an exact protocol unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmStateFilterProtocol {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::Wildcard,
            u8::MAX => Self::IpsecAny,
            XFRM_PROTO_AH => Self::Ah,
            XFRM_PROTO_ESP => Self::Esp,
            XFRM_PROTO_COMP => Self::Comp,
            XFRM_PROTO_ROUTING => Self::Routing,
            XFRM_PROTO_DSTOPTS => Self::DestinationOptions,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmStateFilterProtocol> for u8 {
    fn from(protocol: XfrmStateFilterProtocol) -> Self {
        match protocol {
            XfrmStateFilterProtocol::Wildcard => 0,
            XfrmStateFilterProtocol::IpsecAny => u8::MAX,
            XfrmStateFilterProtocol::Ah => XFRM_PROTO_AH,
            XfrmStateFilterProtocol::Esp => XFRM_PROTO_ESP,
            XfrmStateFilterProtocol::Comp => XFRM_PROTO_COMP,
            XfrmStateFilterProtocol::Routing => XFRM_PROTO_ROUTING,
            XfrmStateFilterProtocol::DestinationOptions => XFRM_PROTO_DSTOPTS,
            XfrmStateFilterProtocol::Other(value) => value,
        }
    }
}

/// Convert an [`IpProtocol`] into its 8-bit wire protocol number.
pub(crate) fn protocol_to_u8(protocol: IpProtocol) -> Result<u8, EncodeError> {
    u8::try_from(protocol).map_err(|_| {
        EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "IP protocol {protocol:?} cannot be represented in an XFRM \
                 protocol field"
            ),
        )
    })
}
