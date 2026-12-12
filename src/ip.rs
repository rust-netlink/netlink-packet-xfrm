// SPDX-License-Identifier: MIT

pub use netlink_packet_core::IpProtocol;
use netlink_packet_core::{EncodeError, EncodeErrorKind};

/// The XFRM wildcard protocol value.
///
/// XFRM uses the value 255 to match AH, ESP and IPComp. It is numerically
/// equal to [`IpProtocol::Raw`], but XFRM gives it a different meaning, so it
/// is represented as [`IpProtocol::Other`] instead of being conflated with
/// the raw IP protocol.
pub const IPSEC_PROTO_ANY: IpProtocol = IpProtocol::Other(255);

/// Convert an on-wire protocol number into an [`IpProtocol`].
///
/// The XFRM wildcard value is kept distinct from [`IpProtocol::Raw`].
pub(crate) fn protocol_from_u8(value: u8) -> IpProtocol {
    if value == u8::MAX {
        IPSEC_PROTO_ANY
    } else {
        IpProtocol::from(value)
    }
}

/// Convert an [`IpProtocol`] into the 8-bit on-wire protocol number.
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
