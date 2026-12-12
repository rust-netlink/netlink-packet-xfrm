// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// An `XFRMA_OFFLOAD_DEV` offload device attribute.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserOffloadDev {
    /// Interface index of the offload device.
    pub ifindex: i32,
    /// Offload flags, a combination of the `XFRM_OFFLOAD_*` constants.
    pub flags: u8,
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
pub(crate) struct UserOffloadDevBuffer {
    ifindex: i32,
    flags: u8,
    padding: [u8; 3],
}

/// Offload IPv6 packets.
pub const XFRM_OFFLOAD_IPV6: u8 = 1;
/// Offload inbound packets.
pub const XFRM_OFFLOAD_INBOUND: u8 = 2;
/// Offload full packets.
pub const XFRM_OFFLOAD_PACKET: u8 = 4;

impl UserOffloadDev {
    /// Parse offload device parameters from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserOffloadDevBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserOffloadDevBuffer>(),
                )
            })?;
        Ok(Self {
            ifindex: raw.ifindex,
            flags: raw.flags,
        })
    }
}

impl From<&UserOffloadDev> for UserOffloadDevBuffer {
    fn from(value: &UserOffloadDev) -> Self {
        Self {
            ifindex: value.ifindex,
            flags: value.flags,
            padding: [0; 3],
        }
    }
}

impl Emitable for UserOffloadDev {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserOffloadDevBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
