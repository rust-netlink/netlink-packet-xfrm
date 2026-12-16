// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
/// An `XFRMA_OFFLOAD_DEV` offload device attribute.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserOffloadDev {
    /// Interface index of the offload device.
    pub ifindex: i32,
    /// Offload flags.
    pub flags: XfrmOffloadFlags,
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

const XFRM_OFFLOAD_IPV6: u8 = 1;
const XFRM_OFFLOAD_INBOUND: u8 = 2;
const XFRM_OFFLOAD_PACKET: u8 = 4;

bitflags! {
    /// Flags describing an XFRM offload device.
    ///
    /// This corresponds to the kernel's `XFRM_OFFLOAD_*` flags. Unknown
    /// flags are preserved when parsing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmOffloadFlags: u8 {
        /// Offload IPv6 packets.
        const Ipv6 = XFRM_OFFLOAD_IPV6;
        /// Offload inbound packets.
        const Inbound = XFRM_OFFLOAD_INBOUND;
        /// Offload full packets.
        const Packet = XFRM_OFFLOAD_PACKET;
        const _ = !0;
    }
}

impl XfrmUserOffloadDev {
    /// Create offload device parameters from their fields.
    pub fn new(ifindex: i32, flags: XfrmOffloadFlags) -> Self {
        Self { ifindex, flags }
    }
}

impl Parseable<[u8]> for XfrmUserOffloadDev {
    /// Parse offload device parameters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserOffloadDevBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserOffloadDevBuffer>(),
                )
            })?;
        Ok(Self {
            ifindex: raw.ifindex,
            flags: XfrmOffloadFlags::from_bits_retain(raw.flags),
        })
    }
}

impl From<&XfrmUserOffloadDev> for UserOffloadDevBuffer {
    fn from(value: &XfrmUserOffloadDev) -> Self {
        Self {
            ifindex: value.ifindex,
            flags: value.flags.bits(),
            padding: [0; 3],
        }
    }
}

impl Emitable for XfrmUserOffloadDev {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserOffloadDevBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
