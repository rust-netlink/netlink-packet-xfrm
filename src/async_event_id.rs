// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, UserSaIdBuffer, XfrmAddress, XfrmUserSaId, XFRM_ADDRESS_LEN,
    XFRM_USER_SA_ID_LEN,
};
/// Identity of an XFRM async event.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmAsyncEventId {
    /// Security association identifier.
    pub sa_id: XfrmUserSaId,
    /// Source address.
    pub saddr: XfrmAddress,
    /// Async event flags.
    pub flags: XfrmAsyncEventFlags,
    /// Request ID (`reqid`).
    pub reqid: u32,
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
pub(crate) struct AsyncEventIdBuffer {
    sa_id: [u8; XFRM_USER_SA_ID_LEN],
    saddr: [u8; XFRM_ADDRESS_LEN],
    flags: u32,
    reqid: u32,
}

bitflags! {
    /// Flags describing an asynchronous XFRM event.
    ///
    /// This corresponds to the kernel's `XFRM_AE_*` flags. Unknown flags are
    /// preserved when parsing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmAsyncEventFlags: u32 {
        /// Replay threshold event (`XFRM_AE_RTHR`).
        const ReplayThreshold = 1;
        /// Replay value event (`XFRM_AE_RVAL`).
        const ReplayValue = 2;
        /// Lifetime value event (`XFRM_AE_LVAL`).
        const LifetimeValue = 4;
        /// Expiry timer threshold event (`XFRM_AE_ETHR`).
        const ExpiryTimerThreshold = 8;
        /// Replay update event (`XFRM_AE_CR`).
        const ReplayUpdate = 16;
        /// Timer expiry event (`XFRM_AE_CE`).
        const TimerExpiry = 32;
        /// Policy update event (`XFRM_AE_CU`).
        const PolicyUpdate = 64;
        const _ = !0;
    }
}

impl XfrmAsyncEventId {
    /// Create an async event identity for the security association `sa_id`.
    ///
    /// `saddr` is the source address of the security association.
    pub fn new(
        sa_id: XfrmUserSaId,
        saddr: impl Into<IpAddr>,
        flags: XfrmAsyncEventFlags,
        reqid: u32,
    ) -> Self {
        Self {
            sa_id,
            saddr: XfrmAddress::from(saddr.into()),
            flags,
            reqid,
        }
    }
}

impl Parseable<[u8]> for XfrmAsyncEventId {
    /// Parse an async event identity from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            AsyncEventIdBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AsyncEventIdBuffer>(),
                )
            })?;
        let sa_id = XfrmUserSaId::parse(&raw.sa_id[..])
            .context("failed to parse sa_id")?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse saddr")?;
        Ok(Self {
            sa_id,
            saddr,
            flags: XfrmAsyncEventFlags::from_bits_retain(raw.flags),
            reqid: raw.reqid,
        })
    }
}

impl TryFrom<&XfrmAsyncEventId> for AsyncEventIdBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmAsyncEventId) -> Result<Self, Self::Error> {
        let mut sa_id = [0u8; XFRM_USER_SA_ID_LEN];
        sa_id.copy_from_slice(
            UserSaIdBuffer::try_from(&value.sa_id)?.as_bytes(),
        );
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        Ok(Self {
            sa_id,
            saddr,
            flags: value.flags.bits(),
            reqid: value.reqid,
        })
    }
}

impl Emitable for XfrmAsyncEventId {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AsyncEventIdBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
