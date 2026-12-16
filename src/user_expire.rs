// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{UserSaInfoBuffer, XfrmUserSaInfo, XFRM_USER_SA_INFO_LEN};
/// The fixed `xfrm_user_expire` payload of an expire notification.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserExpire {
    /// The expired state.
    pub state: XfrmUserSaInfo,
    /// Whether the expiration is hard instead of soft.
    pub hard: bool,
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
pub(crate) struct UserExpireBuffer {
    state: [u8; XFRM_USER_SA_INFO_LEN],
    hard: u8,
    padding: [u8; 7],
}

impl XfrmUserExpire {
    /// Create expiration information from its fields.
    pub fn new(state: XfrmUserSaInfo, hard: bool) -> Self {
        Self { state, hard }
    }
}

impl Parseable<[u8]> for XfrmUserExpire {
    /// Parse expiration information from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserExpireBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserExpireBuffer>(),
                )
            })?;
        let state = XfrmUserSaInfo::parse(&raw.state[..])
            .context("failed to parse user sa info")?;
        Ok(Self {
            state,
            hard: raw.hard != 0,
        })
    }
}

impl TryFrom<&XfrmUserExpire> for UserExpireBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserExpire) -> Result<Self, Self::Error> {
        let mut state = [0u8; XFRM_USER_SA_INFO_LEN];
        state.copy_from_slice(
            UserSaInfoBuffer::try_from(&value.state)?.as_bytes(),
        );
        Ok(Self {
            state,
            hard: u8::from(value.hard),
            padding: [0; 7],
        })
    }
}

impl Emitable for XfrmUserExpire {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserExpireBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
