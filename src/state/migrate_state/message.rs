// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserMigrateStateBuffer,
    XfrmAttribute, XfrmUserMigrateState,
};

/// `XFRM_MSG_MIGRATE_STATE` request or notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmMigrateStateMessage {
    /// Migration parameters.
    pub user_migrate_state: XfrmUserMigrateState,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for XfrmMigrateStateMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_migrate_state.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmMigrateStateMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserMigrateStateBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_migrate_state = XfrmUserMigrateState::parse(header)
            .context("failed to parse migrate state message payload")?;
        Ok(Self {
            user_migrate_state,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse migrate state message NLAs")?
                .0,
        })
    }
}
