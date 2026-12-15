// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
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
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmMigrateStateMessage {
    /// Create a migrate-state message from its fixed-size parameters.
    pub fn new(user_migrate_state: XfrmUserMigrateState) -> Self {
        Self {
            user_migrate_state,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmMigrateStateMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.user_migrate_state.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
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
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse migrate state message NLAs")?
                .0,
        })
    }
}
