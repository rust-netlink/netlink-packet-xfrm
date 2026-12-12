// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserSaId, UserSaIdBuffer,
    XfrmAttribute,
};
/// An `XFRM_MSG_DELSA` or `XFRM_MSG_GETSA` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct StateDelGetMessage {
    /// Identifier of the security association.
    pub user_sa_id: UserSaId,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for StateDelGetMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_sa_id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for StateDelGetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSaIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_sa_id = UserSaId::parse(header)
            .context("failed to parse state delget message user sa id")?;
        Ok(Self {
            user_sa_id,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse state delget message NLAs")?
                .0,
        })
    }
}
