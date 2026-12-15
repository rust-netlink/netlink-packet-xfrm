// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserSaIdBuffer,
    XfrmAttribute, XfrmUserSaId,
};
/// An `XFRM_MSG_DELSA` or `XFRM_MSG_GETSA` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmStateDelGetMessage {
    /// Identifier of the security association.
    pub user_sa_id: XfrmUserSaId,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmStateDelGetMessage {
    /// Create a state delete or query request from its identifier.
    pub fn new(user_sa_id: XfrmUserSaId) -> Self {
        Self {
            user_sa_id,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmStateDelGetMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.user_sa_id.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmStateDelGetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSaIdBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_sa_id = XfrmUserSaId::parse(header)
            .context("failed to parse state delget message user sa id")?;
        Ok(Self {
            user_sa_id,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse state delget message NLAs")?
                .0,
        })
    }
}
