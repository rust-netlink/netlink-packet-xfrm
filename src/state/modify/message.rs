// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserSaInfoBuffer,
    XfrmAttribute, XfrmUserSaInfo,
};
/// An `XFRM_MSG_NEWSA` or `XFRM_MSG_UPDSA` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmStateModifyMessage {
    /// Security association description.
    pub user_sa_info: XfrmUserSaInfo,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmStateModifyMessage {
    /// Create a state create or update request from its state info.
    pub fn new(user_sa_info: XfrmUserSaInfo) -> Self {
        Self {
            user_sa_info,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmStateModifyMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.user_sa_info.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmStateModifyMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSaInfoBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let user_sa_info = XfrmUserSaInfo::parse(header)
            .context("failed to parse state modify message user sa info")?;
        Ok(Self {
            user_sa_info,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse state modify message NLAs")?
                .0,
        })
    }
}
