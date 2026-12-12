// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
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
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for XfrmStateModifyMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_sa_info.emit(out)?;
        self.nlas.as_slice().emit(out)?;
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
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse state modify message NLAs")?
                .0,
        })
    }
}
