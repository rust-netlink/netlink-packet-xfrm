// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttrs, split_fixed, UserSaInfo, UserSaInfoBuffer, XfrmAttrs,
};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct ModifyMessage {
    pub user_sa_info: UserSaInfo,
    pub nlas: Vec<XfrmAttrs>,
}

impl Emitable for ModifyMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_sa_info.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for ModifyMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSaInfoBuffer>();
        let (header, tail) = split_fixed(buf, header_len)?;
        let user_sa_info = UserSaInfo::parse(header)
            .context("failed to parse state modify message user sa info")?;
        Ok(Self {
            user_sa_info,
            nlas: VecXfrmAttrs::parse(tail)
                .context("failed to parse state modify message NLAs")?
                .0,
        })
    }
}
