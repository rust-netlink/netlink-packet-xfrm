// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttrs, split_fixed, UserSaId, UserSaIdBuffer, XfrmAttrs,
};
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct DelGetMessage {
    pub user_sa_id: UserSaId,
    pub nlas: Vec<XfrmAttrs>,
}

impl Emitable for DelGetMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.user_sa_id.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for DelGetMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserSaIdBuffer>();
        let (header, tail) = split_fixed(buf, header_len)?;
        let user_sa_id = UserSaId::parse(header)
            .context("failed to parse state delget message user sa id")?;
        Ok(Self {
            user_sa_id,
            nlas: VecXfrmAttrs::parse(tail)
                .context("failed to parse state delget message NLAs")?
                .0,
        })
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct GetDumpMessage {
    pub nlas: Vec<XfrmAttrs>,
}

impl Emitable for GetDumpMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for GetDumpMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            nlas: VecXfrmAttrs::parse(buf)
                .context("failed to parse state delget message NLAs")?
                .0,
        })
    }
}
