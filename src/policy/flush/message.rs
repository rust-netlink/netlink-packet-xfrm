// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{nlas::VecXfrmAttribute, XfrmAttribute};
/// An `XFRM_MSG_FLUSHPOLICY` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmPolicyFlushMessage {
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for XfrmPolicyFlushMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmPolicyFlushMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            nlas: VecXfrmAttribute::parse(buf)
                .context("failed to parse policy flush message NLAs")?
                .0,
        })
    }
}
