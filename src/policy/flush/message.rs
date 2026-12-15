// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{nlas::VecXfrmAttribute, XfrmAttribute};
/// An `XFRM_MSG_FLUSHPOLICY` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmPolicyFlushMessage {
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl XfrmPolicyFlushMessage {
    /// Create a policy flush request from its attributes.
    pub fn new(nlas: Vec<XfrmAttribute>) -> Self {
        Self { nlas }
    }
}

impl Emitable for XfrmPolicyFlushMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.nlas.as_slice().emit_nested(out)?;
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
