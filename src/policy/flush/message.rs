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
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmPolicyFlushMessage {
    /// Create a policy flush request from its attributes.
    pub fn new(attributes: Vec<XfrmAttribute>) -> Self {
        Self { attributes }
    }
}

impl Emitable for XfrmPolicyFlushMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmPolicyFlushMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            attributes: VecXfrmAttribute::parse(buf)
                .context("failed to parse policy flush message NLAs")?
                .0,
        })
    }
}
