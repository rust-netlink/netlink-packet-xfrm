// SPDX-License-Identifier: MIT

//! Shared payload for XFRM dump requests.

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{nlas::VecXfrmAttribute, XfrmAttribute};

/// Payload of an XFRM dump request.
///
/// Both `XFRM_MSG_GETSA` and `XFRM_MSG_GETPOLICY` use this payload when the
/// request is sent with `NLM_F_DUMP`. The payload only contains optional
/// attributes used to filter the dump.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmGetDumpMessage {
    /// Attributes filtering the dump request.
    pub nlas: Vec<XfrmAttribute>,
}

impl XfrmGetDumpMessage {
    /// Create a dump request from its filter attributes.
    pub fn new(nlas: Vec<XfrmAttribute>) -> Self {
        Self { nlas }
    }
}

impl Emitable for XfrmGetDumpMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.nlas.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmGetDumpMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            nlas: VecXfrmAttribute::parse(buf)
                .context("failed to parse XFRM dump request NLAs")?
                .0,
        })
    }
}
