// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    append_nlmsg_padding, nlas::VecXfrmAttribute, split_fixed_with_padding,
    XfrmAttribute, XfrmStateFilterProtocol,
};

/// An `XFRM_MSG_FLUSHSA` request.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct XfrmStateFlushMessage {
    /// IPsec protocol to flush.
    ///
    /// [`XfrmStateFilterProtocol::IpsecAny`] flushes AH, ESP and IPComp.
    /// [`XfrmStateFlushMessage::WILDCARD`] flushes every protocol.
    pub protocol: XfrmStateFilterProtocol,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl Default for XfrmStateFlushMessage {
    fn default() -> Self {
        Self {
            // Preserve the historical wire default of zero, which flushes
            // every protocol.
            protocol: Self::WILDCARD,
            attributes: Vec::new(),
        }
    }
}

impl XfrmStateFlushMessage {
    /// Wildcard protocol that flushes every protocol.
    pub const WILDCARD: XfrmStateFilterProtocol =
        XfrmStateFilterProtocol::Wildcard;

    /// Create a state flush request for a protocol.
    pub fn new(protocol: XfrmStateFilterProtocol) -> Self {
        Self {
            protocol,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmStateFlushMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let header_len = size_of::<u8>();
        out.push(self.protocol.into());
        append_nlmsg_padding(out, header_len)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmStateFlushMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u8>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        Ok(Self {
            protocol: XfrmStateFilterProtocol::from(header[0]),
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse state flush message NLAs")?
                .0,
        })
    }
}
