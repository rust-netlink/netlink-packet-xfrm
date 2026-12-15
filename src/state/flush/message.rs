// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    append_nlmsg_padding, nlas::VecXfrmAttribute, protocol_from_u8,
    protocol_to_u8, split_fixed_with_padding, IpProtocol, XfrmAttribute,
};

/// An `XFRM_MSG_FLUSHSA` request.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct XfrmStateFlushMessage {
    /// IPsec protocol to flush.
    ///
    /// [`crate::IPSEC_PROTO_ANY`] flushes AH, ESP and IPComp.
    /// [`XfrmStateFlushMessage::WILDCARD`] flushes every protocol.
    pub protocol: IpProtocol,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Default for XfrmStateFlushMessage {
    fn default() -> Self {
        Self {
            // Preserve the historical wire default of zero, which flushes
            // every protocol.
            protocol: Self::WILDCARD,
            nlas: Vec::new(),
        }
    }
}

impl XfrmStateFlushMessage {
    /// Wildcard protocol that flushes every protocol.
    pub const WILDCARD: IpProtocol = IpProtocol::Other(0);

    /// Create a state flush request for a protocol.
    pub fn new(protocol: IpProtocol) -> Self {
        Self {
            protocol,
            nlas: Vec::new(),
        }
    }
}

impl Emitable for XfrmStateFlushMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let header_len = size_of::<u8>();
        out.push(protocol_to_u8(self.protocol)?);
        append_nlmsg_padding(out, header_len)?;
        self.nlas.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmStateFlushMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u8>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let protocol = if header[0] == 0 {
            Self::WILDCARD
        } else {
            protocol_from_u8(header[0])
        };
        Ok(Self {
            protocol,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse state flush message NLAs")?
                .0,
        })
    }
}
