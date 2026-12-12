// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    append_nlmsg_padding, nlas::VecXfrmAttribute, split_fixed_with_padding,
    XfrmAttribute,
};

/// An `XFRM_MSG_FLUSHSA` request.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmStateFlushMessage {
    /// IPsec protocol to flush, or zero to flush every protocol.
    pub protocol: u8,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl XfrmStateFlushMessage {
    /// Create a state flush request for a protocol.
    pub fn new(protocol: u8) -> Self {
        Self {
            protocol,
            nlas: Vec::new(),
        }
    }
}

impl Emitable for XfrmStateFlushMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let header_len = size_of::<u8>();
        out.push(self.protocol);
        append_nlmsg_padding(out, header_len);
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmStateFlushMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<u8>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        Ok(Self {
            protocol: header[0],
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse state flush message NLAs")?
                .0,
        })
    }
}
