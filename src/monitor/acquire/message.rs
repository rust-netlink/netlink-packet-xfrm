// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserAcquireBuffer,
    XfrmAttribute, XfrmUserAcquire,
};
/// An `XFRM_MSG_ACQUIRE` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmAcquireMessage {
    /// Details of the state that the kernel wants to acquire.
    pub acquire: XfrmUserAcquire,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmAcquireMessage {
    /// Create an acquire message from its fixed-size acquire information.
    pub fn new(acquire: XfrmUserAcquire) -> Self {
        Self {
            acquire,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmAcquireMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.acquire.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmAcquireMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserAcquireBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let acquire = XfrmUserAcquire::parse(header)
            .context("failed to parse monitor acquire message info")?;
        Ok(Self {
            acquire,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor acquire message NLAs")?
                .0,
        })
    }
}
