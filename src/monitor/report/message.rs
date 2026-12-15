// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserReportBuffer,
    XfrmAttribute, XfrmUserReport,
};
/// An `XFRM_MSG_REPORT` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct XfrmReportMessage {
    /// Details of the reported packet.
    pub report: XfrmUserReport,
    /// Additional attributes.
    pub attributes: Vec<XfrmAttribute>,
}

impl XfrmReportMessage {
    /// Create a report notification from its fixed-size payload.
    pub fn new(report: XfrmUserReport) -> Self {
        Self {
            report,
            attributes: Vec::new(),
        }
    }
}

impl Emitable for XfrmReportMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.report.emit_nested(out)?;
        self.attributes.as_slice().emit_nested(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmReportMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserReportBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let report = XfrmUserReport::parse(header)
            .context("failed to parse monitor report message info")?;
        Ok(Self {
            report,
            attributes: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor report message NLAs")?
                .0,
        })
    }
}
