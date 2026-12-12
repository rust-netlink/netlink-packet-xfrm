// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    DecodeError, Emitable, EncodeError, ErrorContext, Parseable,
};

use crate::{
    nlas::VecXfrmAttribute, split_fixed_with_padding, UserReport,
    UserReportBuffer, XfrmAttribute,
};
/// An `XFRM_MSG_REPORT` notification.
#[derive(Debug, PartialEq, Eq, Clone, Default)]
#[non_exhaustive]
pub struct ReportMessage {
    /// Details of the reported packet.
    pub report: UserReport,
    /// Additional attributes.
    pub nlas: Vec<XfrmAttribute>,
}

impl Emitable for ReportMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.report.emit(out)?;
        self.nlas.as_slice().emit(out)?;
        Ok(())
    }
}

impl Parseable<[u8]> for ReportMessage {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let header_len = size_of::<UserReportBuffer>();
        let (header, tail) = split_fixed_with_padding(buf, header_len)?;
        let report = UserReport::parse(header)
            .context("failed to parse monitor report message info")?;
        Ok(Self {
            report,
            nlas: VecXfrmAttribute::parse(tail)
                .context("failed to parse monitor report message NLAs")?
                .0,
        })
    }
}
