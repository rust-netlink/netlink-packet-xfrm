// SPDX-License-Identifier: MIT

mod spd_info;
use netlink_packet_core::{
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlaBuffer, NlasIterator, Parseable,
};

pub use self::spd_info::{XfrmSpdHInfo, XfrmSpdHThresh, XfrmSpdInfo};

const XFRMA_SPD_INFO: u16 = 1;
const XFRMA_SPD_HINFO: u16 = 2;
const XFRMA_SPD_IPV4_HTHRESH: u16 = 3;
const XFRMA_SPD_IPV6_HTHRESH: u16 = 4;

pub(crate) struct VecXfrmSpdInfoAttribute(pub(crate) Vec<XfrmSpdInfoAttribute>);

impl Parseable<[u8]> for VecXfrmSpdInfoAttribute {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut nlas = vec![];
        for nla_buf in NlasIterator::new(buf)? {
            nlas.push(XfrmSpdInfoAttribute::parse(&nla_buf)?);
        }
        Ok(Self(nlas))
    }
}

/// An SPD info attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum XfrmSpdInfoAttribute {
    /// `XFRMA_SPD_INFO`.
    SpdInfo(spd_info::XfrmSpdInfo),
    /// `XFRMA_SPD_HINFO`.
    SpdHInfo(spd_info::XfrmSpdHInfo),
    /// `XFRMA_SPD_IPV4_HTHRESH`.
    SpdIpv4HThresh(spd_info::XfrmSpdHThresh),
    /// `XFRMA_SPD_IPV6_HTHRESH`.
    SpdIpv6HThresh(spd_info::XfrmSpdHThresh),
    /// An attribute that is unknown to this crate.
    Other(DefaultNla),
}

impl Nla for XfrmSpdInfoAttribute {
    #[rustfmt::skip]
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::XfrmSpdInfoAttribute::*;
        match *self {
            SpdInfo(ref v) => v.emit_nested(out)?,
            SpdHInfo(ref v) => v.emit_nested(out)?,
            SpdIpv4HThresh(ref v) => v.emit_nested(out)?,
            SpdIpv6HThresh(ref v) => v.emit_nested(out)?,
            Other(ref attr) => return attr.emit_value(out),
        }
        Ok(())

    }

    fn kind(&self) -> u16 {
        use self::XfrmSpdInfoAttribute::*;
        match *self {
            SpdInfo(_) => XFRMA_SPD_INFO,
            SpdHInfo(_) => XFRMA_SPD_HINFO,
            SpdIpv4HThresh(_) => XFRMA_SPD_IPV4_HTHRESH,
            SpdIpv6HThresh(_) => XFRMA_SPD_IPV6_HTHRESH,
            Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for XfrmSpdInfoAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        use self::XfrmSpdInfoAttribute::*;
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            XFRMA_SPD_INFO => SpdInfo(
                spd_info::XfrmSpdInfo::parse(payload)
                    .context("invalid XFRMA_SPD_INFO")?,
            ),
            XFRMA_SPD_HINFO => SpdHInfo(
                spd_info::XfrmSpdHInfo::parse(payload)
                    .context("invalid XFRMA_SPD_HINFO")?,
            ),
            XFRMA_SPD_IPV4_HTHRESH => SpdIpv4HThresh(
                spd_info::XfrmSpdHThresh::parse(payload)
                    .context("invalid XFRMA_SPD_IPV4_HTHRESH")?,
            ),
            XFRMA_SPD_IPV6_HTHRESH => SpdIpv6HThresh(
                spd_info::XfrmSpdHThresh::parse(payload)
                    .context("invalid XFRMA_SPD_IPV6_HTHRESH")?,
            ),
            kind => Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
