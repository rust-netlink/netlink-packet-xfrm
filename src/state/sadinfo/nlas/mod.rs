// SPDX-License-Identifier: MIT

mod sad_info;

use netlink_packet_core::{
    append_u32, parse_u32, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
};

pub use self::sad_info::XfrmSadHInfo;

const XFRMA_SAD_CNT: u16 = 1;
const XFRMA_SAD_HINFO: u16 = 2;

pub(crate) struct VecXfrmSadInfoAttribute(pub(crate) Vec<XfrmSadInfoAttribute>);

impl Parseable<[u8]> for VecXfrmSadInfoAttribute {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut nlas = vec![];
        for nla_buf in NlasIterator::new(buf)? {
            nlas.push(XfrmSadInfoAttribute::parse(&nla_buf)?);
        }
        Ok(Self(nlas))
    }
}

/// A SAD info attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum XfrmSadInfoAttribute {
    /// `XFRMA_SAD_CNT`.
    SadCount(u32),
    /// `XFRMA_SAD_HINFO`.
    SadHInfo(sad_info::XfrmSadHInfo),
    /// An attribute that is unknown to this crate.
    Other(DefaultNla),
}

impl Nla for XfrmSadInfoAttribute {
    #[rustfmt::skip]
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::XfrmSadInfoAttribute::*;
        match *self {
            SadCount(ref value) => append_u32(out, *value),
            SadHInfo(ref v) => v.emit_nested(out)?,
            Other(ref attr) => return attr.emit_value(out),
        }
        Ok(())

    }

    fn kind(&self) -> u16 {
        use self::XfrmSadInfoAttribute::*;
        match *self {
            SadCount(_) => XFRMA_SAD_CNT,
            SadHInfo(_) => XFRMA_SAD_HINFO,
            Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for XfrmSadInfoAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        use self::XfrmSadInfoAttribute::*;
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            XFRMA_SAD_CNT => SadCount(
                parse_u32(payload).context("invalid XFRMA_SAD_CNT value")?,
            ),
            XFRMA_SAD_HINFO => SadHInfo(
                sad_info::XfrmSadHInfo::parse(payload)
                    .context("invalid XFRMA_SAD_HINFO")?,
            ),
            kind => Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
