// SPDX-License-Identifier: MIT

mod sad_info;

use netlink_packet_core::{
    append_bytes, append_u32, parse_u32, DecodeError, DefaultNla, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
};

pub use self::sad_info::SadHInfo;

const XFRMA_SAD_UNSPEC: u16 = 0;
const XFRMA_SAD_CNT: u16 = 1;
const XFRMA_SAD_HINFO: u16 = 2;

pub(crate) struct VecSadInfoAttrs(pub(crate) Vec<SadInfoAttrs>);

impl Parseable<[u8]> for VecSadInfoAttrs {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut nlas = vec![];
        for nla_buf in NlasIterator::new(buf)? {
            nlas.push(SadInfoAttrs::parse(&nla_buf)?);
        }
        Ok(Self(nlas))
    }
}

/// A SAD info attribute.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum SadInfoAttrs {
    /// `XFRMA_SAD_UNSPEC`.
    Unspec(Vec<u8>),
    /// `XFRMA_SAD_CNT`.
    SadCount(u32),
    /// `XFRMA_SAD_HINFO`.
    SadHInfo(sad_info::SadHInfo),
    /// An attribute that is unknown to this crate.
    Other(DefaultNla),
}

impl Nla for SadInfoAttrs {
    #[rustfmt::skip]
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        use self::SadInfoAttrs::*;
        match *self {
            Unspec(ref bytes) => append_bytes(out, bytes.as_slice()),
            SadCount(ref value) => append_u32(out, *value),
            SadHInfo(ref v) => v.emit(out)?,
            Other(ref attr) => return attr.emit_value(out),
        }
        Ok(())

    }

    fn kind(&self) -> u16 {
        use self::SadInfoAttrs::*;
        match *self {
            Unspec(_) => XFRMA_SAD_UNSPEC,
            SadCount(_) => XFRMA_SAD_CNT,
            SadHInfo(_) => XFRMA_SAD_HINFO,
            Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for SadInfoAttrs {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        use self::SadInfoAttrs::*;
        let payload = buf.value();
        Ok(match buf.kind() {
            XFRMA_SAD_UNSPEC => Unspec(payload.to_vec()),
            XFRMA_SAD_CNT => SadCount(
                parse_u32(payload).context("invalid XFRMA_SAD_CNT value")?,
            ),
            XFRMA_SAD_HINFO => SadHInfo(
                sad_info::SadHInfo::parse(payload)
                    .context("invalid XFRMA_SAD_HINFO")?,
            ),
            kind => Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
