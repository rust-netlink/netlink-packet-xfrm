// SPDX-License-Identifier: MIT

mod address_filter;
mod alg;
mod alg_aead;
mod alg_auth;
mod encap_tmpl;
mod mark;
mod replay;
mod replay_esn;
#[allow(clippy::len_without_is_empty)]
mod security_ctx;
mod user_kmaddress;
mod user_migrate;
mod user_offload;
mod user_template;

use bitflags::bitflags;
use netlink_packet_core::{
    append_u16, append_u32, append_u64, parse_u16, parse_u32, parse_u64,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable,
};

pub use self::{
    address_filter::XfrmAddressFilter,
    alg::{XfrmAlg, XfrmAlgName},
    alg_aead::XfrmAlgAead,
    alg_auth::XfrmAlgAuth,
    encap_tmpl::{XfrmEncapTmpl, XfrmEncapType},
    mark::XfrmMark,
    replay::XfrmReplay,
    replay_esn::XfrmReplayEsn,
    security_ctx::{XfrmSecurityCtx, XfrmSecurityCtxAlg, XfrmSecurityCtxDoi},
    user_kmaddress::XfrmUserKmAddress,
    user_migrate::XfrmUserMigrate,
    user_offload::{XfrmOffloadFlags, XfrmUserOffloadDev},
    user_template::XfrmUserTemplate,
};
use self::{
    user_migrate::XFRM_USER_MIGRATE_LEN, user_template::XFRM_USER_TEMPLATE_LEN,
};
use crate::{
    XfrmAddress, XfrmLifetime, XfrmSaDirection, XfrmStateFilterProtocol,
    XfrmUserPolicyInfo, XfrmUserPolicyType, XfrmUserSaInfo,
};

const XFRMA_ALG_AUTH: u16 = 1;
const XFRMA_ALG_CRYPT: u16 = 2;
const XFRMA_ALG_COMP: u16 = 3;
const XFRMA_ENCAP: u16 = 4;
const XFRMA_TMPL: u16 = 5;
const XFRMA_SA: u16 = 6;
const XFRMA_POLICY: u16 = 7;
const XFRMA_SEC_CTX: u16 = 8;
const XFRMA_LTIME_VAL: u16 = 9;
const XFRMA_REPLAY_VAL: u16 = 10;
const XFRMA_REPLAY_THRESH: u16 = 11;
const XFRMA_ETIMER_THRESH: u16 = 12;
const XFRMA_SRCADDR: u16 = 13;
const XFRMA_COADDR: u16 = 14;
const XFRMA_LASTUSED: u16 = 15;
const XFRMA_POLICY_TYPE: u16 = 16;
const XFRMA_MIGRATE: u16 = 17;
const XFRMA_ALG_AEAD: u16 = 18;
const XFRMA_KMADDRESS: u16 = 19;
const XFRMA_ALG_AUTH_TRUNC: u16 = 20;
const XFRMA_MARK: u16 = 21;
const XFRMA_TFCPAD: u16 = 22;
const XFRMA_REPLAY_ESN_VAL: u16 = 23;
const XFRMA_SA_EXTRA_FLAGS: u16 = 24;
const XFRMA_PROTO: u16 = 25;
const XFRMA_ADDRESS_FILTER: u16 = 26;
const XFRMA_PAD: u16 = 27;
const XFRMA_OFFLOAD_DEV: u16 = 28;
const XFRMA_SET_MARK: u16 = 29;
const XFRMA_SET_MARK_MASK: u16 = 30;
const XFRMA_IF_ID: u16 = 31;
const XFRMA_MTIMER_THRESH: u16 = 32;
const XFRMA_SA_DIR: u16 = 33;
const XFRMA_NAT_KEEPALIVE_INTERVAL: u16 = 34;
const XFRMA_SA_PCPU: u16 = 35;
const XFRMA_IPTFS_DROP_TIME: u16 = 36;
const XFRMA_IPTFS_REORDER_WINDOW: u16 = 37;
const XFRMA_IPTFS_DONT_FRAG: u16 = 38;
const XFRMA_IPTFS_INIT_DELAY: u16 = 39;
const XFRMA_IPTFS_MAX_QSIZE: u16 = 40;
const XFRMA_IPTFS_PKT_SIZE: u16 = 41;

const XFRM_SA_XFLAG_DONT_ENCAP_DSCP: u32 = 1;
const XFRM_SA_XFLAG_OSEQ_MAY_WRAP: u32 = 2;

bitflags! {
    /// Extra flags describing an XFRM state.
    ///
    /// This corresponds to the kernel's `XFRM_SA_XFLAG_*` flags. Unknown
    /// flags are preserved when parsing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmSaExtraFlags: u32 {
        /// Do not copy the DSCP value into the outer IP header.
        const DontEncapDscp = XFRM_SA_XFLAG_DONT_ENCAP_DSCP;
        /// Allow the outbound sequence number to wrap.
        const OseqMayWrap = XFRM_SA_XFLAG_OSEQ_MAY_WRAP;
        const _ = !0;
    }
}

pub(crate) struct VecXfrmAttribute(pub(crate) Vec<XfrmAttribute>);

impl Parseable<[u8]> for VecXfrmAttribute {
    fn parse(buf: &[u8]) -> Result<Self, DecodeError> {
        let mut nlas = vec![];
        for nla_buf in NlasIterator::new(buf)? {
            // The kernel inserts XFRMA_PAD to align 64-bit attributes. It is
            // wire framing, not message data.
            if nla_buf.kind_bare() == XFRMA_PAD {
                continue;
            }
            nlas.push(XfrmAttribute::parse(&nla_buf)?);
        }
        Ok(Self(nlas))
    }
}

/// A shared XFRM netlink attribute.
///
/// Attributes that are not known to this crate are preserved as
/// [`XfrmAttribute::Other`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum XfrmAttribute {
    /// `XFRMA_ADDRESS_FILTER`.
    AddressFilter(address_filter::XfrmAddressFilter),
    /// `XFRMA_ALG_AUTH`.
    AuthenticationAlg(XfrmAlg),
    /// `XFRMA_ALG_AUTH_TRUNC`.
    AuthenticationAlgTrunc(XfrmAlgAuth),
    /// `XFRMA_COADDR`.
    CareOfAddress(XfrmAddress),
    /// `XFRMA_ALG_COMP`.
    CompressionAlg(XfrmAlg),
    /// `XFRMA_ENCAP`.
    EncapsulationTemplate(XfrmEncapTmpl),
    /// `XFRMA_ALG_CRYPT`.
    EncryptionAlg(XfrmAlg),
    /// `XFRMA_ALG_AEAD`.
    EncryptionAlgAead(XfrmAlgAead),
    /// `XFRMA_ETIMER_THRESH` expiry timer threshold in milliseconds, used to
    /// rate limit async events.
    ExpiryTimerThreshold(u32),
    /// `XFRMA_SA_EXTRA_FLAGS`.
    SaExtraFlags(XfrmSaExtraFlags),
    /// `XFRMA_IF_ID`.
    IfId(u32),
    /// `XFRMA_IPTFS_DONT_FRAG`.
    IptfsDontFrag,
    /// `XFRMA_IPTFS_DROP_TIME`.
    IptfsDropTime(u32),
    /// `XFRMA_IPTFS_INIT_DELAY`.
    IptfsInitDelay(u32),
    /// `XFRMA_IPTFS_MAX_QSIZE`.
    IptfsMaxQueueSize(u32),
    /// `XFRMA_IPTFS_PKT_SIZE`.
    IptfsPacketSize(u32),
    /// `XFRMA_IPTFS_REORDER_WINDOW`.
    IptfsReorderWindow(u16),
    /// `XFRMA_KMADDRESS`.
    KmAddress(XfrmUserKmAddress),
    /// `XFRMA_LASTUSED`.
    LastUsed(u64),
    /// `XFRMA_LTIME_VAL` current lifetime counters.
    LifetimeValue(XfrmLifetime),
    /// `XFRMA_MTIMER_THRESH` mapping timer threshold in seconds, used to rate
    /// limit `XFRM_MSG_MAPPING` notifications for input SAs.
    MappingTimerThreshold(u32),
    /// `XFRMA_MARK`.
    Mark(mark::XfrmMark),
    /// `XFRMA_MIGRATE` states to migrate.
    ///
    /// A migrate request carries every entry in a single attribute, and the
    /// kernel accepts one to six entries. Kernel migrate notifications carry
    /// one entry per attribute.
    Migrate(Vec<XfrmUserMigrate>),
    /// `XFRMA_NAT_KEEPALIVE_INTERVAL`.
    NatKeepaliveInterval(u32),
    /// `XFRMA_OFFLOAD_DEV`.
    OffloadDevice(XfrmUserOffloadDev),
    /// `XFRMA_POLICY`.
    PolicyInfo(XfrmUserPolicyInfo),
    /// `XFRMA_POLICY_TYPE`.
    PolicyType(XfrmUserPolicyType),
    /// `XFRMA_PROTO` state dump protocol filter.
    Protocol(XfrmStateFilterProtocol),
    /// `XFRMA_REPLAY_VAL` replay window sequence number state.
    ReplayValue(XfrmReplay),
    /// `XFRMA_REPLAY_ESN_VAL` extended replay window state.
    ReplayEsnValue(XfrmReplayEsn),
    /// `XFRMA_REPLAY_THRESH` kernel replay event threshold.
    ReplayThreshold(u32),
    /// `XFRMA_SA_DIR`.
    SaDirection(XfrmSaDirection),
    /// `XFRMA_SA`.
    SaInfo(XfrmUserSaInfo),
    /// `XFRMA_SA_PCPU`.
    SaPcpu(u32),
    /// `XFRMA_SEC_CTX`.
    SecurityContext(XfrmSecurityCtx),
    /// `XFRMA_SET_MARK` output mark applied to packets processed by the
    /// state. Unlike [`XfrmAttribute::Mark`], it does not select the state.
    SetMark(u32),
    /// `XFRMA_SET_MARK_MASK` mask for [`XfrmAttribute::SetMark`].
    SetMarkMask(u32),
    /// `XFRMA_SRCADDR`.
    SourceAddress(XfrmAddress),
    /// `XFRMA_TMPL` policy templates.
    Template(Vec<XfrmUserTemplate>),
    /// `XFRMA_TFCPAD`.
    TfcPadding(u32),
    /// An attribute that is unknown to this crate.
    Other(DefaultNla),
}

impl Nla for XfrmAttribute {
    #[rustfmt::skip]
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        use self::XfrmAttribute::*;
        match *self {
            AddressFilter(ref v) => v.emit_nested(out)?,
            AuthenticationAlg(ref v) => v.emit_nested(out)?,
            AuthenticationAlgTrunc(ref v) => v.emit_nested(out)?,
            CareOfAddress(ref v) => v.emit_nested(out)?,
            CompressionAlg(ref v) => v.emit_nested(out)?,
            EncapsulationTemplate(ref v) => v.emit_nested(out)?,
            EncryptionAlg(ref v) => v.emit_nested(out)?,
            EncryptionAlgAead(ref v) => v.emit_nested(out)?,
            ExpiryTimerThreshold(ref v) => append_u32(out, *v),
            SaExtraFlags(ref v) => append_u32(out, v.bits()),
            IfId(ref v) => append_u32(out, *v),
            IptfsDontFrag => {}
            IptfsDropTime(ref v) => append_u32(out, *v),
            IptfsInitDelay(ref v) => append_u32(out, *v),
            IptfsMaxQueueSize(ref v) => append_u32(out, *v),
            IptfsPacketSize(ref v) => append_u32(out, *v),
            IptfsReorderWindow(ref v) => append_u16(out, *v),
            KmAddress(ref v) => v.emit_nested(out)?,
            LastUsed(ref v) => append_u64(out, *v),
            LifetimeValue(ref v) => v.emit_nested(out)?,
            MappingTimerThreshold(ref v) => append_u32(out, *v),
            Mark(ref v) => v.emit_nested(out)?,
            SetMarkMask(ref v) => append_u32(out, *v),
            SetMark(ref v) => append_u32(out, *v),
            Migrate(ref v) => {
                for migrate in v {
                    migrate.emit_nested(out)?;
                }
            }
            NatKeepaliveInterval(ref v) => append_u32(out, *v),
            OffloadDevice(ref v) => v.emit_nested(out)?,
            PolicyInfo(ref v) => v.emit_nested(out)?,
            PolicyType(ref v) => v.emit_nested(out)?,
            Protocol(ref v) => out.push((*v).into()),
            ReplayValue(ref v) => v.emit_nested(out)?,
            ReplayEsnValue(ref v) => v.emit_nested(out)?,
            ReplayThreshold(ref v) => append_u32(out, *v),
            SaDirection(ref v) => out.push((*v).into()),
            SaInfo(ref v) => v.emit_nested(out)?,
            SaPcpu(ref v) => append_u32(out, *v),
            SecurityContext(ref v) => v.emit_nested(out)?,
            SourceAddress(ref v) => v.emit_nested(out)?,
            Template(ref v) => {
                for tmpl in v {
                    tmpl.emit_nested(out)?;
                }
            }
            TfcPadding(ref v) => append_u32(out, *v),
            Other(ref attr) => return attr.emit_value(out),
        }
        Ok(())

    }

    fn kind(&self) -> u16 {
        use self::XfrmAttribute::*;
        match *self {
            AddressFilter(_) => XFRMA_ADDRESS_FILTER,
            AuthenticationAlg(_) => XFRMA_ALG_AUTH,
            AuthenticationAlgTrunc(_) => XFRMA_ALG_AUTH_TRUNC,
            CareOfAddress(_) => XFRMA_COADDR,
            CompressionAlg(_) => XFRMA_ALG_COMP,
            EncapsulationTemplate(_) => XFRMA_ENCAP,
            EncryptionAlg(_) => XFRMA_ALG_CRYPT,
            EncryptionAlgAead(_) => XFRMA_ALG_AEAD,
            ExpiryTimerThreshold(_) => XFRMA_ETIMER_THRESH,
            SaExtraFlags(_) => XFRMA_SA_EXTRA_FLAGS,
            IfId(_) => XFRMA_IF_ID,
            IptfsDontFrag => XFRMA_IPTFS_DONT_FRAG,
            IptfsDropTime(_) => XFRMA_IPTFS_DROP_TIME,
            IptfsInitDelay(_) => XFRMA_IPTFS_INIT_DELAY,
            IptfsMaxQueueSize(_) => XFRMA_IPTFS_MAX_QSIZE,
            IptfsPacketSize(_) => XFRMA_IPTFS_PKT_SIZE,
            IptfsReorderWindow(_) => XFRMA_IPTFS_REORDER_WINDOW,
            KmAddress(_) => XFRMA_KMADDRESS,
            LastUsed(_) => XFRMA_LASTUSED,
            LifetimeValue(_) => XFRMA_LTIME_VAL,
            MappingTimerThreshold(_) => XFRMA_MTIMER_THRESH,
            Mark(_) => XFRMA_MARK,
            SetMarkMask(_) => XFRMA_SET_MARK_MASK,
            SetMark(_) => XFRMA_SET_MARK,
            Migrate(_) => XFRMA_MIGRATE,
            NatKeepaliveInterval(_) => XFRMA_NAT_KEEPALIVE_INTERVAL,
            OffloadDevice(_) => XFRMA_OFFLOAD_DEV,
            PolicyInfo(_) => XFRMA_POLICY,
            PolicyType(_) => XFRMA_POLICY_TYPE,
            Protocol(_) => XFRMA_PROTO,
            ReplayValue(_) => XFRMA_REPLAY_VAL,
            ReplayEsnValue(_) => XFRMA_REPLAY_ESN_VAL,
            ReplayThreshold(_) => XFRMA_REPLAY_THRESH,
            SaDirection(_) => XFRMA_SA_DIR,
            SaInfo(_) => XFRMA_SA,
            SaPcpu(_) => XFRMA_SA_PCPU,
            SecurityContext(_) => XFRMA_SEC_CTX,
            SourceAddress(_) => XFRMA_SRCADDR,
            Template(_) => XFRMA_TMPL,
            TfcPadding(_) => XFRMA_TFCPAD,

            Other(ref nla) => nla.kind(),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for XfrmAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        use self::XfrmAttribute::*;
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            XFRMA_ADDRESS_FILTER => AddressFilter(
                address_filter::XfrmAddressFilter::parse(payload)
                    .context("invalid XFRMA_ADDRESS_FILTER")?,
            ),
            XFRMA_ALG_AUTH => AuthenticationAlg(
                XfrmAlg::parse(payload).context("invalid XFRMA_ALG_AUTH")?,
            ),
            XFRMA_ALG_AUTH_TRUNC => AuthenticationAlgTrunc(
                XfrmAlgAuth::parse(payload)
                    .context("invalid XFRMA_ALG_AUTH_TRUNC")?,
            ),
            XFRMA_COADDR => CareOfAddress(
                XfrmAddress::parse(payload).context("invalid XFRMA_COADDR")?,
            ),
            XFRMA_ALG_COMP => CompressionAlg(
                XfrmAlg::parse(payload).context("invalid XFRMA_ALG_COMP")?,
            ),
            XFRMA_ENCAP => EncapsulationTemplate(
                XfrmEncapTmpl::parse(payload).context("invalid XFRMA_ENCAP")?,
            ),
            XFRMA_ALG_CRYPT => EncryptionAlg(
                XfrmAlg::parse(payload).context("invalid XFRMA_ALG_CRYPT")?,
            ),
            XFRMA_ALG_AEAD => EncryptionAlgAead(
                XfrmAlgAead::parse(payload)
                    .context("invalid XFRMA_ALG_AEAD")?,
            ),
            XFRMA_ETIMER_THRESH => ExpiryTimerThreshold(
                parse_u32(payload).context("invalid XFRMA_ETIMER_THRESH")?,
            ),
            XFRMA_SA_EXTRA_FLAGS => {
                SaExtraFlags(XfrmSaExtraFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid XFRMA_SA_EXTRA_FLAGS")?,
                ))
            }
            XFRMA_IF_ID => {
                IfId(parse_u32(payload).context("invalid XFRMA_IF_ID")?)
            }
            XFRMA_IPTFS_DROP_TIME => IptfsDropTime(
                parse_u32(payload).context("invalid XFRMA_IPTFS_DROP_TIME")?,
            ),
            XFRMA_IPTFS_REORDER_WINDOW => IptfsReorderWindow(
                parse_u16(payload)
                    .context("invalid XFRMA_IPTFS_REORDER_WINDOW")?,
            ),
            XFRMA_IPTFS_DONT_FRAG => {
                if !payload.is_empty() {
                    return Err(DecodeError::from(
                        "XFRMA_IPTFS_DONT_FRAG payload must be empty",
                    ));
                }
                IptfsDontFrag
            }
            XFRMA_IPTFS_INIT_DELAY => IptfsInitDelay(
                parse_u32(payload).context("invalid XFRMA_IPTFS_INIT_DELAY")?,
            ),
            XFRMA_IPTFS_MAX_QSIZE => IptfsMaxQueueSize(
                parse_u32(payload).context("invalid XFRMA_IPTFS_MAX_QSIZE")?,
            ),
            XFRMA_IPTFS_PKT_SIZE => IptfsPacketSize(
                parse_u32(payload).context("invalid XFRMA_IPTFS_PKT_SIZE")?,
            ),
            XFRMA_KMADDRESS => KmAddress(
                XfrmUserKmAddress::parse(payload)
                    .context("invalid XFRMA_KMADDRESS")?,
            ),
            XFRMA_LASTUSED => {
                LastUsed(parse_u64(payload).context("invalid XFRMA_LASTUSED")?)
            }
            XFRMA_LTIME_VAL => LifetimeValue(
                XfrmLifetime::parse(payload)
                    .context("invalid XFRMA_LTIME_VAL")?,
            ),
            XFRMA_MTIMER_THRESH => MappingTimerThreshold(
                parse_u32(payload).context("invalid XFRMA_MTIMER_THRESH")?,
            ),
            XFRMA_MARK => Mark(
                mark::XfrmMark::parse(payload).context("invalid XFRMA_MARK")?,
            ),
            XFRMA_SET_MARK_MASK => SetMarkMask(
                parse_u32(payload).context("invalid XFRMA_SET_MARK_MASK")?,
            ),
            XFRMA_SET_MARK => {
                SetMark(parse_u32(payload).context("invalid XFRMA_SET_MARK")?)
            }
            XFRMA_MIGRATE => {
                let (chunks, remainder) =
                    payload.as_chunks::<XFRM_USER_MIGRATE_LEN>();
                if !remainder.is_empty() {
                    return Err(DecodeError::from(
                        "XFRMA_MIGRATE payload is not a multiple of the \
                         migrate entry size",
                    ));
                }
                let mut migrates = Vec::with_capacity(chunks.len());
                for m in chunks {
                    let migrate = XfrmUserMigrate::parse(m)
                        .context("invalid XFRMA_MIGRATE")?;
                    migrates.push(migrate);
                }
                Migrate(migrates)
            }
            XFRMA_NAT_KEEPALIVE_INTERVAL => NatKeepaliveInterval(
                parse_u32(payload)
                    .context("invalid XFRMA_NAT_KEEPALIVE_INTERVAL")?,
            ),
            XFRMA_OFFLOAD_DEV => OffloadDevice(
                XfrmUserOffloadDev::parse(payload)
                    .context("invalid XFRMA_OFFLOAD_DEV")?,
            ),
            XFRMA_POLICY => PolicyInfo(
                XfrmUserPolicyInfo::parse(payload)
                    .context("invalid XFRMA_POLICY")?,
            ),
            XFRMA_POLICY_TYPE => PolicyType(
                XfrmUserPolicyType::parse(payload)
                    .context("invalid XFRMA_POLICY_TYPE")?,
            ),
            XFRMA_PROTO => Protocol(XfrmStateFilterProtocol::from(
                parse_u8(payload).context("invalid XFRMA_PROTO")?,
            )),
            XFRMA_REPLAY_VAL => ReplayValue(
                XfrmReplay::parse(payload)
                    .context("invalid XFRMA_REPLAY_VAL")?,
            ),
            XFRMA_REPLAY_ESN_VAL => ReplayEsnValue(
                XfrmReplayEsn::parse(payload)
                    .context("invalid XFRMA_REPLAY_ESN_VAL")?,
            ),
            XFRMA_REPLAY_THRESH => ReplayThreshold(
                parse_u32(payload).context("invalid XFRMA_REPLAY_THRESH")?,
            ),
            XFRMA_SA => SaInfo(
                XfrmUserSaInfo::parse(payload).context("invalid XFRMA_SA")?,
            ),
            XFRMA_SA_DIR => SaDirection(XfrmSaDirection::from(
                parse_u8(payload).context("invalid XFRMA_SA_DIR")?,
            )),
            XFRMA_SA_PCPU => {
                SaPcpu(parse_u32(payload).context("invalid XFRMA_SA_PCPU")?)
            }
            XFRMA_SEC_CTX => SecurityContext(
                XfrmSecurityCtx::parse(payload)
                    .context("invalid XFRMA_SEC_CTX")?,
            ),
            XFRMA_SRCADDR => SourceAddress(
                XfrmAddress::parse(payload).context("invalid XFRMA_SRCADDR")?,
            ),
            XFRMA_TMPL => {
                let (chunks, remainder) =
                    payload.as_chunks::<XFRM_USER_TEMPLATE_LEN>();
                if !remainder.is_empty() {
                    return Err(DecodeError::from(
                        "XFRMA_TMPL payload is not a multiple of the template \
                         size",
                    ));
                }
                let mut tmpls = Vec::with_capacity(chunks.len());
                for t in chunks {
                    let tmpl = XfrmUserTemplate::parse(t)
                        .context("invalid XFRMA_TMPL")?;
                    tmpls.push(tmpl);
                }
                Template(tmpls)
            }
            XFRMA_TFCPAD => {
                TfcPadding(parse_u32(payload).context("invalid XFRMA_TFCPAD")?)
            }

            kind => Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
