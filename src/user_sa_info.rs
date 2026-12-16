// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::IpAddr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    AddressBuffer, IdBuffer, LifetimeBuffer, LifetimeConfigBuffer,
    SelectorBuffer, StatsBuffer, XfrmAddress, XfrmAddressFamily, XfrmId,
    XfrmLifetime, XfrmLifetimeConfig, XfrmSelector, XfrmStateProtocol,
    XfrmStats, XFRM_ADDRESS_LEN, XFRM_ID_LEN, XFRM_LIFETIME_CONFIG_LEN,
    XFRM_LIFETIME_LEN, XFRM_SELECTOR_LEN, XFRM_STATS_LEN,
};

const XFRM_MODE_TRANSPORT: u8 = 0;
const XFRM_MODE_TUNNEL: u8 = 1;
const XFRM_MODE_ROUTEOPTIMIZATION: u8 = 2;
const XFRM_MODE_IN_TRIGGER: u8 = 3;
const XFRM_MODE_BEET: u8 = 4;
const XFRM_MODE_IPTFS: u8 = 5;

/// XFRM transform mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmMode {
    /// Transport mode.
    #[default]
    Transport,
    /// Tunnel mode.
    Tunnel,
    /// Route optimization mode.
    RouteOptimization,
    /// In-trigger mode.
    InTrigger,
    /// BEET mode.
    Beet,
    /// IP-TFS mode.
    Iptfs,
    /// A mode unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmMode {
    fn from(value: u8) -> Self {
        match value {
            XFRM_MODE_TRANSPORT => Self::Transport,
            XFRM_MODE_TUNNEL => Self::Tunnel,
            XFRM_MODE_ROUTEOPTIMIZATION => Self::RouteOptimization,
            XFRM_MODE_IN_TRIGGER => Self::InTrigger,
            XFRM_MODE_BEET => Self::Beet,
            XFRM_MODE_IPTFS => Self::Iptfs,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmMode> for u8 {
    fn from(value: XfrmMode) -> Self {
        match value {
            XfrmMode::Transport => XFRM_MODE_TRANSPORT,
            XfrmMode::Tunnel => XFRM_MODE_TUNNEL,
            XfrmMode::RouteOptimization => XFRM_MODE_ROUTEOPTIMIZATION,
            XfrmMode::InTrigger => XFRM_MODE_IN_TRIGGER,
            XfrmMode::Beet => XFRM_MODE_BEET,
            XfrmMode::Iptfs => XFRM_MODE_IPTFS,
            XfrmMode::Other(value) => value,
        }
    }
}

const XFRM_STATE_NOECN: u8 = 1;
const XFRM_STATE_DECAP_DSCP: u8 = 2;
const XFRM_STATE_NOPMTUDISC: u8 = 4;
const XFRM_STATE_WILDRECV: u8 = 8;
const XFRM_STATE_ICMP: u8 = 16;
const XFRM_STATE_AF_UNSPEC: u8 = 32;
const XFRM_STATE_ALIGN4: u8 = 64;
const XFRM_STATE_ESN: u8 = 128;

bitflags! {
    /// Flags describing an XFRM state.
    ///
    /// This corresponds to the kernel's `XFRM_STATE_*` flags. Unknown
    /// flags are preserved when parsing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmStateFlags: u8 {
        /// Disable ECN header copying.
        const NoEcn = XFRM_STATE_NOECN;
        /// Decapsulate and copy the DSCP value.
        const DecapDscp = XFRM_STATE_DECAP_DSCP;
        /// Disable path MTU discovery.
        const NoPmtuDisc = XFRM_STATE_NOPMTUDISC;
        /// Accept packets with a wildcard receive address.
        const WildRecv = XFRM_STATE_WILDRECV;
        /// Request ICMP feedback.
        const Icmp = XFRM_STATE_ICMP;
        /// The state address family is unspecified.
        const AfUnspec = XFRM_STATE_AF_UNSPEC;
        /// Align the state to a four-byte boundary.
        const Align4 = XFRM_STATE_ALIGN4;
        /// Enable extended sequence numbers.
        const Esn = XFRM_STATE_ESN;
        const _ = !0;
    }
}

const XFRM_SA_DIR_IN: u8 = 1;
const XFRM_SA_DIR_OUT: u8 = 2;

/// Direction of an XFRM security association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XfrmSaDirection {
    /// Inbound SA direction (`XFRM_SA_DIR_IN`, iproute2 `dir in`).
    In,
    /// Outbound SA direction (`XFRM_SA_DIR_OUT`, iproute2 `dir out`).
    Out,
    /// A direction unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmSaDirection {
    fn from(value: u8) -> Self {
        match value {
            XFRM_SA_DIR_IN => Self::In,
            XFRM_SA_DIR_OUT => Self::Out,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmSaDirection> for u8 {
    fn from(value: XfrmSaDirection) -> Self {
        match value {
            XfrmSaDirection::In => XFRM_SA_DIR_IN,
            XfrmSaDirection::Out => XFRM_SA_DIR_OUT,
            XfrmSaDirection::Other(value) => value,
        }
    }
}

/// The fixed `xfrm_usersa_info` payload of state messages.
///
/// This structure describes a security association. Use [`XfrmUserSaInfo::new`]
/// and the associated builder methods to construct a value from Rust types.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserSaInfo {
    /// Selector matched by the SA.
    pub selector: XfrmSelector,
    /// Security association identifier.
    pub id: XfrmId,
    /// Source address of the SA.
    pub saddr: XfrmAddress,
    /// Lifetime configuration.
    pub lifetime_cfg: XfrmLifetimeConfig,
    /// Current lifetime counters.
    pub lifetime_cur: XfrmLifetime,
    /// Traffic statistics.
    pub stats: XfrmStats,
    /// Sequence number.
    pub seq: u32,
    /// Replay request ID.
    pub reqid: u32,
    /// Address family.
    pub family: XfrmAddressFamily,
    /// XFRM mode.
    pub mode: XfrmMode,
    /// Replay window size.
    pub replay_window: u8,
    /// State flags.
    pub flags: XfrmStateFlags,
}

pub(crate) const XFRM_USER_SA_INFO_LEN: usize = 224;

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct UserSaInfoBuffer {
    selector: [u8; XFRM_SELECTOR_LEN],
    id: [u8; XFRM_ID_LEN],
    saddr: [u8; XFRM_ADDRESS_LEN],
    lifetime_cfg: [u8; XFRM_LIFETIME_CONFIG_LEN],
    lifetime_cur: [u8; XFRM_LIFETIME_LEN],
    stats: [u8; XFRM_STATS_LEN],
    seq: u32,
    reqid: u32,
    family: u16,
    mode: u8,
    replay_window: u8,
    flags: u8,
    padding: [u8; 7],
}

impl Parseable<[u8]> for XfrmUserSaInfo {
    /// Parse this value from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserSaInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserSaInfoBuffer>(),
                )
            })?;
        let selector = XfrmSelector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        let id = XfrmId::parse(&raw.id[..]).context("failed to parse id")?;
        let saddr = XfrmAddress::parse(&raw.saddr[..])
            .context("failed to parse saddr")?;
        let lifetime_cfg = XfrmLifetimeConfig::parse(&raw.lifetime_cfg[..])
            .context("failed to parse lifetime config")?;
        let lifetime_cur = XfrmLifetime::parse(&raw.lifetime_cur[..])
            .context("failed to parse lifetime current")?;
        let stats = XfrmStats::parse(&raw.stats[..])
            .context("failed to parse stats")?;
        Ok(Self {
            selector,
            id,
            saddr,
            lifetime_cfg,
            lifetime_cur,
            stats,
            seq: raw.seq,
            reqid: raw.reqid,
            family: XfrmAddressFamily::from(raw.family),
            mode: XfrmMode::from(raw.mode),
            replay_window: raw.replay_window,
            flags: XfrmStateFlags::from_bits_retain(raw.flags),
        })
    }
}

impl TryFrom<&XfrmUserSaInfo> for UserSaInfoBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserSaInfo) -> Result<Self, Self::Error> {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector.copy_from_slice(
            SelectorBuffer::try_from(&value.selector)?.as_bytes(),
        );
        let mut id = [0u8; XFRM_ID_LEN];
        id.copy_from_slice(IdBuffer::try_from(&value.id)?.as_bytes());
        let mut saddr = [0u8; XFRM_ADDRESS_LEN];
        saddr.copy_from_slice(AddressBuffer::from(&value.saddr).as_bytes());
        let mut lifetime_cfg = [0u8; XFRM_LIFETIME_CONFIG_LEN];
        lifetime_cfg.copy_from_slice(
            LifetimeConfigBuffer::from(&value.lifetime_cfg).as_bytes(),
        );
        let mut lifetime_cur = [0u8; XFRM_LIFETIME_LEN];
        lifetime_cur.copy_from_slice(
            LifetimeBuffer::from(&value.lifetime_cur).as_bytes(),
        );
        let mut stats = [0u8; XFRM_STATS_LEN];
        stats.copy_from_slice(StatsBuffer::from(&value.stats).as_bytes());
        Ok(Self {
            selector,
            id,
            saddr,
            lifetime_cfg,
            lifetime_cur,
            stats,
            seq: value.seq,
            reqid: value.reqid,
            family: value.family.into(),
            mode: value.mode.into(),
            replay_window: value.replay_window,
            flags: value.flags.bits(),
            padding: [0; 7],
        })
    }
}

impl Emitable for XfrmUserSaInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserSaInfoBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmUserSaInfo {
    /// Create a security association description from source and destination
    /// addresses.
    ///
    /// Both addresses must use the same address family. The family field is
    /// populated from the addresses. The selector, SPI, protocol and other
    /// fields can be set with the builder methods.
    pub fn new(
        src: impl Into<IpAddr>,
        dst: impl Into<IpAddr>,
    ) -> Result<Self, EncodeError> {
        let src = src.into();
        let dst = dst.into();
        if src.is_ipv4() != dst.is_ipv4() {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "source and destination addresses use different families",
            ));
        }
        let info = Self::default().with_source(src).with_destination(dst);
        Ok(info)
    }

    /// Set the selector.
    pub fn with_selector(mut self, selector: XfrmSelector) -> Self {
        self.selector = selector;
        self
    }

    /// Set the security parameter index.
    pub fn with_spi(mut self, spi: u32) -> Self {
        self.id.spi = spi;
        self
    }

    /// Set the IPsec protocol.
    pub fn with_protocol(mut self, protocol: XfrmStateProtocol) -> Self {
        self.id.protocol = protocol;
        self
    }

    /// Set the XFRM mode.
    pub fn with_mode(mut self, mode: XfrmMode) -> Self {
        self.mode = mode;
        self
    }

    /// Set the replay request ID.
    pub fn with_reqid(mut self, reqid: u32) -> Self {
        self.reqid = reqid;
        self
    }

    /// Set the sequence number.
    pub fn with_seq(mut self, seq: u32) -> Self {
        self.seq = seq;
        self
    }

    /// Set the replay window size.
    pub fn with_replay_window(mut self, replay_window: u8) -> Self {
        self.replay_window = replay_window;
        self
    }

    /// Set the state flags.
    pub fn with_flags(mut self, flags: XfrmStateFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the lifetime configuration.
    pub fn with_lifetime_cfg(
        mut self,
        lifetime_cfg: XfrmLifetimeConfig,
    ) -> Self {
        self.lifetime_cfg = lifetime_cfg;
        self
    }

    /// Set the current lifetime counters.
    pub fn with_lifetime_cur(mut self, lifetime_cur: XfrmLifetime) -> Self {
        self.lifetime_cur = lifetime_cur;
        self
    }

    /// Set the traffic statistics.
    pub fn with_stats(mut self, stats: XfrmStats) -> Self {
        self.stats = stats;
        self
    }

    fn family(&mut self, addr: IpAddr) {
        self.family = addr.into();
    }
    /// Set the source address and update the address family.
    pub fn with_source(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.saddr = XfrmAddress::from_ip(addr);
        self.family(addr);
        self
    }
    /// Set the destination address and update the address family.
    pub fn with_destination(mut self, addr: impl Into<IpAddr>) -> Self {
        let addr = addr.into();
        self.id.daddr = XfrmAddress::from_ip(addr);
        self.family(addr);
        self
    }
}
