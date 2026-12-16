// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
    Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    LifetimeBuffer, LifetimeConfigBuffer, SelectorBuffer, XfrmLifetime,
    XfrmLifetimeConfig, XfrmSelector, XFRM_LIFETIME_CONFIG_LEN,
    XFRM_LIFETIME_LEN, XFRM_SELECTOR_LEN,
};
/// The fixed `xfrm_userpolicy_info` payload of policy messages.
///
/// This structure describes a security policy. Use [`XfrmUserPolicyInfo::new`]
/// and the associated builder methods to construct a value from Rust types.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmUserPolicyInfo {
    /// Selector matched by the policy.
    pub selector: XfrmSelector,
    /// Lifetime configuration.
    pub lifetime_cfg: XfrmLifetimeConfig,
    /// Current lifetime counters.
    pub lifetime_cur: XfrmLifetime,
    /// Policy priority.
    pub priority: u32,
    /// Policy index.
    pub index: u32,
    /// Policy direction.
    pub direction: XfrmPolicyDirection,
    /// Policy action.
    pub action: XfrmPolicyAction,
    /// Policy flags.
    pub flags: XfrmPolicyFlags,
    /// Sharing mode.
    pub share: XfrmPolicyShare,
}

pub(crate) const XFRM_USER_POLICY_INFO_LEN: usize = 168;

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
pub(crate) struct UserPolicyInfoBuffer {
    selector: [u8; XFRM_SELECTOR_LEN],
    lifetime_cfg: [u8; XFRM_LIFETIME_CONFIG_LEN],
    lifetime_cur: [u8; XFRM_LIFETIME_LEN],
    priority: u32,
    index: u32,
    direction: u8,
    action: u8,
    flags: u8,
    share: u8,
    padding: [u8; 4],
}

const XFRM_POLICY_IN: u8 = 0;
const XFRM_POLICY_OUT: u8 = 1;
const XFRM_POLICY_FWD: u8 = 2;

/// Direction of an XFRM policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmPolicyDirection {
    /// Inbound policy direction.
    #[default]
    In,
    /// Outbound policy direction.
    Out,
    /// Forwarded policy direction.
    Forward,
    /// A direction unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmPolicyDirection {
    fn from(value: u8) -> Self {
        match value {
            XFRM_POLICY_IN => Self::In,
            XFRM_POLICY_OUT => Self::Out,
            XFRM_POLICY_FWD => Self::Forward,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmPolicyDirection> for u8 {
    fn from(value: XfrmPolicyDirection) -> Self {
        match value {
            XfrmPolicyDirection::In => XFRM_POLICY_IN,
            XfrmPolicyDirection::Out => XFRM_POLICY_OUT,
            XfrmPolicyDirection::Forward => XFRM_POLICY_FWD,
            XfrmPolicyDirection::Other(value) => value,
        }
    }
}

const XFRM_POLICY_ALLOW: u8 = 0;
const XFRM_POLICY_BLOCK: u8 = 1;

/// Action taken by an XFRM policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmPolicyAction {
    /// Allow packets matched by the policy.
    #[default]
    Allow,
    /// Block packets matched by the policy.
    Block,
    /// An action unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmPolicyAction {
    fn from(value: u8) -> Self {
        match value {
            XFRM_POLICY_ALLOW => Self::Allow,
            XFRM_POLICY_BLOCK => Self::Block,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmPolicyAction> for u8 {
    fn from(value: XfrmPolicyAction) -> Self {
        match value {
            XfrmPolicyAction::Allow => XFRM_POLICY_ALLOW,
            XfrmPolicyAction::Block => XFRM_POLICY_BLOCK,
            XfrmPolicyAction::Other(value) => value,
        }
    }
}

const XFRM_POLICY_LOCALOK: u8 = 1;
const XFRM_POLICY_ICMP: u8 = 2;
const XFRM_POLICY_CPU_ACQUIRE: u8 = 4;

bitflags! {
    /// Flags describing an XFRM policy.
    ///
    /// This corresponds to the kernel's `XFRM_POLICY_*` flags. Unknown
    /// flags are preserved when parsing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    #[non_exhaustive]
    pub struct XfrmPolicyFlags: u8 {
        /// Accept locally generated traffic.
        const LocalOk = XFRM_POLICY_LOCALOK;
        /// Generate ICMP feedback for blocked packets.
        const Icmp = XFRM_POLICY_ICMP;
        /// Acquire a state in the CPU context.
        const CpuAcquire = XFRM_POLICY_CPU_ACQUIRE;
        const _ = !0;
    }
}

const XFRM_SHARE_ANY: u8 = 0;
const XFRM_SHARE_SESSION: u8 = 1;
const XFRM_SHARE_USER: u8 = 2;
const XFRM_SHARE_UNIQUE: u8 = 3;

/// Sharing mode of an XFRM security association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmPolicyShare {
    /// Share one SA among all users.
    #[default]
    Any,
    /// Share one SA per session.
    Session,
    /// Share one SA per user.
    User,
    /// Use a unique SA for each policy.
    Unique,
    /// A sharing mode unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmPolicyShare {
    fn from(value: u8) -> Self {
        match value {
            XFRM_SHARE_ANY => Self::Any,
            XFRM_SHARE_SESSION => Self::Session,
            XFRM_SHARE_USER => Self::User,
            XFRM_SHARE_UNIQUE => Self::Unique,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmPolicyShare> for u8 {
    fn from(value: XfrmPolicyShare) -> Self {
        match value {
            XfrmPolicyShare::Any => XFRM_SHARE_ANY,
            XfrmPolicyShare::Session => XFRM_SHARE_SESSION,
            XfrmPolicyShare::User => XFRM_SHARE_USER,
            XfrmPolicyShare::Unique => XFRM_SHARE_UNIQUE,
            XfrmPolicyShare::Other(value) => value,
        }
    }
}

impl XfrmUserPolicyInfo {
    /// Create a policy description from a selector.
    pub fn new(selector: XfrmSelector) -> Self {
        Self {
            selector,
            ..Default::default()
        }
    }

    /// Set the policy direction.
    pub fn with_direction(mut self, direction: XfrmPolicyDirection) -> Self {
        self.direction = direction;
        self
    }

    /// Set the policy action.
    pub fn with_action(mut self, action: XfrmPolicyAction) -> Self {
        self.action = action;
        self
    }

    /// Set the policy flags.
    pub fn with_flags(mut self, flags: XfrmPolicyFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the sharing mode.
    pub fn with_share(mut self, share: XfrmPolicyShare) -> Self {
        self.share = share;
        self
    }

    /// Set the policy priority.
    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    /// Set the policy index.
    pub fn with_index(mut self, index: u32) -> Self {
        self.index = index;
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
}

impl Parseable<[u8]> for XfrmUserPolicyInfo {
    /// Parse a policy description from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserPolicyInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyInfoBuffer>(),
                )
            })?;
        let selector = XfrmSelector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        let lifetime_cfg = XfrmLifetimeConfig::parse(&raw.lifetime_cfg[..])
            .context("failed to parse lifetime config")?;
        let lifetime_cur = XfrmLifetime::parse(&raw.lifetime_cur[..])
            .context("failed to parse lifetime current")?;
        Ok(Self {
            selector,
            lifetime_cfg,
            lifetime_cur,
            priority: raw.priority,
            index: raw.index,
            direction: XfrmPolicyDirection::from(raw.direction),
            action: XfrmPolicyAction::from(raw.action),
            flags: XfrmPolicyFlags::from_bits_retain(raw.flags),
            share: XfrmPolicyShare::from(raw.share),
        })
    }
}

impl TryFrom<&XfrmUserPolicyInfo> for UserPolicyInfoBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserPolicyInfo) -> Result<Self, Self::Error> {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector.copy_from_slice(
            SelectorBuffer::try_from(&value.selector)?.as_bytes(),
        );
        let mut lifetime_cfg = [0u8; XFRM_LIFETIME_CONFIG_LEN];
        lifetime_cfg.copy_from_slice(
            LifetimeConfigBuffer::from(&value.lifetime_cfg).as_bytes(),
        );
        let mut lifetime_cur = [0u8; XFRM_LIFETIME_LEN];
        lifetime_cur.copy_from_slice(
            LifetimeBuffer::from(&value.lifetime_cur).as_bytes(),
        );
        Ok(Self {
            selector,
            lifetime_cfg,
            lifetime_cur,
            priority: value.priority,
            index: value.index,
            direction: value.direction.into(),
            action: value.action.into(),
            flags: value.flags.bits(),
            share: value.share.into(),
            padding: [0; 4],
        })
    }
}

impl Emitable for XfrmUserPolicyInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserPolicyInfoBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
