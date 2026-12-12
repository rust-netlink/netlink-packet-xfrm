// SPDX-License-Identifier: MIT

use std::mem::size_of;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    Lifetime, LifetimeBuffer, LifetimeConfig, LifetimeConfigBuffer, Selector,
    SelectorBuffer, XFRM_LIFETIME_CONFIG_LEN, XFRM_LIFETIME_LEN,
    XFRM_SELECTOR_LEN,
};
/// The fixed `xfrm_userpolicy_info` payload of policy messages.
///
/// This structure describes a security policy. Use [`UserPolicyInfo::new`]
/// and the associated builder methods to construct a value from Rust types.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct UserPolicyInfo {
    /// Selector matched by the policy.
    pub selector: Selector,
    /// Lifetime configuration.
    pub lifetime_cfg: LifetimeConfig,
    /// Current lifetime counters.
    pub lifetime_cur: Lifetime,
    /// Policy priority.
    pub priority: u32,
    /// Policy index.
    pub index: u32,
    /// Policy direction, one of `XFRM_POLICY_IN`, `XFRM_POLICY_OUT` or
    /// `XFRM_POLICY_FWD`.
    pub direction: u8,
    /// Policy action, either `XFRM_POLICY_ALLOW` or `XFRM_POLICY_BLOCK`.
    pub action: u8,
    /// Policy flags.
    pub flags: XfrmPolicyFlags,
    /// Sharing mode, one of the `XFRM_SHARE_*` constants.
    pub share: u8,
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

/// Inbound policy direction.
pub const XFRM_POLICY_IN: u8 = 0;
/// Outbound policy direction.
pub const XFRM_POLICY_OUT: u8 = 1;
/// Forwarded policy direction.
pub const XFRM_POLICY_FWD: u8 = 2;
/// Mask used to extract a policy direction.
pub const XFRM_POLICY_MASK: u8 = 3;
/// Maximum valid policy direction.
pub const XFRM_POLICY_MAX: u8 = 3;

/// Allow packets matched by the policy.
pub const XFRM_POLICY_ALLOW: u8 = 0;
/// Block packets matched by the policy.
pub const XFRM_POLICY_BLOCK: u8 = 1;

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

/// Share one SA among all users.
pub const XFRM_SHARE_ANY: u8 = 0;
/// Share one SA per session.
pub const XFRM_SHARE_SESSION: u8 = 1;
/// Share one SA per user.
pub const XFRM_SHARE_USER: u8 = 2;
/// Use a unique SA for each policy.
pub const XFRM_SHARE_UNIQUE: u8 = 3;

impl UserPolicyInfo {
    /// Create a policy description from a selector.
    pub fn new(selector: Selector) -> Self {
        Self {
            selector,
            ..Default::default()
        }
    }

    /// Set the policy direction.
    pub fn with_direction(mut self, direction: u8) -> Self {
        self.direction = direction;
        self
    }

    /// Set the policy action.
    pub fn with_action(mut self, action: u8) -> Self {
        self.action = action;
        self
    }

    /// Set the policy flags.
    pub fn with_flags(mut self, flags: XfrmPolicyFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the sharing mode.
    pub fn with_share(mut self, share: u8) -> Self {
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
    pub fn with_lifetime_cfg(mut self, lifetime_cfg: LifetimeConfig) -> Self {
        self.lifetime_cfg = lifetime_cfg;
        self
    }

    /// Set the current lifetime counters.
    pub fn with_lifetime_cur(mut self, lifetime_cur: Lifetime) -> Self {
        self.lifetime_cur = lifetime_cur;
        self
    }

    /// Parse a policy description from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserPolicyInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserPolicyInfoBuffer>(),
                )
            })?;
        let selector = Selector::parse(&raw.selector[..])
            .context("failed to parse selector")?;
        let lifetime_cfg = LifetimeConfig::parse(&raw.lifetime_cfg[..])
            .context("failed to parse lifetime config")?;
        let lifetime_cur = Lifetime::parse(&raw.lifetime_cur[..])
            .context("failed to parse lifetime current")?;
        Ok(Self {
            selector,
            lifetime_cfg,
            lifetime_cur,
            priority: raw.priority,
            index: raw.index,
            direction: raw.direction,
            action: raw.action,
            flags: XfrmPolicyFlags::from_bits_retain(raw.flags),
            share: raw.share,
        })
    }
}

impl From<&UserPolicyInfo> for UserPolicyInfoBuffer {
    fn from(value: &UserPolicyInfo) -> Self {
        let mut selector = [0u8; XFRM_SELECTOR_LEN];
        selector
            .copy_from_slice(SelectorBuffer::from(&value.selector).as_bytes());
        let mut lifetime_cfg = [0u8; XFRM_LIFETIME_CONFIG_LEN];
        lifetime_cfg.copy_from_slice(
            LifetimeConfigBuffer::from(&value.lifetime_cfg).as_bytes(),
        );
        let mut lifetime_cur = [0u8; XFRM_LIFETIME_LEN];
        lifetime_cur.copy_from_slice(
            LifetimeBuffer::from(&value.lifetime_cur).as_bytes(),
        );
        Self {
            selector,
            lifetime_cfg,
            lifetime_cur,
            priority: value.priority,
            index: value.index,
            direction: value.direction,
            action: value.action,
            flags: value.flags.bits(),
            share: value.share,
            padding: [0; 4],
        }
    }
}

impl Emitable for UserPolicyInfo {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserPolicyInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
