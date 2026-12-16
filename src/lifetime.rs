// SPDX-License-Identifier: MIT

use core::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

// Lifetime config

/// XFRM lifetime configuration.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmLifetimeConfig {
    /// Soft byte limit.
    pub soft_byte_limit: u64,
    /// Hard byte limit.
    pub hard_byte_limit: u64,
    /// Soft packet limit.
    pub soft_packet_limit: u64,
    /// Hard packet limit.
    pub hard_packet_limit: u64,
    /// Soft lifetime in seconds since the SA was added.
    pub soft_add_expires_seconds: u64,
    /// Hard lifetime in seconds since the SA was added.
    pub hard_add_expires_seconds: u64,
    /// Soft lifetime in seconds since the SA was last used.
    pub soft_use_expires_seconds: u64,
    /// Hard lifetime in seconds since the SA was last used.
    pub hard_use_expires_seconds: u64,
}

pub(crate) const XFRM_LIFETIME_CONFIG_LEN: usize = 64;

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
pub(crate) struct LifetimeConfigBuffer {
    soft_byte_limit: u64,
    hard_byte_limit: u64,
    soft_packet_limit: u64,
    hard_packet_limit: u64,
    soft_add_expires_seconds: u64,
    hard_add_expires_seconds: u64,
    soft_use_expires_seconds: u64,
    hard_use_expires_seconds: u64,
}

impl Default for XfrmLifetimeConfig {
    fn default() -> Self {
        XfrmLifetimeConfig {
            soft_byte_limit: Self::INFINITE,
            hard_byte_limit: Self::INFINITE,
            soft_packet_limit: Self::INFINITE,
            hard_packet_limit: Self::INFINITE,
            soft_add_expires_seconds: 0,
            hard_add_expires_seconds: 0,
            soft_use_expires_seconds: 0,
            hard_use_expires_seconds: 0,
        }
    }
}

impl XfrmLifetimeConfig {
    /// Infinite lifetime value (`XFRM_INF`).
    pub const INFINITE: u64 = u64::MAX;

    /// Set the soft and hard byte limits.
    ///
    /// These are iproute2 `limit byte-soft` and `limit byte-hard`. The
    /// default is [`Self::INFINITE`].
    pub fn with_byte_limits(mut self, soft: u64, hard: u64) -> Self {
        self.soft_byte_limit = soft;
        self.hard_byte_limit = hard;
        self
    }

    /// Set the soft and hard packet limits.
    ///
    /// These are iproute2 `limit packet-soft` and `limit packet-hard`. The
    /// default is [`Self::INFINITE`].
    pub fn with_packet_limits(mut self, soft: u64, hard: u64) -> Self {
        self.soft_packet_limit = soft;
        self.hard_packet_limit = hard;
        self
    }

    /// Set the soft and hard lifetimes in seconds since the SA was added.
    ///
    /// These are iproute2 `limit time-soft` and `limit time-hard`. The
    /// default `0` means no limit.
    pub fn with_add_expires(mut self, soft: u64, hard: u64) -> Self {
        self.soft_add_expires_seconds = soft;
        self.hard_add_expires_seconds = hard;
        self
    }

    /// Set the soft and hard lifetimes in seconds since the SA was last
    /// used.
    ///
    /// These are iproute2 `limit time-use-soft` and `limit time-use-hard`.
    /// The default `0` means no limit.
    pub fn with_use_expires(mut self, soft: u64, hard: u64) -> Self {
        self.soft_use_expires_seconds = soft;
        self.hard_use_expires_seconds = hard;
        self
    }
}

impl Parseable<[u8]> for XfrmLifetimeConfig {
    /// Parse a lifetime configuration from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            LifetimeConfigBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<LifetimeConfigBuffer>(),
                )
            })?;
        Ok(Self {
            soft_byte_limit: raw.soft_byte_limit,
            hard_byte_limit: raw.hard_byte_limit,
            soft_packet_limit: raw.soft_packet_limit,
            hard_packet_limit: raw.hard_packet_limit,
            soft_add_expires_seconds: raw.soft_add_expires_seconds,
            hard_add_expires_seconds: raw.hard_add_expires_seconds,
            soft_use_expires_seconds: raw.soft_use_expires_seconds,
            hard_use_expires_seconds: raw.hard_use_expires_seconds,
        })
    }
}

impl From<&XfrmLifetimeConfig> for LifetimeConfigBuffer {
    fn from(value: &XfrmLifetimeConfig) -> Self {
        Self {
            soft_byte_limit: value.soft_byte_limit,
            hard_byte_limit: value.hard_byte_limit,
            soft_packet_limit: value.soft_packet_limit,
            hard_packet_limit: value.hard_packet_limit,
            soft_add_expires_seconds: value.soft_add_expires_seconds,
            hard_add_expires_seconds: value.hard_add_expires_seconds,
            soft_use_expires_seconds: value.soft_use_expires_seconds,
            hard_use_expires_seconds: value.hard_use_expires_seconds,
        }
    }
}

impl Emitable for XfrmLifetimeConfig {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = LifetimeConfigBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

/// Current XFRM lifetime counters.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Default)]
#[non_exhaustive]
pub struct XfrmLifetime {
    /// Number of bytes processed.
    pub bytes: u64,
    /// Number of packets processed.
    pub packets: u64,
    /// Time at which the SA was added.
    pub add_time: u64,
    /// Time at which the SA was last used.
    pub use_time: u64,
}

pub(crate) const XFRM_LIFETIME_LEN: usize = 32;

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
pub(crate) struct LifetimeBuffer {
    bytes: u64,
    packets: u64,
    add_time: u64,
    use_time: u64,
}

impl XfrmLifetime {
    /// Create current lifetime counters from their fields.
    pub fn new(bytes: u64, packets: u64, add_time: u64, use_time: u64) -> Self {
        Self {
            bytes,
            packets,
            add_time,
            use_time,
        }
    }
}

impl Parseable<[u8]> for XfrmLifetime {
    /// Parse current lifetime counters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            LifetimeBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<LifetimeBuffer>(),
                )
            })?;
        Ok(Self {
            bytes: raw.bytes,
            packets: raw.packets,
            add_time: raw.add_time,
            use_time: raw.use_time,
        })
    }
}

impl From<&XfrmLifetime> for LifetimeBuffer {
    fn from(value: &XfrmLifetime) -> Self {
        Self {
            bytes: value.bytes,
            packets: value.packets,
            add_time: value.add_time,
            use_time: value.use_time,
        }
    }
}

impl Emitable for XfrmLifetime {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = LifetimeBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}
