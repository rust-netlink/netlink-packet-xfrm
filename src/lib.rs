// SPDX-License-Identifier: MIT

#![warn(missing_docs)]

//! The `netlink-packet-xfrm` crate decodes and encodes Linux XFRM netlink
//! messages into Rust data types. XFRM-specific public data types use the
//! `Xfrm` prefix to avoid ambiguity with other netlink protocol crates.
//! Ancillary types such as [`IpProtocol`] and [`DefaultMessage`] are re-used
//! from netlink-packet-core. XFRM protocol fields use
//! [`XfrmIpProtocol`], [`XfrmStateProtocol`], and
//! [`XfrmStateFilterProtocol`] so selector wildcard, transform and filter
//! values remain distinct.
//!
//! Messages are grouped by the kernel XFRM object they operate on:
//!
//! * state: security associations (SAs), similar to `ip xfrm state`.
//! * policy: security policies (SPDs), similar to `ip xfrm policy`.
//! * monitor: asynchronous events such as acquire, expire, report and mapping
//!   notifications.
//!
//! XFRM attributes shared by state and policy messages are exposed as
//! [`XfrmAttribute`]. Unknown attributes are preserved as
//! [`XfrmAttribute::Other`], and unknown message types are preserved as
//! [`XfrmMessage::Other`] with a [`DefaultMessage`] so they can be emitted
//! unchanged. Bytes after a message's fixed header are
//! parsed into that message's attribute list. Netlink message alignment padding
//! is treated as wire framing and is never exposed as message data. State and
//! policy dump requests share [`XfrmGetDumpMessage`].
//!
//! # Supported targets
//!
//! Fixed-size structures use the layout of 64-bit kernels, which 32-bit ABIs
//! that align `u64` to 8 bytes, such as ARM EABI, share. 32-bit x86 (i686) is
//! not supported. Its ABI aligns `u64` to 4 bytes, so `xfrm_usersa_info`,
//! `xfrm_userpolicy_info` and the structures that embed them are shorter, both
//! with a 32-bit x86 kernel and through the 32-bit compat layer
//! (`CONFIG_XFRM_USER_COMPAT`) of an x86-64 kernel. The crate still builds for
//! i686, but messages containing these structures are encoded and decoded
//! with the wrong layout.
//!
//! # Example
//!
//! ```
//! use netlink_packet_xfrm::{DefaultMessage, XfrmMessage, XfrmMessageType};
//!
//! let message =
//!     XfrmMessage::Other(DefaultMessage::new(0xffff, vec![1, 2, 3]));
//! assert_eq!(message.message_type(), 0xffff);
//! assert_eq!(message.xfrm_message_type(), XfrmMessageType::Other(0xffff));
//! ```
//!
//! Normally applications should use the `xfrmnetlink` crate instead of
//! using this crate directly.

mod address;
mod address_family;
mod async_event_id;
mod buffer;
mod get_dump;
mod id;
mod info_flags;
mod ip;
mod lifetime;
mod message;
mod message_type;
// Keep implementation modules private. The public API is the flat set of
// re-exports below.
mod monitor;
mod multicast_group;
mod nlas;
mod policy;
mod selector;
mod state;
mod stats;
mod user_acquire;
mod user_expire;
mod user_mapping;
mod user_migrate_state;
mod user_polexpire;
mod user_policy_default;
mod user_policy_id;
mod user_policy_info;
mod user_policy_type;
mod user_report;
mod user_sa_id;
mod user_sa_info;
mod user_spi_info;

pub use netlink_packet_core::{
    DecodeError, DecodeErrorKind, DefaultMessage, DefaultNla, EncodeError,
    EncodeErrorKind,
};

pub use self::{
    address::XfrmAddress,
    address_family::XfrmAddressFamily,
    async_event_id::{XfrmAsyncEventFlags, XfrmAsyncEventId},
    get_dump::XfrmGetDumpMessage,
    id::XfrmId,
    info_flags::XfrmInfoFlags,
    ip::{
        IpProtocol, XfrmIpProtocol, XfrmStateFilterProtocol, XfrmStateProtocol,
    },
    lifetime::{XfrmLifetime, XfrmLifetimeConfig},
    message::XfrmMessage,
    message_type::XfrmMessageType,
    monitor::{
        XfrmAcquireMessage, XfrmExpireMessage, XfrmGetAsyncEventMessage,
        XfrmMappingMessage, XfrmMigrateMessage, XfrmNewAsyncEventMessage,
        XfrmPolicyExpireMessage, XfrmReportMessage,
    },
    multicast_group::XfrmMulticastGroup,
    nlas::{
        XfrmAddressFilter, XfrmAlg, XfrmAlgAead, XfrmAlgAuth, XfrmAlgName,
        XfrmAttribute, XfrmEncapTmpl, XfrmEncapType, XfrmMark,
        XfrmOffloadFlags, XfrmReplay, XfrmReplayEsn, XfrmSaExtraFlags,
        XfrmSecurityCtx, XfrmSecurityCtxAlg, XfrmSecurityCtxDoi,
        XfrmUserKmAddress, XfrmUserMigrate, XfrmUserOffloadDev,
        XfrmUserTemplate,
    },
    policy::{
        XfrmGetSpdInfoMessage, XfrmNewSpdInfoMessage, XfrmPolicyDefaultMessage,
        XfrmPolicyDelGetMessage, XfrmPolicyFlushMessage,
        XfrmPolicyModifyMessage, XfrmSpdHInfo, XfrmSpdHThresh, XfrmSpdInfo,
        XfrmSpdInfoAttribute,
    },
    selector::XfrmSelector,
    state::{
        XfrmAllocSpiMessage, XfrmGetSadInfoMessage, XfrmMigrateStateMessage,
        XfrmNewSadInfoMessage, XfrmSadHInfo, XfrmSadInfoAttribute,
        XfrmStateDelGetMessage, XfrmStateFlushMessage, XfrmStateModifyMessage,
    },
    stats::XfrmStats,
    user_acquire::XfrmUserAcquire,
    user_expire::XfrmUserExpire,
    user_mapping::XfrmUserMapping,
    user_migrate_state::{XfrmMigrateStateFlags, XfrmUserMigrateState},
    user_polexpire::XfrmUserPolicyExpire,
    user_policy_default::{XfrmPolicyDefaultAction, XfrmUserPolicyDefault},
    user_policy_id::XfrmUserPolicyId,
    user_policy_info::{
        XfrmPolicyAction, XfrmPolicyDirection, XfrmPolicyFlags,
        XfrmPolicyShare, XfrmUserPolicyInfo,
    },
    user_policy_type::{XfrmPolicyType, XfrmUserPolicyType},
    user_report::XfrmUserReport,
    user_sa_id::XfrmUserSaId,
    user_sa_info::{XfrmMode, XfrmSaDirection, XfrmStateFlags, XfrmUserSaInfo},
    user_spi_info::XfrmUserSpiInfo,
};
pub(crate) use self::{
    address::{AddressBuffer, XFRM_ADDRESS_LEN},
    async_event_id::AsyncEventIdBuffer,
    buffer::{append_nlmsg_padding, split_fixed_with_padding},
    id::{IdBuffer, XFRM_ID_LEN},
    lifetime::{
        LifetimeBuffer, LifetimeConfigBuffer, XFRM_LIFETIME_CONFIG_LEN,
        XFRM_LIFETIME_LEN,
    },
    selector::{SelectorBuffer, XFRM_SELECTOR_LEN},
    stats::{StatsBuffer, XFRM_STATS_LEN},
    user_acquire::UserAcquireBuffer,
    user_expire::UserExpireBuffer,
    user_mapping::UserMappingBuffer,
    user_migrate_state::UserMigrateStateBuffer,
    user_polexpire::UserPolicyExpireBuffer,
    user_policy_default::UserPolicyDefaultBuffer,
    user_policy_id::UserPolicyIdBuffer,
    user_policy_info::{UserPolicyInfoBuffer, XFRM_USER_POLICY_INFO_LEN},
    user_report::UserReportBuffer,
    user_sa_id::{UserSaIdBuffer, XFRM_USER_SA_ID_LEN},
    user_sa_info::{UserSaInfoBuffer, XFRM_USER_SA_INFO_LEN},
    user_spi_info::UserSpiInfoBuffer,
};

#[cfg(test)]
mod tests;
