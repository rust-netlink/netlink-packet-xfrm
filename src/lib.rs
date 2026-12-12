// SPDX-License-Identifier: MIT

#![warn(missing_docs)]

//! The `netlink-packet-xfrm` crate decodes and encodes Linux XFRM netlink
//! messages into Rust data types. All public data types use the `Xfrm`
//! prefix to avoid ambiguity with other netlink protocol crates.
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
//! [`XfrmMessage::Other`] with an [`XfrmOpaqueMessage`] so they can be emitted
//! unchanged. Bytes after a message's fixed header are parsed into that
//! message's attribute list. Netlink message alignment padding is treated as
//! wire framing and is never exposed as message data. State and policy dump
//! requests share [`XfrmGetDumpMessage`].
//!
//! # Example
//!
//! ```
//! use netlink_packet_xfrm::{XfrmOpaqueMessage, XfrmMessage, XfrmMessageType};
//!
//! let message =
//!     XfrmMessage::Other(XfrmOpaqueMessage::new(0xffff, vec![1, 2, 3]));
//! assert_eq!(message.message_type(), XfrmMessageType::Other(0xffff));
//! ```
//!
//! Normally applications should use the `xfrmnetlink` crate instead of
//! using this crate directly.

mod address;
mod async_event_id;
mod buffer;
mod get_dump;
mod id;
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

pub use self::{
    address::XfrmAddress,
    async_event_id::{XfrmAsyncEventFlags, XfrmAsyncEventId},
    get_dump::XfrmGetDumpMessage,
    id::XfrmId,
    lifetime::{XfrmLifetime, XfrmLifetimeConfig},
    message::{XfrmMessage, XfrmOpaqueMessage},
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
        XfrmUserTemplate, XFRM_ALG_AEAD_NAME_LEN, XFRM_ALG_AUTH_NAME_LEN,
        XFRM_ALG_NAME_LEN,
    },
    policy::{
        XfrmDefaultMessage, XfrmGetSpdInfoMessage, XfrmNewSpdInfoMessage,
        XfrmPolicyDelGetMessage, XfrmPolicyFlushMessage,
        XfrmPolicyModifyMessage, XfrmSpdHInfo, XfrmSpdHThresh, XfrmSpdInfo,
        XfrmSpdInfoAttrs,
    },
    selector::{
        XfrmSelector, IPPROTO_AH, IPPROTO_COMP, IPPROTO_DCCP, IPPROTO_DSTOPTS,
        IPPROTO_ESP, IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_MH,
        IPPROTO_ROUTING, IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP,
        IPSEC_PROTO_ANY,
    },
    state::{
        XfrmAllocSpiMessage, XfrmGetSadInfoMessage, XfrmMigrateStateMessage,
        XfrmNewSadInfoMessage, XfrmSadHInfo, XfrmSadInfoAttrs,
        XfrmStateDelGetMessage, XfrmStateFlushMessage, XfrmStateModifyMessage,
    },
    stats::XfrmStats,
    user_acquire::XfrmUserAcquire,
    user_expire::XfrmUserExpire,
    user_mapping::XfrmUserMapping,
    user_migrate_state::{XfrmMigrateStateFlags, XfrmUserMigrateState},
    user_polexpire::XfrmUserPolicyExpire,
    user_policy_default::{XfrmUserPolicyDefault, XfrmUserPolicyDefaultAction},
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
