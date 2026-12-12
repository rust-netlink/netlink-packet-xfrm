// SPDX-License-Identifier: MIT

#![warn(missing_docs)]

//! The `netlink-packet-xfrm` crate decodes and encodes Linux XFRM netlink
//! messages into Rust data types.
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
//! [`XfrmMessage::Other`] with an [`OpaqueMessage`] so they can be emitted
//! unchanged. Bytes after a message's fixed header are parsed into that
//! message's attribute list. Netlink message alignment padding is treated as
//! wire framing and is never exposed as message data. State and policy dump
//! requests share [`GetDumpMessage`].
//!
//! # Example
//!
//! ```
//! use netlink_packet_xfrm::{OpaqueMessage, XfrmMessage, XfrmMessageType};
//!
//! let message =
//!     XfrmMessage::Other(OpaqueMessage::new(0xffff, vec![1, 2, 3]));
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
    address::Address,
    async_event_id::{AsyncEventId, XfrmAsyncEventFlags},
    get_dump::GetDumpMessage,
    id::Id,
    lifetime::{Lifetime, LifetimeConfig, XFRM_INF},
    message::{OpaqueMessage, XfrmMessage},
    message_type::XfrmMessageType,
    monitor::{
        AcquireMessage, ExpireMessage, GetAsyncEventMessage, MappingMessage,
        MigrateMessage, NewAsyncEventMessage, PolicyExpireMessage,
        ReportMessage,
    },
    multicast_group::XfrmMulticastGroup,
    nlas::{
        AddressFilter, Alg, AlgAead, AlgAuth, AlgName, EncapTmpl, Mark, Replay,
        ReplayEsn, SecurityCtx, UserKmAddress, UserMigrate, UserOffloadDev,
        UserTemplate, XfrmAttribute, XfrmEncapType, XfrmOffloadFlags,
        XfrmSaExtraFlags, XfrmSecurityCtxAlg, XfrmSecurityCtxDoi,
        XFRM_ALG_AEAD_NAME_LEN, XFRM_ALG_AUTH_NAME_LEN, XFRM_ALG_NAME_LEN,
    },
    policy::{
        DefaultMessage, GetSpdInfoMessage, NewSpdInfoMessage,
        PolicyDelGetMessage, PolicyFlushMessage, PolicyModifyMessage, SpdHInfo,
        SpdHThresh, SpdInfo, SpdInfoAttrs,
    },
    selector::{
        Selector, IPPROTO_AH, IPPROTO_COMP, IPPROTO_DCCP, IPPROTO_DSTOPTS,
        IPPROTO_ESP, IPPROTO_GRE, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_MH,
        IPPROTO_ROUTING, IPPROTO_SCTP, IPPROTO_TCP, IPPROTO_UDP,
        IPSEC_PROTO_ANY,
    },
    state::{
        AllocSpiMessage, GetSadInfoMessage, MigrateStateMessage,
        NewSadInfoMessage, SadHInfo, SadInfoAttrs, StateDelGetMessage,
        StateFlushMessage, StateModifyMessage,
    },
    stats::Stats,
    user_acquire::UserAcquire,
    user_expire::UserExpire,
    user_mapping::UserMapping,
    user_migrate_state::{UserMigrateState, XfrmMigrateStateFlags},
    user_polexpire::UserPolicyExpire,
    user_policy_default::{UserPolicyDefault, XfrmUserPolicyDefaultAction},
    user_policy_id::UserPolicyId,
    user_policy_info::{
        UserPolicyInfo, XfrmPolicyAction, XfrmPolicyDirection, XfrmPolicyFlags,
        XfrmPolicyShare,
    },
    user_policy_type::{UserPolicyType, XfrmPolicyType},
    user_report::UserReport,
    user_sa_id::UserSaId,
    user_sa_info::{UserSaInfo, XfrmMode, XfrmSaDirection, XfrmStateFlags},
    user_spi_info::UserSpiInfo,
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
