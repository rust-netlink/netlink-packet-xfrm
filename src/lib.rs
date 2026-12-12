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
    async_event_id::{
        AsyncEventId, XFRM_AE_CE, XFRM_AE_CR, XFRM_AE_CU, XFRM_AE_ETHR,
        XFRM_AE_LVAL, XFRM_AE_RTHR, XFRM_AE_RVAL, XFRM_AE_UNSPEC,
    },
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
        UserTemplate, XfrmAttribute, TCP_ENCAP_ESPINTCP, UDP_ENCAP_ESPINUDP,
        UDP_ENCAP_ESPINUDP_NON_IKE, XFRM_ALG_AEAD_NAME_LEN,
        XFRM_ALG_AUTH_NAME_LEN, XFRM_ALG_NAME_LEN, XFRM_OFFLOAD_INBOUND,
        XFRM_OFFLOAD_IPV6, XFRM_OFFLOAD_PACKET, XFRM_SA_XFLAG_DONT_ENCAP_DSCP,
        XFRM_SA_XFLAG_OSEQ_MAY_WRAP, XFRM_SC_ALG_RESERVED, XFRM_SC_ALG_SELINUX,
        XFRM_SC_DOI_LSM, XFRM_SC_DOI_RESERVED,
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
    user_policy_default::{
        UserPolicyDefault, XFRM_USERPOLICY_ACCEPT, XFRM_USERPOLICY_BLOCK,
        XFRM_USERPOLICY_UNSPEC,
    },
    user_policy_id::UserPolicyId,
    user_policy_info::{
        UserPolicyInfo, XFRM_POLICY_ALLOW, XFRM_POLICY_BLOCK,
        XFRM_POLICY_CPU_ACQUIRE, XFRM_POLICY_FWD, XFRM_POLICY_ICMP,
        XFRM_POLICY_IN, XFRM_POLICY_LOCALOK, XFRM_POLICY_MASK, XFRM_POLICY_MAX,
        XFRM_POLICY_OUT, XFRM_SHARE_ANY, XFRM_SHARE_SESSION, XFRM_SHARE_UNIQUE,
        XFRM_SHARE_USER,
    },
    user_policy_type::{
        UserPolicyType, XFRM_POLICY_TYPE_ANY, XFRM_POLICY_TYPE_MAIN,
        XFRM_POLICY_TYPE_MAX, XFRM_POLICY_TYPE_SUB,
    },
    user_report::UserReport,
    user_sa_id::UserSaId,
    user_sa_info::{
        UserSaInfo, XFRM_MODE_BEET, XFRM_MODE_IN_TRIGGER, XFRM_MODE_IPTFS,
        XFRM_MODE_MAX, XFRM_MODE_ROUTEOPTIMIZATION, XFRM_MODE_TRANSPORT,
        XFRM_MODE_TUNNEL, XFRM_SA_DIR_IN, XFRM_SA_DIR_OUT,
        XFRM_STATE_AF_UNSPEC, XFRM_STATE_ALIGN4, XFRM_STATE_DECAP_DSCP,
        XFRM_STATE_ESN, XFRM_STATE_ICMP, XFRM_STATE_NOECN,
        XFRM_STATE_NOPMTUDISC, XFRM_STATE_WILDRECV,
    },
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
