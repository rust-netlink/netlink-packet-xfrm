// SPDX-License-Identifier: MIT

pub mod address;
pub mod async_event_id;
pub mod id;
pub mod lifetime;
mod message;
pub mod monitor;
pub mod nlas;
pub mod policy;
pub mod selector;
pub mod state;
pub mod stats;
pub mod user_acquire;
pub mod user_expire;
pub mod user_mapping;
pub mod user_polexpire;
pub mod user_policy_default;
pub mod user_policy_id;
pub mod user_policy_info;
pub mod user_policy_type;
pub mod user_report;
pub mod user_sa_id;
pub mod user_sa_info;
pub mod user_spi_info;

pub(crate) use self::{
    address::XFRM_ADDRESS_LEN,
    id::XFRM_ID_LEN,
    lifetime::{XFRM_LIFETIME_CONFIG_LEN, XFRM_LIFETIME_LEN},
    nlas::user_template::XFRM_USER_TEMPLATE_LEN,
    selector::XFRM_SELECTOR_LEN,
    stats::XFRM_STATS_LEN,
    user_policy_info::XFRM_USER_POLICY_INFO_LEN,
    user_sa_id::XFRM_USER_SA_ID_LEN,
    user_sa_info::XFRM_USER_SA_INFO_LEN,
};
pub use self::{
    address::{Address, AddressBuffer},
    async_event_id::{
        AsyncEventId, AsyncEventIdBuffer, XFRM_AE_CE, XFRM_AE_CR, XFRM_AE_CU,
        XFRM_AE_ETHR, XFRM_AE_LVAL, XFRM_AE_RTHR, XFRM_AE_RVAL, XFRM_AE_UNSPEC,
    },
    id::{Id, IdBuffer},
    lifetime::{
        Lifetime, LifetimeBuffer, LifetimeConfig, LifetimeConfigBuffer,
        XFRM_INF,
    },
    message::XfrmMessage,
    monitor::{
        AcquireMessage, ExpireMessage, GetAsyncEventMessage, MappingMessage,
        MigrateMessage, NewAsyncEventMessage, PolicyExpireMessage,
        ReportMessage,
    },
    nlas::{
        AddressFilter, AddressFilterBuffer, Alg, AlgAead, AlgAeadBuffer,
        AlgAuth, AlgAuthBuffer, AlgBuffer, EncapTmpl, EncapTmplBuffer, Mark,
        MarkBuffer, Replay, ReplayBuffer, ReplayEsn, ReplayEsnBuffer,
        SecurityCtx, SecurityCtxBuffer, UserKmAddress, UserKmAddressBuffer,
        UserMigrate, UserMigrateBuffer, UserOffloadDev, UserOffloadDevBuffer,
        UserTemplate, UserTemplateBuffer, XfrmAttrs, TCP_ENCAP_ESPINTCP,
        UDP_ENCAP_ESPINUDP, UDP_ENCAP_ESPINUDP_NON_IKE, XFRM_ALG_AEAD_NAME_LEN,
        XFRM_ALG_AUTH_NAME_LEN, XFRM_ALG_NAME_LEN, XFRM_OFFLOAD_INBOUND,
        XFRM_OFFLOAD_IPV6, XFRM_SA_XFLAG_DONT_ENCAP_DSCP,
        XFRM_SA_XFLAG_OSEQ_MAY_WRAP, XFRM_SC_ALG_RESERVED, XFRM_SC_ALG_SELINUX,
        XFRM_SC_DOI_LSM, XFRM_SC_DOI_RESERVED,
    },
    policy::{
        DefaultMessage, GetSpdInfoMessage, NewSpdInfoMessage, SpdInfoAttrs,
    },
    selector::{
        Selector, SelectorBuffer, IPPROTO_AH, IPPROTO_COMP, IPPROTO_DCCP,
        IPPROTO_DSTOPTS, IPPROTO_ESP, IPPROTO_GRE, IPPROTO_ICMP,
        IPPROTO_ICMPV6, IPPROTO_MH, IPPROTO_ROUTING, IPPROTO_SCTP, IPPROTO_TCP,
        IPPROTO_UDP, IPSEC_PROTO_ANY,
    },
    state::{
        AllocSpiMessage, GetDumpMessage, GetSadInfoMessage, NewSadInfoMessage,
        SadInfoAttrs,
    },
    stats::{Stats, StatsBuffer},
    user_acquire::{UserAcquire, UserAcquireBuffer},
    user_expire::{UserExpire, UserExpireBuffer},
    user_mapping::{UserMapping, UserMappingBuffer},
    user_polexpire::{UserPolicyExpire, UserPolicyExpireBuffer},
    user_policy_default::{
        UserPolicyDefault, UserPolicyDefaultBuffer, XFRM_USERPOLICY_ACCEPT,
        XFRM_USERPOLICY_BLOCK, XFRM_USERPOLICY_UNSPEC,
    },
    user_policy_id::{UserPolicyId, UserPolicyIdBuffer},
    user_policy_info::{
        UserPolicyInfo, UserPolicyInfoBuffer, XFRM_POLICY_ALLOW,
        XFRM_POLICY_BLOCK, XFRM_POLICY_FWD, XFRM_POLICY_ICMP, XFRM_POLICY_IN,
        XFRM_POLICY_LOCALOK, XFRM_POLICY_OUT, XFRM_SHARE_ANY,
        XFRM_SHARE_SESSION, XFRM_SHARE_UNIQUE, XFRM_SHARE_USER,
    },
    user_policy_type::{
        UserPolicyType, UserPolicyTypeBuffer, XFRM_POLICY_TYPE_ANY,
        XFRM_POLICY_TYPE_MAIN, XFRM_POLICY_TYPE_SUB,
    },
    user_report::{UserReport, UserReportBuffer},
    user_sa_id::{UserSaId, UserSaIdBuffer},
    user_sa_info::{
        UserSaInfo, UserSaInfoBuffer, XFRM_MODE_BEET, XFRM_MODE_IN_TRIGGER,
        XFRM_MODE_ROUTEOPTIMIZATION, XFRM_MODE_TRANSPORT, XFRM_MODE_TUNNEL,
        XFRM_STATE_AF_UNSPEC, XFRM_STATE_ALIGN4, XFRM_STATE_DECAP_DSCP,
        XFRM_STATE_ESN, XFRM_STATE_ICMP, XFRM_STATE_NOECN,
        XFRM_STATE_NOPMTUDISC, XFRM_STATE_WILDRECV,
    },
    user_spi_info::{UserSpiInfo, UserSpiInfoBuffer},
};

#[cfg(test)]
mod tests;
#[cfg(test)]
#[macro_use]
extern crate lazy_static;
