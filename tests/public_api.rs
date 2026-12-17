// SPDX-License-Identifier: MIT

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netlink_packet_core::{NetlinkMessagePayload, Parseable};
use netlink_packet_xfrm::{
    DecodeError, DecodeErrorKind, DefaultMessage, DefaultNla, EncodeError,
    EncodeErrorKind, IpProtocol, XfrmAcquireMessage, XfrmAddress,
    XfrmAddressFamily, XfrmAddressFilter, XfrmAlg, XfrmAlgAead, XfrmAlgAuth,
    XfrmAlgName, XfrmAllocSpiMessage, XfrmAsyncEventFlags, XfrmAsyncEventId,
    XfrmAttribute, XfrmEncapTmpl, XfrmEncapType, XfrmExpireMessage,
    XfrmGetAsyncEventMessage, XfrmGetDumpMessage, XfrmGetSadInfoMessage,
    XfrmGetSpdInfoMessage, XfrmId, XfrmInfoFlags, XfrmIpProtocol, XfrmLifetime,
    XfrmLifetimeConfig, XfrmMappingMessage, XfrmMark, XfrmMessage,
    XfrmMessageType, XfrmMigrateMessage, XfrmMigrateStateFlags,
    XfrmMigrateStateMessage, XfrmMode, XfrmMulticastGroup,
    XfrmNewAsyncEventMessage, XfrmNewSadInfoMessage, XfrmNewSpdInfoMessage,
    XfrmOffloadFlags, XfrmPolicyAction, XfrmPolicyDefaultAction,
    XfrmPolicyDefaultMessage, XfrmPolicyDelGetMessage, XfrmPolicyDirection,
    XfrmPolicyExpireMessage, XfrmPolicyFlags, XfrmPolicyFlushMessage,
    XfrmPolicyModifyMessage, XfrmPolicyShare, XfrmPolicyType, XfrmReplay,
    XfrmReplayEsn, XfrmReportMessage, XfrmSaDirection, XfrmSaExtraFlags,
    XfrmSadHInfo, XfrmSadInfoAttribute, XfrmSecurityCtx, XfrmSecurityCtxAlg,
    XfrmSecurityCtxDoi, XfrmSelector, XfrmSpdHInfo, XfrmSpdHThresh,
    XfrmSpdInfo, XfrmSpdInfoAttribute, XfrmStateDelGetMessage,
    XfrmStateFilterProtocol, XfrmStateFlags, XfrmStateFlushMessage,
    XfrmStateModifyMessage, XfrmStateProtocol, XfrmStats, XfrmUserAcquire,
    XfrmUserExpire, XfrmUserKmAddress, XfrmUserMapping, XfrmUserMigrate,
    XfrmUserMigrateState, XfrmUserOffloadDev, XfrmUserPolicyDefault,
    XfrmUserPolicyExpire, XfrmUserPolicyId, XfrmUserPolicyInfo,
    XfrmUserPolicyType, XfrmUserReport, XfrmUserSaId, XfrmUserSaInfo,
    XfrmUserSpiInfo, XfrmUserTemplate,
};

#[test]
fn public_values_are_constructible() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
    let ipv6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let ip4 = IpAddr::V4(ipv4);
    let ip6 = IpAddr::V6(ipv6);

    let _: XfrmAddress = XfrmAddress::from(ipv4);
    let _: XfrmAddress = XfrmAddress::from(ipv6);
    let _: XfrmAddress = XfrmAddress::from(ip4);
    let _: XfrmAddress = ipv4.into();
    let _: XfrmAddress = ipv6.into();
    let _: XfrmAddress = ip4.into();
    let _: XfrmAddress = "192.0.2.1".parse().unwrap();

    assert_eq!(
        XfrmAddressFamily::from(libc::AF_INET as u16),
        XfrmAddressFamily::Inet
    );
    assert_eq!(u16::from(XfrmAddressFamily::Inet6), libc::AF_INET6 as u16);
    assert_eq!(
        XfrmAddressFamily::from(0xffff),
        XfrmAddressFamily::Other(0xffff)
    );

    assert_eq!(XfrmIpProtocol::default(), XfrmIpProtocol::Wildcard);
    assert_eq!(XfrmIpProtocol::from(0), XfrmIpProtocol::Wildcard);
    assert_eq!(
        XfrmIpProtocol::from(IpProtocol::Hopopts),
        XfrmIpProtocol::Wildcard
    );
    assert_eq!(u8::try_from(XfrmIpProtocol::Wildcard).unwrap(), 0);
    assert_eq!(
        XfrmIpProtocol::from(255),
        XfrmIpProtocol::Protocol(IpProtocol::Raw)
    );
    assert_eq!(
        u8::try_from(XfrmIpProtocol::Protocol(IpProtocol::Raw)).unwrap(),
        255
    );
    let _ = XfrmIpProtocol::Protocol(IpProtocol::Tcp);

    let _ = XfrmStateProtocol::Unspec;
    let _ = XfrmStateProtocol::Ah;
    let _ = XfrmStateProtocol::Esp;
    let _ = XfrmStateProtocol::Comp;
    let _ = XfrmStateProtocol::Routing;
    let _ = XfrmStateProtocol::DestinationOptions;
    let _ = XfrmStateProtocol::Other(1);
    assert_eq!(XfrmStateProtocol::from(0), XfrmStateProtocol::Unspec);
    assert_eq!(XfrmStateProtocol::from(43), XfrmStateProtocol::Routing);
    assert_eq!(
        XfrmStateProtocol::from(60),
        XfrmStateProtocol::DestinationOptions
    );
    assert_eq!(u8::from(XfrmStateProtocol::Esp), 50);
    assert_eq!(u8::from(XfrmStateProtocol::Other(0xfe)), 0xfe);

    let _ = XfrmStateFilterProtocol::Wildcard;
    let _ = XfrmStateFilterProtocol::IpsecAny;
    let _ = XfrmStateFilterProtocol::Ah;
    let _ = XfrmStateFilterProtocol::Esp;
    let _ = XfrmStateFilterProtocol::Comp;
    let _ = XfrmStateFilterProtocol::Routing;
    let _ = XfrmStateFilterProtocol::DestinationOptions;
    let _ = XfrmStateFilterProtocol::Other(1);
    assert_eq!(
        XfrmStateFilterProtocol::from(0),
        XfrmStateFilterProtocol::Wildcard
    );
    assert_eq!(
        XfrmStateFilterProtocol::from(255),
        XfrmStateFilterProtocol::IpsecAny
    );
    assert_eq!(u8::from(XfrmStateFilterProtocol::IpsecAny), 255);
    assert_eq!(u8::from(XfrmStateFilterProtocol::Other(0xfd)), 0xfd);

    let _: XfrmAlgName = XfrmAlgName::new("cbc(aes)").unwrap();
    let _: XfrmAlgName = [0u8; XfrmAlgName::LEN].into();
    let _ = XfrmAlgName::LEN;

    let alg = XfrmAlg::new("cbc(aes)", &[0x11; 16]).unwrap();
    assert_eq!(alg.alg_key_len(), 128);
    let aead = XfrmAlgAead::new("rfc4106(gcm(aes))", &[0x11; 16], 128).unwrap();
    assert_eq!(aead.alg_key_len(), 128);
    let auth = XfrmAlgAuth::new("hmac(sha1)", &[0x11; 16], 96).unwrap();
    assert_eq!(auth.alg_key_len(), 128);

    assert!(XfrmSelector::new(ip4, 24, ip6, 64).is_err());
    let mut selector = XfrmSelector::new(ip4, 24, ip4, 24)
        .unwrap()
        .with_protocol(XfrmIpProtocol::Protocol(IpProtocol::Tcp))
        .with_source_port(12345)
        .with_destination_port(443)
        .with_ifindex(2)
        .with_user(1000);
    selector = selector.with_source_prefix(ip4, 24);
    selector = selector.with_destination_prefix(ip4, 24);
    assert_eq!(selector.family, XfrmAddressFamily::Inet);
    assert_eq!(selector.protocol, XfrmIpProtocol::Protocol(IpProtocol::Tcp));
    assert_eq!(XfrmSelector::default().protocol, XfrmIpProtocol::Wildcard);

    let mut address_filter = XfrmAddressFilter::default();
    address_filter.prefixlen_s = 24;
    address_filter.prefixlen_d = 24;
    address_filter = address_filter.with_source_prefix(ip4, 24);
    address_filter = address_filter.with_destination_prefix(ip4, 24);
    assert_eq!(address_filter.family, XfrmAddressFamily::Inet);

    let mut sa = XfrmUserSaInfo::new(ip4, ip4)
        .unwrap()
        .with_selector(selector)
        .with_spi(0x100)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_reqid(1)
        .with_seq(2)
        .with_replay_window(32)
        .with_flags(XfrmStateFlags::Esn)
        .with_lifetime_cfg(XfrmLifetimeConfig::default())
        .with_lifetime_cur(XfrmLifetime::default())
        .with_stats(XfrmStats::default());
    sa = sa.with_source(ip4);
    sa = sa.with_destination(ip4);
    assert_eq!(sa.family, XfrmAddressFamily::Inet);
    assert_eq!(XfrmLifetimeConfig::INFINITE, u64::MAX);

    let _: XfrmId = XfrmId::default();
    let _: XfrmStats = XfrmStats::default();
    let _: XfrmLifetime = XfrmLifetime::default();
    let _: XfrmLifetimeConfig = XfrmLifetimeConfig::default();

    let policy = XfrmUserPolicyInfo::new(selector)
        .with_direction(XfrmPolicyDirection::Out)
        .with_action(XfrmPolicyAction::Allow)
        .with_flags(XfrmPolicyFlags::LocalOk)
        .with_share(XfrmPolicyShare::Any)
        .with_priority(10)
        .with_index(1)
        .with_lifetime_cfg(XfrmLifetimeConfig::default())
        .with_lifetime_cur(XfrmLifetime::default());
    assert_eq!(policy.direction, XfrmPolicyDirection::Out);

    let mut policy_id = XfrmUserPolicyId::default();
    policy_id.index = 1;
    policy_id.direction = XfrmPolicyDirection::In;
    assert_eq!(policy_id.index, 1);
    assert_eq!(policy_id.direction, XfrmPolicyDirection::In);

    let sa_id = XfrmUserSaId::default().with_destination(ip4);
    assert_eq!(sa_id.family, XfrmAddressFamily::Inet);

    let mut spi_info = XfrmUserSpiInfo::default();
    spi_info.set_protocol(XfrmStateProtocol::Comp).unwrap();
    spi_info.set_spi_range(0x100, 0xffff).unwrap();

    let mut security_ctx = XfrmSecurityCtx::default();
    security_ctx
        .set_context(b"system_u:object_r:ipsec_spd_t:s0")
        .unwrap();
    security_ctx.ctx_alg = XfrmSecurityCtxAlg::Selinux;
    security_ctx.ctx_doi = XfrmSecurityCtxDoi::Lsm;

    let mut policy_type = XfrmUserPolicyType::default();
    policy_type.policy_type = XfrmPolicyType::Sub;
    assert_eq!(policy_type.policy_type, XfrmPolicyType::Sub);

    let mut km_address = XfrmUserKmAddress::default();
    km_address.family = XfrmAddressFamily::Inet;
    km_address.local = XfrmAddress::from(ip4);
    km_address.remote = XfrmAddress::from(ip4);
    assert_eq!(km_address.family, XfrmAddressFamily::Inet);
    assert_eq!(km_address.local, XfrmAddress::from(ip4));
    assert_eq!(km_address.remote, XfrmAddress::from(ip4));

    let mut migrate = XfrmUserMigrate::default();
    migrate.old_family = XfrmAddressFamily::Inet;
    migrate.new_family = XfrmAddressFamily::Inet;
    migrate.protocol = XfrmStateProtocol::Esp;
    migrate.mode = XfrmMode::Tunnel;
    assert_eq!(migrate.old_family, XfrmAddressFamily::Inet);
    assert_eq!(migrate.new_family, XfrmAddressFamily::Inet);
    assert_eq!(migrate.protocol, XfrmStateProtocol::Esp);
    assert_eq!(migrate.mode, XfrmMode::Tunnel);

    let mut migrate_state = XfrmUserMigrateState::default();
    migrate_state.new_selector = selector;
    migrate_state.new_family = XfrmAddressFamily::Inet;
    migrate_state.flags = XfrmMigrateStateFlags::ClearOffload
        | XfrmMigrateStateFlags::UpdateH2hSelector;
    assert_eq!(migrate_state.new_selector, selector);
    assert_eq!(migrate_state.new_family, XfrmAddressFamily::Inet);
    assert_eq!(
        migrate_state.flags,
        XfrmMigrateStateFlags::ClearOffload
            | XfrmMigrateStateFlags::UpdateH2hSelector
    );

    let template = XfrmUserTemplate::default()
        .with_source(ip4)
        .with_destination(ip4)
        .with_optional(true)
        .with_optional(false)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_spi(0x100)
        .with_reqid(1);
    assert_eq!(template.family, XfrmAddressFamily::Inet);
    assert_eq!(template.saddr, XfrmAddress::from(ip4));
    assert_eq!(template.id.daddr, XfrmAddress::from(ip4));
    assert_eq!(template.id.protocol, XfrmStateProtocol::Esp);
    assert_eq!(template.id.spi, 0x100);
    assert_eq!(template.mode, XfrmMode::Tunnel);
    assert!(!template.optional);
    assert_eq!(template.reqid, 1);

    let mut expire = XfrmUserExpire::default();
    expire.hard = true;
    assert!(expire.hard);
    let mut policy_expire = XfrmUserPolicyExpire::default();
    policy_expire.policy = policy;
    policy_expire.hard = true;
    assert_eq!(policy_expire.policy, policy);
    assert!(policy_expire.hard);

    let mut esn = XfrmReplayEsn::default();
    esn.bmp_len = 1;
    esn.bmp = vec![0];
    esn.replay_window = 32;

    let _: XfrmAsyncEventFlags = XfrmAsyncEventFlags::ReplayThreshold
        | XfrmAsyncEventFlags::ReplayValue
        | XfrmAsyncEventFlags::LifetimeValue
        | XfrmAsyncEventFlags::ExpiryTimerThreshold
        | XfrmAsyncEventFlags::ReplayUpdate
        | XfrmAsyncEventFlags::TimerExpiry
        | XfrmAsyncEventFlags::PolicyUpdate;
    let mut async_event_id = XfrmAsyncEventId::default();
    async_event_id.sa_id = sa_id;
    async_event_id.flags = XfrmAsyncEventFlags::ReplayThreshold;
    assert_eq!(async_event_id.sa_id, sa_id);
    assert_eq!(async_event_id.flags, XfrmAsyncEventFlags::ReplayThreshold);

    let _ = XfrmStateFlags::NoEcn
        | XfrmStateFlags::DecapDscp
        | XfrmStateFlags::NoPmtuDisc
        | XfrmStateFlags::WildRecv
        | XfrmStateFlags::Icmp
        | XfrmStateFlags::AfUnspec
        | XfrmStateFlags::Align4
        | XfrmStateFlags::Esn;
    let _ = XfrmPolicyFlags::LocalOk
        | XfrmPolicyFlags::Icmp
        | XfrmPolicyFlags::CpuAcquire;
    let _ = XfrmSaExtraFlags::DontEncapDscp | XfrmSaExtraFlags::OseqMayWrap;
    let _ = XfrmOffloadFlags::Ipv6
        | XfrmOffloadFlags::Inbound
        | XfrmOffloadFlags::Packet;

    let _ = XfrmPolicyType::Main;
    let _ = XfrmPolicyType::Sub;
    let _ = XfrmPolicyType::Any;
    let _ = XfrmPolicyType::Other(1);
    let _ = XfrmPolicyDirection::In;
    let _ = XfrmPolicyDirection::Out;
    let _ = XfrmPolicyDirection::Forward;
    let _ = XfrmPolicyDirection::Other(1);
    let _ = XfrmPolicyAction::Allow;
    let _ = XfrmPolicyAction::Block;
    let _ = XfrmPolicyAction::Other(1);
    let _ = XfrmPolicyShare::Any;
    let _ = XfrmPolicyShare::Session;
    let _ = XfrmPolicyShare::User;
    let _ = XfrmPolicyShare::Unique;
    let _ = XfrmPolicyShare::Other(1);
    let _ = XfrmMode::Transport;
    let _ = XfrmMode::Tunnel;
    let _ = XfrmMode::RouteOptimization;
    let _ = XfrmMode::InTrigger;
    let _ = XfrmMode::Beet;
    let _ = XfrmMode::Iptfs;
    let _ = XfrmMode::Other(1);
    let _ = XfrmSaDirection::In;
    let _ = XfrmSaDirection::Out;
    let _ = XfrmSaDirection::Other(1);
    let _ = XfrmEncapType::Unspec;
    let _ = XfrmEncapType::EspInUdpNonIke;
    let _ = XfrmEncapType::EspInUdp;
    let _ = XfrmEncapType::EspInTcp;
    let _ = XfrmEncapType::Other(1);
    let _ = XfrmPolicyDefaultAction::Unspec;
    let _ = XfrmPolicyDefaultAction::Block;
    let _ = XfrmPolicyDefaultAction::Accept;
    let _ = XfrmPolicyDefaultAction::Other(1);
    let mut policy_default = XfrmUserPolicyDefault::default();
    policy_default.input = XfrmPolicyDefaultAction::Accept;
    assert_eq!(policy_default.input, XfrmPolicyDefaultAction::Accept);
    let _ = XfrmPolicyDefaultMessage::new(policy_default);

    let _ = XfrmEncapTmpl::default();
    let _ = XfrmMark::default();
    assert_eq!(
        XfrmStateFlushMessage::WILDCARD,
        XfrmStateFilterProtocol::Wildcard
    );
    let _ = XfrmReplay::default();
    let mapping_message = XfrmMappingMessage::new(XfrmUserMapping::default());
    assert_eq!(mapping_message.mapping, XfrmUserMapping::default());
    let _ = XfrmUserReport::default();
    let _ = XfrmUserAcquire::default();
    let _ = XfrmUserOffloadDev::default();
    let _ = XfrmSpdInfo::default();
    let _ = XfrmSpdHInfo::default();
    let _ = XfrmSpdHThresh::default();
    let _ = XfrmSadHInfo::default();

    let _ = XfrmAttribute::AddressFilter(XfrmAddressFilter::default());
    let _ = XfrmAttribute::AuthenticationAlg(alg);
    let _ = XfrmAttribute::AuthenticationAlgTrunc(auth);
    let _ = XfrmAttribute::CareOfAddress(XfrmAddress::default());
    let _ =
        XfrmAttribute::CompressionAlg(XfrmAlg::new("deflate", &[]).unwrap());
    let _ = XfrmAttribute::EncapsulationTemplate(XfrmEncapTmpl::default());
    let _ =
        XfrmAttribute::EncryptionAlg(XfrmAlg::new("cbc(aes)", &[]).unwrap());
    let _ = XfrmAttribute::EncryptionAlgAead(aead);
    let _ = XfrmAttribute::ExpiryTimerThreshold(0);
    let _ = XfrmAttribute::SaExtraFlags(XfrmSaExtraFlags::DontEncapDscp);
    let _ = XfrmAttribute::IfId(0);
    let _ = XfrmAttribute::IptfsDontFrag;
    let _ = XfrmAttribute::IptfsDropTime(0);
    let _ = XfrmAttribute::IptfsInitDelay(0);
    let _ = XfrmAttribute::IptfsMaxQueueSize(0);
    let _ = XfrmAttribute::IptfsPacketSize(0);
    let _ = XfrmAttribute::IptfsReorderWindow(0);
    let _ = XfrmAttribute::KmAddress(XfrmUserKmAddress::default());
    let _ = XfrmAttribute::LastUsed(0);
    let _ = XfrmAttribute::LifetimeValue(XfrmLifetime::default());
    let _ = XfrmAttribute::MappingTimerThreshold(0);
    let _ = XfrmAttribute::Mark(XfrmMark::default());
    let _ = XfrmAttribute::SetMarkMask(0);
    let _ = XfrmAttribute::SetMark(0);
    let _ = XfrmAttribute::Migrate(vec![XfrmUserMigrate::default()]);
    let _ = XfrmAttribute::NatKeepaliveInterval(0);
    let _ = XfrmAttribute::OffloadDevice(XfrmUserOffloadDev::default());
    let _ = XfrmAttribute::PolicyInfo(XfrmUserPolicyInfo::default());
    let _ = XfrmAttribute::PolicyType(XfrmUserPolicyType::default());
    let _ = XfrmAttribute::Protocol(XfrmStateFilterProtocol::IpsecAny);
    let _ = XfrmAttribute::ReplayValue(XfrmReplay::default());
    let _ = XfrmAttribute::ReplayEsnValue(XfrmReplayEsn::default());
    let _ = XfrmAttribute::ReplayThreshold(0);
    let _ = XfrmAttribute::SaDirection(XfrmSaDirection::In);
    let _ = XfrmAttribute::SaInfo(XfrmUserSaInfo::default());
    let _ = XfrmAttribute::SaPcpu(0);
    let _ = XfrmAttribute::SecurityContext(XfrmSecurityCtx::default());
    let _ = XfrmAttribute::SourceAddress(XfrmAddress::default());
    let _ = XfrmAttribute::Template(vec![XfrmUserTemplate::default()]);
    let _ = XfrmAttribute::TfcPadding(0);

    let _ = XfrmSpdInfoAttribute::SpdInfo(XfrmSpdInfo::default());
    let _ = XfrmSpdInfoAttribute::SpdHInfo(XfrmSpdHInfo::default());
    let _ = XfrmSpdInfoAttribute::SpdIpv4HThresh(XfrmSpdHThresh::default());
    let _ = XfrmSpdInfoAttribute::SpdIpv6HThresh(XfrmSpdHThresh::default());
    let _ = XfrmSadInfoAttribute::SadCount(0);
    let _ = XfrmSadInfoAttribute::SadHInfo(XfrmSadHInfo::default());

    let _ = XfrmMulticastGroup::Acquire;
    let _ = XfrmMulticastGroup::Expire;
    let _ = XfrmMulticastGroup::Sa;
    let _ = XfrmMulticastGroup::Policy;
    let _ = XfrmMulticastGroup::AsyncEvents;
    let _ = XfrmMulticastGroup::Report;
    let _ = XfrmMulticastGroup::Migrate;
    let _ = XfrmMulticastGroup::Mapping;
    assert_eq!(u32::from(XfrmMulticastGroup::Mapping), 8);
    assert_eq!(XfrmMulticastGroup::from(8), XfrmMulticastGroup::Mapping);
    assert_eq!(XfrmMulticastGroup::from(9), XfrmMulticastGroup::Other(9));
}

#[test]
fn fixed_payload_types_implement_parseable() {
    fn assert_parseable<T: Parseable<[u8]>>() {}

    assert_parseable::<XfrmAddress>();
    assert_parseable::<XfrmAddressFilter>();
    assert_parseable::<XfrmAlg>();
    assert_parseable::<XfrmAlgAead>();
    assert_parseable::<XfrmAlgAuth>();
    assert_parseable::<XfrmAsyncEventId>();
    assert_parseable::<XfrmEncapTmpl>();
    assert_parseable::<XfrmId>();
    assert_parseable::<XfrmLifetime>();
    assert_parseable::<XfrmLifetimeConfig>();
    assert_parseable::<XfrmMark>();
    assert_parseable::<XfrmReplay>();
    assert_parseable::<XfrmReplayEsn>();
    assert_parseable::<XfrmSadHInfo>();
    assert_parseable::<XfrmSecurityCtx>();
    assert_parseable::<XfrmSelector>();
    assert_parseable::<XfrmSpdHInfo>();
    assert_parseable::<XfrmSpdHThresh>();
    assert_parseable::<XfrmSpdInfo>();
    assert_parseable::<XfrmStats>();
    assert_parseable::<XfrmUserAcquire>();
    assert_parseable::<XfrmUserExpire>();
    assert_parseable::<XfrmUserKmAddress>();
    assert_parseable::<XfrmUserMapping>();
    assert_parseable::<XfrmUserMigrate>();
    assert_parseable::<XfrmUserMigrateState>();
    assert_parseable::<XfrmUserOffloadDev>();
    assert_parseable::<XfrmUserPolicyDefault>();
    assert_parseable::<XfrmUserPolicyExpire>();
    assert_parseable::<XfrmUserPolicyId>();
    assert_parseable::<XfrmUserPolicyInfo>();
    assert_parseable::<XfrmUserPolicyType>();
    assert_parseable::<XfrmUserReport>();
    assert_parseable::<XfrmUserSaId>();
    assert_parseable::<XfrmUserSaInfo>();
    assert_parseable::<XfrmUserSpiInfo>();
    assert_parseable::<XfrmUserTemplate>();
}

#[test]
fn core_reexports_are_public() {
    let _ = DefaultMessage::new(1, Vec::new());
    let _ = DefaultNla::new(1, vec![1, 2, 3]);

    let decode = DecodeError::new(DecodeErrorKind::InvalidValue, "invalid");
    assert_eq!(decode.kind(), DecodeErrorKind::InvalidValue);
    let encode = EncodeError::new(EncodeErrorKind::InvalidValue, "invalid");
    assert_eq!(encode.kind(), EncodeErrorKind::InvalidValue);
}

#[test]
fn new_constructors_are_public() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 1);
    let selector = XfrmSelector::default();
    let policy = XfrmUserPolicyInfo::new(selector);
    let sa_info = XfrmUserSaInfo::default();
    let id = XfrmId::new(ipv4, 0x100, XfrmStateProtocol::Esp);
    assert_eq!(id.daddr, XfrmAddress::from(ipv4));
    let sa_id = XfrmUserSaId::new(ipv4, 0x100, XfrmStateProtocol::Esp);
    let mark = XfrmMark::new(1, 0xffff);
    let policy_id =
        XfrmUserPolicyId::new(selector, 1, XfrmPolicyDirection::Out);
    let migrate_state = XfrmUserMigrateState::new(sa_id)
        .with_new_source(ipv4)
        .with_new_destination(ipv4)
        .with_old_mark(mark)
        .with_new_selector(selector)
        .with_new_reqid(1)
        .with_flags(XfrmMigrateStateFlags::ClearOffload);
    let template = XfrmUserTemplate::default()
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_reqid(1);
    let mut acquire = XfrmUserAcquire::default();
    acquire.id = id;
    acquire.policy = policy;
    let policy_default = XfrmUserPolicyDefault::new(
        XfrmPolicyDefaultAction::Accept,
        XfrmPolicyDefaultAction::Block,
        XfrmPolicyDefaultAction::Unspec,
    );
    let policy_expire = XfrmUserPolicyExpire::new(policy, true);
    let report = XfrmUserReport::new(XfrmStateProtocol::Esp, selector);
    let spi_info = XfrmUserSpiInfo::new(sa_info, 0x100, 0xffff).unwrap();
    let async_id = XfrmAsyncEventId::new(
        sa_id,
        ipv4,
        XfrmAsyncEventFlags::ReplayThreshold,
        1,
    );

    assert_eq!(template.id.protocol, XfrmStateProtocol::Esp);
    assert_eq!(policy_default.input, XfrmPolicyDefaultAction::Accept);

    let _ = XfrmAddress::new([0; 16]);
    let _ = XfrmAddress::from(ipv4);
    let _ = XfrmSelector::new(ipv4, 24, ipv4, 24)
        .unwrap()
        .with_source_prefix(ipv4, 24)
        .with_destination_prefix(ipv4, 24);
    let _ = XfrmAddressFilter::default()
        .with_source_prefix(ipv4, 24)
        .with_destination_prefix(ipv4, 24);
    let _ = XfrmUserSaInfo::new(ipv4, ipv4)
        .unwrap()
        .with_source(ipv4)
        .with_destination(ipv4);
    let _ = XfrmUserSaId::default().with_destination(ipv4);
    let _ = XfrmUserTemplate::default()
        .with_source(ipv4)
        .with_destination(ipv4);
    let _ = XfrmAddressFilter::new(ipv4, 24, ipv4, 24).unwrap();
    let _ = XfrmEncapTmpl::new(XfrmEncapType::EspInUdp, 4500, 4501, ipv4);
    let _ = XfrmLifetimeConfig::default()
        .with_byte_limits(1, 2)
        .with_packet_limits(3, 4)
        .with_add_expires(5, 6)
        .with_use_expires(7, 8);
    let _ = XfrmLifetime::new(1, 2, 3, 4);
    let _ = XfrmReplay::new(1, 2, 3);
    let _ = XfrmReplayEsn::new(32)
        .unwrap()
        .with_outbound_sequence(1)
        .with_inbound_sequence(1)
        .with_bitmap(vec![0]);
    assert!(XfrmReplayEsn::new(4097).is_err());
    let _ = XfrmSecurityCtx::new(
        XfrmSecurityCtxAlg::Selinux,
        XfrmSecurityCtxDoi::Lsm,
        b"ctx",
    )
    .unwrap();
    let _ = XfrmUserKmAddress::new(ipv4, ipv4).unwrap();
    let _ = XfrmUserMigrate::default()
        .with_old_source(ipv4)
        .with_old_destination(ipv4)
        .with_new_source(ipv4)
        .with_new_destination(ipv4)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_reqid(1);
    let _ = XfrmUserOffloadDev::new(1, XfrmOffloadFlags::Inbound);
    let mut spd_info = XfrmSpdInfo::default();
    spd_info.incnt = 1;
    assert_eq!(spd_info.incnt, 1);
    let _ = XfrmSpdHInfo::new(1, 2);
    let _ = XfrmSpdHThresh::new(1, 2);
    let _ = XfrmSadHInfo::new(1, 2);
    let _ = XfrmStats::new(1, 2, 3);
    let _ = XfrmUserExpire::new(sa_info, false);
    let mut mapping = XfrmUserMapping::default();
    mapping.id = sa_id;
    mapping.new_sport = 4501;
    assert_eq!(mapping.id, sa_id);
    assert_eq!(mapping.new_sport, 4501);
    let _ = XfrmUserPolicyType::new(XfrmPolicyType::Sub);

    let _ = XfrmAcquireMessage::new(acquire);
    let _ = XfrmAllocSpiMessage::new(spi_info);
    let mut dump = XfrmGetDumpMessage::new(Vec::new());
    dump.attributes
        .push(XfrmAttribute::Protocol(XfrmStateFilterProtocol::Esp));
    assert_eq!(dump.attributes.len(), 1);
    let _ = XfrmMigrateMessage::new(policy_id);
    let _ = XfrmMigrateStateMessage::new(migrate_state);
    let _ = XfrmNewAsyncEventMessage::new(async_id);
    let _ = XfrmNewSadInfoMessage::new(XfrmInfoFlags::empty());
    let _ = XfrmNewSpdInfoMessage::new(XfrmInfoFlags::All);
    let _ = XfrmPolicyDelGetMessage::new(policy_id);
    let _ = XfrmPolicyExpireMessage::new(policy_expire);
    let _ = XfrmPolicyFlushMessage::new(Vec::new());
    let _ = XfrmPolicyModifyMessage::new(policy);
    let _ = XfrmReportMessage::new(report);
    let _ = XfrmStateDelGetMessage::new(sa_id);
    let _ = XfrmStateModifyMessage::new(sa_info);
}

#[test]
fn xfrm_message_variants_and_types_are_public() {
    let cases = [
        (
            XfrmMessage::NewPolicy(XfrmPolicyModifyMessage::default()),
            0x13,
        ),
        (
            XfrmMessage::DelPolicy(XfrmPolicyDelGetMessage::default()),
            0x14,
        ),
        (
            XfrmMessage::GetPolicy(XfrmPolicyDelGetMessage::default()),
            0x15,
        ),
        (
            XfrmMessage::GetDumpPolicy(XfrmGetDumpMessage::default()),
            0x15,
        ),
        (
            XfrmMessage::GetSpdInfo(XfrmGetSpdInfoMessage::default()),
            0x25,
        ),
        (
            XfrmMessage::NewSpdInfo(XfrmNewSpdInfoMessage::default()),
            0x24,
        ),
        (
            XfrmMessage::UpdatePolicy(XfrmPolicyModifyMessage::default()),
            0x19,
        ),
        (
            XfrmMessage::FlushPolicy(XfrmPolicyFlushMessage::default()),
            0x1d,
        ),
        (
            XfrmMessage::SetPolicyDefault(XfrmPolicyDefaultMessage::default()),
            0x27,
        ),
        (
            XfrmMessage::GetPolicyDefault(XfrmPolicyDefaultMessage::default()),
            0x28,
        ),
        (XfrmMessage::NewSa(XfrmStateModifyMessage::default()), 0x10),
        (XfrmMessage::AllocSpi(XfrmAllocSpiMessage::default()), 0x16),
        (XfrmMessage::DelSa(XfrmStateDelGetMessage::default()), 0x11),
        (XfrmMessage::FlushSa(XfrmStateFlushMessage::default()), 0x1c),
        (XfrmMessage::GetSa(XfrmStateDelGetMessage::default()), 0x12),
        (XfrmMessage::GetDumpSa(XfrmGetDumpMessage::default()), 0x12),
        (
            XfrmMessage::GetSadInfo(XfrmGetSadInfoMessage::default()),
            0x23,
        ),
        (
            XfrmMessage::NewSadInfo(XfrmNewSadInfoMessage::default()),
            0x22,
        ),
        (
            XfrmMessage::UpdateSa(XfrmStateModifyMessage::default()),
            0x1a,
        ),
        (XfrmMessage::Acquire(XfrmAcquireMessage::default()), 0x17),
        (XfrmMessage::Expire(XfrmExpireMessage::default()), 0x18),
        (
            XfrmMessage::GetAsyncEvent(XfrmGetAsyncEventMessage::default()),
            0x1f,
        ),
        (
            XfrmMessage::NewAsyncEvent(XfrmNewAsyncEventMessage::default()),
            0x1e,
        ),
        (
            XfrmMessage::PolicyExpire(XfrmPolicyExpireMessage::default()),
            0x1b,
        ),
        (XfrmMessage::Report(XfrmReportMessage::default()), 0x20),
        (XfrmMessage::Mapping(XfrmMappingMessage::default()), 0x26),
        (XfrmMessage::Migrate(XfrmMigrateMessage::default()), 0x21),
        (
            XfrmMessage::MigrateState(XfrmMigrateStateMessage::default()),
            0x29,
        ),
    ];

    for (message, expected) in cases {
        assert_eq!(message.message_type(), expected);
        assert_eq!(
            message.xfrm_message_type(),
            XfrmMessageType::from(expected)
        );
        assert_eq!(NetlinkMessagePayload::message_type(&message), expected);
    }

    assert_eq!(
        XfrmMessageType::from(0x27),
        XfrmMessageType::SetPolicyDefault
    );
    assert_eq!(
        XfrmMessageType::from(0x28),
        XfrmMessageType::GetPolicyDefault
    );

    let other = XfrmMessage::Other(DefaultMessage::new(0xffff, vec![1, 2, 3]));
    assert_eq!(other.message_type(), 0xffff);
    assert_eq!(other.xfrm_message_type(), XfrmMessageType::Other(0xffff));
    assert!(other.is_other());
    assert_eq!(
        XfrmMessageType::from(0xffff),
        XfrmMessageType::Other(0xffff)
    );
}
