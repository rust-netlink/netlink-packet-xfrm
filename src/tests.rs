// SPDX-License-Identifier: MIT

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use netlink_packet_core::*;

use crate::{
    XfrmAddress, XfrmAddressFamily, XfrmAddressFilter, XfrmAlg, XfrmAlgAead,
    XfrmAlgAuth, XfrmAlgName, XfrmAttribute, XfrmEncapTmpl, XfrmEncapType,
    XfrmGetSadInfoMessage, XfrmId, XfrmInfoFlags, XfrmIpProtocol,
    XfrmLifetimeConfig, XfrmMessage, XfrmMessageType, XfrmMode,
    XfrmMulticastGroup, XfrmOffloadFlags, XfrmPolicyAction,
    XfrmPolicyDefaultAction, XfrmPolicyDirection, XfrmPolicyFlags,
    XfrmPolicyShare, XfrmPolicyType, XfrmSaDirection, XfrmSaExtraFlags,
    XfrmSecurityCtx, XfrmSecurityCtxAlg, XfrmSecurityCtxDoi, XfrmSelector,
    XfrmStateFilterProtocol, XfrmStateFlags, XfrmStateFlushMessage,
    XfrmStateProtocol, XfrmUserKmAddress, XfrmUserMapping, XfrmUserMigrate,
    XfrmUserMigrateState, XfrmUserOffloadDev, XfrmUserPolicyDefault,
    XfrmUserPolicyId, XfrmUserPolicyInfo, XfrmUserPolicyType, XfrmUserReport,
    XfrmUserSaId, XfrmUserSaInfo, XfrmUserSpiInfo, XfrmUserTemplate,
};

pub(crate) const AF_INET: XfrmAddressFamily = XfrmAddressFamily::Inet;
pub(crate) const AF_INET6: XfrmAddressFamily = XfrmAddressFamily::Inet6;

#[test]
fn test_public_xfrm_protocol_types() {
    assert_eq!(u16::from(XfrmMessageType::SetPolicyDefault), 0x27);
    assert_eq!(u16::from(XfrmMessageType::GetPolicyDefault), 0x28);
    assert_eq!(u16::from(XfrmMessageType::MigrateState), 0x29);
    assert_eq!(u32::from(XfrmMulticastGroup::Migrate), 7);
    assert_eq!(u32::from(XfrmMulticastGroup::Mapping), 8);

    for value in 0x10u16..=0x29 {
        assert_eq!(u16::from(XfrmMessageType::from(value)), value);
    }
    assert_eq!(
        XfrmMessageType::from(0xffff),
        XfrmMessageType::Other(0xffff)
    );
    assert_eq!(u16::from(XfrmMessageType::Other(0xffff)), 0xffff);
}

#[test]
fn test_ip_protocol_zero_equals_wildcard() {
    use std::{
        collections::hash_map::DefaultHasher,
        hash::{Hash, Hasher},
    };

    let zero = XfrmIpProtocol::Protocol(IpProtocol::from(0));
    assert_eq!(zero, XfrmIpProtocol::Wildcard);
    assert_eq!(XfrmIpProtocol::Wildcard, zero);
    assert_ne!(zero, XfrmIpProtocol::Protocol(IpProtocol::Tcp));

    let hash = |protocol: XfrmIpProtocol| {
        let mut hasher = DefaultHasher::new();
        protocol.hash(&mut hasher);
        hasher.finish()
    };
    assert_eq!(hash(zero), hash(XfrmIpProtocol::Wildcard));
}

#[test]
fn test_address_family_conversions() {
    assert_eq!(
        XfrmAddressFamily::from(libc::AF_UNSPEC as u16),
        XfrmAddressFamily::Unspec
    );
    assert_eq!(
        XfrmAddressFamily::from(libc::AF_INET as u16),
        XfrmAddressFamily::Inet
    );
    assert_eq!(
        XfrmAddressFamily::from(libc::AF_INET6 as u16),
        XfrmAddressFamily::Inet6
    );
    assert_eq!(
        XfrmAddressFamily::from(0xffff),
        XfrmAddressFamily::Other(0xffff)
    );
    assert_eq!(u16::from(XfrmAddressFamily::Unspec), libc::AF_UNSPEC as u16);
    assert_eq!(u16::from(XfrmAddressFamily::Inet), libc::AF_INET as u16);
    assert_eq!(u16::from(XfrmAddressFamily::Inet6), libc::AF_INET6 as u16);
    assert_eq!(u16::from(XfrmAddressFamily::Other(0xffff)), 0xffff);
    assert_eq!(
        XfrmAddressFamily::from(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        XfrmAddressFamily::Inet
    );
    assert_eq!(
        XfrmAddressFamily::from(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        XfrmAddressFamily::Inet6
    );

    let selector = XfrmSelector {
        family: XfrmAddressFamily::Other(0xfffe),
        ..Default::default()
    };
    let mut raw = Vec::new();
    selector.emit(&mut raw).unwrap();
    assert_eq!(
        XfrmSelector::parse(&raw).unwrap().family,
        XfrmAddressFamily::Other(0xfffe)
    );
}

#[test]
fn test_address_setters_accept_ip_types() {
    let v4 = Ipv4Addr::new(192, 0, 2, 1);
    let v6 = Ipv6Addr::from_str("2001:db8::1").unwrap();

    assert_eq!(XfrmAddress::from(v4), XfrmAddress::from(v4));

    let mut selector = XfrmSelector::new(v4, 24, v4, 24).unwrap();
    assert_eq!(selector.family, AF_INET);
    selector = selector.with_source_prefix(v6, 64);
    selector = selector.with_destination_prefix(v6, 64);
    assert_eq!(selector.family, AF_INET6);

    let filter = XfrmAddressFilter::default()
        .with_source_prefix(v4, 24)
        .with_destination_prefix(v4, 24);
    assert_eq!(filter.family, AF_INET);

    let sa = XfrmUserSaInfo::new(v4, v4)
        .unwrap()
        .with_source(v6)
        .with_destination(v6);
    assert_eq!(sa.family, AF_INET6);

    let sa_id = XfrmUserSaId::default().with_destination(v4);
    assert_eq!(sa_id.family, AF_INET);

    let template = XfrmUserTemplate::default()
        .with_source(v4)
        .with_destination(v4);
    assert_eq!(template.family, AF_INET);
    assert_eq!(template.saddr, XfrmAddress::from(v4));
    assert_eq!(template.id.daddr, XfrmAddress::from(v4));
}

#[test]
fn test_multicast_group_conversions() {
    let groups = [
        (1, XfrmMulticastGroup::Acquire),
        (2, XfrmMulticastGroup::Expire),
        (3, XfrmMulticastGroup::Sa),
        (4, XfrmMulticastGroup::Policy),
        (5, XfrmMulticastGroup::AsyncEvents),
        (6, XfrmMulticastGroup::Report),
        (7, XfrmMulticastGroup::Migrate),
        (8, XfrmMulticastGroup::Mapping),
    ];
    for (value, expected) in groups {
        assert_eq!(XfrmMulticastGroup::from(value), expected);
        assert_eq!(u32::from(expected), value);
    }
    for value in [0, 9, u32::MAX] {
        assert_eq!(
            XfrmMulticastGroup::from(value),
            XfrmMulticastGroup::Other(value)
        );
        assert_eq!(u32::from(XfrmMulticastGroup::Other(value)), value);
    }
}

#[test]
fn test_xfrm_flags_preserve_unknown_bits() {
    let info_flags = XfrmInfoFlags::from_bits_retain(0x1234);
    let mut raw = Vec::new();
    XfrmGetSadInfoMessage::new(info_flags)
        .emit(&mut raw)
        .unwrap();
    assert_eq!(raw, 0x1234u32.to_ne_bytes());
    assert_eq!(
        XfrmGetSadInfoMessage::parse(&raw).unwrap().flags,
        info_flags
    );
    assert_eq!(XfrmInfoFlags::default(), XfrmInfoFlags::All);
    assert_eq!(XfrmGetSadInfoMessage::default().flags, XfrmInfoFlags::All);

    let state_flags = XfrmStateFlags::NoEcn | XfrmStateFlags::Esn;
    assert_eq!(state_flags.bits(), 0x81);
    let mut raw = Vec::new();
    XfrmUserSaInfo::default()
        .with_flags(state_flags)
        .emit(&mut raw)
        .unwrap();
    assert_eq!(XfrmUserSaInfo::parse(&raw).unwrap().flags, state_flags);

    let policy_flags =
        XfrmPolicyFlags::LocalOk | XfrmPolicyFlags::from_bits_retain(0x80);
    let mut raw = Vec::new();
    XfrmUserPolicyInfo::new(XfrmSelector::default())
        .with_flags(policy_flags)
        .emit(&mut raw)
        .unwrap();
    assert_eq!(XfrmUserPolicyInfo::parse(&raw).unwrap().flags, policy_flags);

    let offload_flags =
        XfrmOffloadFlags::Packet | XfrmOffloadFlags::from_bits_retain(0x80);
    let mut raw = Vec::new();
    XfrmUserOffloadDev {
        ifindex: 1,
        flags: offload_flags,
    }
    .emit(&mut raw)
    .unwrap();
    assert_eq!(
        XfrmUserOffloadDev::parse(&raw).unwrap().flags,
        offload_flags
    );

    let extra_flags = XfrmSaExtraFlags::DontEncapDscp
        | XfrmSaExtraFlags::from_bits_retain(0x8000_0000);
    let attr = XfrmAttribute::SaExtraFlags(extra_flags);
    let mut raw = Vec::new();
    attr.emit(&mut raw).unwrap();
    let parsed = XfrmAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, attr);
}

#[test]
fn test_xfrm_wire_enums_preserve_unknown_values() {
    assert_eq!(u8::from(XfrmMode::Transport), 0);
    assert_eq!(u8::from(XfrmMode::Iptfs), 5);
    assert_eq!(XfrmMode::from(0xfe), XfrmMode::Other(0xfe));
    assert_eq!(u8::from(XfrmMode::Other(0xfe)), 0xfe);

    assert_eq!(u8::from(XfrmPolicyDirection::Out), 1);
    assert_eq!(
        XfrmPolicyDirection::from(0xfd),
        XfrmPolicyDirection::Other(0xfd)
    );
    assert_eq!(u8::from(XfrmPolicyAction::Block), 1);
    assert_eq!(XfrmPolicyAction::from(0xfc), XfrmPolicyAction::Other(0xfc));
    assert_eq!(u8::from(XfrmPolicyShare::Unique), 3);
    assert_eq!(XfrmPolicyShare::from(0xfb), XfrmPolicyShare::Other(0xfb));
    assert_eq!(u8::from(XfrmPolicyType::Any), 255);
    assert_eq!(XfrmPolicyType::from(0xfa), XfrmPolicyType::Other(0xfa));
    assert_eq!(
        XfrmPolicyDefaultAction::from(0xf9),
        XfrmPolicyDefaultAction::Other(0xf9)
    );
    assert_eq!(u8::from(XfrmSaDirection::Out), 2);
    assert_eq!(XfrmSaDirection::from(0xf8), XfrmSaDirection::Other(0xf8));
    assert_eq!(u16::from(XfrmEncapType::Unspec), 0);
    assert_eq!(XfrmEncapType::from(0), XfrmEncapType::Unspec);
    assert_eq!(u16::from(XfrmEncapType::EspInTcp), 7);
    assert_eq!(XfrmEncapType::from(0xfffe), XfrmEncapType::Other(0xfffe));
    assert_eq!(u8::from(XfrmSecurityCtxDoi::Lsm), 1);
    assert_eq!(
        XfrmSecurityCtxDoi::from(0xf7),
        XfrmSecurityCtxDoi::Other(0xf7)
    );
    assert_eq!(u8::from(XfrmSecurityCtxAlg::Selinux), 1);
    assert_eq!(
        XfrmSecurityCtxAlg::from(0xf6),
        XfrmSecurityCtxAlg::Other(0xf6)
    );
    assert_eq!(u8::from(XfrmStateProtocol::Unspec), 0);
    assert_eq!(u8::from(XfrmStateProtocol::Ah), 51);
    assert_eq!(u8::from(XfrmStateProtocol::Esp), 50);
    assert_eq!(u8::from(XfrmStateProtocol::Comp), 108);
    assert_eq!(u8::from(XfrmStateProtocol::Routing), 43);
    assert_eq!(u8::from(XfrmStateProtocol::DestinationOptions), 60);
    assert_eq!(
        XfrmStateProtocol::from(0xef),
        XfrmStateProtocol::Other(0xef)
    );
    assert_eq!(
        XfrmStateFilterProtocol::from(0),
        XfrmStateFilterProtocol::Wildcard
    );
    assert_eq!(
        XfrmStateFilterProtocol::from(u8::MAX),
        XfrmStateFilterProtocol::IpsecAny
    );
    assert_eq!(
        XfrmStateFilterProtocol::from(0xee),
        XfrmStateFilterProtocol::Other(0xee)
    );

    let sa = XfrmUserSaInfo::default().with_mode(XfrmMode::Other(0xfe));
    let mut raw = Vec::new();
    sa.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserSaInfo::parse(&raw).unwrap(), sa);

    let policy = XfrmUserPolicyInfo::new(XfrmSelector::default())
        .with_direction(XfrmPolicyDirection::Other(0xfd))
        .with_action(XfrmPolicyAction::Other(0xfc))
        .with_share(XfrmPolicyShare::Other(0xfb));
    let mut raw = Vec::new();
    policy.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserPolicyInfo::parse(&raw).unwrap(), policy);

    let policy_id = XfrmUserPolicyId {
        direction: XfrmPolicyDirection::Other(0xfa),
        ..Default::default()
    };
    let mut raw = Vec::new();
    policy_id.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserPolicyId::parse(&raw).unwrap(), policy_id);

    let mut policy_type = XfrmUserPolicyType::default();
    policy_type.policy_type = XfrmPolicyType::Other(0xf9);
    let mut raw = Vec::new();
    policy_type.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserPolicyType::parse(&raw).unwrap(), policy_type);

    let policy_default = XfrmUserPolicyDefault {
        input: XfrmPolicyDefaultAction::Other(0xf8),
        forward: XfrmPolicyDefaultAction::Other(0xf7),
        output: XfrmPolicyDefaultAction::Other(0xf6),
    };
    let mut raw = Vec::new();
    policy_default.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserPolicyDefault::parse(&raw).unwrap(), policy_default);

    let encap = XfrmEncapTmpl {
        encap_type: XfrmEncapType::Other(0xfffe),
        ..Default::default()
    };
    let mut raw = Vec::new();
    encap.emit(&mut raw).unwrap();
    assert_eq!(XfrmEncapTmpl::parse(&raw).unwrap(), encap);

    let mut ctx = XfrmSecurityCtx::default();
    ctx.ctx_alg = XfrmSecurityCtxAlg::Other(0xf5);
    ctx.ctx_doi = XfrmSecurityCtxDoi::Other(0xf4);
    let mut raw = Vec::new();
    ctx.emit(&mut raw).unwrap();
    assert_eq!(XfrmSecurityCtx::parse(&raw).unwrap(), ctx);

    let template = XfrmUserTemplate {
        mode: XfrmMode::Other(0xf3),
        share: XfrmPolicyShare::Other(0xf2),
        ..Default::default()
    };
    let mut raw = Vec::new();
    template.emit(&mut raw).unwrap();
    assert_eq!(XfrmUserTemplate::parse(&raw).unwrap(), template);

    let attr = XfrmAttribute::SaDirection(XfrmSaDirection::Other(0xf1));
    let mut raw = Vec::new();
    attr.emit(&mut raw).unwrap();
    let parsed = XfrmAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
    assert_eq!(parsed, attr);
}

#[test]
fn test_network_byte_order_fields_are_host_order() {
    // XfrmId.spi is a __be32 on the wire and host order in the public struct.
    let mut raw = vec![0u8; 24];
    raw[16..20].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    raw[20] = 50;
    let id = XfrmId::parse(&raw).unwrap();
    assert_eq!(id.spi, 0x1234_5678);
    let mut out = Vec::new();
    id.emit(&mut out).unwrap();
    assert_eq!(out, raw);

    // XfrmSelector ports and masks are __be16 on the wire.
    let mut raw = vec![0u8; 56];
    raw[32..34].copy_from_slice(&40003u16.to_be_bytes());
    raw[34..36].copy_from_slice(&0xffffu16.to_be_bytes());
    raw[36..38].copy_from_slice(&20007u16.to_be_bytes());
    raw[38..40].copy_from_slice(&0x00ffu16.to_be_bytes());
    let selector = XfrmSelector::parse(&raw).unwrap();
    assert_eq!(selector.dport, 40003);
    assert_eq!(selector.dport_mask, 0xffff);
    assert_eq!(selector.sport, 20007);
    assert_eq!(selector.sport_mask, 0x00ff);
    let mut out = Vec::new();
    selector.emit(&mut out).unwrap();
    assert_eq!(out, raw);

    // XfrmEncapTmpl ports are __be16 on the wire.
    let mut raw = vec![0u8; 24];
    raw[0..2].copy_from_slice(&2u16.to_ne_bytes());
    raw[2..4].copy_from_slice(&4500u16.to_be_bytes());
    raw[4..6].copy_from_slice(&4501u16.to_be_bytes());
    let encap = XfrmEncapTmpl::parse(&raw).unwrap();
    assert_eq!(encap.encap_sport, 4500);
    assert_eq!(encap.encap_dport, 4501);
    let mut out = Vec::new();
    encap.emit(&mut out).unwrap();
    assert_eq!(out, raw);

    // XfrmUserMapping ports are __be16 on the wire.
    let mut raw = vec![0u8; 64];
    raw[60..62].copy_from_slice(&4500u16.to_be_bytes());
    raw[62..64].copy_from_slice(&4501u16.to_be_bytes());
    let mapping = XfrmUserMapping::parse(&raw).unwrap();
    assert_eq!(mapping.old_sport, 4500);
    assert_eq!(mapping.new_sport, 4501);
    let mut out = Vec::new();
    mapping.emit(&mut out).unwrap();
    assert_eq!(out, raw);
}

#[test]
fn test_security_context_length_is_validated() {
    // Captured XFRMA_SEC_CTX for:
    // ip xfrm state add ... ctx "system_u:object_r:ipsec_spd_t:s0"
    let payload: Vec<u8> = vec![
        0x29, 0x00, 0x08, 0x00, 0x01, 0x01, 0x21, 0x00, 0x73, 0x79, 0x73, 0x74,
        0x65, 0x6d, 0x5f, 0x75, 0x3a, 0x6f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x5f,
        0x72, 0x3a, 0x69, 0x70, 0x73, 0x65, 0x63, 0x5f, 0x73, 0x70, 0x64, 0x5f,
        0x74, 0x3a, 0x73, 0x30, 0x00,
    ];

    let ctx = XfrmSecurityCtx::parse(&payload).unwrap();
    assert_eq!(ctx.ctx_str(), b"system_u:object_r:ipsec_spd_t:s0\0");

    let mut out = Vec::new();
    ctx.emit(&mut out).unwrap();
    assert_eq!(out, payload);

    let mut built = XfrmSecurityCtx::default();
    built
        .set_context(b"system_u:object_r:ipsec_spd_t:s0")
        .unwrap();
    assert_eq!(built.ctx_str(), b"system_u:object_r:ipsec_spd_t:s0\0");
    let mut out = Vec::new();
    built.emit(&mut out).unwrap();
    assert_eq!(out, payload);

    built
        .set_context(b"system_u:object_r:ipsec_spd_t:s0\0")
        .unwrap();
    assert_eq!(built.ctx_str(), b"system_u:object_r:ipsec_spd_t:s0\0");

    // Parsing accepts packets that omit the terminator, as the kernel does,
    // but emitting such a value must fail rather than preserve malformed
    // input.
    let mut no_nul_payload = payload[..40].to_vec();
    no_nul_payload[0..2].copy_from_slice(&40u16.to_ne_bytes());
    no_nul_payload[6..8].copy_from_slice(&32u16.to_ne_bytes());
    let ctx = XfrmSecurityCtx::parse(&no_nul_payload).unwrap();
    assert_eq!(ctx.ctx_str(), b"system_u:object_r:ipsec_spd_t:s0");
    let mut out = Vec::new();
    assert!(ctx.emit(&mut out).is_err());
    assert!(out.is_empty());

    let mut bad = payload.clone();
    bad[6..8].copy_from_slice(&32u16.to_ne_bytes());
    assert!(XfrmSecurityCtx::parse(&bad).is_err());

    let mut bad = payload.clone();
    bad[0..2].copy_from_slice(&40u16.to_ne_bytes());
    assert!(XfrmSecurityCtx::parse(&bad).is_err());
}

#[test]
fn test_security_context_builder_keeps_nul_terminator() {
    let ctx = XfrmSecurityCtx::new(
        XfrmSecurityCtxAlg::Selinux,
        XfrmSecurityCtxDoi::Lsm,
        b"ctx",
    )
    .unwrap();
    assert_eq!(ctx.ctx_str(), b"ctx\0");

    let mut ctx = XfrmSecurityCtx::default();
    let err = ctx.set_context(&[b'x'; 256]).unwrap_err();
    assert_eq!(err.kind(), EncodeErrorKind::TooLarge);
    assert_eq!(ctx.ctx_str(), [0]);

    ctx.set_context(&[b'y'; 255]).unwrap();
    assert_eq!(ctx.ctx_str().len(), 256);
    assert_eq!(&ctx.ctx_str()[..255], &[b'y'; 255]);
    assert_eq!(ctx.ctx_str()[255], 0);
    let mut out = Vec::new();
    ctx.emit(&mut out).unwrap();
    assert_eq!(u16::from_ne_bytes([out[0], out[1]]), 264);
    assert_eq!(u16::from_ne_bytes([out[6], out[7]]), 256);

    let mut terminated = vec![b'z'; 255];
    terminated.push(0);
    ctx.set_context(&terminated).unwrap();
    assert_eq!(ctx.ctx_str().len(), 256);
    assert_eq!(&ctx.ctx_str()[..255], &[b'z'; 255]);
    assert_eq!(ctx.ctx_str()[255], 0);

    // Parsed contexts above the emit limit are preserved but not emitted.
    let mut oversized = Vec::new();
    oversized.extend_from_slice(&265u16.to_ne_bytes());
    oversized.extend_from_slice(&8u16.to_ne_bytes());
    oversized.extend_from_slice(&[0x01, 0x01]);
    oversized.extend_from_slice(&257u16.to_ne_bytes());
    oversized.extend_from_slice(&[b'w'; 256]);
    oversized.push(0);
    let ctx = XfrmSecurityCtx::parse(&oversized).unwrap();
    assert_eq!(ctx.ctx_str().len(), 257);
    let mut out = Vec::new();
    let err = ctx.emit(&mut out).unwrap_err();
    assert_eq!(err.kind(), EncodeErrorKind::TooLarge);
    assert!(out.is_empty());
}

#[test]
fn test_security_context_default_is_encodable() {
    let ctx = XfrmSecurityCtx::default();
    let mut raw = Vec::new();
    ctx.emit(&mut raw).unwrap();

    assert_eq!(raw.len(), 9);
    assert_eq!(&raw[8..], &[0]);
    assert_eq!(XfrmSecurityCtx::parse(&raw).unwrap(), ctx);
}

#[test]
fn test_spi_range_is_validated() {
    let mut spi_info = XfrmUserSpiInfo::default();
    spi_info.set_protocol(XfrmStateProtocol::Comp).unwrap();
    assert_eq!((spi_info.min, spi_info.max), (0x100, 0xffff));

    let err = spi_info.set_spi_range(0x100, 0x10000).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    let err = spi_info.set_spi_range(0x200, 0x100).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    assert_eq!((spi_info.min, spi_info.max), (0x100, 0xffff));

    let mut spi_info = XfrmUserSpiInfo::default();
    spi_info.set_protocol(XfrmStateProtocol::Esp).unwrap();
    spi_info.set_spi_range(0x100, 0x20000).unwrap();
    let err = spi_info.set_protocol(XfrmStateProtocol::Comp).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    assert_eq!(spi_info.info.id.protocol, XfrmStateProtocol::Esp);

    let comp = XfrmUserSaInfo::default().with_protocol(XfrmStateProtocol::Comp);
    let spi_info = XfrmUserSpiInfo::new(comp, 0x100, 0xffff).unwrap();
    assert_eq!((spi_info.min, spi_info.max), (0x100, 0xffff));
    let err = XfrmUserSpiInfo::new(comp, 0x100, 0x10000).unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
    let err = XfrmUserSpiInfo::new(XfrmUserSaInfo::default(), 0x200, 0x100)
        .unwrap_err();
    assert_eq!(err.kind, EncodeErrorKind::InvalidValue);
}

#[test]
fn test_algorithm_key_length_is_validated() {
    fn alg_payload(name: &[u8], key_len: u32, key: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 4 + key.len()];
        buf[..name.len()].copy_from_slice(name);
        buf[64..68].copy_from_slice(&key_len.to_ne_bytes());
        buf[68..].copy_from_slice(key);
        buf
    }

    let valid = alg_payload(b"cbc(aes)", 128, &[0x11; 16]);
    let alg = XfrmAlg::parse(&valid).unwrap();
    assert_eq!(alg.alg_key(), [0x11; 16]);
    let mut out = Vec::new();
    alg.emit(&mut out).unwrap();
    assert_eq!(out, valid);
    let mut changed = alg.clone();
    changed.set_alg_key(&[0x44; 8]).unwrap();
    assert_eq!(changed.alg_key(), [0x44; 8]);
    assert_eq!(changed.alg_key_len(), 64);
    assert!(XfrmAlg::parse(&alg_payload(b"cbc(aes)", 128, &[0x11; 8])).is_err());
    assert!(
        XfrmAlg::parse(&alg_payload(b"cbc(aes)", 128, &[0x11; 17])).is_err()
    );

    fn algo_auth_payload(
        name: &[u8],
        key_len: u32,
        trunc_len: u32,
        key: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 8 + key.len()];
        buf[..name.len()].copy_from_slice(name);
        buf[64..68].copy_from_slice(&key_len.to_ne_bytes());
        buf[68..72].copy_from_slice(&trunc_len.to_ne_bytes());
        buf[72..].copy_from_slice(key);
        buf
    }

    let valid = algo_auth_payload(b"hmac(sha1)", 160, 96, &[0x22; 20]);
    let alg = XfrmAlgAuth::parse(&valid).unwrap();
    assert_eq!(alg.alg_key(), [0x22; 20]);
    let mut out = Vec::new();
    alg.emit(&mut out).unwrap();
    assert_eq!(out, valid);
    let mut changed = alg.clone();
    changed.set_alg_key(&[0x44; 8]).unwrap();
    assert_eq!(changed.alg_key(), [0x44; 8]);
    assert_eq!(changed.alg_key_len(), 64);
    assert!(XfrmAlgAuth::parse(&algo_auth_payload(
        b"hmac(sha1)",
        160,
        96,
        &[0x22; 8]
    ))
    .is_err());
    assert!(XfrmAlgAuth::parse(&algo_auth_payload(
        b"hmac(sha1)",
        160,
        96,
        &[0x22; 21]
    ))
    .is_err());

    fn algo_aead_payload(
        name: &[u8],
        key_len: u32,
        icv_len: u32,
        key: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 8 + key.len()];
        buf[..name.len()].copy_from_slice(name);
        buf[64..68].copy_from_slice(&key_len.to_ne_bytes());
        buf[68..72].copy_from_slice(&icv_len.to_ne_bytes());
        buf[72..].copy_from_slice(key);
        buf
    }

    let valid = algo_aead_payload(b"rfc4106(gcm(aes))", 160, 128, &[0x33; 20]);
    let alg = XfrmAlgAead::parse(&valid).unwrap();
    assert_eq!(alg.alg_key(), [0x33; 20]);
    let mut out = Vec::new();
    alg.emit(&mut out).unwrap();
    assert_eq!(out, valid);
    let mut changed = alg.clone();
    changed.set_alg_key(&[0x44; 8]).unwrap();
    assert_eq!(changed.alg_key(), [0x44; 8]);
    assert_eq!(changed.alg_key_len(), 64);
    assert!(XfrmAlgAead::parse(&algo_aead_payload(
        b"rfc4106(gcm(aes))",
        160,
        128,
        &[0x33; 19]
    ))
    .is_err());
    assert!(XfrmAlgAead::parse(&algo_aead_payload(
        b"rfc4106(gcm(aes))",
        160,
        128,
        &[0x33; 21]
    ))
    .is_err());
}

#[test]
fn test_pad_attribute_is_skipped() {
    // XFRMA_PAD followed by XFRMA_LASTUSED, as emitted by nla_put_64bit().
    let mut raw = Vec::new();
    raw.extend_from_slice(&4u16.to_ne_bytes());
    raw.extend_from_slice(&27u16.to_ne_bytes()); // XFRMA_PAD
    raw.extend_from_slice(&12u16.to_ne_bytes());
    raw.extend_from_slice(&15u16.to_ne_bytes()); // XFRMA_LASTUSED
    raw.extend_from_slice(&1234u64.to_ne_bytes());

    let attributes = crate::nlas::VecXfrmAttribute::parse(&raw[..]).unwrap();
    assert_eq!(attributes.0, vec![XfrmAttribute::LastUsed(1234)]);
}

#[test]
fn test_nat_keepalive_interval_attribute_round_trip() {
    let value = 60u32;
    let nla_len = 8u16;
    let mut raw = vec![0u8; nla_len as usize];
    raw[0..2].copy_from_slice(&nla_len.to_ne_bytes());
    raw[2..4].copy_from_slice(&34u16.to_ne_bytes()); // XFRMA_NAT_KEEPALIVE_INTERVAL
    raw[4..8].copy_from_slice(&value.to_ne_bytes());

    let nla = NlaBuffer::new(&raw).unwrap();
    let attr = XfrmAttribute::parse(&nla).unwrap();
    assert_eq!(attr, XfrmAttribute::NatKeepaliveInterval(value));

    let mut out = Vec::new();
    attr.emit(&mut out).unwrap();
    assert_eq!(out, raw);
}

#[test]
fn test_xfrm_template_payload_length_is_validated() {
    fn parse_template_payload(
        payload_len: usize,
    ) -> Result<XfrmAttribute, DecodeError> {
        let nla_len = (4 + payload_len) as u16;
        let mut buf = vec![0u8; nla_len as usize];
        buf[0..2].copy_from_slice(&nla_len.to_ne_bytes());
        buf[2..4].copy_from_slice(&5u16.to_ne_bytes()); // XFRMA_TMPL
        let nla = NlaBuffer::new(&buf)?;
        XfrmAttribute::parse(&nla)
    }

    for len in [1, 63, 65, 127] {
        assert!(
            parse_template_payload(len).is_err(),
            "XFRMA_TMPL with {len} payload bytes should fail"
        );
    }

    // An empty template list is preserved for compatibility.
    assert!(parse_template_payload(0).is_ok());
    assert!(parse_template_payload(64).is_ok());
    assert!(parse_template_payload(128).is_ok());
}

#[test]
fn test_migrate_attribute_carries_all_entries() {
    let first = XfrmUserMigrate::default()
        .with_old_source(Ipv4Addr::new(10, 23, 0, 1))
        .with_old_destination(Ipv4Addr::new(10, 23, 0, 2))
        .with_new_source(Ipv4Addr::new(10, 23, 0, 3))
        .with_new_destination(Ipv4Addr::new(10, 23, 0, 4))
        .with_protocol(XfrmStateProtocol::Esp)
        .with_reqid(1);
    let second = first.with_protocol(XfrmStateProtocol::Ah).with_reqid(2);
    let attr = XfrmAttribute::Migrate(vec![first, second]);

    // The kernel reads every entry of a request from one XFRMA_MIGRATE.
    let mut raw = Vec::new();
    attr.emit(&mut raw).unwrap();
    assert_eq!(raw.len(), 4 + 2 * 76);
    assert_eq!(u16::from_ne_bytes([raw[0], raw[1]]) as usize, raw.len());
    let nla = NlaBuffer::new(&raw).unwrap();
    assert_eq!(XfrmAttribute::parse(&nla).unwrap(), attr);

    let mut partial = raw[..raw.len() - 4].to_vec();
    let partial_len = partial.len() as u16;
    partial[0..2].copy_from_slice(&partial_len.to_ne_bytes());
    let nla = NlaBuffer::new(&partial).unwrap();
    assert!(XfrmAttribute::parse(&nla).is_err());
}

#[test]
fn test_user_template_builders() {
    let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let template = XfrmUserTemplate::default()
        .with_source(addr)
        .with_destination(addr)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_spi(0x100)
        .with_optional(true)
        .with_reqid(7);

    assert_eq!(template.family, AF_INET);
    assert_eq!(template.saddr.to_ipv4(), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(template.id.daddr.to_ipv4(), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(template.id.protocol, XfrmStateProtocol::Esp);
    assert_eq!(template.mode, XfrmMode::Tunnel);
    assert_eq!(template.id.spi, 0x100);
    assert!(template.optional);
    assert_eq!(template.reqid, 7);
}

#[test]
fn test_replay_esn_rejects_partial_bitmap_word() {
    // The replay ESN header is 24 bytes followed by a bitmap made of u32
    // words. A payload with a partial trailing word must not be silently
    // truncated.
    let payload = vec![0u8; 24 + 3];
    assert!(crate::XfrmReplayEsn::parse(&payload).is_err());

    let mut payload = vec![0u8; 24 + 4];
    payload[0..4].copy_from_slice(&1u32.to_ne_bytes());
    assert!(crate::XfrmReplayEsn::parse(&payload).is_ok());
}

#[test]
fn test_replay_esn_bitmap_length_validation() {
    // Header-only requests may specify bmp_len without bitmap words.
    let mut header_only = vec![0u8; 24];
    header_only[0..4].copy_from_slice(&4u32.to_ne_bytes());
    let esn = crate::XfrmReplayEsn::parse(&header_only).unwrap();
    assert_eq!(esn.bmp_len, 4);
    assert!(esn.bmp.is_empty());
    let mut out = Vec::new();
    esn.emit(&mut out).unwrap();
    assert_eq!(out, header_only);

    // Accept the maximum of 128 u32 bitmap words.
    let mut payload = vec![0u8; 24 + 4 * 128];
    payload[0..4].copy_from_slice(&128u32.to_ne_bytes());
    assert!(crate::XfrmReplayEsn::parse(&payload).is_ok());

    // Reject lengths above the kernel maximum and mismatched word counts.
    payload[0..4].copy_from_slice(&129u32.to_ne_bytes());
    assert!(crate::XfrmReplayEsn::parse(&payload).is_err());

    let mut payload = vec![0u8; 24 + 4];
    payload[0..4].copy_from_slice(&2u32.to_ne_bytes());
    assert!(crate::XfrmReplayEsn::parse(&payload).is_err());

    let esn = crate::XfrmReplayEsn {
        bmp_len: 2,
        bmp: vec![0],
        ..Default::default()
    };
    let mut out = Vec::new();
    assert!(esn.emit(&mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn test_replay_esn_builders() {
    let esn = crate::XfrmReplayEsn::new(128).unwrap();
    assert_eq!(esn.replay_window, 128);
    assert_eq!(esn.bmp_len, 4);
    assert!(esn.bmp.is_empty());
    assert_eq!(crate::XfrmReplayEsn::new(33).unwrap().bmp_len, 2);
    assert_eq!(crate::XfrmReplayEsn::new(4096).unwrap().bmp_len, 128);
    assert!(crate::XfrmReplayEsn::new(4097).is_err());

    let esn = crate::XfrmReplayEsn::new(64)
        .unwrap()
        .with_outbound_sequence(0x1_0000_0002)
        .with_inbound_sequence(0x3_0000_0004)
        .with_bitmap(vec![1, 2]);
    assert_eq!((esn.oseq, esn.oseq_hi), (2, 1));
    assert_eq!((esn.seq, esn.seq_hi), (4, 3));
    let mut out = Vec::new();
    esn.emit(&mut out).unwrap();
    assert_eq!(crate::XfrmReplayEsn::parse(&out).unwrap(), esn);

    let esn = crate::XfrmReplayEsn::new(64).unwrap().with_bitmap(vec![1]);
    assert!(esn.emit(&mut Vec::new()).is_err());
}

#[test]
fn test_unknown_message_is_preserved_with_default_message() {
    let payload = vec![0xde, 0xad, 0xbe, 0xef];
    let message_type = 0xffff;
    let message =
        XfrmMessage::parse_with_param(&payload, message_type).unwrap();

    let expected_type = XfrmMessageType::Other(message_type);
    assert_eq!(message.message_type(), message_type);
    assert_eq!(message.xfrm_message_type(), expected_type);
    assert_eq!(NetlinkMessagePayload::message_type(&message), message_type);
    match &message {
        XfrmMessage::Other(other) => {
            assert_eq!(other.message_type(), u16::from(expected_type));
            assert_eq!(other.payload(), payload.as_slice());
        }
        _ => panic!("expected an opaque message"),
    }

    let mut out = Vec::new();
    message.emit(&mut out).unwrap();
    assert_eq!(out, payload);
}

#[test]
fn test_parse_with_flags_detects_dump_requests() {
    let payload = vec![];
    let dump_flags = NLM_F_REQUEST | NLM_F_DUMP;
    let get_sa = u16::from(XfrmMessageType::GetSa);
    let get_policy = u16::from(XfrmMessageType::GetPolicy);

    let sa =
        XfrmMessage::parse_with_flags(&payload, get_sa, dump_flags).unwrap();
    assert!(matches!(sa, XfrmMessage::GetDumpSa(_)));

    let policy =
        XfrmMessage::parse_with_flags(&payload, get_policy, dump_flags)
            .unwrap();
    assert!(matches!(policy, XfrmMessage::GetDumpPolicy(_)));

    let sa = XfrmMessage::parse_with_flags(&payload, get_sa, NLM_F_REQUEST);
    assert!(sa.is_err());

    let policy =
        XfrmMessage::parse_with_flags(&payload, get_policy, NLM_F_REQUEST);
    assert!(policy.is_err());
}

#[test]
fn test_short_message_payloads_return_errors() {
    // (message type, minimum payload length required by the kernel struct)
    let cases = [
        (0x10, 224), // XFRM_MSG_NEWSA
        (0x11, 24),  // XFRM_MSG_DELSA
        (0x12, 24),  // XFRM_MSG_GETSA
        (0x13, 168), // XFRM_MSG_NEWPOLICY
        (0x14, 64),  // XFRM_MSG_DELPOLICY
        (0x15, 64),  // XFRM_MSG_GETPOLICY
        (0x16, 232), // XFRM_MSG_ALLOCSPI
        (0x17, 280), // XFRM_MSG_ACQUIRE
        (0x18, 232), // XFRM_MSG_EXPIRE
        (0x19, 168), // XFRM_MSG_UPDPOLICY
        (0x1a, 224), // XFRM_MSG_UPDSA
        (0x1b, 176), // XFRM_MSG_POLEXPIRE
        (0x1c, 1),   // XFRM_MSG_FLUSHSA
        (0x1e, 48),  // XFRM_MSG_NEWAE
        (0x1f, 48),  // XFRM_MSG_GETAE
        (0x20, 60),  // XFRM_MSG_REPORT
        (0x21, 64),  // XFRM_MSG_MIGRATE
        (0x22, 4),   // XFRM_MSG_NEWSADINFO
        (0x23, 4),   // XFRM_MSG_GETSADINFO
        (0x24, 4),   // XFRM_MSG_NEWSPDINFO
        (0x25, 4),   // XFRM_MSG_GETSPDINFO
        (0x26, 64),  // XFRM_MSG_MAPPING
        (0x27, 3),   // XFRM_MSG_SETDEFAULT
        (0x28, 3),   // XFRM_MSG_GETDEFAULT
        (0x29, 132), // XFRM_MSG_MIGRATE_STATE
    ];

    for (message_type, min_len) in cases {
        for len in 0..min_len {
            let payload = vec![0u8; len];
            assert!(
                XfrmMessage::parse_with_param(&payload, message_type).is_err(),
                "message type {message_type:#x} with {len} byte payload \
                 should return an error"
            );
        }
    }
}

/// Return the number of parsed attributes of a message, if it has an
/// attribute list.
fn message_nla_count(message: &XfrmMessage) -> Option<usize> {
    use XfrmMessage::*;
    match message {
        NewPolicy(message) => Some(message.attributes.len()),
        DelPolicy(message) => Some(message.attributes.len()),
        GetPolicy(message) => Some(message.attributes.len()),
        GetDumpPolicy(message) | GetDumpSa(message) => {
            Some(message.attributes.len())
        }
        GetSpdInfo(_) => None,
        NewSpdInfo(message) => Some(message.attributes.len()),
        UpdatePolicy(message) => Some(message.attributes.len()),
        FlushPolicy(message) => Some(message.attributes.len()),
        SetPolicyDefault(message) | GetPolicyDefault(message) => {
            Some(message.attributes.len())
        }
        NewSa(message) => Some(message.attributes.len()),
        AllocSpi(message) => Some(message.attributes.len()),
        DelSa(message) => Some(message.attributes.len()),
        FlushSa(message) => Some(message.attributes.len()),
        GetSa(message) => Some(message.attributes.len()),
        GetSadInfo(_) => None,
        NewSadInfo(message) => Some(message.attributes.len()),
        UpdateSa(message) => Some(message.attributes.len()),
        Acquire(message) => Some(message.attributes.len()),
        Expire(message) => Some(message.attributes.len()),
        GetAsyncEvent(message) => Some(message.attributes.len()),
        NewAsyncEvent(message) => Some(message.attributes.len()),
        PolicyExpire(message) => Some(message.attributes.len()),
        Report(message) => Some(message.attributes.len()),
        Migrate(message) => Some(message.attributes.len()),
        MigrateState(message) => Some(message.attributes.len()),
        Mapping(_) | Other(_) => None,
    }
}

#[test]
fn test_attribute_tail_messages_parse_to_end_of_payload() {
    // Messages with an attribute list after their fixed header must consume
    // every trailing byte. A complete NLA round-trips, while a partial or
    // malformed tail is rejected instead of being silently ignored. The
    // payload also contains the NLMSG alignment padding between the fixed
    // header and the attribute area.
    // Unknown attribute kind 0x1234 with a four-byte value.
    let valid_nla = [0x08, 0x00, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd];
    let invalid_tail = [0xde, 0xad, 0xbe, 0xef];
    // (message type, fixed header length)
    let cases = [
        (0x10, 224), // XFRM_MSG_NEWSA
        (0x11, 24),  // XFRM_MSG_DELSA
        (0x12, 24),  // XFRM_MSG_GETSA
        (0x13, 168), // XFRM_MSG_NEWPOLICY
        (0x14, 64),  // XFRM_MSG_DELPOLICY
        (0x15, 64),  // XFRM_MSG_GETPOLICY
        (0x16, 232), // XFRM_MSG_ALLOCSPI
        (0x17, 280), // XFRM_MSG_ACQUIRE
        (0x18, 232), // XFRM_MSG_EXPIRE
        (0x19, 168), // XFRM_MSG_UPDPOLICY
        (0x1a, 224), // XFRM_MSG_UPDSA
        (0x1b, 176), // XFRM_MSG_POLEXPIRE
        (0x1c, 1),   // XFRM_MSG_FLUSHSA
        (0x1d, 0),   // XFRM_MSG_FLUSHPOLICY
        (0x1e, 48),  // XFRM_MSG_NEWAE
        (0x1f, 48),  // XFRM_MSG_GETAE
        (0x20, 60),  // XFRM_MSG_REPORT
        (0x21, 64),  // XFRM_MSG_MIGRATE
        (0x22, 4),   // XFRM_MSG_NEWSADINFO
        (0x24, 4),   // XFRM_MSG_NEWSPDINFO
        (0x27, 3),   // XFRM_MSG_SETDEFAULT
        (0x28, 3),   // XFRM_MSG_GETDEFAULT
        (0x29, 132), // XFRM_MSG_MIGRATE_STATE
    ];

    for (message_type, header_len) in cases {
        let padding = (4 - header_len % 4) % 4;

        let payload = vec![0u8; header_len + padding];
        let message =
            XfrmMessage::parse_with_param(&payload, message_type).unwrap();
        assert_eq!(
            message_nla_count(&message),
            Some(0),
            "message type {message_type:#x} should have an empty NLA list"
        );
        let mut emitted = Vec::new();
        message.emit(&mut emitted).unwrap();
        assert_eq!(
            emitted, payload,
            "message type {message_type:#x} did not emit header padding"
        );

        let mut payload = vec![0u8; header_len + padding];
        payload.extend_from_slice(&invalid_tail);
        assert!(
            XfrmMessage::parse_with_param(&payload, message_type).is_err(),
            "message type {message_type:#x} ignored malformed trailing bytes"
        );

        let mut payload = vec![0u8; header_len + padding];
        payload.extend_from_slice(&valid_nla);
        let message =
            XfrmMessage::parse_with_param(&payload, message_type).unwrap();
        assert_eq!(
            message_nla_count(&message),
            Some(1),
            "message type {message_type:#x} did not parse its NLA tail"
        );
        let mut emitted = Vec::new();
        message.emit(&mut emitted).unwrap();
        assert_eq!(
            emitted, payload,
            "message type {message_type:#x} did not round-trip its attribute \
             tail"
        );
    }
}

#[test]
fn test_unaligned_header_accepts_omitted_padding() {
    // iproute2 sends the short form without NLMSG alignment padding when
    // there are no attributes. Both the short form and the padded kernel
    // form parse to the same message and emit in the canonical padded form.
    let cases = [
        (0x1c, 1), // XFRM_MSG_FLUSHSA
        (0x27, 3), // XFRM_MSG_SETDEFAULT
        (0x28, 3), // XFRM_MSG_GETDEFAULT
    ];

    for (message_type, header_len) in cases {
        let padding = (4 - header_len % 4) % 4;
        let short = vec![0u8; header_len];
        let padded = vec![0u8; header_len + padding];

        let short_message =
            XfrmMessage::parse_with_param(&short, message_type).unwrap();
        let padded_message =
            XfrmMessage::parse_with_param(&padded, message_type).unwrap();
        assert_eq!(short_message, padded_message);
        assert_eq!(message_nla_count(&short_message), Some(0));

        let mut emitted = Vec::new();
        short_message.emit(&mut emitted).unwrap();
        assert_eq!(emitted, padded);
    }
}

#[test]
fn test_attribute_less_messages_reject_trailing_bytes() {
    let valid_nla = [0x08, 0x00, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd];
    let invalid_tail = [0xde, 0xad, 0xbe, 0xef];

    for (message_type, header_len) in [
        (0x23, 4),  // XFRM_MSG_GETSADINFO
        (0x25, 4),  // XFRM_MSG_GETSPDINFO
        (0x26, 64), // XFRM_MSG_MAPPING
    ] {
        for trailing in [valid_nla.as_slice(), invalid_tail.as_slice()] {
            let mut payload = vec![0u8; header_len];
            payload.extend_from_slice(trailing);
            assert!(
                XfrmMessage::parse_with_param(&payload, message_type).is_err(),
                "message type {message_type:#x} must not accept trailing bytes"
            );
        }

        let payload = vec![0u8; header_len];
        let message =
            XfrmMessage::parse_with_param(&payload, message_type).unwrap();
        let mut emitted = Vec::new();
        message.emit(&mut emitted).unwrap();
        assert_eq!(emitted, payload);
    }
}

#[test]
fn test_dump_request_attribute_tail_is_parsed_to_end() {
    let dump_flags = NLM_F_REQUEST | NLM_F_DUMP;
    let valid_nla = [0x08, 0x00, 0x34, 0x12, 0xaa, 0xbb, 0xcc, 0xdd];
    let invalid_tail = [0xde, 0xad, 0xbe, 0xef];

    for message_type in [
        u16::from(XfrmMessageType::GetSa),
        u16::from(XfrmMessageType::GetPolicy),
    ] {
        let mut payload = valid_nla.to_vec();
        let message =
            XfrmMessage::parse_with_flags(&payload, message_type, dump_flags)
                .unwrap();
        let mut emitted = Vec::new();
        message.emit(&mut emitted).unwrap();
        assert_eq!(emitted, payload);

        payload.extend_from_slice(&invalid_tail);
        assert!(XfrmMessage::parse_with_flags(
            &payload,
            message_type,
            dump_flags
        )
        .is_err());
    }
}

#[test]
fn test_algorithm_name_and_constructors() {
    assert_eq!(XfrmAlgName::LEN, 64);
    let name: XfrmAlgName = "cbc(aes)".parse().unwrap();
    assert_eq!(name.to_string(), "cbc(aes)");
    assert_eq!(name.as_str(), Some("cbc(aes)"));
    assert_eq!(name.as_bytes()[8], 0);
    assert_eq!(XfrmAlgName::from(*name.as_bytes()), name);
    assert!("".parse::<XfrmAlgName>().is_err());
    assert!("bad\0name".parse::<XfrmAlgName>().is_err());
    assert!(format!("a{}", "b".repeat(63))
        .parse::<XfrmAlgName>()
        .is_err());

    let key = [0x11; 16];
    let alg = XfrmAlg::new("cbc(aes)", &key).unwrap();
    assert_eq!(alg.alg_name, name);
    assert_eq!(alg.alg_key_len(), 128);
    assert_eq!(alg.alg_key(), key);
    let mut out = Vec::new();
    alg.emit(&mut out).unwrap();
    assert_eq!(XfrmAlg::parse(&out).unwrap(), alg);

    let auth = XfrmAlgAuth::new("hmac(sha1)", &key, 96).unwrap();
    assert_eq!(auth.alg_key_len(), 128);
    assert_eq!(auth.alg_trunc_len, 96);
    let mut out = Vec::new();
    auth.emit(&mut out).unwrap();
    assert_eq!(XfrmAlgAuth::parse(&out).unwrap(), auth);

    let aead = XfrmAlgAead::new("rfc4106(gcm(aes))", &key, 128).unwrap();
    assert_eq!(aead.alg_key_len(), 128);
    assert_eq!(aead.alg_icv_len, 128);
    let mut out = Vec::new();
    aead.emit(&mut out).unwrap();
    assert_eq!(XfrmAlgAead::parse(&out).unwrap(), aead);
}

#[test]
fn test_address_from_str_and_ip_conversions() {
    let ipv4: XfrmAddress = "192.0.2.1".parse().unwrap();
    assert_eq!(ipv4.to_ipv4(), Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(
        XfrmAddress::from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        ipv4
    );

    let ipv6: XfrmAddress = "2001:db8::1".parse().unwrap();
    assert_eq!(ipv6.to_ipv6(), Ipv6Addr::from_str("2001:db8::1").unwrap());

    // `2001:db8::` has zeroes in bytes 4..16. Keep the raw and IPv6 views
    // intact instead of inferring an IPv4 family from trailing zero bytes.
    let ipv6_prefix: XfrmAddress = "2001:db8::".parse().unwrap();
    assert_eq!(
        ipv6_prefix.to_ipv6(),
        Ipv6Addr::from_str("2001:db8::").unwrap()
    );
    assert_eq!(&ipv6_prefix.addr[4..], &[0u8; 12]);

    assert!("not-an-address".parse::<XfrmAddress>().is_err());
}

#[test]
fn test_lifetime_config_builders() {
    let lifetime = XfrmLifetimeConfig::default()
        .with_byte_limits(1, 2)
        .with_packet_limits(3, 4)
        .with_add_expires(5, 6)
        .with_use_expires(7, 8);
    assert_eq!(lifetime.soft_byte_limit, 1);
    assert_eq!(lifetime.hard_byte_limit, 2);
    assert_eq!(lifetime.soft_packet_limit, 3);
    assert_eq!(lifetime.hard_packet_limit, 4);
    assert_eq!(lifetime.soft_add_expires_seconds, 5);
    assert_eq!(lifetime.hard_add_expires_seconds, 6);
    assert_eq!(lifetime.soft_use_expires_seconds, 7);
    assert_eq!(lifetime.hard_use_expires_seconds, 8);
}

#[test]
fn test_migrate_builders_set_families() {
    let v4 = Ipv4Addr::new(192, 0, 2, 1);
    let v6 = Ipv6Addr::from_str("2001:db8::1").unwrap();

    let migrate = XfrmUserMigrate::default()
        .with_old_source(v4)
        .with_old_destination(v4)
        .with_new_source(v6)
        .with_new_destination(v6);
    assert_eq!(migrate.old_saddr, XfrmAddress::from(v4));
    assert_eq!(migrate.old_daddr, XfrmAddress::from(v4));
    assert_eq!(migrate.old_family, XfrmAddressFamily::Inet);
    assert_eq!(migrate.new_saddr, XfrmAddress::from(v6));
    assert_eq!(migrate.new_daddr, XfrmAddress::from(v6));
    assert_eq!(migrate.new_family, XfrmAddressFamily::Inet6);

    let sa_id = XfrmUserSaId::new(v4, 0x1234, XfrmStateProtocol::Esp);
    let state = XfrmUserMigrateState::new(sa_id)
        .with_new_source(v6)
        .with_new_destination(v6);
    assert_eq!(state.id, sa_id);
    assert_eq!(state.new_saddr, XfrmAddress::from(v6));
    assert_eq!(state.new_daddr, XfrmAddress::from(v6));
    assert_eq!(state.new_family, XfrmAddressFamily::Inet6);
}

#[test]
fn test_selector_and_info_constructors() {
    let saddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0));
    let daddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0));
    let selector = XfrmSelector::new(saddr, 24, daddr, 24)
        .unwrap()
        .with_protocol(IpProtocol::Tcp)
        .with_source_port(12345)
        .with_destination_port(443)
        .with_ifindex(2)
        .with_user(1000);
    assert_eq!(selector.family, AF_INET);
    assert_eq!(selector.prefixlen_s, 24);
    assert_eq!(selector.prefixlen_d, 24);
    assert_eq!(selector.sport, 12345);
    assert_eq!(selector.sport_mask, u16::MAX);
    assert_eq!(selector.dport, 443);
    assert_eq!(selector.dport_mask, u16::MAX);
    assert_eq!(selector.protocol, XfrmIpProtocol::Protocol(IpProtocol::Tcp));
    assert!(XfrmSelector::new(saddr, 33, daddr, 24).is_err());
    assert!(XfrmSelector::new(
        saddr,
        24,
        IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
        64
    )
    .is_err());

    let filter = XfrmAddressFilter::new(saddr, 24, daddr, 16).unwrap();
    assert_eq!(filter.family, AF_INET);
    assert_eq!(filter.saddr, XfrmAddress::from(saddr));
    assert_eq!(filter.prefixlen_s, 24);
    assert_eq!(filter.daddr, XfrmAddress::from(daddr));
    assert_eq!(filter.prefixlen_d, 16);
    assert!(XfrmAddressFilter::new(saddr, 24, daddr, 33).is_err());
    assert!(XfrmAddressFilter::new(
        saddr,
        24,
        IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap()),
        64
    )
    .is_err());

    let v6 = Ipv6Addr::from_str("2001:db8::1").unwrap();
    let sa_id = XfrmUserSaId::new(v6, 0x1234, XfrmStateProtocol::Esp);
    assert_eq!(sa_id.daddr, XfrmAddress::from(v6));
    assert_eq!(sa_id.family, AF_INET6);
    assert_eq!(sa_id.spi, 0x1234);
    assert_eq!(sa_id.protocol, XfrmStateProtocol::Esp);

    let km = XfrmUserKmAddress::new(saddr, daddr).unwrap();
    assert_eq!(km.local, XfrmAddress::from(saddr));
    assert_eq!(km.remote, XfrmAddress::from(daddr));
    assert_eq!(km.family, XfrmAddressFamily::Inet);
    assert!(XfrmUserKmAddress::new(saddr, v6).is_err());

    let sa = XfrmUserSaInfo::new(saddr, daddr)
        .unwrap()
        .with_spi(0x1234)
        .with_protocol(XfrmStateProtocol::Esp)
        .with_mode(XfrmMode::Tunnel)
        .with_reqid(7)
        .with_seq(9)
        .with_replay_window(32)
        .with_flags(XfrmStateFlags::NoEcn)
        .with_selector(selector);
    assert_eq!(sa.family, AF_INET);
    assert_eq!(sa.id.spi, 0x1234);
    assert_eq!(sa.id.protocol, XfrmStateProtocol::Esp);
    assert_eq!(sa.mode, XfrmMode::Tunnel);
    assert_eq!(sa.reqid, 7);
    assert_eq!(sa.selector, selector);
    assert!(XfrmUserSaInfo::new(
        saddr,
        IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap())
    )
    .is_err());

    let policy = XfrmUserPolicyInfo::new(selector)
        .with_direction(XfrmPolicyDirection::Out)
        .with_action(XfrmPolicyAction::Allow)
        .with_priority(100)
        .with_index(1)
        .with_share(XfrmPolicyShare::Any);
    assert_eq!(policy.selector, selector);
    assert_eq!(policy.direction, XfrmPolicyDirection::Out);
    assert_eq!(policy.action, XfrmPolicyAction::Allow);
    assert_eq!(policy.priority, 100);
    assert_eq!(policy.index, 1);
}

#[test]
fn test_protocol_semantics_are_context_specific() {
    assert_eq!(u8::from(XfrmStateFilterProtocol::IpsecAny), u8::MAX);
    assert_eq!(
        XfrmStateProtocol::from(u8::MAX),
        XfrmStateProtocol::Other(u8::MAX)
    );

    let wildcard = XfrmSelector::default();
    let mut raw = Vec::new();
    wildcard.emit(&mut raw).unwrap();
    assert_eq!(raw[44], 0);
    assert_eq!(
        XfrmSelector::parse(&raw).unwrap().protocol,
        XfrmIpProtocol::Wildcard
    );

    raw[44] = u8::MAX;
    assert_eq!(
        XfrmSelector::parse(&raw).unwrap().protocol,
        XfrmIpProtocol::Protocol(IpProtocol::Raw)
    );

    let ipsec_any = XfrmAttribute::Protocol(XfrmStateFilterProtocol::IpsecAny);
    let mut buffer = Vec::new();
    ipsec_any.emit(&mut buffer).unwrap();
    let nla = NlaBuffer::new(&buffer).unwrap();
    assert_eq!(XfrmAttribute::parse(&nla).unwrap(), ipsec_any);

    let id = XfrmId {
        protocol: XfrmStateProtocol::Other(u8::MAX),
        ..Default::default()
    };
    let mut buffer = Vec::new();
    id.emit(&mut buffer).unwrap();
    assert_eq!(XfrmId::parse(&buffer).unwrap(), id);

    for protocol in [
        XfrmStateProtocol::Unspec,
        XfrmStateProtocol::DestinationOptions,
        XfrmStateProtocol::Other(u8::MAX),
    ] {
        let report = XfrmUserReport {
            protocol,
            ..Default::default()
        };
        let mut buffer = Vec::new();
        report.emit(&mut buffer).unwrap();
        assert_eq!(XfrmUserReport::parse(&buffer).unwrap(), report);
    }
}

#[test]
fn test_state_flush_wildcard() {
    assert_eq!(
        XfrmStateFlushMessage::WILDCARD,
        XfrmStateFilterProtocol::Wildcard
    );
    let message = XfrmStateFlushMessage::default();
    assert_eq!(message.protocol, XfrmStateFlushMessage::WILDCARD);

    let mut raw = Vec::new();
    message.emit(&mut raw).unwrap();
    assert_eq!(raw[0], 0);
    assert_eq!(
        XfrmStateFlushMessage::parse(&raw).unwrap().protocol,
        XfrmStateFlushMessage::WILDCARD
    );
}

#[test]
fn test_out_of_range_protocol_is_rejected() {
    let selector = XfrmSelector {
        protocol: XfrmIpProtocol::Protocol(IpProtocol::Mptcp),
        ..Default::default()
    };
    let mut buffer = Vec::new();
    let error = selector.emit(&mut buffer).unwrap_err();
    assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
    assert!(buffer.is_empty());
}

#[test]
fn test_known_attribute_parses_with_flag_bits() {
    let attribute = XfrmAttribute::Protocol(XfrmStateFilterProtocol::Esp);
    let mut buffer = Vec::new();
    attribute.emit(&mut buffer).unwrap();

    let kind = u16::from_ne_bytes([buffer[2], buffer[3]]);
    buffer[2..4].copy_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());

    let nla = NlaBuffer::new(&buffer).unwrap();
    assert_eq!(nla.kind_bare(), kind);
    assert_eq!(XfrmAttribute::parse(&nla).unwrap(), attribute);
}

#[test]
fn test_unknown_attribute_preserves_flag_bits() {
    let attribute =
        XfrmAttribute::Other(DefaultNla::new(NLA_F_NESTED | 0x1234, vec![1]));
    let mut buffer = Vec::new();
    attribute.emit(&mut buffer).unwrap();
    assert_eq!(
        u16::from_ne_bytes([buffer[2], buffer[3]]),
        NLA_F_NESTED | 0x1234
    );

    let nla = NlaBuffer::new(&buffer).unwrap();
    assert_eq!(nla.kind(), NLA_F_NESTED | 0x1234);
    assert_eq!(nla.kind_bare(), 0x1234);
    assert_eq!(XfrmAttribute::parse(&nla).unwrap(), attribute);
}

#[test]
fn test_message_variant_helpers() {
    macro_rules! check {
        ($method:ident, $message:expr) => {{
            let message = $message;
            assert!(message.$method());
            assert!(!message.is_other());
        }};
    }

    check!(is_new_policy, XfrmMessage::NewPolicy(Default::default()));
    check!(is_del_policy, XfrmMessage::DelPolicy(Default::default()));
    check!(is_get_policy, XfrmMessage::GetPolicy(Default::default()));
    check!(
        is_get_dump_policy,
        XfrmMessage::GetDumpPolicy(Default::default())
    );
    check!(is_get_spd_info, XfrmMessage::GetSpdInfo(Default::default()));
    check!(is_new_spd_info, XfrmMessage::NewSpdInfo(Default::default()));
    check!(
        is_update_policy,
        XfrmMessage::UpdatePolicy(Default::default())
    );
    check!(
        is_flush_policy,
        XfrmMessage::FlushPolicy(Default::default())
    );
    check!(
        is_set_policy_default,
        XfrmMessage::SetPolicyDefault(Default::default())
    );
    check!(
        is_get_policy_default,
        XfrmMessage::GetPolicyDefault(Default::default())
    );
    check!(is_new_sa, XfrmMessage::NewSa(Default::default()));
    check!(is_alloc_spi, XfrmMessage::AllocSpi(Default::default()));
    check!(is_del_sa, XfrmMessage::DelSa(Default::default()));
    check!(is_flush_sa, XfrmMessage::FlushSa(Default::default()));
    check!(is_get_sa, XfrmMessage::GetSa(Default::default()));
    check!(is_get_dump_sa, XfrmMessage::GetDumpSa(Default::default()));
    check!(is_get_sad_info, XfrmMessage::GetSadInfo(Default::default()));
    check!(is_new_sad_info, XfrmMessage::NewSadInfo(Default::default()));
    check!(is_update_sa, XfrmMessage::UpdateSa(Default::default()));
    check!(is_acquire, XfrmMessage::Acquire(Default::default()));
    check!(is_expire, XfrmMessage::Expire(Default::default()));
    check!(
        is_get_async_event,
        XfrmMessage::GetAsyncEvent(Default::default())
    );
    check!(
        is_new_async_event,
        XfrmMessage::NewAsyncEvent(Default::default())
    );
    check!(
        is_policy_expire,
        XfrmMessage::PolicyExpire(Default::default())
    );
    check!(is_report, XfrmMessage::Report(Default::default()));
    check!(is_mapping, XfrmMessage::Mapping(Default::default()));
    check!(is_migrate, XfrmMessage::Migrate(Default::default()));
    check!(
        is_migrate_state,
        XfrmMessage::MigrateState(Default::default())
    );

    let other = XfrmMessage::Other(DefaultMessage::new(0xffff, Vec::new()));
    assert!(other.is_other());
    assert!(!other.is_new_sa());

    let get_dump = XfrmMessage::GetDumpSa(Default::default());
    assert!(get_dump.is_get_dump_sa());
    assert!(!get_dump.is_get_sa());
    let get = XfrmMessage::GetSa(Default::default());
    assert!(!get.is_get_dump_sa());
}
