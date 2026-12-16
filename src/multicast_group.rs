// SPDX-License-Identifier: MIT

const XFRMNLGRP_ACQUIRE: u32 = 1;
const XFRMNLGRP_EXPIRE: u32 = 2;
const XFRMNLGRP_SA: u32 = 3;
const XFRMNLGRP_POLICY: u32 = 4;
const XFRMNLGRP_AEVENTS: u32 = 5;
const XFRMNLGRP_REPORT: u32 = 6;
const XFRMNLGRP_MIGRATE: u32 = 7;
const XFRMNLGRP_MAPPING: u32 = 8;

/// XFRM netlink multicast group.
///
/// Groups that are unknown to this crate are preserved as
/// [`XfrmMulticastGroup::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XfrmMulticastGroup {
    /// Acquire notifications (`XFRMNLGRP_ACQUIRE`).
    Acquire,
    /// Expiration notifications (`XFRMNLGRP_EXPIRE`).
    Expire,
    /// Security association notifications (`XFRMNLGRP_SA`).
    Sa,
    /// Security policy notifications (`XFRMNLGRP_POLICY`).
    Policy,
    /// Async event notifications (`XFRMNLGRP_AEVENTS`).
    AsyncEvents,
    /// Report notifications (`XFRMNLGRP_REPORT`).
    Report,
    /// Migrate notifications (`XFRMNLGRP_MIGRATE`).
    Migrate,
    /// NAT-T mapping notifications (`XFRMNLGRP_MAPPING`).
    Mapping,
    /// A multicast group that is unknown to this crate.
    Other(u32),
}

impl From<u32> for XfrmMulticastGroup {
    fn from(value: u32) -> Self {
        match value {
            XFRMNLGRP_ACQUIRE => Self::Acquire,
            XFRMNLGRP_EXPIRE => Self::Expire,
            XFRMNLGRP_SA => Self::Sa,
            XFRMNLGRP_POLICY => Self::Policy,
            XFRMNLGRP_AEVENTS => Self::AsyncEvents,
            XFRMNLGRP_REPORT => Self::Report,
            XFRMNLGRP_MIGRATE => Self::Migrate,
            XFRMNLGRP_MAPPING => Self::Mapping,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmMulticastGroup> for u32 {
    fn from(value: XfrmMulticastGroup) -> Self {
        match value {
            XfrmMulticastGroup::Acquire => XFRMNLGRP_ACQUIRE,
            XfrmMulticastGroup::Expire => XFRMNLGRP_EXPIRE,
            XfrmMulticastGroup::Sa => XFRMNLGRP_SA,
            XfrmMulticastGroup::Policy => XFRMNLGRP_POLICY,
            XfrmMulticastGroup::AsyncEvents => XFRMNLGRP_AEVENTS,
            XfrmMulticastGroup::Report => XFRMNLGRP_REPORT,
            XfrmMulticastGroup::Migrate => XFRMNLGRP_MIGRATE,
            XfrmMulticastGroup::Mapping => XFRMNLGRP_MAPPING,
            XfrmMulticastGroup::Other(value) => value,
        }
    }
}
