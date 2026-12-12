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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum XfrmMulticastGroup {
    /// Acquire notifications.
    Acquire = XFRMNLGRP_ACQUIRE,
    /// Expiration notifications.
    Expire = XFRMNLGRP_EXPIRE,
    /// Security association notifications.
    Sa = XFRMNLGRP_SA,
    /// Security policy notifications.
    Policy = XFRMNLGRP_POLICY,
    /// Async event notifications.
    AsyncEvents = XFRMNLGRP_AEVENTS,
    /// Report notifications.
    Report = XFRMNLGRP_REPORT,
    /// Migrate notifications.
    Migrate = XFRMNLGRP_MIGRATE,
    /// NAT-T mapping notifications.
    Mapping = XFRMNLGRP_MAPPING,
}

impl From<XfrmMulticastGroup> for u32 {
    fn from(value: XfrmMulticastGroup) -> Self {
        value as u32
    }
}
