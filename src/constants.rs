// SPDX-License-Identifier: MIT

//! Linux XFRM netlink message types and multicast groups.

/// First XFRM netlink message type.
pub const XFRM_MSG_BASE: u16 = 0x10;
/// Create or replace a security association.
pub const XFRM_MSG_NEWSA: u16 = 0x10;
/// Delete a security association.
pub const XFRM_MSG_DELSA: u16 = 0x11;
/// Get a security association.
pub const XFRM_MSG_GETSA: u16 = 0x12;
/// Create or replace a security policy.
pub const XFRM_MSG_NEWPOLICY: u16 = 0x13;
/// Delete a security policy.
pub const XFRM_MSG_DELPOLICY: u16 = 0x14;
/// Get a security policy.
pub const XFRM_MSG_GETPOLICY: u16 = 0x15;
/// Allocate an SPI.
pub const XFRM_MSG_ALLOCSPI: u16 = 0x16;
/// Acquire event.
pub const XFRM_MSG_ACQUIRE: u16 = 0x17;
/// Expire event.
pub const XFRM_MSG_EXPIRE: u16 = 0x18;
/// Update a security policy.
pub const XFRM_MSG_UPDPOLICY: u16 = 0x19;
/// Update a security association.
pub const XFRM_MSG_UPDSA: u16 = 0x1a;
/// Policy expire event.
pub const XFRM_MSG_POLEXPIRE: u16 = 0x1b;
/// Flush security associations.
pub const XFRM_MSG_FLUSHSA: u16 = 0x1c;
/// Flush security policies.
pub const XFRM_MSG_FLUSHPOLICY: u16 = 0x1d;
/// New asynchronous event.
pub const XFRM_MSG_NEWAE: u16 = 0x1e;
/// Get asynchronous event.
pub const XFRM_MSG_GETAE: u16 = 0x1f;
/// Report event.
pub const XFRM_MSG_REPORT: u16 = 0x20;
/// Migrate policies and their SAs.
pub const XFRM_MSG_MIGRATE: u16 = 0x21;
/// Create or replace SAD information.
pub const XFRM_MSG_NEWSADINFO: u16 = 0x22;
/// Get SAD information.
pub const XFRM_MSG_GETSADINFO: u16 = 0x23;
/// Create or replace SPD information.
pub const XFRM_MSG_NEWSPDINFO: u16 = 0x24;
/// Get SPD information.
pub const XFRM_MSG_GETSPDINFO: u16 = 0x25;
/// Mapping event.
pub const XFRM_MSG_MAPPING: u16 = 0x26;
/// Set the default policy action.
pub const XFRM_MSG_SETDEFAULT: u16 = 0x27;
/// Get the default policy action.
pub const XFRM_MSG_GETDEFAULT: u16 = 0x28;
/// Migrate a single security association.
pub const XFRM_MSG_MIGRATE_STATE: u16 = 0x29;

/// No multicast group.
pub const XFRMNLGRP_NONE: u32 = 0;
/// Acquire notifications.
pub const XFRMNLGRP_ACQUIRE: u32 = 1;
/// Expire notifications.
pub const XFRMNLGRP_EXPIRE: u32 = 2;
/// Security association notifications.
pub const XFRMNLGRP_SA: u32 = 3;
/// Security policy notifications.
pub const XFRMNLGRP_POLICY: u32 = 4;
/// Asynchronous event notifications.
pub const XFRMNLGRP_AEVENTS: u32 = 5;
/// Report notifications.
pub const XFRMNLGRP_REPORT: u32 = 6;
/// Migration notifications.
pub const XFRMNLGRP_MIGRATE: u32 = 7;
/// Mapping notifications.
pub const XFRMNLGRP_MAPPING: u32 = 8;
