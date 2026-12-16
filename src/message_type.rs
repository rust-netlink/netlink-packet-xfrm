// SPDX-License-Identifier: MIT

const XFRM_MSG_NEWSA: u16 = 0x10;
const XFRM_MSG_DELSA: u16 = 0x11;
const XFRM_MSG_GETSA: u16 = 0x12;
const XFRM_MSG_NEWPOLICY: u16 = 0x13;
const XFRM_MSG_DELPOLICY: u16 = 0x14;
const XFRM_MSG_GETPOLICY: u16 = 0x15;
const XFRM_MSG_ALLOCSPI: u16 = 0x16;
const XFRM_MSG_ACQUIRE: u16 = 0x17;
const XFRM_MSG_EXPIRE: u16 = 0x18;
const XFRM_MSG_UPDPOLICY: u16 = 0x19;
const XFRM_MSG_UPDSA: u16 = 0x1a;
const XFRM_MSG_POLEXPIRE: u16 = 0x1b;
const XFRM_MSG_FLUSHSA: u16 = 0x1c;
const XFRM_MSG_FLUSHPOLICY: u16 = 0x1d;
const XFRM_MSG_NEWAE: u16 = 0x1e;
const XFRM_MSG_GETAE: u16 = 0x1f;
const XFRM_MSG_REPORT: u16 = 0x20;
const XFRM_MSG_MIGRATE: u16 = 0x21;
const XFRM_MSG_NEWSADINFO: u16 = 0x22;
const XFRM_MSG_GETSADINFO: u16 = 0x23;
const XFRM_MSG_NEWSPDINFO: u16 = 0x24;
const XFRM_MSG_GETSPDINFO: u16 = 0x25;
const XFRM_MSG_MAPPING: u16 = 0x26;
const XFRM_MSG_SETDEFAULT: u16 = 0x27;
const XFRM_MSG_GETDEFAULT: u16 = 0x28;
const XFRM_MSG_MIGRATE_STATE: u16 = 0x29;

/// Type of an XFRM netlink message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum XfrmMessageType {
    /// `XFRM_MSG_NEWSA`.
    NewSa,
    /// `XFRM_MSG_DELSA`.
    DelSa,
    /// `XFRM_MSG_GETSA`.
    GetSa,
    /// `XFRM_MSG_NEWPOLICY`.
    NewPolicy,
    /// `XFRM_MSG_DELPOLICY`.
    DelPolicy,
    /// `XFRM_MSG_GETPOLICY`.
    GetPolicy,
    /// `XFRM_MSG_ALLOCSPI`.
    AllocSpi,
    /// `XFRM_MSG_ACQUIRE`.
    Acquire,
    /// `XFRM_MSG_EXPIRE`.
    Expire,
    /// `XFRM_MSG_UPDPOLICY`, named after `ip xfrm policy update`.
    UpdatePolicy,
    /// `XFRM_MSG_UPDSA`, named after `ip xfrm state update`.
    UpdateSa,
    /// `XFRM_MSG_POLEXPIRE`.
    PolicyExpire,
    /// `XFRM_MSG_FLUSHSA`.
    FlushSa,
    /// `XFRM_MSG_FLUSHPOLICY`.
    FlushPolicy,
    /// `XFRM_MSG_NEWAE`.
    NewAsyncEvent,
    /// `XFRM_MSG_GETAE`.
    GetAsyncEvent,
    /// `XFRM_MSG_REPORT`.
    Report,
    /// `XFRM_MSG_MIGRATE`.
    Migrate,
    /// `XFRM_MSG_NEWSADINFO`.
    NewSadInfo,
    /// `XFRM_MSG_GETSADINFO`.
    GetSadInfo,
    /// `XFRM_MSG_NEWSPDINFO`.
    NewSpdInfo,
    /// `XFRM_MSG_GETSPDINFO`.
    GetSpdInfo,
    /// `XFRM_MSG_MAPPING`.
    Mapping,
    /// `XFRM_MSG_SETDEFAULT`.
    SetPolicyDefault,
    /// `XFRM_MSG_GETDEFAULT`.
    GetPolicyDefault,
    /// `XFRM_MSG_MIGRATE_STATE`.
    MigrateState,
    /// A message type that is unknown to this crate.
    Other(u16),
}

impl From<u16> for XfrmMessageType {
    fn from(value: u16) -> Self {
        match value {
            XFRM_MSG_NEWSA => Self::NewSa,
            XFRM_MSG_DELSA => Self::DelSa,
            XFRM_MSG_GETSA => Self::GetSa,
            XFRM_MSG_NEWPOLICY => Self::NewPolicy,
            XFRM_MSG_DELPOLICY => Self::DelPolicy,
            XFRM_MSG_GETPOLICY => Self::GetPolicy,
            XFRM_MSG_ALLOCSPI => Self::AllocSpi,
            XFRM_MSG_ACQUIRE => Self::Acquire,
            XFRM_MSG_EXPIRE => Self::Expire,
            XFRM_MSG_UPDPOLICY => Self::UpdatePolicy,
            XFRM_MSG_UPDSA => Self::UpdateSa,
            XFRM_MSG_POLEXPIRE => Self::PolicyExpire,
            XFRM_MSG_FLUSHSA => Self::FlushSa,
            XFRM_MSG_FLUSHPOLICY => Self::FlushPolicy,
            XFRM_MSG_NEWAE => Self::NewAsyncEvent,
            XFRM_MSG_GETAE => Self::GetAsyncEvent,
            XFRM_MSG_REPORT => Self::Report,
            XFRM_MSG_MIGRATE => Self::Migrate,
            XFRM_MSG_NEWSADINFO => Self::NewSadInfo,
            XFRM_MSG_GETSADINFO => Self::GetSadInfo,
            XFRM_MSG_NEWSPDINFO => Self::NewSpdInfo,
            XFRM_MSG_GETSPDINFO => Self::GetSpdInfo,
            XFRM_MSG_MAPPING => Self::Mapping,
            XFRM_MSG_SETDEFAULT => Self::SetPolicyDefault,
            XFRM_MSG_GETDEFAULT => Self::GetPolicyDefault,
            XFRM_MSG_MIGRATE_STATE => Self::MigrateState,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmMessageType> for u16 {
    fn from(value: XfrmMessageType) -> Self {
        match value {
            XfrmMessageType::NewSa => XFRM_MSG_NEWSA,
            XfrmMessageType::DelSa => XFRM_MSG_DELSA,
            XfrmMessageType::GetSa => XFRM_MSG_GETSA,
            XfrmMessageType::NewPolicy => XFRM_MSG_NEWPOLICY,
            XfrmMessageType::DelPolicy => XFRM_MSG_DELPOLICY,
            XfrmMessageType::GetPolicy => XFRM_MSG_GETPOLICY,
            XfrmMessageType::AllocSpi => XFRM_MSG_ALLOCSPI,
            XfrmMessageType::Acquire => XFRM_MSG_ACQUIRE,
            XfrmMessageType::Expire => XFRM_MSG_EXPIRE,
            XfrmMessageType::UpdatePolicy => XFRM_MSG_UPDPOLICY,
            XfrmMessageType::UpdateSa => XFRM_MSG_UPDSA,
            XfrmMessageType::PolicyExpire => XFRM_MSG_POLEXPIRE,
            XfrmMessageType::FlushSa => XFRM_MSG_FLUSHSA,
            XfrmMessageType::FlushPolicy => XFRM_MSG_FLUSHPOLICY,
            XfrmMessageType::NewAsyncEvent => XFRM_MSG_NEWAE,
            XfrmMessageType::GetAsyncEvent => XFRM_MSG_GETAE,
            XfrmMessageType::Report => XFRM_MSG_REPORT,
            XfrmMessageType::Migrate => XFRM_MSG_MIGRATE,
            XfrmMessageType::NewSadInfo => XFRM_MSG_NEWSADINFO,
            XfrmMessageType::GetSadInfo => XFRM_MSG_GETSADINFO,
            XfrmMessageType::NewSpdInfo => XFRM_MSG_NEWSPDINFO,
            XfrmMessageType::GetSpdInfo => XFRM_MSG_GETSPDINFO,
            XfrmMessageType::Mapping => XFRM_MSG_MAPPING,
            XfrmMessageType::SetPolicyDefault => XFRM_MSG_SETDEFAULT,
            XfrmMessageType::GetPolicyDefault => XFRM_MSG_GETDEFAULT,
            XfrmMessageType::MigrateState => XFRM_MSG_MIGRATE_STATE,
            XfrmMessageType::Other(value) => value,
        }
    }
}
