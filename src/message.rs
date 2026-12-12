// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    NetlinkPayload, Parseable, ParseableParametrized, NLM_F_DUMP,
};

use crate::{
    monitor::{
        AcquireMessage, ExpireMessage, GetAsyncEventMessage, MappingMessage,
        MigrateMessage, NewAsyncEventMessage, PolicyExpireMessage,
        ReportMessage,
    },
    policy::{
        DefaultMessage, DelGetMessage as PolicyDelGetMessage,
        FlushMessage as PolicyFlushMessage, GetSpdInfoMessage,
        ModifyMessage as PolicyModifyMessage, NewSpdInfoMessage,
    },
    state::{
        AllocSpiMessage, DelGetMessage as StateDelGetMessage,
        FlushMessage as StateFlushMessage, GetDumpMessage, GetSadInfoMessage,
        MigrateStateMessage, ModifyMessage as StateModifyMessage,
        NewSadInfoMessage,
    },
};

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

/// An XFRM message whose type is unknown to this crate.
///
/// The raw message type and payload are preserved so the message can be
/// inspected or emitted unchanged.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct OpaqueMessage {
    message_type: u16,
    payload: Vec<u8>,
}

impl OpaqueMessage {
    /// Create an opaque message from its raw message type and payload.
    pub fn new(message_type: u16, payload: Vec<u8>) -> Self {
        Self {
            message_type,
            payload,
        }
    }

    /// Return the raw XFRM message type.
    pub fn message_type(&self) -> u16 {
        self.message_type
    }

    /// Return the raw message payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

impl Emitable for OpaqueMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.payload);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum XfrmMessage {
    AddPolicy(PolicyModifyMessage),
    DeletePolicy(PolicyDelGetMessage),
    GetPolicy(PolicyDelGetMessage),
    GetDumpPolicy(GetDumpMessage),
    GetSpdInfo(GetSpdInfoMessage),
    NewSpdInfo(NewSpdInfoMessage),
    UpdatePolicy(PolicyModifyMessage),
    FlushPolicy(PolicyFlushMessage),
    SetPolicyDefault(DefaultMessage),
    GetPolicyDefault(DefaultMessage),
    AddSa(StateModifyMessage),
    AllocSpi(AllocSpiMessage),
    DeleteSa(StateDelGetMessage),
    FlushSa(StateFlushMessage),
    GetSa(StateDelGetMessage),
    GetDumpSa(GetDumpMessage),
    GetSadInfo(GetSadInfoMessage),
    NewSadInfo(NewSadInfoMessage),
    UpdateSa(StateModifyMessage),
    Acquire(AcquireMessage),
    Expire(ExpireMessage),
    GetAsyncEvent(GetAsyncEventMessage),
    NewAsyncEvent(NewAsyncEventMessage),
    PolicyExpire(PolicyExpireMessage),
    Report(ReportMessage),
    Mapping(MappingMessage),
    Migrate(MigrateMessage),
    MigrateState(MigrateStateMessage),
    Other(OpaqueMessage),
}

impl XfrmMessage {
    /// Parse an XFRM message while taking netlink header flags into account.
    ///
    /// GETSA and GETPOLICY messages are dump requests when `NLM_F_DUMP` is
    /// set. [`ParseableParametrized`] cannot see the netlink header flags, so
    /// use this method when parsing a complete netlink message payload.
    pub fn parse_with_flags(
        buf: &[u8],
        message_type: u16,
        flags: u16,
    ) -> Result<Self, DecodeError> {
        if flags & NLM_F_DUMP != 0 {
            match message_type {
                XFRM_MSG_GETSA => {
                    return GetDumpMessage::parse(buf)
                        .map(XfrmMessage::GetDumpSa)
                        .context(
                            "failed to parse XFRM_MSG_GETSA dump request",
                        );
                }
                XFRM_MSG_GETPOLICY => {
                    return GetDumpMessage::parse(buf)
                        .map(XfrmMessage::GetDumpPolicy)
                        .context(
                            "failed to parse XFRM_MSG_GETPOLICY dump request",
                        );
                }
                _ => {}
            }
        }
        Self::parse_with_param(buf, message_type)
    }

    pub fn message_type(&self) -> u16 {
        use self::XfrmMessage::*;

        match self {
            AddPolicy(_) => XFRM_MSG_NEWPOLICY,
            DeletePolicy(_) => XFRM_MSG_DELPOLICY,
            GetPolicy(_) => XFRM_MSG_GETPOLICY,
            GetDumpPolicy(_) => XFRM_MSG_GETPOLICY,
            GetSpdInfo(_) => XFRM_MSG_GETSPDINFO,
            NewSpdInfo(_) => XFRM_MSG_NEWSPDINFO,
            UpdatePolicy(_) => XFRM_MSG_UPDPOLICY,
            FlushPolicy(_) => XFRM_MSG_FLUSHPOLICY,
            SetPolicyDefault(_) => XFRM_MSG_SETDEFAULT,
            GetPolicyDefault(_) => XFRM_MSG_GETDEFAULT,
            AddSa(_) => XFRM_MSG_NEWSA,
            AllocSpi(_) => XFRM_MSG_ALLOCSPI,
            DeleteSa(_) => XFRM_MSG_DELSA,
            FlushSa(_) => XFRM_MSG_FLUSHSA,
            GetSa(_) => XFRM_MSG_GETSA,
            GetDumpSa(_) => XFRM_MSG_GETSA,
            GetSadInfo(_) => XFRM_MSG_GETSADINFO,
            NewSadInfo(_) => XFRM_MSG_NEWSADINFO,
            UpdateSa(_) => XFRM_MSG_UPDSA,
            Acquire(_) => XFRM_MSG_ACQUIRE,
            Expire(_) => XFRM_MSG_EXPIRE,
            GetAsyncEvent(_) => XFRM_MSG_GETAE,
            NewAsyncEvent(_) => XFRM_MSG_NEWAE,
            PolicyExpire(_) => XFRM_MSG_POLEXPIRE,
            Report(_) => XFRM_MSG_REPORT,
            Mapping(_) => XFRM_MSG_MAPPING,
            Migrate(_) => XFRM_MSG_MIGRATE,
            MigrateState(_) => XFRM_MSG_MIGRATE_STATE,
            Other(message) => message.message_type(),
        }
    }
}

impl ParseableParametrized<[u8], u16> for XfrmMessage {
    fn parse_with_param(
        buf: &[u8],
        message_type: u16,
    ) -> Result<Self, DecodeError> {
        use self::XfrmMessage::*;
        let message = match message_type {
            XFRM_MSG_NEWSA => {
                let err = "failed to parse XFRM_MSG_NEWSA message";
                let msg = StateModifyMessage::parse(buf).context(err)?;
                AddSa(msg)
            }
            XFRM_MSG_DELSA => {
                let err = "failed to parse XFRM_MSG_DELSA message";
                let msg = StateDelGetMessage::parse(buf).context(err)?;
                DeleteSa(msg)
            }
            XFRM_MSG_GETSA => {
                let err = "failed to parse XFRM_MSG_GETSA message";
                let msg = StateDelGetMessage::parse(buf).context(err)?;
                GetSa(msg)
            }
            XFRM_MSG_NEWPOLICY => {
                let err = "failed to parse XFRM_MSG_NEWPOLICY message";
                let msg = PolicyModifyMessage::parse(buf).context(err)?;
                AddPolicy(msg)
            }
            XFRM_MSG_DELPOLICY => {
                let err = "failed to parse XFRM_MSG_DELPOLICY message";
                let msg = PolicyDelGetMessage::parse(buf).context(err)?;
                DeletePolicy(msg)
            }
            XFRM_MSG_GETPOLICY => {
                let err = "failed to parse XFRM_MSG_GETPOLICY message";
                let msg = PolicyDelGetMessage::parse(buf).context(err)?;
                GetPolicy(msg)
            }
            XFRM_MSG_ALLOCSPI => {
                let err = "failed to parse XFRM_MSG_ALLOCSPI message";
                let msg = AllocSpiMessage::parse(buf).context(err)?;
                AllocSpi(msg)
            }
            XFRM_MSG_ACQUIRE => {
                let err = "failed to parse XFRM_MSG_ACQUIRE message";
                let msg = AcquireMessage::parse(buf).context(err)?;
                Acquire(msg)
            }
            XFRM_MSG_EXPIRE => {
                let err = "failed to parse XFRM_MSG_EXPIRE message";
                let msg = ExpireMessage::parse(buf).context(err)?;
                Expire(msg)
            }
            XFRM_MSG_UPDPOLICY => {
                let err = "failed to parse XFRM_MSG_UPDPOLICY message";
                let msg = PolicyModifyMessage::parse(buf).context(err)?;
                UpdatePolicy(msg)
            }
            XFRM_MSG_UPDSA => {
                let err = "failed to parse XFRM_MSG_UPDSA message";
                let msg = StateModifyMessage::parse(buf).context(err)?;
                UpdateSa(msg)
            }
            XFRM_MSG_POLEXPIRE => {
                let err = "failed to parse XFRM_MSG_POLEXPIRE message";
                let msg = PolicyExpireMessage::parse(buf).context(err)?;
                PolicyExpire(msg)
            }
            XFRM_MSG_FLUSHSA => {
                let err = "failed to parse XFRM_MSG_FLUSHSA message";
                let msg = StateFlushMessage::parse(buf).context(err)?;
                FlushSa(msg)
            }
            XFRM_MSG_FLUSHPOLICY => {
                let err = "failed to parse XFRM_MSG_FLUSHPOLICY message";
                let msg = PolicyFlushMessage::parse(buf).context(err)?;
                FlushPolicy(msg)
            }
            XFRM_MSG_NEWAE => {
                let err = "failed to parse XFRM_MSG_NEWAE message";
                let msg = NewAsyncEventMessage::parse(buf).context(err)?;
                NewAsyncEvent(msg)
            }
            XFRM_MSG_GETAE => {
                let err = "failed to parse XFRM_MSG_GETAE message";
                let msg = GetAsyncEventMessage::parse(buf).context(err)?;
                GetAsyncEvent(msg)
            }
            XFRM_MSG_REPORT => {
                let err = "failed to parse XFRM_MSG_REPORT message";
                let msg = ReportMessage::parse(buf).context(err)?;
                Report(msg)
            }
            XFRM_MSG_MIGRATE => {
                let err = "failed to parse XFRM_MSG_MIGRATE message";
                let msg = MigrateMessage::parse(buf).context(err)?;
                Migrate(msg)
            }
            XFRM_MSG_MIGRATE_STATE => {
                let err = "failed to parse XFRM_MSG_MIGRATE_STATE message";
                let msg = MigrateStateMessage::parse(buf).context(err)?;
                MigrateState(msg)
            }
            XFRM_MSG_NEWSADINFO => {
                let err = "failed to parse XFRM_MSG_NEWSADINFO message";
                let msg = NewSadInfoMessage::parse(buf).context(err)?;
                NewSadInfo(msg)
            }
            XFRM_MSG_GETSADINFO => {
                let err = "failed to parse XFRM_MSG_GETSADINFO message";
                let msg = GetSadInfoMessage::parse(buf).context(err)?;
                GetSadInfo(msg)
            }
            XFRM_MSG_NEWSPDINFO => {
                let err = "failed to parse XFRM_MSG_NEWSPDINFO message";
                let msg = NewSpdInfoMessage::parse(buf).context(err)?;
                NewSpdInfo(msg)
            }
            XFRM_MSG_GETSPDINFO => {
                let err = "failed to parse XFRM_MSG_GETSPDINFO message";
                let msg = GetSpdInfoMessage::parse(buf).context(err)?;
                GetSpdInfo(msg)
            }
            XFRM_MSG_MAPPING => {
                let err = "failed to parse XFRM_MSG_MAPPING message";
                let msg = MappingMessage::parse(buf).context(err)?;
                Mapping(msg)
            }
            XFRM_MSG_SETDEFAULT => {
                let err = "failed to parse XFRM_MSG_SETDEFAULT message";
                let msg = DefaultMessage::parse(buf).context(err)?;
                SetPolicyDefault(msg)
            }
            XFRM_MSG_GETDEFAULT => {
                let err = "failed to parse XFRM_MSG_GETDEFAULT message";
                let msg = DefaultMessage::parse(buf).context(err)?;
                GetPolicyDefault(msg)
            }
            i => Other(OpaqueMessage::new(i, buf.to_vec())),
        };
        Ok(message)
    }
}

impl Emitable for XfrmMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        use self::XfrmMessage::*;

        match self {
            AddPolicy(ref msg) => msg.emit(out)?,
            DeletePolicy(ref msg) => msg.emit(out)?,
            GetPolicy(ref msg) => msg.emit(out)?,
            GetDumpPolicy(ref msg) => msg.emit(out)?,
            GetSpdInfo(ref msg) => msg.emit(out)?,
            NewSpdInfo(ref msg) => msg.emit(out)?,
            UpdatePolicy(ref msg) => msg.emit(out)?,
            FlushPolicy(ref msg) => msg.emit(out)?,
            SetPolicyDefault(ref msg) => msg.emit(out)?,
            GetPolicyDefault(ref msg) => msg.emit(out)?,
            AddSa(ref msg) => msg.emit(out)?,
            AllocSpi(ref msg) => msg.emit(out)?,
            DeleteSa(ref msg) => msg.emit(out)?,
            FlushSa(ref msg) => msg.emit(out)?,
            GetSa(ref msg) => msg.emit(out)?,
            GetDumpSa(ref msg) => msg.emit(out)?,
            GetSadInfo(ref msg) => msg.emit(out)?,
            NewSadInfo(ref msg) => msg.emit(out)?,
            UpdateSa(ref msg) => msg.emit(out)?,
            Acquire(ref msg) => msg.emit(out)?,
            Expire(ref msg) => msg.emit(out)?,
            GetAsyncEvent(ref msg) => msg.emit(out)?,
            NewAsyncEvent(ref msg) => msg.emit(out)?,
            PolicyExpire(ref msg) => msg.emit(out)?,
            Report(ref msg) => msg.emit(out)?,
            Mapping(ref msg) => msg.emit(out)?,
            Migrate(ref msg) => msg.emit(out)?,
            MigrateState(ref msg) => msg.emit(out)?,
            Other(message) => message.emit(out)?,
        }
        Ok(())
    }
}

impl NetlinkMessagePayload for XfrmMessage {
    fn message_type(&self) -> u16 {
        XfrmMessage::message_type(self)
    }
}

impl NetlinkDeserializable for XfrmMessage {
    fn deserialize(
        header: &NetlinkHeader,
        payload: &[u8],
    ) -> Result<Self, DecodeError> {
        Self::parse_with_flags(payload, header.message_type, header.flags)
    }
}

impl From<XfrmMessage> for NetlinkPayload<XfrmMessage> {
    fn from(message: XfrmMessage) -> Self {
        NetlinkPayload::InnerMessage(message)
    }
}
