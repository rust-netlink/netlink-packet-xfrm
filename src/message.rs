// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    NetlinkPayload, Parseable, ParseableParametrized, NLM_F_DUMP,
};

use crate::{
    message_type::XfrmMessageType,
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

    /// Return the XFRM message type.
    pub fn message_type(&self) -> XfrmMessageType {
        XfrmMessageType::from(self.message_type)
    }

    /// Return the raw XFRM message type value.
    pub fn raw_message_type(&self) -> u16 {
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
            match XfrmMessageType::from(message_type) {
                XfrmMessageType::GetSa => {
                    return GetDumpMessage::parse(buf)
                        .map(XfrmMessage::GetDumpSa)
                        .context(
                            "failed to parse XFRM_MSG_GETSA dump request",
                        );
                }
                XfrmMessageType::GetPolicy => {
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

    pub fn message_type(&self) -> XfrmMessageType {
        use self::XfrmMessage::*;

        match self {
            AddPolicy(_) => XfrmMessageType::NewPolicy,
            DeletePolicy(_) => XfrmMessageType::DelPolicy,
            GetPolicy(_) => XfrmMessageType::GetPolicy,
            GetDumpPolicy(_) => XfrmMessageType::GetPolicy,
            GetSpdInfo(_) => XfrmMessageType::GetSpdInfo,
            NewSpdInfo(_) => XfrmMessageType::NewSpdInfo,
            UpdatePolicy(_) => XfrmMessageType::UpdatePolicy,
            FlushPolicy(_) => XfrmMessageType::FlushPolicy,
            SetPolicyDefault(_) => XfrmMessageType::SetDefault,
            GetPolicyDefault(_) => XfrmMessageType::GetDefault,
            AddSa(_) => XfrmMessageType::NewSa,
            AllocSpi(_) => XfrmMessageType::AllocSpi,
            DeleteSa(_) => XfrmMessageType::DelSa,
            FlushSa(_) => XfrmMessageType::FlushSa,
            GetSa(_) => XfrmMessageType::GetSa,
            GetDumpSa(_) => XfrmMessageType::GetSa,
            GetSadInfo(_) => XfrmMessageType::GetSadInfo,
            NewSadInfo(_) => XfrmMessageType::NewSadInfo,
            UpdateSa(_) => XfrmMessageType::UpdateSa,
            Acquire(_) => XfrmMessageType::Acquire,
            Expire(_) => XfrmMessageType::Expire,
            GetAsyncEvent(_) => XfrmMessageType::GetAsyncEvent,
            NewAsyncEvent(_) => XfrmMessageType::NewAsyncEvent,
            PolicyExpire(_) => XfrmMessageType::PolicyExpire,
            Report(_) => XfrmMessageType::Report,
            Mapping(_) => XfrmMessageType::Mapping,
            Migrate(_) => XfrmMessageType::Migrate,
            MigrateState(_) => XfrmMessageType::MigrateState,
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
        let message_type = XfrmMessageType::from(message_type);
        let message = match message_type {
            XfrmMessageType::NewSa => {
                let err = "failed to parse XFRM_MSG_NEWSA message";
                let msg = StateModifyMessage::parse(buf).context(err)?;
                AddSa(msg)
            }
            XfrmMessageType::DelSa => {
                let err = "failed to parse XFRM_MSG_DELSA message";
                let msg = StateDelGetMessage::parse(buf).context(err)?;
                DeleteSa(msg)
            }
            XfrmMessageType::GetSa => {
                let err = "failed to parse XFRM_MSG_GETSA message";
                let msg = StateDelGetMessage::parse(buf).context(err)?;
                GetSa(msg)
            }
            XfrmMessageType::NewPolicy => {
                let err = "failed to parse XFRM_MSG_NEWPOLICY message";
                let msg = PolicyModifyMessage::parse(buf).context(err)?;
                AddPolicy(msg)
            }
            XfrmMessageType::DelPolicy => {
                let err = "failed to parse XFRM_MSG_DELPOLICY message";
                let msg = PolicyDelGetMessage::parse(buf).context(err)?;
                DeletePolicy(msg)
            }
            XfrmMessageType::GetPolicy => {
                let err = "failed to parse XFRM_MSG_GETPOLICY message";
                let msg = PolicyDelGetMessage::parse(buf).context(err)?;
                GetPolicy(msg)
            }
            XfrmMessageType::AllocSpi => {
                let err = "failed to parse XFRM_MSG_ALLOCSPI message";
                let msg = AllocSpiMessage::parse(buf).context(err)?;
                AllocSpi(msg)
            }
            XfrmMessageType::Acquire => {
                let err = "failed to parse XFRM_MSG_ACQUIRE message";
                let msg = AcquireMessage::parse(buf).context(err)?;
                Acquire(msg)
            }
            XfrmMessageType::Expire => {
                let err = "failed to parse XFRM_MSG_EXPIRE message";
                let msg = ExpireMessage::parse(buf).context(err)?;
                Expire(msg)
            }
            XfrmMessageType::UpdatePolicy => {
                let err = "failed to parse XFRM_MSG_UPDPOLICY message";
                let msg = PolicyModifyMessage::parse(buf).context(err)?;
                UpdatePolicy(msg)
            }
            XfrmMessageType::UpdateSa => {
                let err = "failed to parse XFRM_MSG_UPDSA message";
                let msg = StateModifyMessage::parse(buf).context(err)?;
                UpdateSa(msg)
            }
            XfrmMessageType::PolicyExpire => {
                let err = "failed to parse XFRM_MSG_POLEXPIRE message";
                let msg = PolicyExpireMessage::parse(buf).context(err)?;
                PolicyExpire(msg)
            }
            XfrmMessageType::FlushSa => {
                let err = "failed to parse XFRM_MSG_FLUSHSA message";
                let msg = StateFlushMessage::parse(buf).context(err)?;
                FlushSa(msg)
            }
            XfrmMessageType::FlushPolicy => {
                let err = "failed to parse XFRM_MSG_FLUSHPOLICY message";
                let msg = PolicyFlushMessage::parse(buf).context(err)?;
                FlushPolicy(msg)
            }
            XfrmMessageType::NewAsyncEvent => {
                let err = "failed to parse XFRM_MSG_NEWAE message";
                let msg = NewAsyncEventMessage::parse(buf).context(err)?;
                NewAsyncEvent(msg)
            }
            XfrmMessageType::GetAsyncEvent => {
                let err = "failed to parse XFRM_MSG_GETAE message";
                let msg = GetAsyncEventMessage::parse(buf).context(err)?;
                GetAsyncEvent(msg)
            }
            XfrmMessageType::Report => {
                let err = "failed to parse XFRM_MSG_REPORT message";
                let msg = ReportMessage::parse(buf).context(err)?;
                Report(msg)
            }
            XfrmMessageType::Migrate => {
                let err = "failed to parse XFRM_MSG_MIGRATE message";
                let msg = MigrateMessage::parse(buf).context(err)?;
                Migrate(msg)
            }
            XfrmMessageType::MigrateState => {
                let err = "failed to parse XFRM_MSG_MIGRATE_STATE message";
                let msg = MigrateStateMessage::parse(buf).context(err)?;
                MigrateState(msg)
            }
            XfrmMessageType::NewSadInfo => {
                let err = "failed to parse XFRM_MSG_NEWSADINFO message";
                let msg = NewSadInfoMessage::parse(buf).context(err)?;
                NewSadInfo(msg)
            }
            XfrmMessageType::GetSadInfo => {
                let err = "failed to parse XFRM_MSG_GETSADINFO message";
                let msg = GetSadInfoMessage::parse(buf).context(err)?;
                GetSadInfo(msg)
            }
            XfrmMessageType::NewSpdInfo => {
                let err = "failed to parse XFRM_MSG_NEWSPDINFO message";
                let msg = NewSpdInfoMessage::parse(buf).context(err)?;
                NewSpdInfo(msg)
            }
            XfrmMessageType::GetSpdInfo => {
                let err = "failed to parse XFRM_MSG_GETSPDINFO message";
                let msg = GetSpdInfoMessage::parse(buf).context(err)?;
                GetSpdInfo(msg)
            }
            XfrmMessageType::Mapping => {
                let err = "failed to parse XFRM_MSG_MAPPING message";
                let msg = MappingMessage::parse(buf).context(err)?;
                Mapping(msg)
            }
            XfrmMessageType::SetDefault => {
                let err = "failed to parse XFRM_MSG_SETDEFAULT message";
                let msg = DefaultMessage::parse(buf).context(err)?;
                SetPolicyDefault(msg)
            }
            XfrmMessageType::GetDefault => {
                let err = "failed to parse XFRM_MSG_GETDEFAULT message";
                let msg = DefaultMessage::parse(buf).context(err)?;
                GetPolicyDefault(msg)
            }
            XfrmMessageType::Other(i) => {
                Other(OpaqueMessage::new(i, buf.to_vec()))
            }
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
        u16::from(XfrmMessage::message_type(self))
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
