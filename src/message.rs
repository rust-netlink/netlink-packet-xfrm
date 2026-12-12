// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
    NetlinkDeserializable, NetlinkHeader, NetlinkMessagePayload,
    NetlinkPayload, Parseable, ParseableParametrized, NLM_F_DUMP,
};

use crate::{
    get_dump::XfrmGetDumpMessage,
    message_type::XfrmMessageType,
    monitor::{
        XfrmAcquireMessage, XfrmExpireMessage, XfrmGetAsyncEventMessage,
        XfrmMappingMessage, XfrmMigrateMessage, XfrmNewAsyncEventMessage,
        XfrmPolicyExpireMessage, XfrmReportMessage,
    },
    policy::{
        XfrmDefaultMessage, XfrmGetSpdInfoMessage, XfrmNewSpdInfoMessage,
        XfrmPolicyDelGetMessage, XfrmPolicyFlushMessage,
        XfrmPolicyModifyMessage,
    },
    state::{
        XfrmAllocSpiMessage, XfrmGetSadInfoMessage, XfrmMigrateStateMessage,
        XfrmNewSadInfoMessage, XfrmStateDelGetMessage, XfrmStateFlushMessage,
        XfrmStateModifyMessage,
    },
};

/// An XFRM message whose type is unknown to this crate.
///
/// The raw message type and payload are preserved so the message can be
/// inspected or emitted unchanged.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct XfrmOpaqueMessage {
    message_type: u16,
    payload: Vec<u8>,
}

impl XfrmOpaqueMessage {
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

impl Emitable for XfrmOpaqueMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        append_bytes(out, &self.payload);
        Ok(())
    }
}

/// A decoded XFRM netlink message.
///
/// The variants correspond to the `XFRM_MSG_*` message types. Messages whose
/// type is not known to this crate are preserved as [`XfrmMessage::Other`].
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum XfrmMessage {
    /// Create a security policy (`XFRM_MSG_NEWPOLICY`).
    NewPolicy(XfrmPolicyModifyMessage),
    /// Delete a security policy (`XFRM_MSG_DELPOLICY`).
    DelPolicy(XfrmPolicyDelGetMessage),
    /// Query a single security policy (`XFRM_MSG_GETPOLICY`).
    GetPolicy(XfrmPolicyDelGetMessage),
    /// Dump security policies (`XFRM_MSG_GETPOLICY` with `NLM_F_DUMP`).
    GetDumpPolicy(XfrmGetDumpMessage),
    /// Query SPD information (`XFRM_MSG_GETSPDINFO`).
    GetSpdInfo(XfrmGetSpdInfoMessage),
    /// Update SPD information (`XFRM_MSG_NEWSPDINFO`).
    NewSpdInfo(XfrmNewSpdInfoMessage),
    /// Update a security policy (`XFRM_MSG_UPDPOLICY`).
    SetPolicy(XfrmPolicyModifyMessage),
    /// Flush security policies (`XFRM_MSG_FLUSHPOLICY`).
    FlushPolicy(XfrmPolicyFlushMessage),
    /// Set the default policy actions (`XFRM_MSG_SETDEFAULT`).
    SetPolicyDefault(XfrmDefaultMessage),
    /// Query the default policy actions (`XFRM_MSG_GETDEFAULT`).
    GetPolicyDefault(XfrmDefaultMessage),
    /// Create a security association (`XFRM_MSG_NEWSA`).
    NewSa(XfrmStateModifyMessage),
    /// Allocate an SPI for a security association (`XFRM_MSG_ALLOCSPI`).
    AllocSpi(XfrmAllocSpiMessage),
    /// Delete a security association (`XFRM_MSG_DELSA`).
    DelSa(XfrmStateDelGetMessage),
    /// Flush security associations (`XFRM_MSG_FLUSHSA`).
    FlushSa(XfrmStateFlushMessage),
    /// Query a single security association (`XFRM_MSG_GETSA`).
    GetSa(XfrmStateDelGetMessage),
    /// Dump security associations (`XFRM_MSG_GETSA` with `NLM_F_DUMP`).
    GetDumpSa(XfrmGetDumpMessage),
    /// Query SAD information (`XFRM_MSG_GETSADINFO`).
    GetSadInfo(XfrmGetSadInfoMessage),
    /// Update SAD information (`XFRM_MSG_NEWSADINFO`).
    NewSadInfo(XfrmNewSadInfoMessage),
    /// Update a security association (`XFRM_MSG_UPDSA`).
    SetSa(XfrmStateModifyMessage),
    /// An IPsec acquire notification (`XFRM_MSG_ACQUIRE`).
    Acquire(XfrmAcquireMessage),
    /// A security association expiration notification (`XFRM_MSG_EXPIRE`).
    Expire(XfrmExpireMessage),
    /// Query the async event configuration (`XFRM_MSG_GETAE`).
    GetAsyncEvent(XfrmGetAsyncEventMessage),
    /// Update the async event configuration (`XFRM_MSG_NEWAE`).
    NewAsyncEvent(XfrmNewAsyncEventMessage),
    /// A security policy expiration notification (`XFRM_MSG_POLEXPIRE`).
    PolicyExpire(XfrmPolicyExpireMessage),
    /// An IPsec report notification (`XFRM_MSG_REPORT`).
    Report(XfrmReportMessage),
    /// A NAT-T mapping notification (`XFRM_MSG_MAPPING`).
    Mapping(XfrmMappingMessage),
    /// A migrate request (`XFRM_MSG_MIGRATE`).
    Migrate(XfrmMigrateMessage),
    /// A migrate-state request or notification
    /// (`XFRM_MSG_MIGRATE_STATE`).
    MigrateState(XfrmMigrateStateMessage),
    /// A message whose type is unknown to this crate.
    Other(XfrmOpaqueMessage),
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
                    return XfrmGetDumpMessage::parse(buf)
                        .map(XfrmMessage::GetDumpSa)
                        .context(
                            "failed to parse XFRM_MSG_GETSA dump request",
                        );
                }
                XfrmMessageType::GetPolicy => {
                    return XfrmGetDumpMessage::parse(buf)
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

    /// Return `true` if this is an [`XfrmMessage::NewPolicy`] message.
    pub fn is_new_policy(&self) -> bool {
        matches!(self, Self::NewPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::DelPolicy`] message.
    pub fn is_del_policy(&self) -> bool {
        matches!(self, Self::DelPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetPolicy`] message.
    pub fn is_get_policy(&self) -> bool {
        matches!(self, Self::GetPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetDumpPolicy`] message.
    pub fn is_get_dump_policy(&self) -> bool {
        matches!(self, Self::GetDumpPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetSpdInfo`] message.
    pub fn is_get_spd_info(&self) -> bool {
        matches!(self, Self::GetSpdInfo(_))
    }

    /// Return `true` if this is an [`XfrmMessage::NewSpdInfo`] message.
    pub fn is_new_spd_info(&self) -> bool {
        matches!(self, Self::NewSpdInfo(_))
    }

    /// Return `true` if this is an [`XfrmMessage::SetPolicy`] message.
    pub fn is_set_policy(&self) -> bool {
        matches!(self, Self::SetPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::FlushPolicy`] message.
    pub fn is_flush_policy(&self) -> bool {
        matches!(self, Self::FlushPolicy(_))
    }

    /// Return `true` if this is an [`XfrmMessage::SetPolicyDefault`] message.
    pub fn is_set_policy_default(&self) -> bool {
        matches!(self, Self::SetPolicyDefault(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetPolicyDefault`] message.
    pub fn is_get_policy_default(&self) -> bool {
        matches!(self, Self::GetPolicyDefault(_))
    }

    /// Return `true` if this is an [`XfrmMessage::NewSa`] message.
    pub fn is_new_sa(&self) -> bool {
        matches!(self, Self::NewSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::AllocSpi`] message.
    pub fn is_alloc_spi(&self) -> bool {
        matches!(self, Self::AllocSpi(_))
    }

    /// Return `true` if this is an [`XfrmMessage::DelSa`] message.
    pub fn is_del_sa(&self) -> bool {
        matches!(self, Self::DelSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::FlushSa`] message.
    pub fn is_flush_sa(&self) -> bool {
        matches!(self, Self::FlushSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetSa`] message.
    pub fn is_get_sa(&self) -> bool {
        matches!(self, Self::GetSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetDumpSa`] message.
    pub fn is_get_dump_sa(&self) -> bool {
        matches!(self, Self::GetDumpSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetSadInfo`] message.
    pub fn is_get_sad_info(&self) -> bool {
        matches!(self, Self::GetSadInfo(_))
    }

    /// Return `true` if this is an [`XfrmMessage::NewSadInfo`] message.
    pub fn is_new_sad_info(&self) -> bool {
        matches!(self, Self::NewSadInfo(_))
    }

    /// Return `true` if this is an [`XfrmMessage::SetSa`] message.
    pub fn is_set_sa(&self) -> bool {
        matches!(self, Self::SetSa(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Acquire`] message.
    pub fn is_acquire(&self) -> bool {
        matches!(self, Self::Acquire(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Expire`] message.
    pub fn is_expire(&self) -> bool {
        matches!(self, Self::Expire(_))
    }

    /// Return `true` if this is an [`XfrmMessage::GetAsyncEvent`] message.
    pub fn is_get_async_event(&self) -> bool {
        matches!(self, Self::GetAsyncEvent(_))
    }

    /// Return `true` if this is an [`XfrmMessage::NewAsyncEvent`] message.
    pub fn is_new_async_event(&self) -> bool {
        matches!(self, Self::NewAsyncEvent(_))
    }

    /// Return `true` if this is an [`XfrmMessage::PolicyExpire`] message.
    pub fn is_policy_expire(&self) -> bool {
        matches!(self, Self::PolicyExpire(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Report`] message.
    pub fn is_report(&self) -> bool {
        matches!(self, Self::Report(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Mapping`] message.
    pub fn is_mapping(&self) -> bool {
        matches!(self, Self::Mapping(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Migrate`] message.
    pub fn is_migrate(&self) -> bool {
        matches!(self, Self::Migrate(_))
    }

    /// Return `true` if this is an [`XfrmMessage::MigrateState`] message.
    pub fn is_migrate_state(&self) -> bool {
        matches!(self, Self::MigrateState(_))
    }

    /// Return `true` if this is an [`XfrmMessage::Other`] message.
    pub fn is_other(&self) -> bool {
        matches!(self, Self::Other(_))
    }

    /// Return the [`XfrmMessageType`] of this message.
    pub fn message_type(&self) -> XfrmMessageType {
        use self::XfrmMessage::*;

        match self {
            NewPolicy(_) => XfrmMessageType::NewPolicy,
            DelPolicy(_) => XfrmMessageType::DelPolicy,
            GetPolicy(_) => XfrmMessageType::GetPolicy,
            GetDumpPolicy(_) => XfrmMessageType::GetPolicy,
            GetSpdInfo(_) => XfrmMessageType::GetSpdInfo,
            NewSpdInfo(_) => XfrmMessageType::NewSpdInfo,
            SetPolicy(_) => XfrmMessageType::SetPolicy,
            FlushPolicy(_) => XfrmMessageType::FlushPolicy,
            SetPolicyDefault(_) => XfrmMessageType::SetDefault,
            GetPolicyDefault(_) => XfrmMessageType::GetDefault,
            NewSa(_) => XfrmMessageType::NewSa,
            AllocSpi(_) => XfrmMessageType::AllocSpi,
            DelSa(_) => XfrmMessageType::DelSa,
            FlushSa(_) => XfrmMessageType::FlushSa,
            GetSa(_) => XfrmMessageType::GetSa,
            GetDumpSa(_) => XfrmMessageType::GetSa,
            GetSadInfo(_) => XfrmMessageType::GetSadInfo,
            NewSadInfo(_) => XfrmMessageType::NewSadInfo,
            SetSa(_) => XfrmMessageType::SetSa,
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
                let msg = XfrmStateModifyMessage::parse(buf).context(err)?;
                NewSa(msg)
            }
            XfrmMessageType::DelSa => {
                let err = "failed to parse XFRM_MSG_DELSA message";
                let msg = XfrmStateDelGetMessage::parse(buf).context(err)?;
                DelSa(msg)
            }
            XfrmMessageType::GetSa => {
                let err = "failed to parse XFRM_MSG_GETSA message";
                let msg = XfrmStateDelGetMessage::parse(buf).context(err)?;
                GetSa(msg)
            }
            XfrmMessageType::NewPolicy => {
                let err = "failed to parse XFRM_MSG_NEWPOLICY message";
                let msg = XfrmPolicyModifyMessage::parse(buf).context(err)?;
                NewPolicy(msg)
            }
            XfrmMessageType::DelPolicy => {
                let err = "failed to parse XFRM_MSG_DELPOLICY message";
                let msg = XfrmPolicyDelGetMessage::parse(buf).context(err)?;
                DelPolicy(msg)
            }
            XfrmMessageType::GetPolicy => {
                let err = "failed to parse XFRM_MSG_GETPOLICY message";
                let msg = XfrmPolicyDelGetMessage::parse(buf).context(err)?;
                GetPolicy(msg)
            }
            XfrmMessageType::AllocSpi => {
                let err = "failed to parse XFRM_MSG_ALLOCSPI message";
                let msg = XfrmAllocSpiMessage::parse(buf).context(err)?;
                AllocSpi(msg)
            }
            XfrmMessageType::Acquire => {
                let err = "failed to parse XFRM_MSG_ACQUIRE message";
                let msg = XfrmAcquireMessage::parse(buf).context(err)?;
                Acquire(msg)
            }
            XfrmMessageType::Expire => {
                let err = "failed to parse XFRM_MSG_EXPIRE message";
                let msg = XfrmExpireMessage::parse(buf).context(err)?;
                Expire(msg)
            }
            XfrmMessageType::SetPolicy => {
                let err = "failed to parse XFRM_MSG_UPDPOLICY message";
                let msg = XfrmPolicyModifyMessage::parse(buf).context(err)?;
                SetPolicy(msg)
            }
            XfrmMessageType::SetSa => {
                let err = "failed to parse XFRM_MSG_UPDSA message";
                let msg = XfrmStateModifyMessage::parse(buf).context(err)?;
                SetSa(msg)
            }
            XfrmMessageType::PolicyExpire => {
                let err = "failed to parse XFRM_MSG_POLEXPIRE message";
                let msg = XfrmPolicyExpireMessage::parse(buf).context(err)?;
                PolicyExpire(msg)
            }
            XfrmMessageType::FlushSa => {
                let err = "failed to parse XFRM_MSG_FLUSHSA message";
                let msg = XfrmStateFlushMessage::parse(buf).context(err)?;
                FlushSa(msg)
            }
            XfrmMessageType::FlushPolicy => {
                let err = "failed to parse XFRM_MSG_FLUSHPOLICY message";
                let msg = XfrmPolicyFlushMessage::parse(buf).context(err)?;
                FlushPolicy(msg)
            }
            XfrmMessageType::NewAsyncEvent => {
                let err = "failed to parse XFRM_MSG_NEWAE message";
                let msg = XfrmNewAsyncEventMessage::parse(buf).context(err)?;
                NewAsyncEvent(msg)
            }
            XfrmMessageType::GetAsyncEvent => {
                let err = "failed to parse XFRM_MSG_GETAE message";
                let msg = XfrmGetAsyncEventMessage::parse(buf).context(err)?;
                GetAsyncEvent(msg)
            }
            XfrmMessageType::Report => {
                let err = "failed to parse XFRM_MSG_REPORT message";
                let msg = XfrmReportMessage::parse(buf).context(err)?;
                Report(msg)
            }
            XfrmMessageType::Migrate => {
                let err = "failed to parse XFRM_MSG_MIGRATE message";
                let msg = XfrmMigrateMessage::parse(buf).context(err)?;
                Migrate(msg)
            }
            XfrmMessageType::MigrateState => {
                let err = "failed to parse XFRM_MSG_MIGRATE_STATE message";
                let msg = XfrmMigrateStateMessage::parse(buf).context(err)?;
                MigrateState(msg)
            }
            XfrmMessageType::NewSadInfo => {
                let err = "failed to parse XFRM_MSG_NEWSADINFO message";
                let msg = XfrmNewSadInfoMessage::parse(buf).context(err)?;
                NewSadInfo(msg)
            }
            XfrmMessageType::GetSadInfo => {
                let err = "failed to parse XFRM_MSG_GETSADINFO message";
                let msg = XfrmGetSadInfoMessage::parse(buf).context(err)?;
                GetSadInfo(msg)
            }
            XfrmMessageType::NewSpdInfo => {
                let err = "failed to parse XFRM_MSG_NEWSPDINFO message";
                let msg = XfrmNewSpdInfoMessage::parse(buf).context(err)?;
                NewSpdInfo(msg)
            }
            XfrmMessageType::GetSpdInfo => {
                let err = "failed to parse XFRM_MSG_GETSPDINFO message";
                let msg = XfrmGetSpdInfoMessage::parse(buf).context(err)?;
                GetSpdInfo(msg)
            }
            XfrmMessageType::Mapping => {
                let err = "failed to parse XFRM_MSG_MAPPING message";
                let msg = XfrmMappingMessage::parse(buf).context(err)?;
                Mapping(msg)
            }
            XfrmMessageType::SetDefault => {
                let err = "failed to parse XFRM_MSG_SETDEFAULT message";
                let msg = XfrmDefaultMessage::parse(buf).context(err)?;
                SetPolicyDefault(msg)
            }
            XfrmMessageType::GetDefault => {
                let err = "failed to parse XFRM_MSG_GETDEFAULT message";
                let msg = XfrmDefaultMessage::parse(buf).context(err)?;
                GetPolicyDefault(msg)
            }
            XfrmMessageType::Other(i) => {
                Other(XfrmOpaqueMessage::new(i, buf.to_vec()))
            }
        };
        Ok(message)
    }
}

impl Emitable for XfrmMessage {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        use self::XfrmMessage::*;

        match self {
            NewPolicy(ref msg) => msg.emit(out)?,
            DelPolicy(ref msg) => msg.emit(out)?,
            GetPolicy(ref msg) => msg.emit(out)?,
            GetDumpPolicy(ref msg) => msg.emit(out)?,
            GetSpdInfo(ref msg) => msg.emit(out)?,
            NewSpdInfo(ref msg) => msg.emit(out)?,
            SetPolicy(ref msg) => msg.emit(out)?,
            FlushPolicy(ref msg) => msg.emit(out)?,
            SetPolicyDefault(ref msg) => msg.emit(out)?,
            GetPolicyDefault(ref msg) => msg.emit(out)?,
            NewSa(ref msg) => msg.emit(out)?,
            AllocSpi(ref msg) => msg.emit(out)?,
            DelSa(ref msg) => msg.emit(out)?,
            FlushSa(ref msg) => msg.emit(out)?,
            GetSa(ref msg) => msg.emit(out)?,
            GetDumpSa(ref msg) => msg.emit(out)?,
            GetSadInfo(ref msg) => msg.emit(out)?,
            NewSadInfo(ref msg) => msg.emit(out)?,
            SetSa(ref msg) => msg.emit(out)?,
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
