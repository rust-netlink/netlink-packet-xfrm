// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const XFRMA_SEC_CTX: u16 = 8;
const XFRM_SEC_CTX_HEADER_LEN: usize = 8;
const XFRM_SEC_CTX_MAX_STR_LEN: usize = 256;
const XFRM_SC_DOI_RESERVED: u8 = 0;
const XFRM_SC_DOI_LSM: u8 = 1;
const XFRM_SC_ALG_RESERVED: u8 = 0;
const XFRM_SC_ALG_SELINUX: u8 = 1;

/// Domain of interpretation of an XFRM security context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmSecurityCtxDoi {
    /// Reserved security context DOI.
    #[default]
    Reserved,
    /// LSM security context DOI.
    Lsm,
    /// A DOI unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmSecurityCtxDoi {
    fn from(value: u8) -> Self {
        match value {
            XFRM_SC_DOI_RESERVED => Self::Reserved,
            XFRM_SC_DOI_LSM => Self::Lsm,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmSecurityCtxDoi> for u8 {
    fn from(value: XfrmSecurityCtxDoi) -> Self {
        match value {
            XfrmSecurityCtxDoi::Reserved => XFRM_SC_DOI_RESERVED,
            XfrmSecurityCtxDoi::Lsm => XFRM_SC_DOI_LSM,
            XfrmSecurityCtxDoi::Other(value) => value,
        }
    }
}

/// Algorithm of an XFRM security context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum XfrmSecurityCtxAlg {
    /// Reserved security context algorithm.
    #[default]
    Reserved,
    /// SELinux security context algorithm.
    Selinux,
    /// An algorithm unknown to this crate.
    Other(u8),
}

impl From<u8> for XfrmSecurityCtxAlg {
    fn from(value: u8) -> Self {
        match value {
            XFRM_SC_ALG_RESERVED => Self::Reserved,
            XFRM_SC_ALG_SELINUX => Self::Selinux,
            value => Self::Other(value),
        }
    }
}

impl From<XfrmSecurityCtxAlg> for u8 {
    fn from(value: XfrmSecurityCtxAlg) -> Self {
        match value {
            XfrmSecurityCtxAlg::Reserved => XFRM_SC_ALG_RESERVED,
            XfrmSecurityCtxAlg::Selinux => XFRM_SC_ALG_SELINUX,
            XfrmSecurityCtxAlg::Other(value) => value,
        }
    }
}

/// An `XFRMA_SEC_CTX` security context attribute.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmSecurityCtx {
    /// Total length of the attribute value.
    pub len: u16,
    /// Attribute type.
    pub exttype: u16,
    /// Security context algorithm.
    pub ctx_alg: XfrmSecurityCtxAlg,
    /// Security context DOI.
    pub ctx_doi: XfrmSecurityCtxDoi,
    /// Length of the context string.
    pub ctx_len: u16,
    /// Security context string.
    pub ctx_str: Vec<u8>,
}

#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct SecurityCtxBuffer {
    len: u16,
    exttype: u16,
    ctx_alg: u8,
    ctx_doi: u8,
    ctx_len: u16,
}

impl Default for XfrmSecurityCtx {
    fn default() -> Self {
        XfrmSecurityCtx {
            len: XFRM_SEC_CTX_HEADER_LEN as u16,
            exttype: XFRMA_SEC_CTX,
            ctx_alg: XfrmSecurityCtxAlg::Selinux,
            ctx_doi: XfrmSecurityCtxDoi::Lsm,
            ctx_len: 0,
            ctx_str: Vec::default(),
        }
    }
}

impl XfrmSecurityCtx {
    /// Parse a security context from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, ctx_str) = SecurityCtxBuffer::ref_from_prefix(payload)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<SecurityCtxBuffer>(),
                )
            })?;
        let expected_len = (raw.ctx_len as usize)
            .checked_add(size_of::<SecurityCtxBuffer>())
            .ok_or_else(|| {
                DecodeError::from("XFRMA_SEC_CTX length overflow")
            })?;
        if raw.len as usize != expected_len
            || payload.len() != expected_len
            || ctx_str.len() != raw.ctx_len as usize
        {
            return Err(DecodeError::from("invalid XFRMA_SEC_CTX length"));
        }
        Ok(Self {
            len: raw.len,
            exttype: raw.exttype,
            ctx_alg: XfrmSecurityCtxAlg::from(raw.ctx_alg),
            ctx_doi: XfrmSecurityCtxDoi::from(raw.ctx_doi),
            ctx_len: raw.ctx_len,
            ctx_str: ctx_str.to_vec(),
        })
    }
}

impl From<&XfrmSecurityCtx> for SecurityCtxBuffer {
    fn from(value: &XfrmSecurityCtx) -> Self {
        Self {
            len: value.len,
            exttype: value.exttype,
            ctx_alg: value.ctx_alg.into(),
            ctx_doi: value.ctx_doi.into(),
            ctx_len: value.ctx_len,
        }
    }
}

impl Emitable for XfrmSecurityCtx {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = SecurityCtxBuffer::from(self);
        let _header_len = size_of::<SecurityCtxBuffer>();
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.ctx_str);
        Ok(())
    }
}

impl XfrmSecurityCtx {
    /// Set the security context string and update the length fields.
    ///
    /// The context is stored with a NUL terminator. An existing trailing NUL
    /// is not duplicated, and the total context length including the
    /// terminator is limited to 256 bytes.
    pub fn context(&mut self, secctx: &[u8]) {
        // The kernel limits the security context string to the page size,
        // which is commonly 4096. iproute2 uses a 256-byte buffer including
        // the NUL terminator, so keep the more restrictive bound.
        let secctx = secctx.strip_suffix(&[0]).unwrap_or(secctx);
        let secctx = &secctx[..secctx.len().min(XFRM_SEC_CTX_MAX_STR_LEN - 1)];
        let mut ctx_str = Vec::with_capacity(secctx.len() + 1);
        ctx_str.extend_from_slice(secctx);
        ctx_str.push(0);
        self.ctx_len = ctx_str.len() as u16;
        self.ctx_str = ctx_str;
        self.len = XFRM_SEC_CTX_HEADER_LEN as u16 + self.ctx_len;
    }
}
