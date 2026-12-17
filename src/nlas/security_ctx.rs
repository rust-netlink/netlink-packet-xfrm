// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, Parseable,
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
    exttype: u16,
    /// Security context algorithm.
    pub ctx_alg: XfrmSecurityCtxAlg,
    /// Security context DOI.
    pub ctx_doi: XfrmSecurityCtxDoi,
    ctx_str: Vec<u8>,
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
            exttype: XFRMA_SEC_CTX,
            ctx_alg: XfrmSecurityCtxAlg::Selinux,
            ctx_doi: XfrmSecurityCtxDoi::Lsm,
            ctx_str: vec![0],
        }
    }
}

impl XfrmSecurityCtx {
    /// Create a security context from its algorithm, DOI, and string.
    pub fn new(
        ctx_alg: XfrmSecurityCtxAlg,
        ctx_doi: XfrmSecurityCtxDoi,
        secctx: &[u8],
    ) -> Result<Self, EncodeError> {
        let mut ctx = Self {
            ctx_alg,
            ctx_doi,
            ..Self::default()
        };
        ctx.set_context(secctx)?;
        Ok(ctx)
    }
}

impl Parseable<[u8]> for XfrmSecurityCtx {
    /// Parse a security context from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
            exttype: raw.exttype,
            ctx_alg: XfrmSecurityCtxAlg::from(raw.ctx_alg),
            ctx_doi: XfrmSecurityCtxDoi::from(raw.ctx_doi),
            ctx_str: ctx_str.to_vec(),
        })
    }
}

impl TryFrom<&XfrmSecurityCtx> for SecurityCtxBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmSecurityCtx) -> Result<Self, Self::Error> {
        let max_ctx_len = u16::MAX as usize - XFRM_SEC_CTX_HEADER_LEN;
        if value.ctx_str.len() > max_ctx_len {
            return Err(EncodeError::new(
                EncodeErrorKind::TooLarge,
                format!(
                    "security context is {} bytes, maximum is {} bytes",
                    value.ctx_str.len(),
                    max_ctx_len
                ),
            ));
        }
        let ctx_len = value.ctx_str.len() as u16;
        let len = XFRM_SEC_CTX_HEADER_LEN as u16 + ctx_len;
        Ok(Self {
            len,
            exttype: value.exttype,
            ctx_alg: value.ctx_alg.into(),
            ctx_doi: value.ctx_doi.into(),
            ctx_len,
        })
    }
}

impl Emitable for XfrmSecurityCtx {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        validate_ctx_str(&self.ctx_str)?;
        let raw = SecurityCtxBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.ctx_str);
        Ok(())
    }
}

impl XfrmSecurityCtx {
    /// Return the security context string without its NUL terminator.
    ///
    /// One trailing NUL is removed, if present. For a context set with
    /// [`XfrmSecurityCtx::new`] or [`XfrmSecurityCtx::set_context`], this
    /// returns the given context without its optional NUL terminator.
    pub fn context(&self) -> &[u8] {
        self.ctx_str.strip_suffix(&[0]).unwrap_or(&self.ctx_str)
    }

    /// Set the security context string.
    ///
    /// The context is stored with a NUL terminator. An existing trailing NUL
    /// is not duplicated, and the total context length including the
    /// terminator is limited to 256 bytes.
    pub fn set_context(&mut self, secctx: &[u8]) -> Result<(), EncodeError> {
        // The kernel limits the security context string to the page size,
        // which is commonly 4096. iproute2 uses a 256-byte buffer including
        // the NUL terminator, so keep the more restrictive bound.
        let secctx = secctx.strip_suffix(&[0]).unwrap_or(secctx);
        if secctx.len() > XFRM_SEC_CTX_MAX_STR_LEN - 1 {
            return Err(EncodeError::new(
                EncodeErrorKind::TooLarge,
                format!(
                    "security context is {} bytes, maximum is {} bytes",
                    secctx.len(),
                    XFRM_SEC_CTX_MAX_STR_LEN - 1
                ),
            ));
        }
        let mut ctx_str = Vec::with_capacity(secctx.len() + 1);
        ctx_str.extend_from_slice(secctx);
        ctx_str.push(0);
        self.ctx_str = ctx_str;
        Ok(())
    }
}

fn validate_ctx_str(ctx_str: &[u8]) -> Result<(), EncodeError> {
    if ctx_str.len() > XFRM_SEC_CTX_MAX_STR_LEN {
        return Err(EncodeError::new(
            EncodeErrorKind::TooLarge,
            format!(
                "security context is {} bytes, maximum is {} bytes",
                ctx_str.len(),
                XFRM_SEC_CTX_MAX_STR_LEN
            ),
        ));
    }
    if ctx_str.last() != Some(&0) {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            "security context must end with a NUL byte",
        ));
    }
    Ok(())
}
