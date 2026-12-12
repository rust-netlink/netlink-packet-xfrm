// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const XFRMA_SEC_CTX: u16 = 8;
const XFRM_SEC_CTX_HEADER_LEN: usize = 8;
const XFRM_SEC_CTX_MAX_STR_LEN: usize = 256;
/// Reserved security context DOI.
pub const XFRM_SC_DOI_RESERVED: u8 = 0;
/// LSM security context DOI.
pub const XFRM_SC_DOI_LSM: u8 = 1;
/// Reserved security context algorithm.
pub const XFRM_SC_ALG_RESERVED: u8 = 0;
/// SELinux security context algorithm.
pub const XFRM_SC_ALG_SELINUX: u8 = 1;

/// An `XFRMA_SEC_CTX` security context attribute.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct SecurityCtx {
    /// Total length of the attribute value.
    pub len: u16,
    /// Attribute type.
    pub exttype: u16,
    /// Security context algorithm, one of the `XFRM_SC_ALG_*` constants.
    pub ctx_alg: u8,
    /// Security context DOI, one of the `XFRM_SC_DOI_*` constants.
    pub ctx_doi: u8,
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

impl Default for SecurityCtx {
    fn default() -> Self {
        SecurityCtx {
            len: XFRM_SEC_CTX_HEADER_LEN as u16,
            exttype: XFRMA_SEC_CTX,
            ctx_alg: XFRM_SC_ALG_SELINUX,
            ctx_doi: XFRM_SC_DOI_LSM,
            ctx_len: 0,
            ctx_str: Vec::default(),
        }
    }
}

impl SecurityCtx {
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
            ctx_alg: raw.ctx_alg,
            ctx_doi: raw.ctx_doi,
            ctx_len: raw.ctx_len,
            ctx_str: ctx_str.to_vec(),
        })
    }
}

impl From<&SecurityCtx> for SecurityCtxBuffer {
    fn from(value: &SecurityCtx) -> Self {
        Self {
            len: value.len,
            exttype: value.exttype,
            ctx_alg: value.ctx_alg,
            ctx_doi: value.ctx_doi,
            ctx_len: value.ctx_len,
        }
    }
}

impl Emitable for SecurityCtx {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = SecurityCtxBuffer::from(self);
        let _header_len = size_of::<SecurityCtxBuffer>();
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.ctx_str);
        Ok(())
    }
}

impl SecurityCtx {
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
