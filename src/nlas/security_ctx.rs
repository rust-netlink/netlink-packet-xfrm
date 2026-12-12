// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{append_bytes, DecodeError, Emitable, EncodeError};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const XFRMA_SEC_CTX: u16 = 8;
const XFRM_SEC_CTX_HEADER_LEN: usize = 8;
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
    pub fn context(&mut self, secctx: &[u8]) {
        // The kernel limits the length of the security context
        // string to the page size, which is commonly 4096.
        // iproute2 limits it to 256 when parsing from the cli.
        // Keeping it at 256 should be plenty, but if it needs to
        // be a little more generous, it can be raised.
        let mut ctx_str = secctx.to_vec();
        ctx_str.truncate(256);
        self.ctx_len = ctx_str.len() as u16;
        self.ctx_str = ctx_str;
        self.len = XFRM_SEC_CTX_HEADER_LEN as u16 + self.ctx_len;
    }
}
