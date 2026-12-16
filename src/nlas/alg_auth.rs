// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::alg::{key_len_bits, XfrmAlgName};

/// Maximum length of a truncated authentication algorithm name, including the
/// NUL terminator.
const XFRM_ALG_AUTH_NAME_LEN: usize = 64;

/// A truncated authentication algorithm attribute.
///
/// The key length in bits is derived from `alg_key` and can be read with
/// [`XfrmAlgAuth::alg_key_len`]. `alg_trunc_len` is the truncated
/// authentication length in bits. Use [`XfrmAlgAuth::new`] to build a value
/// whose key length always matches the key.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmAlgAuth {
    /// Algorithm name.
    pub alg_name: XfrmAlgName,
    alg_key_len: u32,
    /// Truncated authentication length in bits.
    pub alg_trunc_len: u32,
    /// Algorithm key.
    pub alg_key: Vec<u8>,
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
pub(crate) struct AlgAuthBuffer {
    alg_name: [u8; XFRM_ALG_AUTH_NAME_LEN],
    alg_key_len: u32,
    alg_trunc_len: u32,
}

impl XfrmAlgAuth {
    /// Create a truncated authentication algorithm attribute from a name, key
    /// and truncation length.
    ///
    /// The key length field is derived from `key`, so the result is always
    /// internally consistent.
    pub fn new(
        name: &str,
        key: &[u8],
        trunc_len: u32,
    ) -> Result<Self, EncodeError> {
        Ok(Self {
            alg_name: XfrmAlgName::new(name)?,
            alg_key_len: key_len_bits(key)?,
            alg_trunc_len: trunc_len,
            alg_key: key.to_vec(),
        })
    }

    /// Return the length of [`XfrmAlgAuth::alg_key`] in bits.
    pub fn alg_key_len(&self) -> u32 {
        self.alg_key_len
    }

    /// Parse a truncated authentication algorithm attribute from its netlink
    /// payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, alg_key) =
            AlgAuthBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AlgAuthBuffer>(),
                )
            })?;
        let expected_key_len = (raw.alg_key_len as usize).div_ceil(8);
        if alg_key.len() != expected_key_len {
            return Err(DecodeError::from(
                "XFRMA_ALG_AUTH key length does not match alg_key_len",
            ));
        }
        Ok(Self {
            alg_name: XfrmAlgName::from(raw.alg_name),
            alg_key_len: raw.alg_key_len,
            alg_trunc_len: raw.alg_trunc_len,
            alg_key: alg_key.to_vec(),
        })
    }
}

impl From<&XfrmAlgAuth> for AlgAuthBuffer {
    fn from(value: &XfrmAlgAuth) -> Self {
        Self {
            alg_name: *value.alg_name.as_bytes(),
            alg_key_len: value.alg_key_len,
            alg_trunc_len: value.alg_trunc_len,
        }
    }
}

impl Emitable for XfrmAlgAuth {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let expected_key_len = (self.alg_key_len as usize).div_ceil(8);
        if self.alg_key.len() != expected_key_len {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "algorithm key length does not match alg_key_len",
            ));
        }
        let raw = AlgAuthBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.alg_key);
        Ok(())
    }
}
