// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::alg::{key_len_bits, XfrmAlgName};

/// Maximum length of an AEAD algorithm name, including the NUL terminator.
const XFRM_ALG_AEAD_NAME_LEN: usize = 64;

/// An AEAD algorithm attribute.
///
/// The key is private so that it always matches the key length in bits. Read it
/// with [`XfrmAlgAead::alg_key`], change it with [`XfrmAlgAead::set_alg_key`]
/// and read its length with [`XfrmAlgAead::alg_key_len`]. `alg_icv_len` is the
/// length of the integrity check value in bits.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmAlgAead {
    /// Algorithm name.
    pub alg_name: XfrmAlgName,
    alg_key_len: u32,
    /// Length of the integrity check value in bits.
    pub alg_icv_len: u32,
    alg_key: Vec<u8>,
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
pub(crate) struct AlgAeadBuffer {
    alg_name: [u8; XFRM_ALG_AEAD_NAME_LEN],
    alg_key_len: u32,
    alg_icv_len: u32,
}

impl XfrmAlgAead {
    /// Create an AEAD algorithm attribute from a name, key and ICV length.
    ///
    /// The key length field is derived from `key`, so the result is always
    /// internally consistent.
    pub fn new(
        name: &str,
        key: &[u8],
        icv_len: u32,
    ) -> Result<Self, EncodeError> {
        Ok(Self {
            alg_name: XfrmAlgName::new(name)?,
            alg_key_len: key_len_bits(key)?,
            alg_icv_len: icv_len,
            alg_key: key.to_vec(),
        })
    }

    /// Return the length of [`XfrmAlgAead::alg_key`] in bits.
    pub fn alg_key_len(&self) -> u32 {
        self.alg_key_len
    }

    /// Return the algorithm key.
    pub fn alg_key(&self) -> &[u8] {
        &self.alg_key
    }

    /// Replace the algorithm key and update the key length to match.
    ///
    /// On error `self` is left unchanged.
    pub fn set_alg_key(&mut self, key: &[u8]) -> Result<(), EncodeError> {
        self.alg_key_len = key_len_bits(key)?;
        self.alg_key = key.to_vec();
        Ok(())
    }
}

impl Parseable<[u8]> for XfrmAlgAead {
    /// Parse an AEAD algorithm attribute from its netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, alg_key) =
            AlgAeadBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AlgAeadBuffer>(),
                )
            })?;
        let expected_key_len = (raw.alg_key_len as usize).div_ceil(8);
        if alg_key.len() != expected_key_len {
            return Err(DecodeError::from(
                "XFRMA_ALG_AEAD key length does not match alg_key_len",
            ));
        }
        Ok(Self {
            alg_name: XfrmAlgName::from(raw.alg_name),
            alg_key_len: raw.alg_key_len,
            alg_icv_len: raw.alg_icv_len,
            alg_key: alg_key.to_vec(),
        })
    }
}

impl From<&XfrmAlgAead> for AlgAeadBuffer {
    fn from(value: &XfrmAlgAead) -> Self {
        Self {
            alg_name: *value.alg_name.as_bytes(),
            alg_key_len: value.alg_key_len,
            alg_icv_len: value.alg_icv_len,
        }
    }
}

impl Emitable for XfrmAlgAead {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = AlgAeadBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.alg_key);
        Ok(())
    }
}
