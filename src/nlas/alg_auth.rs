// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, EncodeErrorKind,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};
pub const XFRM_ALG_AUTH_NAME_LEN: usize = 64;

#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct AlgAuth {
    pub alg_name: [u8; XFRM_ALG_AUTH_NAME_LEN],
    pub alg_key_len: u32,
    pub alg_trunc_len: u32,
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

impl AlgAuth {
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
            alg_name: raw.alg_name,
            alg_key_len: raw.alg_key_len,
            alg_trunc_len: raw.alg_trunc_len,
            alg_key: alg_key.to_vec(),
        })
    }
}

impl From<&AlgAuth> for AlgAuthBuffer {
    fn from(value: &AlgAuth) -> Self {
        Self {
            alg_name: value.alg_name,
            alg_key_len: value.alg_key_len,
            alg_trunc_len: value.alg_trunc_len,
        }
    }
}

impl Emitable for AlgAuth {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let expected_key_len = (self.alg_key_len as usize).div_ceil(8);
        if self.alg_key.len() != expected_key_len {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "algorithm key length does not match alg_key_len",
            ));
        }
        let raw = AlgAuthBuffer::from(self);
        let _header_len = size_of::<AlgAuthBuffer>();
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.alg_key);
        Ok(())
    }
}
