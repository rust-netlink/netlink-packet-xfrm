// SPDX-License-Identifier: MIT

use std::{fmt, mem::size_of, str::FromStr};

use netlink_packet_core::{
    append_bytes, DecodeError, DecodeErrorKind, EmitWriter, Emitable,
    EncodeError, EncodeErrorKind,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// Name of an XFRM algorithm.
///
/// The kernel stores algorithm names as NUL-terminated strings in a fixed
/// [`XfrmAlgName::LEN`]-byte buffer. This type keeps the raw buffer so values
/// decoded from the kernel can be emitted unchanged, while [`FromStr`] and the
/// associated constructors provide a checked way to build a name from a Rust
/// string.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub struct XfrmAlgName {
    bytes: [u8; XfrmAlgName::LEN],
}

impl XfrmAlgName {
    /// Maximum length of an algorithm name, including the NUL terminator.
    pub const LEN: usize = 64;

    /// Build an algorithm name from a string.
    ///
    /// The name must fit in the kernel's fixed-size buffer together with its
    /// NUL terminator and must not contain an interior NUL byte.
    pub fn new(name: &str) -> Result<Self, DecodeError> {
        name.parse()
    }

    /// Build an algorithm name from its raw kernel representation.
    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self { bytes }
    }

    /// Return the raw kernel representation, including the NUL terminator.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.bytes
    }

    /// Return the name as a string slice, or `None` if it is not valid UTF-8.
    ///
    /// The NUL terminator and any trailing padding bytes are not included.
    pub fn as_str(&self) -> Option<&str> {
        let end = self
            .bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(Self::LEN);
        std::str::from_utf8(&self.bytes[..end]).ok()
    }
}

impl fmt::Display for XfrmAlgName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self
            .bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(XfrmAlgName::LEN);
        f.write_str(&String::from_utf8_lossy(&self.bytes[..end]))
    }
}

impl FromStr for XfrmAlgName {
    type Err = DecodeError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name.is_empty() {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                "algorithm name must not be empty",
            ));
        }
        if name.as_bytes().contains(&0) {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidValue,
                "algorithm name contains an interior NUL byte",
            ));
        }
        if name.len() >= Self::LEN {
            return Err(DecodeError::new(
                DecodeErrorKind::InvalidLength,
                format!(
                    "algorithm name is {} bytes long, maximum is {}",
                    name.len(),
                    Self::LEN - 1
                ),
            ));
        }
        let mut bytes = [0u8; Self::LEN];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self { bytes })
    }
}

impl From<[u8; XfrmAlgName::LEN]> for XfrmAlgName {
    fn from(bytes: [u8; XfrmAlgName::LEN]) -> Self {
        Self { bytes }
    }
}

impl From<XfrmAlgName> for [u8; XfrmAlgName::LEN] {
    fn from(name: XfrmAlgName) -> Self {
        name.bytes
    }
}

/// An authentication or compression algorithm attribute.
///
/// The key length in bits is derived from `alg_key` and can be read with
/// [`XfrmAlg::alg_key_len`]. Use [`XfrmAlg::new`] to build a value whose key
/// length always matches the key.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmAlg {
    /// Algorithm name.
    pub alg_name: XfrmAlgName,
    alg_key_len: u32,
    /// Algorithm key. For compression algorithms this is usually empty.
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
pub(crate) struct AlgBuffer {
    alg_name: [u8; XfrmAlgName::LEN],
    alg_key_len: u32,
}

impl XfrmAlg {
    /// Create an algorithm attribute from a name and key.
    ///
    /// The key length field is derived from `key`, so the result is always
    /// internally consistent.
    pub fn new(name: &str, key: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self {
            alg_name: XfrmAlgName::new(name)?,
            alg_key_len: key_len_bits(key)?,
            alg_key: key.to_vec(),
        })
    }

    /// Return the length of [`XfrmAlg::alg_key`] in bits.
    pub fn alg_key_len(&self) -> u32 {
        self.alg_key_len
    }

    /// Parse an algorithm attribute from its netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, alg_key) =
            AlgBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<AlgBuffer>(),
                )
            })?;
        let expected_key_len = (raw.alg_key_len as usize).div_ceil(8);
        if alg_key.len() != expected_key_len {
            return Err(DecodeError::from(
                "XFRMA_ALG_* key length does not match alg_key_len",
            ));
        }
        Ok(Self {
            alg_name: XfrmAlgName::from(raw.alg_name),
            alg_key_len: raw.alg_key_len,
            alg_key: alg_key.to_vec(),
        })
    }
}

impl From<&XfrmAlg> for AlgBuffer {
    fn from(value: &XfrmAlg) -> Self {
        Self {
            alg_name: value.alg_name.bytes,
            alg_key_len: value.alg_key_len,
        }
    }
}

impl Emitable for XfrmAlg {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let expected_key_len = (self.alg_key_len as usize).div_ceil(8);
        if self.alg_key.len() != expected_key_len {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "algorithm key length does not match alg_key_len",
            ));
        }
        let raw = AlgBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        append_bytes(out, &self.alg_key);
        Ok(())
    }
}

pub(crate) fn key_len_bits(key: &[u8]) -> Result<u32, DecodeError> {
    key.len()
        .checked_mul(8)
        .and_then(|bits| u32::try_from(bits).ok())
        .ok_or_else(|| {
            DecodeError::new(
                DecodeErrorKind::InvalidLength,
                "algorithm key is too long to represent its length in bits",
            )
        })
}
