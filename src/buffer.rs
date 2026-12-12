// SPDX-License-Identifier: MIT

use netlink_packet_core::DecodeError;

/// Split a buffer into a fixed-size header and the remaining bytes.
///
/// Unlike slicing directly, this returns a [`DecodeError`] when the buffer is
/// too short instead of panicking.
pub(crate) fn split_fixed(
    buf: &[u8],
    len: usize,
) -> Result<(&[u8], &[u8]), DecodeError> {
    if buf.len() < len {
        return Err(DecodeError::buffer_too_small(buf.len(), len));
    }
    Ok(buf.split_at(len))
}
