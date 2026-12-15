// SPDX-License-Identifier: MIT

// These NLMSG family-header alignment helpers are currently XFRM-specific.
// XFRM is the only netlink protocol crate here with fixed headers whose sizes
// are not multiples of four (`xfrm_usersa_flush` is 1 byte and
// `xfrm_userpolicy_default` is 3 bytes) that also parse attributes after those
// headers. Keep this logic here until another protocol crate needs the same
// behavior; move the generic `NLMSG_ALIGN` handling to
// `netlink-packet-core` only when there is a second consumer.
use netlink_packet_core::{DecodeError, EmitWriter, EncodeError};

const NLMSG_ALIGNTO: usize = 4;

/// Return the number of padding bytes between a fixed-size family header and
/// the netlink attribute area.
///
/// Netlink messages are aligned to four bytes, and XFRM passes the fixed
/// structure size to the kernel's `nlmsg_parse_deprecated()` as `hdrlen`.
/// The kernel then starts parsing attributes at `NLMSG_ALIGN(hdrlen)`.
pub(crate) const fn nlmsg_padding(header_len: usize) -> usize {
    (NLMSG_ALIGNTO - header_len % NLMSG_ALIGNTO) % NLMSG_ALIGNTO
}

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

/// Split a message payload into its fixed-size family header and attribute
/// area, skipping the netlink alignment padding between them.
///
/// Userspace builders such as iproute2 sometimes omit the alignment padding
/// when there are no attributes. In that case the attribute area is empty and
/// the parser accepts the short payload.
pub(crate) fn split_fixed_with_padding(
    buf: &[u8],
    len: usize,
) -> Result<(&[u8], &[u8]), DecodeError> {
    let (header, tail) = split_fixed(buf, len)?;
    let padding = nlmsg_padding(len);
    if tail.len() < padding {
        return Ok((header, &[]));
    }
    Ok((header, &tail[padding..]))
}

/// Append the zero padding that separates a fixed-size family header from
/// the netlink attribute area.
pub(crate) fn append_nlmsg_padding(
    out: &mut EmitWriter<'_>,
    header_len: usize,
) -> Result<(), EncodeError> {
    out.append_zeroed(nlmsg_padding(header_len))
}
