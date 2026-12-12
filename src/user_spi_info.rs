// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{UserSaInfo, UserSaInfoBuffer, XFRM_USER_SA_INFO_LEN};

const IPPROTO_COMP: u8 = libc::IPPROTO_COMP as u8;
/// The fixed `xfrm_userspi_info` payload of an SPI allocation request.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct UserSpiInfo {
    /// Security association description.
    pub info: UserSaInfo,
    /// Minimum SPI to allocate.
    pub min: u32,
    /// Maximum SPI to allocate.
    pub max: u32,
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
pub(crate) struct UserSpiInfoBuffer {
    info: [u8; XFRM_USER_SA_INFO_LEN],
    min: u32,
    max: u32,
}

impl Default for UserSpiInfo {
    // Set the same default ranges as iproute2
    fn default() -> Self {
        UserSpiInfo {
            info: UserSaInfo::default(),
            min: 0x100,
            max: 0x0fffffff,
        }
    }
}

impl UserSpiInfo {
    /// Parse SPI allocation parameters from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserSpiInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserSpiInfoBuffer>(),
                )
            })?;
        let info = UserSaInfo::parse(&raw.info[..])
            .context("failed to parse user sa info")?;
        Ok(Self {
            info,
            min: raw.min,
            max: raw.max,
        })
    }
}

impl From<&UserSpiInfo> for UserSpiInfoBuffer {
    fn from(value: &UserSpiInfo) -> Self {
        let mut info = [0u8; XFRM_USER_SA_INFO_LEN];
        info.copy_from_slice(UserSaInfoBuffer::from(&value.info).as_bytes());
        Self {
            info,
            min: value.min,
            max: value.max,
        }
    }
}

impl Emitable for UserSpiInfo {
    fn emit_value(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let raw = UserSpiInfoBuffer::from(self);
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl UserSpiInfo {
    /// Set the IPsec protocol and adjust the SPI range for compression.
    pub fn protocol(&mut self, protocol: u8) {
        self.info.id.proto = protocol;
        // IPPROTO_COMP spi is 16-bit
        if (protocol == IPPROTO_COMP) && (self.max > 0xffff) {
            self.max = 0xffff;
        }
    }
    /// Set the SPI range.
    pub fn spi_range(&mut self, spi_min: u32, spi_max: u32) {
        self.min = spi_min;
        if (self.info.id.proto == IPPROTO_COMP) && (spi_max > 0xffff) {
            self.max = 0xffff;
        } else {
            self.max = spi_max;
        }
    }
}
