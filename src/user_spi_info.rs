// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError, ErrorContext,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    UserSaInfoBuffer, XfrmStateProtocol, XfrmUserSaInfo, XFRM_USER_SA_INFO_LEN,
};
/// The fixed `xfrm_userspi_info` payload of an SPI allocation request.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[non_exhaustive]
pub struct XfrmUserSpiInfo {
    /// Security association description.
    pub info: XfrmUserSaInfo,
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

impl Default for XfrmUserSpiInfo {
    // Set the same default ranges as iproute2
    fn default() -> Self {
        XfrmUserSpiInfo {
            info: XfrmUserSaInfo::default(),
            min: 0x100,
            max: 0x0fffffff,
        }
    }
}

impl XfrmUserSpiInfo {
    /// Create SPI allocation parameters from their fields.
    pub fn new(info: XfrmUserSaInfo, min: u32, max: u32) -> Self {
        Self { info, min, max }
    }

    /// Parse SPI allocation parameters from their netlink payload.
    pub fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let (raw, _) =
            UserSpiInfoBuffer::ref_from_prefix(payload).map_err(|_| {
                DecodeError::buffer_too_small(
                    payload.len(),
                    size_of::<UserSpiInfoBuffer>(),
                )
            })?;
        let info = XfrmUserSaInfo::parse(&raw.info[..])
            .context("failed to parse user sa info")?;
        Ok(Self {
            info,
            min: raw.min,
            max: raw.max,
        })
    }
}

impl TryFrom<&XfrmUserSpiInfo> for UserSpiInfoBuffer {
    type Error = EncodeError;

    fn try_from(value: &XfrmUserSpiInfo) -> Result<Self, Self::Error> {
        let mut info = [0u8; XFRM_USER_SA_INFO_LEN];
        info.copy_from_slice(
            UserSaInfoBuffer::try_from(&value.info)?.as_bytes(),
        );
        Ok(Self {
            info,
            min: value.min,
            max: value.max,
        })
    }
}

impl Emitable for XfrmUserSpiInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = UserSpiInfoBuffer::try_from(self)?;
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl XfrmUserSpiInfo {
    /// Set the IPsec protocol and adjust the SPI range for compression.
    pub fn set_protocol(&mut self, protocol: XfrmStateProtocol) {
        self.info.id.protocol = protocol;
        // The IPComp SPI is 16-bit.
        if (protocol == XfrmStateProtocol::Comp) && (self.max > 0xffff) {
            self.max = 0xffff;
        }
    }
    /// Set the SPI range.
    pub fn set_spi_range(&mut self, spi_min: u32, spi_max: u32) {
        self.min = spi_min;
        if (self.info.id.protocol == XfrmStateProtocol::Comp)
            && (spi_max > 0xffff)
        {
            self.max = 0xffff;
        } else {
            self.max = spi_max;
        }
    }
}
