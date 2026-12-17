// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    UserSaInfoBuffer, XfrmStateProtocol, XfrmUserSaInfo, XFRM_USER_SA_INFO_LEN,
};
const DEFAULT_SPI_MIN: u32 = 0x100;
const DEFAULT_SPI_MAX: u32 = 0x0fffffff;
// The IPComp SPI is 16-bit.
const COMP_SPI_MAX: u32 = 0xffff;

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
            min: DEFAULT_SPI_MIN,
            max: DEFAULT_SPI_MAX,
        }
    }
}

impl XfrmUserSpiInfo {
    /// Create SPI allocation parameters for the SPI range `min..=max`.
    ///
    /// The range is rejected when `min` is greater than `max` or, for
    /// [`XfrmStateProtocol::Comp`], when `max` exceeds `0xffff`.
    pub fn new(
        info: XfrmUserSaInfo,
        min: u32,
        max: u32,
    ) -> Result<Self, EncodeError> {
        validate_spi_range(info.id.protocol, min, max)?;
        Ok(Self { info, min, max })
    }
}

impl Parseable<[u8]> for XfrmUserSpiInfo {
    /// Parse SPI allocation parameters from their netlink payload.
    fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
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
    /// Set the IPsec protocol.
    ///
    /// When switching to [`XfrmStateProtocol::Comp`] with the default SPI
    /// range, the maximum SPI is narrowed to `0xffff` because the IPComp
    /// SPI is 16-bit, matching iproute2. Any other range that is invalid
    /// for the new protocol is rejected and leaves `self` unchanged.
    pub fn set_protocol(
        &mut self,
        protocol: XfrmStateProtocol,
    ) -> Result<(), EncodeError> {
        let mut max = self.max;
        if protocol == XfrmStateProtocol::Comp
            && self.min == DEFAULT_SPI_MIN
            && max == DEFAULT_SPI_MAX
        {
            max = COMP_SPI_MAX;
        }
        validate_spi_range(protocol, self.min, max)?;
        self.info.id.protocol = protocol;
        self.max = max;
        Ok(())
    }

    /// Set the SPI range.
    ///
    /// The range is rejected when `spi_min` is greater than `spi_max` or,
    /// for [`XfrmStateProtocol::Comp`], when `spi_max` exceeds `0xffff`.
    /// On error `self` is left unchanged.
    pub fn set_spi_range(
        &mut self,
        spi_min: u32,
        spi_max: u32,
    ) -> Result<(), EncodeError> {
        validate_spi_range(self.info.id.protocol, spi_min, spi_max)?;
        self.min = spi_min;
        self.max = spi_max;
        Ok(())
    }
}

// Mirror the kernel `verify_spi_info()` range checks.
fn validate_spi_range(
    protocol: XfrmStateProtocol,
    min: u32,
    max: u32,
) -> Result<(), EncodeError> {
    if protocol == XfrmStateProtocol::Comp && max > COMP_SPI_MAX {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "IPComp SPI range maximum {max:#x} exceeds {COMP_SPI_MAX:#x}"
            ),
        ));
    }
    if min > max {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "SPI range minimum {min:#x} is greater than maximum {max:#x}"
            ),
        ));
    }
    Ok(())
}
