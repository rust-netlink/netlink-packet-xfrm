# TODO

Bugs found during the pre-1.0.0 API review.

## Bugs

* `src/ip.rs` `XfrmIpProtocol`: `Protocol(IpProtocol::from(0))` can be
  constructed by users and compares unequal to `Wildcard`, although both
  emit `0` and parsing `0` always yields `Wildcard`. A value built that way
  does not round-trip equal. Normalize (e.g. make `Protocol(0)`
  unrepresentable or treat it as `Wildcard` in `PartialEq`).

* `src/user_spi_info.rs` `XfrmUserSpiInfo::set_spi_range()`: only `max` is
  clamped to `0xffff` for `Comp`; `min` is not clamped and `min > max` is
  not rejected, so an invalid range is silently sent to the kernel.
