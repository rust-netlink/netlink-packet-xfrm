# TODO

Bugs found during the pre-1.0.0 API review.

## Bugs

* `src/user_spi_info.rs` `XfrmUserSpiInfo::set_spi_range()`: only `max` is
  clamped to `0xffff` for `Comp`; `min` is not clamped and `min > max` is
  not rejected, so an invalid range is silently sent to the kernel.
