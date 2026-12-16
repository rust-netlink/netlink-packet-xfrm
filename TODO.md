# TODO

Bugs found during the pre-1.0.0 API review.

## Bugs

* `src/user_spi_info.rs` `XfrmUserSpiInfo::set_spi_range()` and
  `set_protocol()`: for `Comp` only `max` is silently clamped to `0xffff`;
  `min` is not checked and `min > max` is not rejected. The kernel
  (`verify_spi_info()`) returns `EINVAL` for both, so the user gets a late
  kernel error, while the silent `max` clamp changes the requested range.
  Fixing this properly means returning `Result<(), EncodeError>` (API
  break): needs a maintainer decision.
