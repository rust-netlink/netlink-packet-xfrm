# TODO

Bugs found during the pre-1.0.0 API review.

## Bugs

* `src/nlas/mod.rs` (`XFRMA_TMPL` parsing): the error message has a run of
  embedded spaces caused by the string line continuation:
  `"XFRMA_TMPL payload is not a multiple of the template                          size"`.

* `src/nlas/replay.rs`, `src/nlas/replay_esn.rs`: field docs are wrong.
  In the kernel `oseq`/`oseq_hi` is the outbound (transmit) sequence number
  and `seq`/`seq_hi` is the highest received inbound sequence number. The
  docs currently say `oseq` is the "highest received sequence number" and
  `seq` is the "next expected packet".

* `Cargo.toml` has no `rust-version`, but the code uses `<[T]>::as_chunks`
  (Rust 1.88, `src/nlas/mod.rs`, `src/nlas/replay_esn.rs`) and
  `usize::is_multiple_of` (Rust 1.87, `src/nlas/replay_esn.rs`). Declare
  `rust-version = "1.88"` or avoid these APIs.

* `src/ip.rs` `XfrmIpProtocol`: `Protocol(IpProtocol::from(0))` can be
  constructed by users and compares unequal to `Wildcard`, although both
  emit `0` and parsing `0` always yields `Wildcard`. A value built that way
  does not round-trip equal. Normalize (e.g. make `Protocol(0)`
  unrepresentable or treat it as `Wildcard` in `PartialEq`).

* `src/user_spi_info.rs` `XfrmUserSpiInfo::set_spi_range()`: only `max` is
  clamped to `0xffff` for `Comp`; `min` is not clamped and `min > max` is
  not rejected, so an invalid range is silently sent to the kernel.
