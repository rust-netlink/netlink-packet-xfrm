# TODO

## Compatibility and robustness

- Move the NLMSG family-header alignment helpers in `src/buffer.rs` into
  netlink-packet-core once it exposes message alignment utilities.
- Decide whether `SecurityCtx::context()` should append a NUL terminator when
  the caller does not provide one.
- Verify the CI toolchain. Nightly rustc 1.102.0 emits false
  `uncommon_codepoints` warnings for the zerocopy-derived buffer structs;
  stable rustc 1.100.1 is clean.
