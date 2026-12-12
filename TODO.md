# TODO

## Compatibility and robustness

- Move the NLMSG family-header alignment helpers in `src/buffer.rs` into
  netlink-packet-core once it exposes message alignment utilities.
- Verify the CI toolchain. Nightly rustc 1.102.0 emits false
  `uncommon_codepoints` warnings for the zerocopy-derived buffer structs;
  stable rustc 1.100.1 is clean.
