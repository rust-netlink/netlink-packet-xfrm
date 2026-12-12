# TODO

## Compatibility and robustness

- Audit all `Parseable` implementations for extra trailing bytes. Several
  messages currently ignore bytes after their fixed header by design; make
  this explicit and tested.
- Decide whether `SecurityCtx::context()` should append a NUL terminator when
  the caller does not provide one.
- Verify the CI toolchain. Nightly rustc 1.102.0 emits false
  `uncommon_codepoints` warnings for the zerocopy-derived buffer structs;
  stable rustc 1.100.1 is clean.
