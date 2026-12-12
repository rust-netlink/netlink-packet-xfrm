# TODO

## Real packet tests

- Capture a real kernel-generated `XFRM_MSG_ACQUIRE` event with nlmon and
  document the capture command. The current `test_xfrm_acquire` fixture has no
  capture notes.
- Capture a real `XFRM_MSG_REPORT` event. The current test uses a locally
  emitted packet.
- Capture a real `XFRM_MSG_MAPPING` event from a NAT-T mapping change. This
  needs an ESP-in-UDP setup with valid SAs and packets from more than one
  source port.
- Capture a real `XFRM_MSG_MIGRATE` request. iproute2 has no command for it;
  use strongSwan or a small raw netlink helper.
- Capture a real `XFRM_MSG_POLEXPIRE` event if the kernel emits one.
- Capture real `XFRMA_IPTFS_*` attributes.
- Capture real policy offload messages that use `XFRMA_OFFLOAD_DEV` with the
  `XFRM_OFFLOAD_PACKET` flag.

## Missing messages and attributes

- Implement `XFRM_MSG_MIGRATE_STATE` (0x29) and its
  `xfrm_user_migrate_state` payload.
- Add `XFRMA_IPTFS_DROP_TIME`, `XFRMA_IPTFS_REORDER_WINDOW`,
  `XFRMA_IPTFS_DONT_FRAG`, `XFRMA_IPTFS_INIT_DELAY`,
  `XFRMA_IPTFS_MAX_QSIZE` and `XFRMA_IPTFS_PKT_SIZE` variants.
- Add `XFRM_MIGRATE_STATE_*` flags when `XFRM_MSG_MIGRATE_STATE` is
  implemented.
- Decide whether to restore public `XFRM_MSG_*` and `XFRMNLGRP_*` constants
  after the constants module removal.

## API consistency with netlink-packet-route

- Consider renaming `XfrmAttrs` to `XfrmAttribute` and the
  `Add*`/`Delete*`/`Update*` message variants to the `New*`/`Del*`/`Set*`
  style used by route. This is a breaking change and should be batched.
- Add `is_*` helper methods for every `XfrmMessage` variant, as route does.
- Move the shared `GetDumpMessage` out of `state` into a common module; it is
  currently used for both state and policy dump requests.
- Add constructors or builders for `UserSaInfo`, `UserPolicyInfo`, `Selector`
  and the `Alg*` types so callers cannot build inconsistent values such as an
  algorithm key whose byte length differs from `alg_key_len`.
- Add `Display`/`FromStr` helpers for algorithm names and `Address`.
- Document every public type and field; many fields still have no rustdoc.
- Split `src/tests.rs` into per-module test modules (`state`, `policy`,
  `monitor`) as netlink-packet-route does.

## Compatibility and robustness

- Audit all `Parseable` implementations for extra trailing bytes. Several
  messages currently ignore bytes after their fixed header by design; make
  this explicit and tested.
- Add tests for big-endian hosts. The captured packet tests are skipped on
  big-endian hosts, while field-level tests should run everywhere.
- Decide whether `SecurityCtx::context()` should append a NUL terminator when
  the caller does not provide one.
- Verify the CI toolchain. Nightly rustc 1.102.0 emits false
  `uncommon_codepoints` warnings for the zerocopy-derived buffer structs;
  stable rustc 1.100.1 is clean.
