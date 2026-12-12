# TODO

## Compatibility and robustness

- Move the NLMSG family-header alignment helpers in `src/buffer.rs` into
  netlink-packet-core once it exposes message alignment utilities.

## Typed protocol values

- Replace the remaining `IPPROTO_*` and `IPSEC_PROTO_ANY` constants with
  shared protocol types once a common `IpProtocol` representation is
  available. Avoid a crate-local duplicate of
  `netlink-packet-route`'s `IpProtocol`, and keep the 255 wildcard
  distinct from `IPPROTO_RAW`.
- Consider moving `XFRM_ALG_*_NAME_LEN` to associated constants, but keep
  them as sizes rather than enum or bitflags values.
- Keep `LifetimeConfig::INFINITE` as the in-band lifetime sentinel unless
  the lifetime limit fields are redesigned as a separate type.
