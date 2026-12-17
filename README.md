# netlink-packet-xfrm

Rust crate for Linux XFRM netlink packet types. XFRM-specific public data
types use the `Xfrm` prefix to avoid ambiguity with other netlink protocol
crates. Shared types such as `IpProtocol` and `DefaultMessage` come from
`netlink-packet-core`.

The crate decodes and encodes the messages used by `ip xfrm`:

* `state`: security associations (`ip xfrm state`).
* `policy`: security policies (`ip xfrm policy`).
* `monitor`: asynchronous acquire, expire, report, mapping and migrate
  events.

Shared XFRM attributes are represented by `XfrmAttribute`. Unknown
attributes and unknown message types are preserved so messages can round-trip
without losing data. Unknown messages use the shared
`netlink_packet_core::DefaultMessage` type. Protocol fields use
context-specific types: `XfrmIpProtocol` for selector wildcards,
`XfrmStateProtocol` for exact transform IDs and reports, and
`XfrmStateFilterProtocol` for state filters. Bytes after a message's fixed
header are parsed into the message's attribute list. Netlink message
alignment padding is treated as wire framing and is never exposed as message
data.

All public message types are available directly from the crate root. The
internal message-family modules are not part of the public API.

Normally applications should use the [`xfrmnetlink`](https://docs.rs/xfrmnetlink)
crate instead of using this crate directly.

## Supported targets

Fixed-size structures use the layout of 64-bit kernels, which 32-bit ABIs
that align `u64` to 8 bytes, such as ARM EABI, share. 32-bit x86 (i686) is
not supported. Its ABI aligns `u64` to 4 bytes, so `xfrm_usersa_info`,
`xfrm_userpolicy_info` and the structures that embed them are shorter, both
with a 32-bit x86 kernel and through the 32-bit compat layer
(`CONFIG_XFRM_USER_COMPAT`) of an x86-64 kernel. The crate still builds for
i686, but messages containing these structures are encoded and decoded with
the wrong layout.

## Development

Unit tests use real netlink packets captured from the kernel with an nlmon
interface. To capture a new packet:

```bash
modprobe nlmon
ip link add nl0 type nlmon
ip link set nl0 up
tcpdump -i nl0 -w capture.pcap
# Run the ip xfrm command, then stop tcpdump.
```

Packets can also be captured inside a network namespace by creating the nlmon
interface there. Use Wireshark to find the message and copy it as a hex dump.
Tests should parse and emit the packet byte-for-byte.
