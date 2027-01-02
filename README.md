# net-pkt

English | [简体中文](README.zh-CN.md)

Zero-GC, 100% safe pure-Lin L2–L4 network packet parser, builder, flow inspector, and RFC checksum kernel. Zero external dependencies, `@file:NoGC` across all wire codecs and packet inspection modules, compiling cleanly on native (`x86_64` / `aarch64`), `wasm32-wasi`, `js-none`, and `--bare` (including `riscv32-none --bare`). Requires Lin `>=0.22.0`.

Designed as the shared L1 wire-protocol foundation for routers, NAT/firewalls, packet capture (`pcap`), bare-metal networking, virtual machine networking, and tunnel stacks.

## Features

- **RFC 1071 Checksum Kernel (`src/checksum.lin`, `@file:NoGC`)**:
  - `InternetChecksum`, `InternetChecksumAdd`, `InternetChecksumAddU16`, `InternetChecksumAddU32`, `FinishChecksum`, `VerifyChecksum`.
  - 16-byte SIMD-loaded (`core.simd.U8x16.LoadSlice`) split even/odd `U64` batched accumulation loop with zero heap allocations and overflow-safe subtraction bounds (`n - i >= 16`, `n - i >= 2`).
  - IPv4 header checksum (`Ipv4HeaderChecksum`, `VerifyIpv4HeaderChecksum`), IPv4/IPv6 TCP & UDP pseudo-header checksums (including RFC 768 / RFC 8200 `0x0000 -> 0xFFFF` UDP checksum normalization), and ICMPv4/ICMPv6 checksums.
- **Ethernet II, 802.1Q / QinQ VLAN & ARP (`src/eth_arp.lin`, `@file:NoGC`)**:
  - Ethernet II (`14B`, EtherTypes: IPv4 `0x0800`, ARP `0x0806`, 802.1Q VLAN `0x8100`, 802.1ad QinQ `0x88A8`, IPv6 `0x86DD`).
  - Single 802.1Q and double-tagged QinQ VLAN support (PCP / DEI / VID) with hard cap (`MAX_VLAN_TAGS = 2`).
  - Zero-allocation 28-byte IPv4-over-Ethernet ARP Request/Reply parser and writer.
- **IPv4 & IPv6 + Bounded Extension Header Walker (`src/ipv4_ipv6.lin`, `@file:NoGC`)**:
  - IPv4 (`20..60B`): strict `version == 4`, `IHL >= 5`, `IHL*4 <= totalLen <= buf.Len()`, DSCP/ECN, DF/MF/fragOffset, TTL, protocol, options/payload slice extraction, and register-direct header checksum writer.
  - IPv6 (`40B`): strict `version == 6`, trafficClass, 20-bit flowLabel, `payloadLen <= remaining`, nextHeader, hopLimit.
  - Bounded IPv6 extension-header walker (`Hop-by-Hop`, `Routing`, `Fragment`, `AH`, `DstOpts`, `Mobility`, `NoNext`) with hard depth limit `MAX_IPV6_EXT_HEADERS = 16` against cyclic/deep extension-header DoS.
- **L4 Transport & Control (`src/icmp.lin`, `src/udp.lin`, `src/tcp.lin`, `@file:NoGC`)**:
  - ICMPv4 (`8B`) and ICMPv6 (`8B`) headers, Echo ID/Seq helpers, and checksummed packet writers.
  - UDP (`8B`): strict `8 <= length <= remaining`, single-pass copy+checksum IPv4 UDP writer, mandatory-checksum IPv6 UDP writer.
  - TCP (`20..60B`): strict `dataOffset >= 5`, all 8 control flags (`FIN`/`SYN`/`RST`/`PSH`/`ACK`/`URG`/`ECE`/`CWR`), and bounded option parser (`MSS`, `WScale`, `SACK-Permitted`, `Timestamp`, `NOP`, `EOL`) rejecting `len < 2` to prevent zero-length option infinite loops.
- **Unified Packet Inspector & Flow 5-Tuple (`src/packet.lin`, `src/packet_parse.lin`, `@file:NoGC`)**:
  - `ParseEthernetPacket` and `ParseIpPacket` zero-allocation L2 -> L3 -> L4 dissection.
  - `FlowKey` 5-tuple extraction (`isIpv6`, `protocol`, `srcIp`, `dstIp`, `srcPort`, `dstPort`), `Reverse()`, deterministic 64-bit `FlowHash`, and bidirectional `SymmetricHash` for RSS/NAT/conntrack.
- **VRRP v3 High-Availability Wire Codec & Sans-IO FSM (`src/vrrp.lin`, `src/vrrp_fsm.lin`, `@file:NoGC`)**:
  - RFC 5798 VRRP v3 Advertisement encode/decode for IPv4 (`224.0.0.18`, `00:00:5e:00:01:<vrid>`) and IPv6 (`ff02::12`, `00:00:5e:00:02:<vrid>`) with mandatory IPv4/IPv6 pseudo-header checksums (`proto = 112`).
  - Deterministic zero-GC Sans-IO `VrrpFsm` (`Initialize` / `Backup` / `Master`, RFC 5798 §6.1 `Skew_Time` & `Master_Down_Interval`, preempt mode, priority-0 rapid takeover, primary-IP tie-break, fail-closed `TTL != 255` & malformed packet rejection).
- **Gratuitous ARP & IPv6 Unsolicited Neighbor Advertisement (`src/garp.lin`, `@file:NoGC`)**:
  - RFC 5227 zero-allocation `WriteGarpAnnouncementInto`, `WriteGarpReplyInto`, `WriteArpProbeInto`, and `ParseGarpFrame` (`42B` Ethernet II + ARP).
  - RFC 4861 IPv6 Unsolicited Neighbor Advertisement (`86B` Ethernet II + IPv6 Hop Limit 255 `ff02::1` + ICMPv6 NA with Target Link-Layer Address option & pseudo-header checksum) for IPv6 VIP failover.

## Usage

Add `net-pkt` to `lin.toml` with a module alias (since Lin module identifiers cannot contain `-`):

```toml
[dependencies]
net_pkt = { git = "https://github.com/lin-community/net-pkt", tag = "0.2.0" }
```

```lin
import net_pkt

fun InspectFrame(wire: Slice[U8]) -> U64 {
	let pkt = match net_pkt.ParseEthernetPacket(wire) {
		.Ok(p) => p
		.Err(err) => panic err.message
	}
	if pkt.hasFlow {
		return pkt.FlowHash()
	}
	0u64
}
```

## Benchmarks

Measured with `lin bench --opt speed --time 100ms --samples 3 .` on `aarch64-macos` (`Lin 0.22.0`, `net-pkt 0.2.0`):

| Benchmark | `0.2.0` Median | Throughput | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: |
| `BenchInternetChecksum64KB` | **`15.1 us`** | **`4.05 GB/s`** | `0 B` | `0` |
| `BenchParseEthIpv4Tcp` | **`297.1 ns`** | **`378.8 MB/s`** | `0 B` | `0` |
| `BenchBuildEthIpv4Udp` | **`189.8 ns`** | **`532.5 MB/s`** | `0 B` | `0` |
| `BenchParseIpv6Tcp5Tuple` | **`289.5 ns`** | **`408.5 MB/s`** | `0 B` | `0` |
| `BenchVrrpV3Ipv4EncodeParse` | **`250.9 ns`** | **`45.6 MB/s`** | `0 B` | `0` |
| `BenchGarpAndUnsolicitedNaEncode` | **`289.7 ns`** | **`421.4 MB/s`** | `0 B` | `0` |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
