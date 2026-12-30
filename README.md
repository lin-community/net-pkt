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
- **L4 Transport & Control (`src/transport.lin`, `@file:NoGC`)**:
  - ICMPv4 (`8B`) and ICMPv6 (`8B`) headers, Echo ID/Seq helpers, and checksummed packet writers.
  - UDP (`8B`): strict `8 <= length <= remaining`, single-pass copy+checksum IPv4 UDP writer, mandatory-checksum IPv6 UDP writer.
  - TCP (`20..60B`): strict `dataOffset >= 5`, all 8 control flags (`FIN`/`SYN`/`RST`/`PSH`/`ACK`/`URG`/`ECE`/`CWR`), and bounded option parser (`MSS`, `WScale`, `SACK-Permitted`, `Timestamp`, `NOP`, `EOL`) rejecting `len < 2` to prevent zero-length option infinite loops.
- **Unified Packet Inspector & Flow 5-Tuple (`src/packet.lin`, `@file:NoGC`)**:
  - `ParseEthernetPacket` and `ParseIpPacket` zero-allocation L2 -> L3 -> L4 dissection.
  - `FlowKey` 5-tuple extraction (`isIpv6`, `protocol`, `srcIp`, `dstIp`, `srcPort`, `dstPort`), `Reverse()`, deterministic 64-bit `FlowHash`, and bidirectional `SymmetricHash` for RSS/NAT/conntrack.

## Usage

Add `net-pkt` to `lin.toml` with a module alias (since Lin module identifiers cannot contain `-`):

```toml
[dependencies]
net_pkt = { git = "https://github.com/lin-community/net-pkt", tag = "0.1.1" }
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

Measured with `lin bench --opt speed --samples 5 --time 200ms .` on `aarch64-macos` (`Lin 0.22.0-rc.1`):

| Benchmark | `0.1.0` Baseline | `0.1.1` Optimized | Speedup | Throughput | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `BenchInternetChecksum64KB` | `16.8 us` (`3.63 GB/s`) | **`14.6 us`** | **1.15×** | **`4.18 GB/s`** | `0 B` | `0` |
| `BenchParseEthIpv4Tcp` | `332.2 ns` (`338.8 MB/s`) | **`281.8 ns`** | **1.18×** | **`399.3 MB/s`** | `0 B` | `0` |
| `BenchBuildEthIpv4Udp` | `263.5 ns` (`383.6 MB/s`) | **`171.9 ns`** | **1.53×** | **`588.1 MB/s`** | `0 B` | `0` |
| `BenchParseIpv6Tcp5Tuple` | `357.8 ns` (`330.5 MB/s`) | **`273.6 ns`** | **1.31×** | **`432.3 MB/s`** | `0 B` | `0` |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
