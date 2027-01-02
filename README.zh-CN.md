# net-pkt

[English](README.md) | 简体中文

零 GC、100% 安全纯 Lin 的 L2–L4 网络数据包解析器、构造器、流五元组检查与 RFC 校验和核心库。零外部依赖，所有线协议编解码与包解析模块均标记 `@file:NoGC`，可在原生（`x86_64` / `aarch64`）、`wasm32-wasi`、`js-none` 及 `--bare`（含 `riscv32-none --bare`）目标下零警告通过编译。要求 Lin `>=0.22.0`。

面向路由器、NAT/防火墙、抓包（`pcap`）、裸机网络栈、虚拟机网络与隧道协议栈提供统一的 L1 基础组件。

## 特性

- **RFC 1071 校验和内核（`src/checksum.lin`，`@file:NoGC`）**：
  - 提供 `InternetChecksum`、`InternetChecksumAdd`、`InternetChecksumAddU16`、`InternetChecksumAddU32`、`FinishChecksum`、`VerifyChecksum`。
  - 采用基于安全 `core.simd.U8x16.LoadSlice` 的 16 字节批处理 `U64` 奇偶分离累加循环，零堆分配，全部使用防溢出减法边界检查（`n - i >= 16`、`n - i >= 2`）。
  - 完整支持 IPv4 头部校验和、IPv4/IPv6 TCP 与 UDP 伪首部校验和（遵循 RFC 768 / RFC 8200 的 `0x0000 -> 0xFFFF` 规则）以及 ICMPv4/ICMPv6 校验和。
- **Ethernet II、802.1Q / QinQ VLAN 与 ARP（`src/eth_arp.lin`，`@file:NoGC`）**：
  - 支持标准 14 字节 Ethernet II 帧（IPv4 `0x0800`、ARP `0x0806`、802.1Q VLAN `0x8100`、802.1ad QinQ `0x88A8`、IPv6 `0x86DD`）。
  - 支持单层 802.1Q 与双层 QinQ VLAN 标签（PCP / DEI / VID），内置最大层数硬上限（`MAX_VLAN_TAGS = 2`）。
  - 零分配 28 字节 IPv4-over-Ethernet ARP 请求/应答解析与写入。
- **IPv4 / IPv6 与有界扩展头遍历（`src/ipv4_ipv6.lin`，`@file:NoGC`）**：
  - IPv4（`20..60B`）：严格校验 `version == 4`、`IHL >= 5`、`IHL*4 <= totalLen <= buf.Len()`，完整解析 DSCP/ECN、DF/MF/fragOffset、TTL、协议号与选项/载荷切片，并提供直接基于寄存器计算校验和的高速写入器。
  - IPv6（`40B`）：严格校验 `version == 6`、Traffic Class、20 位 Flow Label、`payloadLen <= remaining`、Next Header、Hop Limit。
  - 有界 IPv6 扩展头遍历器（支持 `Hop-by-Hop`、`Routing`、`Fragment`、`AH`、`DstOpts`、`Mobility`、`NoNext`），硬上限 `MAX_IPV6_EXT_HEADERS = 16`，防御循环/超深扩展头链 DoS。
- **L4 传输与控制协议（`src/icmp.lin`、`src/udp.lin`、`src/tcp.lin`，`@file:NoGC`）**：
  - ICMPv4（`8B`）与 ICMPv6（`8B`）首部解析、Echo ID/Seq 辅助方法与带校验和打包。
  - UDP（`8B`）：严格校验 `8 <= length <= remaining`，IPv4 UDP 单遍拷贝+校验和写入，IPv6 UDP 强制校验和写入。
  - TCP（`20..60B`）：严格校验 `dataOffset >= 5`，支持 8 个控制标志位（`FIN`/`SYN`/`RST`/`PSH`/`ACK`/`URG`/`ECE`/`CWR`），内置有界选项解析器（`MSS`、`WScale`、`SACK-Permitted`、`Timestamp`、`NOP`、`EOL`），拒绝 `len < 2` 以防御零长度选项死循环攻击。
- **统一包检查器与五元组流哈希（`src/packet.lin`、`src/packet_parse.lin`，`@file:NoGC`）**：
  - `ParseEthernetPacket` 与 `ParseIpPacket` 零分配完成 L2 -> L3 -> L4 联合解析。
  - 提取 `FlowKey` 五元组，支持 `Reverse()`、确定性 64 位 `FlowHash` 与双向一致的 `SymmetricHash`（适用于 RSS / NAT / 连接跟踪）。
- **VRRP v3 高可用线格式编解码与 Sans-IO 状态机（`src/vrrp.lin`、`src/vrrp_fsm.lin`，`@file:NoGC`）**：
  - RFC 5798 VRRP v3 通告编解码，支持 IPv4（`224.0.0.18`、`00:00:5e:00:01:<vrid>`）与 IPv6（`ff02::12`、`00:00:5e:00:02:<vrid>`）及强制伪首部校验和（`proto = 112`）。
  - 零 GC 确定性 Sans-IO `VrrpFsm`（`Initialize` / `Backup` / `Master`、RFC 5798 §6.1 `Skew_Time` 与 `Master_Down_Interval`、抢占模式、优先级 0 快速切换、主 IP 平局裁决及 `TTL != 255` 畸形包 fail-closed 拦截）。
- **免费 ARP（GARP）与 IPv6 无请求邻居通告（`src/garp.lin`，`@file:NoGC`）**：
  - RFC 5227 零分配 `WriteGarpAnnouncementInto`、`WriteGarpReplyInto`、`WriteArpProbeInto` 与 `ParseGarpFrame`（42 字节 Ethernet II + ARP）。
  - RFC 4861 IPv6 无请求邻居通告（86 字节 Ethernet II + IPv6 Hop Limit 255 `ff02::1` + 含目标链路层地址选项与伪首部校验和的 ICMPv6 NA），支撑 IPv6 VIP 漂移。

## 使用示例

在 `lin.toml` 中通过合法模块别名引入 `net-pkt`（Lin 模块名不允许包含 `-`）：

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

## 基准测试

在 `aarch64-macos`（`Lin 0.22.0`，`net-pkt 0.2.0`）下运行 `lin bench --opt speed --time 100ms --samples 3 .` 实测结果：

| Benchmark | `0.2.0` 中位数 | 吞吐量 | B/op | allocs/op |
| :--- | ---: | ---: | ---: | ---: |
| `BenchInternetChecksum64KB` | **`15.1 us`** | **`4.05 GB/s`** | `0 B` | `0` |
| `BenchParseEthIpv4Tcp` | **`297.1 ns`** | **`378.8 MB/s`** | `0 B` | `0` |
| `BenchBuildEthIpv4Udp` | **`189.8 ns`** | **`532.5 MB/s`** | `0 B` | `0` |
| `BenchParseIpv6Tcp5Tuple` | **`289.5 ns`** | **`408.5 MB/s`** | `0 B` | `0` |
| `BenchVrrpV3Ipv4EncodeParse` | **`250.9 ns`** | **`45.6 MB/s`** | `0 B` | `0` |
| `BenchGarpAndUnsolicitedNaEncode` | **`289.7 ns`** | **`421.4 MB/s`** | `0 B` | `0` |

## 许可证

采用 Apache License 2.0 许可协议，详见 [LICENSE](LICENSE)。
