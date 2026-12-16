# X-Rust

[![CI](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml)

用 Rust 编写的、与 Xray 线路格式互通的新代理内核。`x-rust` 读取 Xray 风格的 JSON 配置，同时实现了服务端入站与客户端出站，可组成完整的 SOCKS/HTTP → 代理协议 → 目标 链路。

项目路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)；协议兼容性和缺口以本 README 为准。

> **状态：v0.1，能用但不是 Xray 的功能超集。** 核心代理协议（含 Mux.Cool/XUDP、VMess UDP、Shadowsocks 2022 relay 服务端与 SIP003 插件、VLESS Encryption `mlkem768x25519plus` native 模式）、Trojan UDP、Shadowsocks（AEAD-2017、2022、legacy stream / none，TCP 与 UDP、单用户与多用户）、VLESS 直连 UDP 与常用传输已经和真实 Xray-core v1.8.20 / v26.11.9 双向互通；传输层包含 RAW/TCP、WS、HTTPUpgrade、gRPC（含 multiMode）、h2、XHTTP/SplitHTTP、mKCP、QUIC、DomainSocket 与 finalmask 的 TCP 子集；安全层包含 TLS（含 uTLS 风格 ClientHello 指纹）、REALITY（服务端/客户端）与 VLESS XTLS Vision（padding 模式）；控制面提供 Xray 兼容的 access/error 日志、流量统计与 gRPC API（`StatsService` / `HandlerService` / `LoggerService`，见[控制面](#控制面日志统计与-grpc-api)），`api` / `stats` / `policy` / `log.access` / `log.error` 配置与 XrayR-rs 生成的 `config.json` 兼容。legacy stream / none、legacy VMess 等仅由本地测试覆盖（Xray 配置层不接受）。Hysteria2、WireGuard、TUN、ECH 等尚未实现，详见[未实现清单](#未实现清单)。把当前版本称为“支持 Xray 所有协议”是不准确的。

## 已验证的能力

测试环境：Windows，Rust 1.100.1；对照内核为 Xray-core **v1.8.20 与 v26.11.9**（官方 Windows x64 发布包）。

| 协议 | 入站（服务端） | 出站（客户端） | 已与 Xray 对照 |
| --- | :---: | :---: | --- |
| VLESS（明文 `encryption: none`；`flow` 为空或 `xtls-rprx-vision`；`mlkem768x25519plus` 加密） | ✅ | ✅ | TCP、TLS、WS、WS+TLS、gRPC、直连 UDP；Vision over TLS、Vision over REALITY、REALITY、uTLS 指纹（chrome/firefox 等）双向通过；VLESS Encryption 与 v26.11.9 双向通过（X25519 与 ML-KEM-768，含 0-RTT 恢复） |
| VMess（AEAD，`auto` / `aes-128-gcm` / `chacha20-poly1305`；`none`；legacy alterId 仅入站接收） | ✅ | ✅（`none` 仅与 v1.8.20） | TCP、WS、gRPC、UDP（TCP 与 WS+TLS）、Mux，双向通过；`security: "none"` 与 v1.8.20 双向通过；legacy MD5/alterId 两个参考版本都已移除，只做服务端接收并由本地测试覆盖 |
| Trojan（密码认证） | ✅ | ✅ | TLS、WS+TLS、UDP over TLS、UDP over WS+TLS、REALITY、Mux TCP/UDP，双向通过 |
| Shadowsocks（AEAD-2017 四种、2022 三种、legacy stream 八种、`none`；TCP + UDP；单用户 + 多用户；2022 relay 服务端；SIP003 插件） | ✅ | ✅ | AEAD-2017 与 2022：TCP/UDP、单/多用户、PSK 列表、2022 relay（TCP/UDP，Xray 客户端经 relay 回显）、Mux，均双向通过；legacy stream 与 `none`、SIP003 插件由本地测试覆盖（Xray 配置层不接受 legacy 方法，Xray-core 也不支持 SIP003） |
| SOCKS5 / SOCKS4 / SOCKS4a | ✅ | ✅（SOCKS5） | CONNECT 与 SOCKS5 `UDP ASSOCIATE` 双向通过；SOCKS5 出站 UDP（`UDP ASSOCIATE`）支持 freedom / VLESS / VMess / Trojan / Mux |
| HTTP 代理（CONNECT + 明文 HTTP 转发，可选 Basic 认证） | ✅ | ✅（CONNECT） | 双向通过；明文转发按 HTTP 帧边界处理，支持客户端 keep-alive 与上游连接复用 |
| freedom / blackhole 出站 | — | ✅ | freedom 由本机集成测试覆盖；blackhole 已实现但无独立用例 |

传输与安全：

| 传输/安全 | 状态 | 说明 |
| --- | :---: | --- |
| RAW TCP / `network: "tcp"` 或 `"raw"` | ✅ | 与 Xray 的 RAW 对应 |
| TLS | ✅ | rustls；支持 ALPN、SNI、`allowInsecure`（保留兼容 Xray 1.8.x）、`pinnedPeerCertSha256`、自定义证书；配置 `fingerprint` 时改用自实现的 TLS 1.3 ClientHello（见下） |
| REALITY | ✅ | 服务端/客户端均实现：X25519 + X25519MLKEM768 混合密钥交换、加密 session_id 认证、Ed25519 HMAC 证书、失败时原样回落 `dest`；支持 `shortIds`、`serverNames`、`maxTimeDiff`、`minClientVer`/`maxClientVer` |
| uTLS 风格指纹 | ✅ | `tlsSettings.fingerprint` / `realitySettings.fingerprint`：chrome、firefox、ios、safari/apple、android、randomized；扩展顺序、GREASE、ALPN、签名算法列表与 TLS 1.3 握手 |
| ECH | ❌ | `tlsSettings.ech` 非空时在 `check` 阶段明确报错，不静默忽略 |
| WebSocket | ✅ | 路径校验、自定义 header、文本/二进制帧 |
| HTTPUpgrade | ✅ | `Connection: Upgrade` + `Upgrade: websocket`，101 后裸字节流 |
| gRPC | ✅ | HTTP/2 + gRPC 5 字节帧 + Xray `Hunk{bytes data=1}` protobuf；路径 `/{serviceName}/Tun`，`multiMode: true` 时使用 `/{serviceName}/TunMulti`（`MultiHunk`，线上与 `Hunk` 兼容） |
| h2 / http（`httpSettings`） | ✅ | `path`/`host`/`headers`/`method`；仅与 Xray v1.8.x 互通（Xray v26 已移除该传输） |
| XHTTP / SplitHTTP | ✅ | `xhttpSettings`/`splithttpSettings`：`path`/`host`/`mode`（`auto`=`packet-up`、`packet-up`、`stream-up`、`stream-one`）/`headers`/`xPaddingBytes`/`scMaxEachPostBytes`/`noSSEHeader`/`noGRPCHeader`/`extra`；HTTP/1.1（TLS 需 `alpn: ["http/1.1"]`）；`xmux`、`downloadSettings`、HTTP/3 不支持 |
| mKCP | ✅ | `kcpSettings` 全字段（`mtu`/`tti`/`uplinkCapacity`/`downlinkCapacity`/`congestion`/`readBufferSize`/`writeBufferSize`/`header`/`seed`）；`header.type` 支持 `none`/`srtp`/`utp`/`wechat-video`/`dtls`/`wireguard`；无 FEC（Xray 同样无） |
| QUIC | ✅ | `quicSettings.security`（`none`/`aes-128-gcm`/`chacha20-poly1305`）、`key`、`header.type`、`alpn`（默认 `h2`、`http/1.1`）；服务端复用 `tlsSettings.certificates`；仅与 Xray v1.8.x 互通（v26 已移除） |
| DomainSocket | ✅ | `dsSettings.path`/`abstract`（Windows 命名管道 / Unix 套接字；`abstract` 仅 Linux）；Xray v26 已移除、v1.8.20 在 Windows 不可用，故只有本地测试覆盖 |
| finalmask | ✅ 子集 | `finalmask.tcp` 的 `fragment`（`packets`/`length`/`delay`/`lengths`/`delays`/`maxSplit`）与 `header-custom`（固定/随机/`capture`/`reuse` 字节序列）；`udp`、`transform` 与其它 mask 类型在 `check` 阶段报错 |
| XTLS Vision | ✅ | `flow: xtls-rprx-vision`；实现 padding/unpadding、UUID 首帧、TLS 记录识别与 padding 结束调度；**未实现** Xray 的直通/拼接（direct/splice）模式 |

路由：`routing.rules` 中按顺序匹配的首条规则生效；支持 `domain`（`domain:` / `full:` / `keyword:` / 裸域名）、`ip`（CIDR 或单个 IP）、`port`（数字、`80,443,8000-9000`、数组）、`network`（仅 tcp/raw）、`inboundTag` 与 `outboundTag`。不支持 `geosite:`、`geoip:`、`regexp:`、DNS 解析后 IP 匹配（`IPIfNonMatch`）等。

## 控制面（日志、统计与 gRPC API）

| 能力 | 状态 | 说明 |
| --- | :---: | --- |
| `log.access` / `log.error` 文件 | ✅ | 与 Xray-core 相同的行格式；XrayR-rs 的 `common/accesslog.rs` 解析器可直接解析（见下） |
| `log.loglevel` 与 `RUST_LOG` | ✅ | `RUST_LOG` 优先；Xray 的 `warning` 映射到 tracing 的 `warn`；`none` 关闭 |
| 日志轮转 / 自动重开 | ✅ | 文件被移走或截断后下一次写入自动重开；Unix 上 `SIGHUP` 与 gRPC `LoggerService.RestartLogger` 都会重开文件 |
| 流量统计（`stats` 段） | ✅ | `user>>>{email}>>>traffic>>>uplink|downlink`、`inbound>>>{tag}>>>traffic>>>uplink|downlink`、`outbound>>>{tag}>>>traffic>>>uplink|downlink`；`GetStats` 支持 `reset` |
| `api` 段 + `dokodemo-door` API 入站 | ✅ | 明文 HTTP/2（h2c）上的 gRPC，默认只监听 `127.0.0.1`；`api.services` 只接受 Xray 白名单里的 `HandlerService` / `LoggerService` / `StatsService`，其余在 `check` 阶段报错 |
| `StatsService` | ✅ | `GetStats`、`QueryStats`（按计数器名子串匹配，可 reset）、`GetSysStats`（仅 `Uptime`，Go 运行时计数为 0） |
| `HandlerService.AlterInbound` | ✅（协议实现见备注） | `AddUserOperation` / `RemoveUserOperation`；inbound 未实现 `UserStore` 时返回 `UNIMPLEMENTED` 并说明原因 |
| `LoggerService.RestartLogger` | ✅ | 关闭并重开 `log.access` / `log.error` |
| `policy.levels."0"` 的 `connIdle` | ✅ | 连接在双向都无流量达到 `connIdle` 秒后关闭（默认 300，与 Xray 相同） |
| `policy` 的其余超时与 `stats*` 开关 | ✅ | `statsUserUplink/Downlink`、`statsInbound*`、`statsOutbound*` 生效；`handshake` / `uplinkOnly` / `downlinkOnly` 解析但不生效（尚未实现对应阶段） |
| `x-rust api` CLI | ✅ | 自带的 gRPC 客户端：`statsquery` / `statsget` / `statssys` / `adduser` / `removeuser` / `restartlogger` |
| 其它 Xray 服务（Routing、Commander、Observatory、Reflection） | ❌ | `api.services` 中出现会在 `check` 阶段报错 |

access 行格式与 Xray-core 一致（时间为 UTC，格式 `YYYY/MM/DD HH:MM:SS`）：

```text
2026/12/16 03:02:58 from 127.0.0.1:5897 accepted tcp:127.0.0.1:5895 [local >> direct] email: alice@example.com
```

- 接受、拒绝（出站失败/握手失败）、UDP 关联都会写一行；`[<inboundTag> >> <outboundTag>]` 中出站失败时写所选 outbound 的 tag，UDP 关联没有单一出站时只写 `[<inboundTag>]`。
- `email:` 字段来自已认证用户；`Socks`/`HTTP` 入站以及多用户但协议尚未上报用户的入站为空。单用户入站（`clients` 只有一个且带 `email`）会把该 email 作为流量归属，因此 `user>>>{email}>>>traffic>>>...` 计数器和 access 日志的 `email:` 在单用户 VLESS/VMess/Trojan/Shadowsocks 入站上开箱可用。
- 多用户入站的逐用户归属依赖协议 handler 上报用户（见[动态用户（UserStore）与协议配合点](#动态用户userstore与协议配合点)）；在此之前多用户入站只统计 `inbound>>>` / `outbound>>>` 计数器。
- 统计只在配置里出现 `stats` 段时开启（与 Xray 相同）；计数器在首次使用时注册。

动态用户（`HandlerService.AlterInbound`）通过 `src/protocol/users.rs` 的 `UserStore` trait 对接协议 inbound：`Instance::add_user` / `remove_user` 转发到对应 inbound 的 `UserStore`。VLESS、VMess、Trojan 与 Shadowsocks 入站实现了 `UserStore`（在 `build_inbound` 里注册），`x-rust api adduser` / `removeuser` 对它们立即生效，无需重启进程；Socks / HTTP / API 入站没有 `UserStore`，返回 gRPC `UNIMPLEMENTED`（错误信息里写明原因）。`Instance::register_user_store` 可供测试与嵌入方挂载自定义实现。

```bash
# 查看统计、重开日志、动态加用户（API 地址为 api 入站的 listen:port）
x-rust api statsquery -s 127.0.0.1:10085 -p "user>>>"
x-rust api statsget   -s 127.0.0.1:10085 -r "user>>>alice@example.com>>>traffic>>>uplink"
x-rust api restartlogger -s 127.0.0.1:10085
x-rust api adduser    -s 127.0.0.1:10085 --tag vless-in --protocol vless alice@example.com <uuid>
x-rust api removeuser -s 127.0.0.1:10085 --tag vless-in alice@example.com
```

### 动态用户（UserStore）与协议配合点

`src/protocol/users.rs` 定义了公共契约：

```rust
pub struct DynamicUser { pub email: String, pub secret: String, pub flow: Option<String>, pub method: Option<String> }
pub trait UserStore: Send + Sync {
    fn add_user(&self, tag: &str, user: &DynamicUser) -> anyhow::Result<()>;
    fn remove_user(&self, tag: &str, email: &str) -> anyhow::Result<()>;
    fn user_emails(&self, tag: &str) -> Vec<String>;
}
```

当前实现：VLESS（含 flow/email 表）、VMess、Trojan 与 Shadowsocks 入站都实现了 `UserStore`，并在 `src/core.rs` 的 `build_inbound` 里通过 `user_store_for` 把 handler 注册进 `Inbound.users`；`x-rust api adduser` / `removeuser` 对它们立即生效。逐用户的 `user>>>{email}>>>traffic>>>...` 归属仍依赖 `InboundSession::email()` 上报（目前返回 `None`，单用户入站用配置里的 email 兜底），多用户入站目前只统计 `inbound>>>` / `outbound>>>` 计数器。

## 工程化：CI、发布与基准

- `.github/workflows/ci.yml`：`cargo fmt --all --check`、`cargo clippy --all-targets -- -D warnings`（带基线 `-A` 列表，见文件内注释）、Linux/macOS/Windows 上的 `cargo test --lib`、`--test integration`、`--test control_plane`、debug/release 构建、`scripts/verify_control_plane.py`，以及下载 Xray-core v1.8.20 与 v26.11.9 后跑完整互通矩阵。
- `.github/workflows/release.yml`：推送 `v*` 标签（或 `workflow_dispatch` 的 dry-run）构建并发布 7 个预编译资产，文件名固定：

  | 资产 | Rust target |
  | --- | --- |
  | `x-rust-linux-amd64` | `x86_64-unknown-linux-musl` |
  | `x-rust-linux-arm64` | `aarch64-unknown-linux-musl` |
  | `x-rust-linux-armv7` | `armv7-unknown-linux-musleabihf` |
  | `x-rust-windows-amd64.exe` | `x86_64-pc-windows-msvc` |
  | `x-rust-windows-arm64.exe` | `aarch64-pc-windows-msvc` |
  | `x-rust-darwin-amd64` | `x86_64-apple-darwin` |
  | `x-rust-darwin-arm64` | `aarch64-apple-darwin` |

  Linux 三个资产是静态 musl 二进制，与 XrayR-rs `install.sh` 下载的 `x-rust-linux-<arch>`（`amd64` / `arm64` / `armv7`）同名，可直接被其安装脚本使用；`verify` job 会检查恰好产出这 7 个名字。
- `scripts/verify_control_plane.py`：只用构建好的 `x-rust` 验证 XrayR-rs 风格配置的 `check`/`run`、access 日志（用 XrayR-rs 解析器的 Python 移植断言字段）、`x-rust api` 读统计与重开日志、`AlterInbound` 返回 `UNIMPLEMENTED`。
- `scripts/bench.py`：回环吞吐（单流 + 并发）与连接建立延迟（p50/p95/p99），输出 `BENCH_RESULT <json>`。
- `scripts/stability_smoke.py`：持续建连/回显并采样 RSS，默认 72 小时，可用 `--seconds` 缩短为冒烟。

## 未实现清单

以下内容是 Xray 完整功能的一部分，v0.1 不提供，因此不能声称“全协议”：

- **VLESS**：reverse 未实现。`flow: xtls-rprx-vision` 的 padding 模式已支持，但没有直通/拼接优化；Vision 不支持 UDP。VLESS Encryption 只实现 `native` 模式（`xorpub` / `random` 在配置阶段明确报错），只做 1-RTT 与 0-RTT 票证恢复（无 xdrive）。直连 UDP（命令 2 + 2 字节长度分帧）与 Mux/XUDP（命令 3，`v1.mux.cool`）均已实现。
- **VMess**：legacy（MD5 认证 / alterId）只做服务端接收（Xray 1.8.20 与 v26 都已移除，无法互通验证）；`security: "none"` 已实现（v26 已移除该模式，只能与 v1.8.20 互通）。
- **Trojan**：flow 扩展不可用——Xray v26.11.9 已移除 Trojan flow，配置中出现非空 flow 时本实现同样在启动前明确报错。密码认证、TCP 与 UDP（每报文独立目标地址、回复携带源地址）均已支持。
- **Shadowsocks**：2022 relay 服务端已实现（`clients[].address` / `port`，TCP 与 UDP；只支持 AES 两种方法，与 Xray 一致）；SIP003 外部插件（`plugin` / `plugin_opts`）已实现，仅转发 TCP。legacy stream 与 `none` 仍只支持单用户（Xray v26 已不接受这些方法）。
- **传输**：Hysteria2、MASQUE、xdrive、XTLS Vision 的 finalmask 扩展（`udp` 侧 mask、`header-custom` 的 `transform` 表达式、`sudoku`/`xmc`/`noise`/`salamander` 等）未实现；XHTTP 的 `xmux`、`downloadSettings`、HTTP/3 与自定义 `xPaddingObfsMode` 未实现，且仅支持 HTTP/1.1；XHTTP `stream-up`/`stream-one` 目前只在 Xray 作为客户端（X-Rust 服务端）方向与 Xray 互通——Xray 服务端只在请求体与其 Go 客户端一并到达时持续读取上传流，X-Rust 客户端在这两个模式下连接 Xray 服务端会卡住，请使用默认的 `auto`/`packet-up`。Xray v1.8.20 的 `splithttp` 服务端即使配置了 TLS 也只提供明文 HTTP（Xray 自身客户端也报 `server gave HTTP response to HTTPS client`），因此 XHTTP+TLS 的互通只在 Xray v26 上验证；`mKCP`/`QUIC`/`h2` 则只在 v1.8.20 上验证（v26 已移除 QUIC 与 h2，v26 的 mKCP 不带 header/seed）。
- **TUN / 透明代理**：无 Wintun/smoltcp 用户态协议栈；无 tproxy。
- **安全层**：ECH 未实现；TLS 指纹为近似实现而非字节级 uTLS 复刻；自实现 TLS 1.3 客户端不支持 RSA 证书的 CertificateVerify（支持 ECDSA P-256/P-384 与 Ed25519）；REALITY 的 `xver` 1/2（PROXY protocol）、unix `dest`、`mldsa65Seed`/`mldsa65Verify` 未实现，配置时明确报错。
- **UDP 范围**：已支持 SOCKS5 UDP ASSOCIATE（入站与出站）、freedom UDP、VLESS 直连 UDP、VMess UDP（command 2，逐记录一个数据报）、Trojan UDP（入站与出站，每报文携带独立目标地址，单个载荷上限 8192 字节，与 Xray 的 `maxLength` 一致）、Shadowsocks UDP（AEAD-2017、legacy stream、`none`、2022 单/多用户/relay）、Mux.Cool/XUDP 子流上的 UDP；HTTP 代理的 UDP 不存在（HTTP 不支持 UDP）。
- **本地代理**：mixed 自动识别入站、Dokodemo-door（只支持作为 `api` 入站提供 gRPC；端口转发、followRedirect、REDIRECT/TPROXY 均未实现，其它 `dokodemo-door` 入站在 `check` 阶段报错）、HTTP 透明代理。
- **出站/控制面**：DNS 出站与 DNS 服务、loopback、selector/fallback/URLTest/load-balance、observatory、反向代理。控制面已实现 `StatsService` / `HandlerService`（用户增删，VLESS / VMess / Trojan / Shadowsocks 入站实现了 `UserStore`）/ `LoggerService`，没有 Routing、Commander、Observatory、Reflection 服务，`policy` 的 `handshake` / `uplinkOnly` / `downlinkOnly` 只解析不生效，`statsUserOnline` 与 `bufferSize` 不生效。
- **路由**：geosite/geoip 数据文件、regexp、IPIfNonMatch 解析匹配、嗅探（sniffing）、fake DNS。

后续优先级建议：Vision 直通/拼接、ECH、TUN、WireGuard。

## 快速开始

构建需要 Rust 稳定版和一个可用的 C 编译器（`ring` 会编译少量 C/汇编；Windows 可用 MSVC Build Tools 或 MinGW-w64）。

```powershell
cargo build --release
# 校验配置，不打开端口
target\release\x-rust.exe check -c examples\client.json
# 运行
target\release\x-rust.exe run -c examples\client.json
```

```bash
cargo build --release
./target/release/x-rust check -c examples/client.json
./target/release/x-rust run -c examples/server.json
```

`examples/client.json` 中的客户端默认开启：

- `127.0.0.1:1080` SOCKS5；
- `127.0.0.1:8081` HTTP 代理；
- 第一条出站为默认出站，`examples/client.json` 中为 VLESS over WebSocket+TLS；
- 私网 IP 和 `domain:local` 走 `direct`。

示例中的服务器地址、UUID、证书路径都是占位符，使用前替换。UUID 可用 `xray uuid` 或任意 UUID v4 工具生成。

## 配置子集

配置结构与 Xray 相同，顶层未识别的字段会被忽略（因此从 Xray 配置中删掉不支持的出站/传输后通常可直接使用）；已识别的字段里取值不支持时在 `x-rust check -c` 阶段报错。

顶层控制面字段（与 Xray 字段名一致）：

```jsonc
{
  "log": {
    "loglevel": "warning",   // debug | info | warning | error | none（RUST_LOG 环境变量优先）
    "access": "access.log",  // 也可写 "none" / "stdout" / "stderr"；省略或 "" 表示不写文件
    "error": "error.log"
  },
  "api": {
    "tag": "api",            // 默认 "api"；命中的入站必须是 dokodemo-door，且不能带 streamSettings
    "services": ["HandlerService", "LoggerService", "StatsService"],
    "listen": "127.0.0.1",   // 可选：没有 api.tag 入站时按 listen:port 建一个隐式 API 监听
    "port": 0
  },
  "stats": {},               // 出现即开启流量统计
  "policy": {
    "levels": {"0": {"connIdle": 300, "statsUserUplink": true, "statsUserDownlink": true}},
    "system": {"statsInboundUplink": true, "statsInboundDownlink": true,
               "statsOutboundUplink": true, "statsOutboundDownlink": true}
  }
}
```

`api.tag` 命中的入站是 API 入站：该入站不参与路由，也不做代理转发。Xray 通过 `routing.rules` 里 `inboundTag: ["api"] -> outboundTag: "api"` 把 API 入站交给名为 `api` 的出站，本实现直接在该入站上提供 gRPC，但**接受**这条路由规则（XrayR-rs 生成的配置里带它），不会因为找不到名为 `api` 的出站而报错。`log.dnsLog` 会明确报错（未实现 DNS 日志）。

入站通用字段：`tag`、`listen`、`port`、`protocol`、`settings`、`streamSettings`。

出站通用字段：`tag`、`protocol`、`settings`、`streamSettings`、`mux`。**出站列表第一项是默认出站**，不支持 `proxySettings`、`sendThrough`、`sockopt`、`dialerProxy`。

```jsonc
// 出站 mux（VLESS / VMess / Trojan）：与 Xray 的 MuxConfig 同名
{"mux": {"enabled": true, "concurrency": 8,
         "xudpConcurrency": 0, "xudpProxyUDP443": "reject"}}
// concurrency < 0 或 enabled=false 关闭 mux；concurrency 为 0 时取默认 8（Xray v1.8.20 语义）
// xudpConcurrency < 0 时 UDP 不走 mux；0 或缺省时 UDP 走 mux；> 0 时 UDP 单独使用一个 mux 池
// xudpProxyUDP443: reject（默认）| allow | skip
```

各协议 `settings`：

```jsonc
// VLESS 入站
{"clients": [{"id": "<uuid>"}], "decryption": "none"}
// VLESS + XTLS Vision（必须搭配 security: tls 或 reality 且 network: tcp/raw）
{"clients": [{"id": "<uuid>", "flow": "xtls-rprx-vision"}], "decryption": "none"}
// VLESS 出站
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "encryption": "none"}]}]}
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "encryption": "none", "flow": "xtls-rprx-vision"}]}]}
// VLESS Encryption（Xray v26 的 mlkem768x25519plus；key 是 X25519 或 ML-KEM-768 的 base64url 公钥/私钥）
// 入站：decryption = "mlkem768x25519plus.<native|xorpub|random>.<秒数>s.<server key>"
// 出站：encryption = "mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<client key>"
// 本实现只支持 native 模式；xorpub/random 在配置阶段报错。可用 xray vlessenc 生成成对配置。

// VMess 入站 / 出站
{"clients": [{"id": "<uuid>"}]}
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "security": "auto"}]}]}
// security: auto | aes-128-gcm | chacha20-poly1305 | none（none 只能与 Xray v1.8.x 互通）
// 入站同时接受 legacy（alterId）请求，但只做服务端接收；客户端不发送 legacy 请求

// Trojan（TCP 与 UDP 由请求头 command 区分；flow 非空时启动前报错）
{"clients": [{"password": "..."}]}
{"servers": [{"address": "proxy.example.com", "port": 443, "password": "..."}]}

// Shadowsocks
{"method": "aes-256-gcm", "password": "..."}
{"servers": [{"address": "proxy.example.com", "port": 8388,
              "method": "aes-256-gcm", "password": "..."}]}
// 入站 settings.network 控制监听：缺省同时开启 TCP/UDP，可写 "tcp"、"udp"、"tcp,udp"
{"method": "aes-256-gcm", "password": "...", "network": "tcp,udp"}
// 经典多用户入站（每个 client 自带 method/password；仅 AEAD-2017 支持多用户）
{"clients": [{"method": "aes-128-gcm", "password": "user-1"},
             {"method": "chacha20-ietf-poly1305", "password": "user-2"}],
 "network": "tcp,udp"}
// Shadowsocks 2022：password 是 16/32 字节 PSK 的标准 Base64
{"method": "2022-blake3-aes-256-gcm", "password": "<44 字符 Base64 PSK>"}
// 2022 多用户入站：顶层 password 是服务器 master PSK，每个 client.password 是用户 PSK
{"method": "2022-blake3-aes-256-gcm", "password": "<master PSK>",
 "clients": [{"password": "<user PSK>", "email": "alice@example.com"}],
 "network": "tcp,udp"}
// 2022 客户端连接多用户服务器：password 为 "<master PSK>:<user PSK>"
{"servers": [{"address": "proxy.example.com", "port": 8388,
              "method": "2022-blake3-aes-256-gcm",
              "password": "<master PSK>:<user PSK>"}]}
// 2022 relay 服务端：clients[].address/port 是下一跳，password 是下一跳接受的用户 PSK
{"method": "2022-blake3-aes-128-gcm", "password": "<relay PSK>",
 "clients": [{"password": "<user PSK>", "address": "next-hop.example.com", "port": 8388}],
 "network": "tcp,udp"}
// 客户端连接 relay：password 为 "<relay PSK>:<user PSK>"
// SIP003 外部插件（仅 TCP）：settings.plugin / settings.plugin_opts（出站也可写在 servers[0] 里）
{"method": "aes-128-gcm", "password": "...", "network": "tcp",
 "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=www.example.com"}
// 旧式流密码与 none（仅单用户；Xray v26 已不接受这些 method，仅用于兼容旧客户端）
// aes-128-cfb aes-192-cfb aes-256-cfb aes-128-ctr aes-192-ctr aes-256-ctr
// chacha20-ietf xchacha20 none

// SOCKS / HTTP 入站：settings.accounts = [{"user":"u","pass":"p"}]
// SOCKS / HTTP 出站：settings.servers[0] = {"address":"...","port":1080,
//                     "users":[{"user":"u","pass":"p"}]}

// freedom 出站（当前只支持直连）
{"protocol": "freedom", "settings": {}}
// blackhole 出站
{"protocol": "blackhole", "settings": {}}
```

`streamSettings` 支持：

```jsonc
{
  "network": "tcp",              // tcp | raw | ws | httpupgrade | grpc | h2 | http | xhttp | splithttp | kcp | mkcp | quic | ds | domainsocket
  "security": "none",            // none | tls | reality
  "tlsSettings": {
    "serverName": "example.com",
    "allowInsecure": false,
    "fingerprint": "chrome",     // 可选：chrome | firefox | ios | safari | android | randomized
    "pinnedPeerCertSha256": "<64 位十六进制叶子证书 SHA-256，可逗号分隔>",
    "alpn": ["http/1.1"],
    "certificates": [{"certificateFile": "cert.pem", "keyFile": "key.pem"}]
  },
  "realitySettings": {
    // 客户端
    "publicKey": "<base64url 32 字节>", "shortId": "<hex>", "serverName": "www.example.com",
    "fingerprint": "chrome", "spiderX": "/",
    // 服务端
    "dest": "www.example.com:443", "serverNames": ["www.example.com"],
    "privateKey": "<base64url 32 字节>", "shortIds": ["<hex>"],
    "maxTimeDiff": 0, "minClientVer": "", "maxClientVer": "", "show": false
  },
  "wsSettings": {"path": "/x-rust", "host": "example.com", "headers": {"X-Test": "1"}},
  "httpupgradeSettings": {"path": "/up", "host": "example.com", "headers": {}},
  "grpcSettings": {"serviceName": "xrust.Grpc", "authority": "example.com", "multiMode": false},
  "httpSettings": {"path": "/h2", "host": ["www.example.com"], "headers": {}, "method": "PUT"},
  "xhttpSettings": {"path": "/xhttp", "host": "example.com", "mode": "auto", "headers": {}},
  "kcpSettings": {"mtu": 1350, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20,
                  "congestion": false, "readBufferSize": 2, "writeBufferSize": 2,
                  "header": {"type": "srtp"}, "seed": ""},
  "quicSettings": {"security": "none", "key": "", "header": {"type": "none"}, "alpn": ["h2", "http/1.1"]},
  "dsSettings": {"path": "\\\\.\\pipe\\x-rust", "abstract": false},
  "finalmask": {"tcp": [
    {"type": "fragment", "settings": {"packets": "tlshello", "length": "100-200", "delay": "1-5"}},
    {"type": "header-custom", "settings": {
      "clients": [[{"type": "str", "packet": "GET / HTTP/1.1\r\n"}]],
      "servers": [[{"type": "str", "packet": "HTTP/1.1 200 OK\r\n\r\n"}]],
      "errors": []
    }}
  ]}
}
```

启用 TLS 时，入站的 `tlsSettings.certificates` 必填；出站省略 `tlsSettings.serverName` 时使用服务器地址作为 SNI。`tlsSettings` / `realitySettings` 中的未知字段、`ech` 非空、`fingerprint` 与服务端选项混用、`allowInsecure` 与 `pinnedPeerCertSha256` 同时设置都会在 `check` 阶段报错，不会静默忽略。`grpcSettings.multiMode: true` 使用 `TunMulti` 方法。`kcpSettings` 的 `mtu`/`tti` 必填，范围 `576..=1460` / `10..=100`；`kcpSettings.header.type` 仅支持 `none`/`srtp`/`utp`/`wechat-video`/`dtls`/`wireguard`（`dns` 不支持），`seed` 非空时使用 AES-128-GCM。`quicSettings.security` 仅支持 `none`/`aes-128-gcm`/`chacha20-poly1305`（后两者需要 `key`）；QUIC 服务端必须提供 `tlsSettings.certificates`，客户端未配置 `tlsSettings` 时与 Xray 一样不校验证书。`xhttpSettings` 的 `mode` 仅支持 `auto`/`packet-up`/`stream-up`/`stream-one`，`headers` 不得包含 `host`，与 TLS 搭配时 `tlsSettings.alpn` 必须是 `["http/1.1"]`（不支持 HTTP/2/HTTP/3）。`dsSettings` 在 Windows 上是命名管道名，`abstract` 仅 Linux。`finalmask` 只支持 `tcp` 的 `fragment` 与 `header-custom`；`udp`、`transform` 和其它类型都会在 `x-rust check -c` 阶段报错。`security` 为 `reality` 时 `realitySettings` 必填，且不能与 `tlsSettings` 同时出现；`security: tls` 时不能出现 `realitySettings`；`xtls` 在启动前报错。以上约束都由 `x-rust check -c` 离线校验，不支持的字段/组合不会被静默忽略。Trojan 的 `clients[].flow` 与 `servers[].flow` 非空时同样在启动前报错（Xray v26.11.9 已移除 Trojan flow）。VLESS 的 `flow` 必须是 `xtls-rprx-vision`（或其 `-udp443` 后缀），且只能与 `tls`/`reality` + `tcp`/`raw` 组合。

## 测试与 Xray 对照

```powershell
# 单元测试（包含来自 Go oracle 的 VMess KDF/AuthID/记录层向量）
cargo test --lib

# 自包含端到端测试：本地 SOCKS -> 代理协议 -> 回显服务器
cargo test --test integration

# 控制面端到端测试：access 日志、流量计数器、gRPC API、policy.connIdle
cargo test --test control_plane

# 与真实 Xray-core 双向互通（需要官方 xray 可执行文件；两个固定版本 1.8.20 / 26.11.9）
$env:XRAY_BIN_1_8_20 = 'D:\tools\xray-1.8.20\xray.exe'
$env:XRAY_BIN_26_11_9 = 'D:\tools\xray\xray.exe'
$env:XRUST_BIN = 'target\debug\x-rust.exe'
python tests\xray_interop.py --version both --json target\tmp\xray-interop.json

# 控制面脚本（只用构建产物）：XrayR-rs 风格配置 + access 日志 + api 统计
python scripts\verify_control_plane.py
```

Linux / macOS 上同样的命令用 `export` 与 `/` 路径即可，`tests/xray_interop.py` 与 `scripts/*.py` 只用 Python 标准库，会自动补上 `.exe` 后缀并识别平台。

2026-12-16 的实测结果：

- `cargo test --lib`（四个分支合并后）：**90 个测试通过**（P1 新增 Vision padding 调度与解包、shortId/密钥解析、Firefox ClientHello 固定向量、TLS/REALITY/ECH 配置校验、VLESS 动态用户接口与 addons flow 解析；P2 新增 h2/XHTTP/mKCP/QUIC/DomainSocket/finalmask 的配置校验与协议单元测试；P3 新增 VMess `none` 掩码长度向量、Mux.Cool 帧布局与读写往返、VLESS Encryption 的 BLAKE3 派生键与配置解析、legacy VMess 请求头与 FNV 分块往返；P4 新增 access 日志行格式与时间戳、统计计数器名/查询/重置、policy 默认值、protobuf 编解码、API 三个服务的 gRPC 往返）。
- `cargo test --test integration`：17 个测试函数通过（VLESS TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC，VMess AES/ChaCha 的 TCP/WS+TLS/gRPC，Trojan TCP 的 TLS/WS+TLS、Trojan UDP 的 TLS/WS+TLS/HTTPUpgrade/gRPC，Shadowsocks AEAD-2017 与 2022 的 TCP/UDP，legacy stream 八种与 `none` 的 TCP/UDP，经典 AEAD 多用户与 2022 多用户 TCP/UDP，Mux.Cool/XUDP 的 VLESS/VMess/Trojan TCP+UDP，VMess 直连 UDP 的 TCP 与 WS+TLS，Shadowsocks 2022 relay 的 TCP/UDP，SIP003 插件转发，HTTP 入站上游连接复用，SOCKS5 出站 UDP ASSOCIATE，VMess/Trojan/Shadowsocks 动态用户增删；TCP 每例 120000 字节回显，UDP 逐字节校验数据报），以及 Trojan flow 启动前拒绝、单一 Trojan UDP 关联向两个目标按报文路由、mux 配置校验、VLESS Encryption 配置校验等协议用例。
- `cargo test --test p1_security`：3 个用例通过（REALITY 回落把普通 TLS 客户端原样镜像到 `dest`、错误 shortId 不被接受、ECH/未知 TLS 字段/非法 flow 组合在配置阶段报错）。
- `cargo test --test control_plane`：6 个测试通过（真实连接上的 access 日志行与计数器、被拒绝连接写 `rejected` 行、`policy.levels."0".connIdle` 关闭空闲连接、API 入站上的 `QueryStats` 与 `RestartLogger`、无 `UserStore` 的入站返回 `UNIMPLEMENTED`、`api` 配置校验）。
- `tests/xray_interop.py`：需要在有 Xray-core 二进制的环境运行（本仓库 CI 会下载 v1.8.20 与 v26.11.9 后跑完整矩阵）。基础场景（36 个场景 × 2 个方向，两个内核各跑一遍）由新的 `--version both --json` 驱动；P1–P3 追加块沿用 `run_pair` 兼容层，使用所选内核中的第一个（`XRAY_BIN`）运行：
  - **P1 追加（5 个场景 × 2 方向）**：VLESS+Vision+TLS、VLESS+Vision+REALITY、Trojan+REALITY、TLS fingerprint=chrome、TLS fingerprint=firefox。REALITY 用例的 `dest` 为 `www.apple.com:443`（Xray REALITY 服务端要从该站点获取真实证书链，需要外网），Xray 侧 `serverNames`/`serverName` 为 `www.apple.com`。这两个 REALITY 用例默认跳过（打印 `SKIP`），设置 `XRUST_INTEROP_REALITY=1` 且本机可完成到 `www.apple.com:443` 的连接时才运行；CI 不设置该变量。
  - **P2 追加（`# --- P2 ---` 块）**：h2/http、XHTTP/SplitHTTP（packet-up、stream-up、stream-one，含 TLS）、gRPC multiMode、mKCP（含 header/seed 变体）、QUIC（含 security/header 变体，仅 v1.8.20）、DomainSocket（本地）、finalmask 的 TCP fragment/header-custom，按 Xray 版本自动跳过该版本已移除的传输。
  - **P3 追加（`# --- P3 ---` 块）**：
    - Mux.Cool/XUDP：VLESS / VMess / Trojan 的 TCP 与 UDP（Xray 客户端开启 `mux.enabled`，x-rust 客户端同样开启），双向通过；
    - VMess 直连 UDP：TCP、WS+TLS，双向通过；VMess `security: "none"` 与 v1.8.20 的 TCP/UDP 双向通过（v26 已移除该模式，跳过）；
    - Shadowsocks 2022 relay 服务端：Xray 客户端经 x-rust relay 到 x-rust final（AES-128 TCP/UDP、AES-256 TCP），以及 Xray relay 服务端 → x-rust 客户端，均通过；
    - VLESS Encryption（仅 v26.11.9）：X25519 与 ML-KEM-768 两对密钥，双向通过，每方向连续两次连接（第二次走 0-RTT 票证恢复）；v1.8.20 没有 `vlessenc`，跳过并记录。
  - 基础覆盖：
    - VLESS：TCP、WS、TLS、WS+TLS、gRPC；直连 UDP over TCP、直连 UDP over WS+TLS；
    - VMess：TCP（AES）、WS（ChaCha20-Poly1305）、gRPC（ChaCha20-Poly1305）；
    - Trojan：TLS、WS+TLS、UDP over TLS、UDP over WS+TLS；
    - SOCKS5、HTTP 代理；
    - Shadowsocks：AEAD-2017 四种与 2022 三种的 TCP/UDP；2022 多用户（master PSK + user PSK，AES-128/256，TCP/UDP）；经典 AEAD 多用户（TCP/UDP）。
- 传输测试每次传输 90000 字节随机化负载并逐字节比对。Xray 侧使用 `freedom` 的 `finalRules: allow` 以允许回环目标；TLS 使用自签 ECDSA 证书，Xray 客户端用 `pinnedPeerCertSha256`（v26）或 `allowInsecure`（v1.8.20）信任该证书。
- UDP 用例经 SOCKS5 `UDP ASSOCIATE` 发送数据报并由 UDP 回显服务器逐字节校验（互通脚本每例发送两条数据报）。Xray 的 Shadowsocks 入站默认只开 TCP，脚本在服务端 `settings.network` 中写入 `"tcp,udp"`。脚本给 Xray 进程设置 `XRAY_CONE_DISABLED=true`，让直连 UDP 用例不进入 Xray 的 cone/XUDP 全局 ID 模式；Mux 用例里 Xray 客户端开启 `mux.enabled`，UDP 通过 Mux 子流发送。Xray 客户端同时开启 SOCKS `udp: true`。
- Xray v26.11.9 的配置解析器只接受 AEAD-2017 与 Shadowsocks 2022；legacy stream cipher 与 `none` 由本地集成测试验证，不能与 v26.11.9 做配置级互通。Xray 1.8.20 与 v26 都已移除 VMess legacy（alterId）与 `security: "none"`（v1.8.20 仍接受 `none`），因此 legacy VMess 只做服务端接收并由本地测试覆盖。

`tests/xray_interop.py` 不会在 `cargo test` 中自动运行，它需要外部 Xray 二进制（`XRAY_BIN`、`XRAY_BIN_1_8_20`、`XRAY_BIN_26_11_9`，或 `--xray-bin` / `--xray-bin-1.8.20` / `--xray-bin-26.11.9`）。`--version auto`（默认）：给了哪个版本的环境变量就跑哪个版本；只有一个通用 `XRAY_BIN` 时跑一次，版本与配置语义由 `xray version` 的输出决定——检测到 26.x 时 TLS 用 `pinnedPeerCertSha256`、freedom 加 `finalRules`，检测到 1.x 时用 `allowInsecure`。`--version 1.8.20` / `--version 26.11.9` 强制指定，`--version both` 两个固定版本都跑。脚本每个场景两个方向各起一对进程，把结果写进 JSON（`results[].ok` / `error` / `duration_ms`、按内核汇总的 `summary`），最后一行是 `XRAY_INTEROP_RESULT <json>`，退出码 0 表示全部通过。P1–P3 追加的场景在文件末尾的扩展块里，沿用旧版 `run_pair` 兼容层（`run_pair` 按首个参数分派新旧签名），使用所选内核中的第一个（`XRAY_BIN`）运行，并把结果计入退出码。

## 架构

```text
src/
├── main.rs            CLI：run / check / api
├── config.rs          Xray 风格 JSON 配置（serde）
├── address.rs         Address/Target 与 VLESS、SOCKS 两套地址编码
├── stream.rs          BoxStream = AsyncRead + AsyncWrite + Send + Unpin
├── router.rs          域名/IP/端口/入站标签路由
├── core.rs            实例构建、监听、入站握手、出站调度、双向转发、计数与 access 日志
├── accesslog.rs       Xray 兼容的 access/error 日志文件、时间戳、重开与轮转检测
├── stats.rs           计数器注册/查询/重置、policy 设置、转发路径的流量上报
├── api/
│   ├── mod.rs         API 入站上的 gRPC 分发（StatsService / HandlerService / LoggerService）
│   ├── proto.rs       Xray proto 的手写编解码（Stats、User、AlterInbound 等消息）
│   └── client.rs      `x-rust api` 子命令用的 h2c gRPC 客户端
├── protocol/
│   ├── vless.rs       VLESS 请求/响应（响应头在首次读取时剥离；flow、动态用户表）
│   ├── vless_enc.rs   VLESS Encryption：mlkem768x25519plus 握手、TLS 形 AEAD 记录层、0-RTT 票证
│   ├── mux.rs         Mux.Cool/XUDP 帧编解码、客户端会话池、服务端会话循环、VLESS mux 命令
│   ├── vmess.rs       VMess AEAD/none：KDF、AuthID、记录层（字节流与数据报两种模式）、响应头延迟剥离
│   ├── legacy_vmess.rs legacy VMess（alterId）服务端接收：HMAC-MD5 认证、AES-CFB 头与 FNV 分块
│   ├── trojan.rs      Trojan SHA-224 密码、请求头、UDP 关联与报文分帧
│   ├── shadowsocks.rs Shadowsocks 全家桶：AEAD-2017、2022（TCP/UDP、多用户、PSK、relay）、legacy stream、none
│   ├── ss_plugin.rs   SIP003 插件进程管理（客户端懒启动、服务端回环转发）
│   ├── socks.rs       SOCKS5 / SOCKS4 / SOCKS4a 入站与 SOCKS5 出站（CONNECT 与 UDP ASSOCIATE）
│   ├── http.rs        HTTP CONNECT / 明文转发入站（keep-alive 与帧边界）与 HTTP CONNECT 出站
│   └── users.rs       动态用户契约：DynamicUser 与 UserStore
├── bin/
│   └── sip003-test-plugin.rs  仅测试用的 SIP003 插件（可选 XOR）
└── transport/
    ├── mod.rs         TCP 连接 + 安全层 + 传输层组合，以及 streamSettings 离线校验
    ├── tls.rs         rustls 客户端/服务端
    ├── reality.rs     REALITY 认证、回落镜像与自实现 TLS 1.3 服务端
    ├── vision.rs      XTLS Vision padding/unpadding 流包装
    ├── fingerprint.rs uTLS 风格 ClientHello 与自实现 TLS 1.3 客户端
    ├── ech.rs         ECH 配置校验（明确拒绝）
    ├── ws.rs          WebSocket（tokio-tungstenite）字节流适配
    ├── httpupgrade.rs HTTPUpgrade 握手
    ├── grpc.rs        HTTP/2 + Hunk/MultiHunk protobuf + gRPC 帧（multiMode）
    ├── h2.rs          HTTP/2 传输（httpSettings，Xray v1.8.x 兼容）
    ├── xhttp.rs       XHTTP/SplitHTTP（packet-up / stream-up / stream-one，HTTP/1.1）
    ├── kcp.rs         mKCP：KCP ARQ + SimpleAuthenticator/AES-GCM + header 混淆
    ├── quic.rs        QUIC（quinn）+ 数据包头/加密混淆
    ├── ds.rs          DomainSocket（Windows 命名管道 / Unix 套接字）
    └── finalmask.rs   finalmask.tcp 的 fragment 与 header-custom

tests/
├── integration.rs     自包含端到端协议测试
├── p1_security.rs     REALITY / TLS 指纹 / ECH / Vision 配置校验测试
├── control_plane.rs   日志/统计/gRPC API/policy 的端到端测试
└── xray_interop.py    与真实 Xray-core 1.8.20 / 26.11.9 的互通矩阵

scripts/
├── verify_control_plane.py  XrayR-rs 风格配置 + access 日志 + api 统计的自检
├── bench.py                 回环吞吐与延迟基准
└── stability_smoke.py       72 小时稳定性冒烟
```

设计要点：

1. **协议与传输分离**：代理协议只读写裸字节流，传输层负责 TCP/TLS/WS/HTTPUpgrade/gRPC 的包装，`core` 只处理“解析目标 → 选路 → 拨号 → 回包 → 双向转发”。
2. **按 Xray 的真实时序处理响应**：Xray 的 VLESS 和 VMess 响应头都会与第一份目标数据一起延迟发送。客户端不能先阻塞等待响应头，否则双方死锁；本实现把响应头校验/剥离放在读取路径上（`VlessResponseStream`、`ResponseHeaderStream`）。
3. **VMess AEAD 不做整段缓冲**：记录层在 `AsyncRead`/`AsyncWrite` 上流式处理，支持逐块补齐、认证长度、SHAKE128 长度掩码、全局填充和零长度结束记录。
4. **TLS/WS 等包装流的半关闭语义**：WebSocket 的 Close 是双向拆除，所以 `WsByteStream::poll_shutdown` 只 flush、不发 Close，避免单方向 EOF 提前终止反向数据。HTTPUpgrade 和原始 TCP 则保留真实的半关闭。
5. **gRPC 不等待响应头**：客户端先启动上传泵，再异步等待 HTTP/2 响应头；下载泵显式调用 `RecvStream::flow_control().release_capacity`，否则 64 KiB 窗口用尽后会死锁。发送侧只在 h2 已授予的容量内读取下一块，避免积压。
6. **Shadowsocks UDP 带用户上下文**：服务端一次解密得到目标、负载和回复编码器（经典方法为 method/key，2022 为客户端会话 + 用户 PSK 的服务器会话），按（对端、目标、会话/用户）维护流；回复走同一编码器，从而支持经典多用户、2022 多用户以及 legacy cipher 的 UDP。
7. **Trojan UDP 按报文目标路由**：Trojan 关联（command 3）内的每个报文都带地址与端口；服务端按报文目标分别选路并维护 UDP 流，回包帧写入实际来源地址。客户端每条流以目标地址发起关联并按同一格式收发。
8. **REALITY 用自实现 TLS 1.3 握手**：rustls 0.23 不暴露 ClientHello random/session_id/扩展顺序，因此 REALITY 与指纹客户端使用自实现的 TLS 1.3 客户端（X25519 / X25519MLKEM768 + AES-GCM/ChaCha20 + HKDF）；REALITY 服务端同样自实现 TLS 1.3 握手以便按 Xray v26 行为发送 Ed25519 HMAC 证书。认证失败时不返回 REALITY 错误，而是把 ClientHello 及其后字节原样转发到 `dest`。
9. **Vision 只做 padding 层**：`VisionStream` 在 VLESS 头之后按 `UUID | command | content_len | padding_len | content | padding` 分帧；不做外层 TLS socket 解包，因此没有 Xray 的 direct/splice 直通模式，但可与 Xray 的 Vision 对端互通。
10. **Mux.Cool 是协议无关的流复用层**：VLESS（命令 3）、VMess（命令 3）与 Trojan（目标 `v1.mux.cool`）的入站握手只把 `v1.mux.cool` 交给 `core`，由 `mux::serve` 统一处理子流；客户端由 `MuxClient` 池复用一条 mux 连接并按 `concurrency` 限制并发子流。子流支持半关闭（发送 `End` 后仍可接收对端数据），UDP 子流按帧携带目标地址。
11. **VLESS Encryption 在 VLESS 头之前**：加密握手在传输层之上、VLESS 请求头之前运行，`core` 只负责在入站握手前/出站拨号后包一层；`vless.rs` 的握手代码未改动。BLAKE3 的 `derive_key` 需要任意字节上下文，`vless_enc` 用 BLAKE3 压缩函数计算 context key 再交给 `blake3::hazmat`。
12. **控制面与转发路径解耦**：转发路径只在 `relay_tracked` 的两个方向任务里各加一次原子计数（`TrafficReporter::uplink/downlink`），`InboundSession::email()` 提供用户身份；access 日志在选路之后、转发之前写一行。gRPC API 走独立的 `api` 入站（h2c），不进路由器。

## 已知限制与注意

- UDP 目前打通了 SOCKS5 `UDP ASSOCIATE`（入站与出站）、freedom、VLESS 直连 UDP、VMess UDP（command 2）、Trojan UDP、Shadowsocks 全部已实现方法以及 Mux.Cool/XUDP 子流；Trojan UDP 每报文载荷上限 8192 字节，与 Xray 的 `maxLength` 一致；SOCKS4/HTTP 的 UDP 不存在或会被拒绝（HTTP 代理没有 UDP）。Xray 默认把 UDP 包进 Mux.Cool/XUDP，需设置 `XRAY_CONE_DISABLED=true` 才会发送直连 VLESS/Trojan UDP；互通脚本已设置该变量。Xray 的 XUDP 全局 ID（cone 模式）在服务端被忽略：每个 mux 连接独立维护会话，回包仍走对应子流。
- Mux.Cool：`xudpProxyUDP443` 默认 `reject`；`mux.concurrency` 为 0 时取 8（Xray v1.8.20 语义；v26 客户端会把它提升到 128，本实现不跟随）；`xudpConcurrency > 0` 时 UDP 使用独立连接池。mux 只支持 VLESS / VMess / Trojan 出站，其它协议开启 mux 会在配置阶段报错；VLESS 的 `flow: xtls-rprx-vision` 与 mux 不能同时使用（配置或拨号时报错）。客户端对同一目标的多次连接复用 mux 连接池；子流 ID 空间为 16 位，回绕后不会复用旧 ID。服务端在收到对端 `End` 后只关闭目标写方向，继续转发响应直到目标关闭（Xray 客户端收到 `End` 会直接关闭会话，因此与 Xray 互通时若本地先半关闭，回包可能被 Xray 丢弃；互通脚本不做半关闭）。
- VLESS Encryption：只实现 `native` 模式；`xorpub` / `random` 在配置阶段明确报错。只支持 1-RTT 与 0-RTT 票证恢复，不实现 xdrive（`testpre`）与 VLESS reverse。`encryption`/`decryption` 的 padding 规则、秒数、多公钥链（relay）按 Xray v26 语法解析。0-RTT 票证缓存在客户端实例内，服务端按票证记录已用 nonce（防重放）并在过期后清理。
- VMess：`security: "none"` 与 legacy（alterId）只能与旧版客户端互通；Xray 1.8.20 已移除 legacy、v26 又移除了 `none`，两者都无法与参考二进制做互通测试。legacy 只做服务端接收（命令 1 TCP 与命令 3 mux），不支持 legacy UDP（命令 2）。
- 安全层：ECH 未实现，`tlsSettings.ech` 非空会在 `check` 阶段报错；TLS 指纹是近似实现（扩展顺序/GREASE/ALPN/签名算法列表按常见浏览器布局），不是字节级 uTLS 复刻；自实现 TLS 1.3 客户端支持 ECDSA P-256/P-384 与 Ed25519 证书的 CertificateVerify，不支持 RSA 证书；REALITY 服务端自实现 TLS 1.3，不回放目标 ServerHello 的握手记录长度，抗主动探测能力弱于 Xray 官方实现；REALITY 服务端不协商 ALPN；`xver` 1/2、unix `dest`、`mldsa65Seed`/`mldsa65Verify` 未实现并明确报错；Vision 不支持 UDP，也没有 direct/splice；`allowInsecure` 为兼容 Xray 1.8.x 保留，Xray v26 已移除该选项。
- Shadowsocks：经典多用户仅支持 AEAD-2017；legacy stream cipher 与 `none` 只支持单用户，且 Xray v26 配置层已不接受；2022 多用户入站仅支持 AES 两种方法，chacha20 多 PSK 不支持（与 Xray 一致）；2022 relay 服务端（`clients[].address`）只支持 AES 两种方法，TCP 转发时会把客户端盐值与固定头合并为一次写入以满足下一跳的单次读取握手（SIP022 §3.1.3），UDP 转发时用下一跳 PSK 重新加密 16 字节包头并原样回传下一跳的响应。SIP003 插件只转发 TCP，UDP 会在配置阶段或拨号时明确报错；插件进程随 `Running` 存活，退出时终止。2022 TCP 盐值防重放缓存保留 60 秒；2022 UDP 服务端按会话维护 2048 个包序号的滑动重放窗口。
- HTTP 入站：普通 HTTP 请求按 `Content-Length` / `Transfer-Encoding: chunked` 帧边界转发，客户端 keep-alive 时对同一目标复用上游连接（目标变化时重新拨号）；`UntilClose` 响应（无长度、非 chunked）会在响应结束后关闭客户端连接。HTTPS 必须走 `CONNECT`；不支持 HTTP/2 入站，也不支持 `CONNECT` 之后的 HTTP/2。
- 路由只对目标地址本身做匹配；不会为了 IP 规则提前解析域名。
- 控制面：`log.access` / `log.error` 按 Xray 的 `YYYY/MM/DD HH:MM:SS` 格式写 UTC 时间（Xray 写本地时间，字段布局相同）；`error` 日志是 tracing 的格式化输出（没有 Xray 的 `[Info]/[Warning]` 标签与 `[PID]` 前缀）。access 日志的 `email:` 与 `user>>>{email}>>>traffic>>>...` 计数器只在单用户入站或实现了 `InboundSession::email()` / `UserStore` 的协议 inbound 上非空；UDP 关联（SOCKS5 / VLESS 直连 / Trojan）不按字节计数，只写一行 access 日志。gRPC API 只监听明文 h2c，没有 TLS、没有 Reflection；`HandlerService` 只支持用户增删，`AddInbound`/`RemoveInbound` 等操作返回 `UNIMPLEMENTED`；`GetSysStats` 的 Go 运行时字段为 0。
- `cargo clippy --all-targets -- -D warnings` 在 main 基线上有 13 个既有告警（`protocol/*`、`transport/ws.rs`、`router.rs`、`core.rs` 的枚举大小等）和 `tests/integration.rs` 的 4 个 `let_unit_value`，它们属于其它分支的文件；CI 用 `-A` 列出这些 lint 使门禁只对新增告警生效，清掉后应删除这些 `-A`。
- 未经独立安全审计。协议实现以互通性为首要目标，未做侧信道加固、内存清零、限速、防重放之外的抗滥用设计（VMess 有 120 秒时间窗和已见 AuthID 过滤）。
- 本项目与 XTLS/Xray-core、xray-rust 项目没有隶属关系。测试向量和协议细节参考了 Xray-core 与 xray-rust（MPL-2.0）；详见 `tests/fixtures/README.md`。

## License

MPL-2.0。见 `LICENSE`。
