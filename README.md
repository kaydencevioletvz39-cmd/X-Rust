# X-Rust

[![CI](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml)

用 Rust 编写的、与 Xray 线路格式互通的新代理内核。`x-rust` 读取 Xray 风格的 JSON 配置，同时实现了服务端入站与客户端出站，可组成完整的 SOCKS/HTTP → 代理协议 → 目标 链路。

项目路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)；协议兼容性和缺口以本 README 为准。

> **状态：v0.1，能用但不是 Xray 的功能超集。** 核心代理协议、Trojan UDP、Shadowsocks（AEAD-2017、2022、legacy stream / none，TCP 与 UDP、单用户与多用户）、VLESS 直连 UDP 与常用传输已经和真实 Xray-core **v1.8.20 与 v26.11.9** 双向互通；控制面提供 Xray 兼容的 access/error 日志、流量统计与 gRPC API（`StatsService` / `HandlerService` / `LoggerService`，见[控制面](#控制面日志统计与-grpc-api)），`api` / `stats` / `policy` / `log.access` / `log.error` 配置与 XrayR-rs 生成的 `config.json` 兼容。XTLS Vision、REALITY、XHTTP、mKCP、QUIC、Hysteria2、WireGuard、TUN、Mux/XUDP、其它代理协议的 UDP 等尚未实现，详见[未实现清单](#未实现清单)。把当前版本称为“支持 Xray 所有协议”是不准确的。

## 已验证的能力

测试环境：Windows，Rust 1.100.1；对照内核为 Xray-core **v1.8.20 与 v26.11.9**（官方 Windows x64 发布包）。

| 协议 | 入站（服务端） | 出站（客户端） | 已与 Xray 对照 |
| --- | :---: | :---: | --- |
| VLESS（明文 `encryption: none`、`flow` 为空） | ✅ | ✅ | TCP、TLS、WS、WS+TLS、gRPC，以及直连 UDP（TCP 与 WS+TLS），双向通过 |
| VMess（AEAD，`auto` / `aes-128-gcm` / `chacha20-poly1305`） | ✅ | ✅ | TCP、WS、gRPC，双向通过 |
| Trojan（密码认证） | ✅ | ✅ | TLS、WS+TLS、UDP over TLS、UDP over WS+TLS，双向通过 |
| Shadowsocks（AEAD-2017 四种、2022 三种、legacy stream 八种、`none`；TCP + UDP；单用户 + 多用户） | ✅ | ✅ | AEAD-2017 与 2022：TCP/UDP、单/多用户、PSK 列表，均双向通过；legacy stream 与 `none` 由本地 TCP/UDP 测试覆盖（Xray v26 配置层已不接受这些方法） |
| SOCKS5 / SOCKS4 / SOCKS4a | ✅ | ✅（SOCKS5） | CONNECT 双向通过；SOCKS5 `UDP ASSOCIATE` 出站支持 freedom / VLESS / Trojan |
| HTTP 代理（CONNECT + 明文 HTTP 转发，可选 Basic 认证） | ✅ | ✅（CONNECT） | 双向通过 |
| freedom / blackhole 出站 | — | ✅ | 本机集成测试 |

传输与安全：

| 传输/安全 | 状态 | 说明 |
| --- | :---: | --- |
| RAW TCP / `network: "tcp"` 或 `"raw"` | ✅ | 与 Xray 的 RAW 对应 |
| TLS | ✅ | rustls；支持 ALPN、SNI、`allowInsecure`、自定义证书、`pinnedPeerCertSha256` 的测试对照 |
| WebSocket | ✅ | 路径校验、自定义 header、文本/二进制帧 |
| HTTPUpgrade | ✅ | `Connection: Upgrade` + `Upgrade: websocket`，101 后裸字节流 |
| gRPC | ✅ | HTTP/2 + gRPC 5 字节帧 + Xray `Hunk{bytes data=1}` protobuf；路径 `/{serviceName}/Tun` |
| XHTTP / SplitHTTP | ❌ | |
| mKCP / QUIC / Hysteria2 / DomainSocket | ❌ | |
| XTLS Vision / REALITY / TLS 指纹伪装 | ❌ | 需要定制 TLS 握手与记录层，当前 rustls 标准栈不支持 |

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

动态用户（`HandlerService.AlterInbound`）通过 `src/protocol/users.rs` 的 `UserStore` trait 对接协议 inbound：`Instance::add_user` / `remove_user` 转发到对应 inbound 的 `UserStore`。当前版本没有任何协议 inbound 实现 `UserStore`，因此 `x-rust api adduser` 对它们返回 gRPC `UNIMPLEMENTED`（错误信息里写明原因），这是契约要求的行为，不是静默忽略；`Instance::register_user_store` 可供测试与嵌入方挂载自定义实现。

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

协议 inbound 接上它需要的最小改动（以 VLESS 为例，其它协议同理）：把 `users: HashSet<[u8; 16]>` 换成 `RwLock<HashMap<[u8; 16], Option<String>>>`（或额外维护 email 表），在 `VlessInbound` 上 `impl UserStore`，在 `src/core.rs` 的 `build_inbound` 里把 `users: Some(handler.clone())` 填进 `Inbound`。同时在 `InboundSession::email()` 返回已认证用户的 email（P4 已预留该方法，默认返回 `None`），多用户入站的 `user>>>{email}>>>traffic>>>...` 与 access 日志 `email:` 即生效，无需重启进程。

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

- **VLESS**：`xtls-rprx-vision`、VLESS Encryption（ML-KEM-768/X25519）、`flow`、Mux/XUDP、reverse。直连 UDP（命令 2 + 2 字节长度分帧）已支持，但 Xray 默认会把 UDP 包进 Mux.Cool/XUDP，这部分未实现。
- **VMess**：legacy（MD5 认证 / alterId）模式、UDP、Mux、`none` 加密。
- **Trojan**：flow 扩展不可用——Xray v26.11.9 已移除 Trojan flow，配置中出现非空 flow 时本实现同样在启动前明确报错。密码认证、TCP 与 UDP（每报文独立目标地址、回复携带源地址）均已支持。
- **Shadowsocks**：2022 多跳中继服务端（`clients[].address` 的 relay 模式）以及外部 SIP003 插件未实现。AEAD-2017、2022、legacy stream、`none`、TCP/UDP、经典多用户与 2022 多用户/PSK 列表均已实现。
- **传输**：XHTTP（stream-one/stream-up/packet-up）、mKCP、QUIC、DomainSocket、Hysteria2、最终的 `finalmask`。
- **TUN / 透明代理**：无 Wintun/smoltcp 用户态协议栈；无 tproxy。
- **UDP 范围**：已支持 SOCKS5 UDP ASSOCIATE、freedom UDP、VLESS 直连 UDP、Trojan UDP（入站与出站，可用于 TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC 传输；每报文携带独立目标地址，单个载荷上限 8192 字节，与 Xray 的 `maxLength` 一致）、Shadowsocks UDP（AEAD-2017、legacy stream、`none`、2022 单/多用户）；VMess 的 UDP，以及 HTTP 代理的 UDP 尚未实现。
- **本地代理**：mixed 自动识别入站、Dokodemo-door（只支持作为 `api` 入站提供 gRPC；端口转发、followRedirect、REDIRECT/TPROXY 均未实现，其它 `dokodemo-door` 入站在 `check` 阶段报错）、HTTP 透明代理。
- **出站/控制面**：DNS 出站与 DNS 服务、loopback、selector/fallback/URLTest/load-balance、observatory、反向代理、Mux/XUDP。控制面已实现 `StatsService` / `HandlerService`（仅用户增删）/ `LoggerService`，没有 Routing、Commander、Observatory、Reflection 服务，`policy` 的 `handshake` / `uplinkOnly` / `downlinkOnly` 只解析不生效，`statsUserOnline` 与 `bufferSize` 不生效。
- **路由**：geosite/geoip 数据文件、regexp、IPIfNonMatch 解析匹配、嗅探（sniffing）、fake DNS。

后续优先级建议：VMess UDP、XHTTP、Mux.Cool/XUDP、REALITY（客户端/服务端）、TUN。REALITY 与 Vision 建议单独设计，不宜在现有流抽象上打补丁。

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

客户端默认开启：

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

出站通用字段：`tag`、`protocol`、`settings`、`streamSettings`。**出站列表第一项是默认出站**，不支持 `proxySettings`、`sendThrough`、`mux`、`sockopt`、`dialerProxy`。

各协议 `settings`：

```jsonc
// VLESS 入站
{"clients": [{"id": "<uuid>"}], "decryption": "none"}
// VLESS 出站
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "encryption": "none"}]}]}

// VMess 入站 / 出站
{"clients": [{"id": "<uuid>"}]}
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "security": "auto"}]}]}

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
  "network": "tcp",              // tcp | raw | ws | httpupgrade | grpc
  "security": "none",            // none | tls
  "tlsSettings": {
    "serverName": "example.com",
    "allowInsecure": false,
    "alpn": ["http/1.1"],
    "certificates": [{"certificateFile": "cert.pem", "keyFile": "key.pem"}]
  },
  "wsSettings": {"path": "/x-rust", "host": "example.com", "headers": {"X-Test": "1"}},
  "httpupgradeSettings": {"path": "/up", "host": "example.com", "headers": {}},
  "grpcSettings": {"serviceName": "xrust.Grpc", "authority": "example.com"}
}
```

对入站，`tlsSettings.certificates` 必填；对出站，省略 `tlsSettings.serverName` 时使用服务器地址作为 SNI。`grpcSettings.multiMode` 明确拒绝。`security` 为 `xtls` 或 `reality` 时在启动前报错，不会静默降级。Trojan 的 `clients[].flow` 与 `servers[].flow` 非空时同样在启动前报错（Xray v26.11.9 已移除 Trojan flow）。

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

- `cargo test --lib`：34 个测试通过（路由规则、Trojan SHA-224 密码哈希与 Trojan UDP 帧布局/域名目标/超长与 CRLF 校验、VMess KDF/AuthID 对照 Go 固定向量、VMess 记录层解码对照 Go 固定向量；新增 access 日志行格式与时间戳、统计计数器名/查询/重置、policy 默认值、protobuf 编解码、API 三个服务的 gRPC 往返）。
- `cargo test --test integration`：9 个测试函数内的 53 个端到端用例通过（VLESS TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC，VMess AES/ChaCha 的 TCP/WS+TLS/gRPC，Trojan TCP 的 TLS/WS+TLS、Trojan UDP 的 TLS/WS+TLS/HTTPUpgrade/gRPC，Shadowsocks AEAD-2017 与 2022 的 TCP/UDP，legacy stream 八种与 `none` 的 TCP/UDP，经典 AEAD 多用户与 2022 多用户 TCP/UDP；TCP 每例 120000 字节回显，UDP 逐字节校验数据报），以及 Trojan flow 启动前拒绝、单一 Trojan UDP 关联向两个目标按报文路由的协议用例。
- `cargo test --test control_plane`：6 个测试通过（真实连接上的 access 日志行与计数器、被拒绝连接写 `rejected` 行、`policy.levels."0".connIdle` 关闭空闲连接、API 入站上的 `QueryStats` 与 `RestartLogger`、无 `UserStore` 的入站返回 `UNIMPLEMENTED`、`api` 配置校验）。
- `tests/xray_interop.py --version both`：**36 个场景 × 2 个方向 × 2 个内核 = 144 次全部通过**（Xray 服务端 ← X-Rust 客户端，以及 X-Rust 服务端 → Xray 客户端；内核为 Xray-core v1.8.20 与 v26.11.9，脚本从 `xray version` 识别实际版本并写进 JSON 报告）。覆盖：
  - VLESS：TCP、WS、TLS、WS+TLS、gRPC；直连 UDP over TCP、直连 UDP over WS+TLS；
  - VMess：TCP（AES）、WS（ChaCha20-Poly1305）、gRPC（ChaCha20-Poly1305）；
  - Trojan：TLS、WS+TLS、UDP over TLS、UDP over WS+TLS；
  - SOCKS5、HTTP 代理；
  - Shadowsocks：AEAD-2017 四种与 2022 三种的 TCP/UDP；2022 多用户（master PSK + user PSK，AES-128/256，TCP/UDP）；经典 AEAD 多用户（TCP/UDP）。
- 传输测试每次传输 90000 字节随机化负载并逐字节比对。Xray 侧使用 `freedom` 的 `finalRules: allow` 以允许回环目标；TLS 使用自签 ECDSA 证书，Xray 客户端用 `pinnedPeerCertSha256` 固定该证书。
- UDP 用例经 SOCKS5 `UDP ASSOCIATE` 发送数据报并由 UDP 回显服务器逐字节校验（互通脚本每例发送两条数据报）。Xray 的 Shadowsocks 入站默认只开 TCP，脚本在服务端 `settings.network` 中写入 `"tcp,udp"`。脚本给 Xray 进程设置 `XRAY_CONE_DISABLED=true`，让 VLESS/Trojan 用例发送直连 UDP；Xray 默认的 Mux.Cool/XUDP 模式不在覆盖范围内。Xray 客户端同时开启 SOCKS `udp: true`。
- Xray v26.11.9 的配置解析器只接受 AEAD-2017 与 Shadowsocks 2022；legacy stream cipher 与 `none` 由本地集成测试验证，不能与 v26.11.9 做配置级互通。

`tests/xray_interop.py` 不会在 `cargo test` 中自动运行，它需要外部 Xray 二进制（`XRAY_BIN`、`XRAY_BIN_1_8_20`、`XRAY_BIN_26_11_9`，或 `--xray-bin` / `--xray-bin-1.8.20` / `--xray-bin-26.11.9`）。`--version auto`（默认）：给了哪个版本的环境变量就跑哪个版本；只有一个通用 `XRAY_BIN` 时跑一次，版本与配置语义由 `xray version` 的输出决定——检测到 26.x 时 TLS 用 `pinnedPeerCertSha256`、freedom 加 `finalRules`，检测到 1.x 时用 `allowInsecure`。`--version 1.8.20` / `--version 26.11.9` 强制指定，`--version both` 两个固定版本都跑。脚本每个场景两个方向各起一对进程，把结果写进 JSON（`results[].ok` / `error` / `duration_ms`、按内核汇总的 `summary`），最后一行是 `XRAY_INTEROP_RESULT <json>`，退出码 0 表示全部通过。P1–P3 追加的场景通过文件末尾的扩展点 `register(...)`（或 `CASES.append(...)`）注册，会同时对所选内核、两个方向运行。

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
│   ├── vless.rs       VLESS 请求/响应（响应头在首次读取时剥离）
│   ├── vmess.rs       VMess AEAD：KDF、AuthID、ChaCha key 派生、记录层、响应头延迟剥离
│   ├── trojan.rs      Trojan SHA-224 密码、请求头、UDP 关联与报文分帧
│   ├── shadowsocks.rs Shadowsocks 全家桶：AEAD-2017、2022（TCP/UDP、多用户、PSK）、legacy stream、none
│   ├── socks.rs       SOCKS5 / SOCKS4 / SOCKS4a 入站与 SOCKS5 出站
│   ├── http.rs        HTTP CONNECT / 明文转发入站与 HTTP CONNECT 出站
│   └── users.rs       动态用户契约：DynamicUser 与 UserStore
└── transport/
    ├── mod.rs         TCP 连接 + TLS + 传输层组合
    ├── tls.rs         rustls 客户端/服务端
    ├── ws.rs          WebSocket（tokio-tungstenite）字节流适配
    ├── httpupgrade.rs HTTPUpgrade 握手
    └── grpc.rs        HTTP/2 + Hunk protobuf + gRPC 帧

tests/
├── integration.rs     自包含端到端协议测试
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
8. **控制面与转发路径解耦**：转发路径只在 `relay_tracked` 的两个方向任务里各加一次原子计数（`TrafficReporter::uplink/downlink`），`InboundSession::email()` 提供用户身份；access 日志在选路之后、转发之前写一行。gRPC API 走独立的 `api` 入站（h2c），不进路由器。

## 已知限制与注意

- UDP 目前打通了 SOCKS5 `UDP ASSOCIATE`、freedom、VLESS 直连 UDP、Trojan UDP 与 Shadowsocks 全部已实现方法；Trojan UDP 每报文载荷上限 8192 字节，与 Xray 的 `maxLength` 一致；VMess 的 UDP、Mux.Cool/XUDP、SOCKS4/HTTP 的 UDP 未实现或会被拒绝。Xray 默认把 UDP 包进 Mux.Cool/XUDP，需设置 `XRAY_CONE_DISABLED=true` 才会发送直连 VLESS/Trojan UDP；互通脚本已设置该变量。
- Shadowsocks：经典多用户仅支持 AEAD-2017；legacy stream cipher 与 `none` 只支持单用户，且 Xray v26 配置层已不接受；2022 多用户入站仅支持 AES 两种方法，chacha20 多 PSK 不支持（与 Xray 一致）；2022 多跳 relay 服务端（`clients[].address`）未实现，遇到会明确报错。2022 TCP 盐值防重放缓存保留 60 秒；2022 UDP 服务端按会话维护 2048 个包序号的滑动重放窗口。
- HTTP 入站仅对普通 HTTP 请求重建请求行并转发，连接级 keep-alive 不复用上游；HTTPS 必须走 `CONNECT`。不支持 HTTP/2 入站。
- 路由只对目标地址本身做匹配；不会为了 IP 规则提前解析域名。
- 控制面：`log.access` / `log.error` 按 Xray 的 `YYYY/MM/DD HH:MM:SS` 格式写 UTC 时间（Xray 写本地时间，字段布局相同）；`error` 日志是 tracing 的格式化输出（没有 Xray 的 `[Info]/[Warning]` 标签与 `[PID]` 前缀）。access 日志的 `email:` 与 `user>>>{email}>>>traffic>>>...` 计数器只在单用户入站或实现了 `InboundSession::email()` / `UserStore` 的协议 inbound 上非空；UDP 关联（SOCKS5 / VLESS 直连 / Trojan）不按字节计数，只写一行 access 日志。gRPC API 只监听明文 h2c，没有 TLS、没有 Reflection；`HandlerService` 只支持用户增删，`AddInbound`/`RemoveInbound` 等操作返回 `UNIMPLEMENTED`；`GetSysStats` 的 Go 运行时字段为 0。
- `cargo clippy --all-targets -- -D warnings` 在 main 基线上有 13 个既有告警（`protocol/*`、`transport/ws.rs`、`router.rs`、`core.rs` 的枚举大小等）和 `tests/integration.rs` 的 4 个 `let_unit_value`，它们属于其它分支的文件；CI 用 `-A` 列出这些 lint 使门禁只对新增告警生效，清掉后应删除这些 `-A`。
- 未经独立安全审计。协议实现以互通性为首要目标，未做侧信道加固、内存清零、限速、防重放之外的抗滥用设计（VMess 有 120 秒时间窗和已见 AuthID 过滤）。
- 本项目与 XTLS/Xray-core、xray-rust 项目没有隶属关系。测试向量和协议细节参考了 Xray-core 与 xray-rust（MPL-2.0）；详见 `tests/fixtures/README.md`。

## License

MPL-2.0。见 `LICENSE`。
