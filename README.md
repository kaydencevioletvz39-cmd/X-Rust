# X-Rust

[![CI](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml)

用 Rust 编写的、与 Xray 线路格式互通的新代理内核。`x-rust` 读取 Xray 风格的 JSON 配置，同时实现了服务端入站与客户端出站，可组成完整的 SOCKS/HTTP → 代理协议 → 目标 链路。

项目路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)；协议兼容性和缺口以本 README 为准。

> **状态：v0.1，能用但不是 Xray 的功能超集。** 核心代理协议、Mux.Cool/XUDP、Trojan UDP、VMess UDP、Shadowsocks（AEAD-2017、2022、legacy stream / none，TCP 与 UDP、单用户与多用户、2022 relay 服务端、SIP003 插件）、VLESS 直连 UDP 与常用传输已经和真实 Xray-core v26.11.9 / v1.8.20 双向互通；VLESS Encryption（`mlkem768x25519plus`，native 模式）与 v26.11.9 双向互通。XTLS Vision、REALITY、XHTTP、mKCP、QUIC、Hysteria2、WireGuard、TUN 等尚未实现，详见[未实现清单](#未实现清单)。把当前版本称为“支持 Xray 所有协议”是不准确的。

## 已验证的能力

测试环境：Windows，Rust 1.100.1；对照内核为 Xray-core **v26.11.9**（官方 Windows x64 发布包）。

| 协议 | 入站（服务端） | 出站（客户端） | 已与 Xray 对照 |
| --- | :---: | :---: | --- |
| VLESS（明文 `encryption: none`、`flow` 为空；`mlkem768x25519plus` 加密） | ✅ | ✅ | TCP、TLS、WS、WS+TLS、gRPC，以及直连 UDP（TCP 与 WS+TLS），双向通过；VLESS Encryption 与 v26.11.9 双向通过（X25519 与 ML-KEM-768，含 0-RTT 恢复） |
| VMess（AEAD，`auto` / `aes-128-gcm` / `chacha20-poly1305`；`none`；legacy alterId 仅入站接收） | ✅ | ✅（`none` 仅与 v1.8.20） | TCP、WS、gRPC、UDP（TCP 与 WS+TLS）、Mux，双向通过；`security: "none"` 与 v1.8.20 双向通过；legacy MD5/alterId 两个参考版本都已移除，只做服务端接收并由本地测试覆盖 |
| Trojan（密码认证） | ✅ | ✅ | TLS、WS+TLS、UDP over TLS、UDP over WS+TLS、Mux TCP/UDP，双向通过 |
| Shadowsocks（AEAD-2017 四种、2022 三种、legacy stream 八种、`none`；TCP + UDP；单用户 + 多用户；2022 relay 服务端；SIP003 插件） | ✅ | ✅ | AEAD-2017 与 2022：TCP/UDP、单/多用户、PSK 列表、2022 relay（TCP/UDP，Xray 客户端经 relay 回显）、Mux，均双向通过；legacy stream 与 `none`、SIP003 插件由本地测试覆盖（Xray 配置层不接受 legacy 方法，Xray-core 也不支持 SIP003） |
| SOCKS5 / SOCKS4 / SOCKS4a | ✅ | ✅（SOCKS5） | CONNECT 与 SOCKS5 `UDP ASSOCIATE` 双向通过；SOCKS5 出站 UDP（`UDP ASSOCIATE`）支持 freedom / VLESS / VMess / Trojan / Mux |
| HTTP 代理（CONNECT + 明文 HTTP 转发，可选 Basic 认证） | ✅ | ✅（CONNECT） | 双向通过；明文转发按 HTTP 帧边界处理，支持客户端 keep-alive 与上游连接复用 |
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

## 未实现清单

以下内容是 Xray 完整功能的一部分，v0.1 不提供，因此不能声称“全协议”：

- **VLESS**：`xtls-rprx-vision`、`flow`、reverse 未实现。VLESS Encryption 只实现 `native` 模式（`xorpub` / `random` 在配置阶段明确报错），只做 1-RTT 与 0-RTT 票证恢复（无 xdrive）。直连 UDP（命令 2 + 2 字节长度分帧）与 Mux/XUDP（命令 3，`v1.mux.cool`）均已实现。
- **VMess**：legacy（MD5 认证 / alterId）只做服务端接收（Xray 1.8.20 与 v26 都已移除，无法互通验证）；`security: "none"` 已实现（v26 已移除该模式，只能与 v1.8.20 互通）。
- **Trojan**：flow 扩展不可用——Xray v26.11.9 已移除 Trojan flow，配置中出现非空 flow 时本实现同样在启动前明确报错。密码认证、TCP 与 UDP（每报文独立目标地址、回复携带源地址）均已支持。
- **Shadowsocks**：2022 relay 服务端已实现（`clients[].address` / `port`，TCP 与 UDP；只支持 AES 两种方法，与 Xray 一致）；SIP003 外部插件（`plugin` / `plugin_opts`）已实现，仅转发 TCP。legacy stream 与 `none` 仍只支持单用户（Xray v26 已不接受这些方法）。
- **传输**：XHTTP（stream-one/stream-up/packet-up）、mKCP、QUIC、DomainSocket、Hysteria2、最终的 `finalmask`。
- **TUN / 透明代理**：无 Wintun/smoltcp 用户态协议栈；无 tproxy。
- **UDP 范围**：已支持 SOCKS5 UDP ASSOCIATE（入站与出站）、freedom UDP、VLESS 直连 UDP、VMess UDP（command 2，逐记录一个数据报）、Trojan UDP（入站与出站，每报文携带独立目标地址，单个载荷上限 8192 字节）、Shadowsocks UDP（AEAD-2017、legacy stream、`none`、2022 单/多用户/relay）、Mux.Cool/XUDP 子流上的 UDP；HTTP 代理的 UDP 不存在（HTTP 不支持 UDP）。
- **本地代理**：mixed 自动识别入站、Dokodemo-door、HTTP 透明代理。
- **出站/控制面**：DNS 出站与 DNS 服务、loopback、selector/fallback/URLTest/load-balance、observatory、统计/API、反向代理。
- **路由**：geosite/geoip 数据文件、regexp、IPIfNonMatch 解析匹配、嗅探（sniffing）、fake DNS。

后续优先级建议：XHTTP、REALITY（客户端/服务端）、TUN、WireGuard。REALITY 与 Vision 建议单独设计，不宜在现有流抽象上打补丁。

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

配置结构与 Xray 相同，未知字段会被忽略（因此从 Xray 配置中删掉不支持的出站/传输后通常可直接使用）。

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
// VLESS 出站
{"vnext": [{"address": "proxy.example.com", "port": 443,
            "users": [{"id": "<uuid>", "encryption": "none"}]}]}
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

# 与真实 Xray-core 双向互通（需要下载官方 xray 可执行文件）
$env:XRAY_BIN = 'D:\tools\xray\xray.exe'
$env:XRUST_BIN = 'target\debug\x-rust.exe'
python tests\xray_interop.py
```

2026-12-16 的实测结果：

- `cargo test --lib`：21 个测试通过（路由规则、Trojan SHA-224 密码哈希与 Trojan UDP 帧布局/域名目标/超长与 CRLF 校验、VMess KDF/AuthID 对照 Go 固定向量、VMess 记录层解码对照 Go 固定向量、VMess `none` 掩码长度向量、Mux.Cool 帧布局与读写往返、VLESS Encryption 的 BLAKE3 派生键与配置解析、legacy VMess 请求头与 FNV 分块往返）。
- `cargo test --test integration`：17 个测试函数内的端到端用例通过（VLESS TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC，VMess AES/ChaCha 的 TCP/WS+TLS/gRPC，Trojan TCP 的 TLS/WS+TLS、Trojan UDP 的 TLS/WS+TLS/HTTPUpgrade/gRPC，Shadowsocks AEAD-2017 与 2022 的 TCP/UDP，legacy stream 八种与 `none` 的 TCP/UDP，经典 AEAD 多用户与 2022 多用户 TCP/UDP，Mux.Cool/XUDP 的 VLESS/VMess/Trojan TCP+UDP，VMess 直连 UDP 的 TCP 与 WS+TLS，Shadowsocks 2022 relay 的 TCP/UDP，SIP003 插件转发，HTTP 入站上游连接复用，SOCKS5 出站 UDP ASSOCIATE，VMess/Trojan/Shadowsocks 动态用户增删；TCP 每例 120000 字节回显，UDP 逐字节校验数据报），以及 Trojan flow 启动前拒绝、单一 Trojan UDP 关联向两个目标按报文路由、mux 配置校验、VLESS Encryption 配置校验等协议用例。
- `tests/xray_interop.py`：**原有 36 个场景 × 2 个方向 = 72 次通过**，外加 `# --- P3 ---` 块：
  - Mux.Cool/XUDP：VLESS / VMess / Trojan 的 TCP 与 UDP（Xray 客户端开启 `mux.enabled`，x-rust 客户端同样开启），双向通过；
  - VMess 直连 UDP：TCP、WS+TLS，双向通过；VMess `security: "none"` 与 v1.8.20 的 TCP/UDP 双向通过（v26 已移除该模式，跳过）；
  - Shadowsocks 2022 relay 服务端：Xray 客户端经 x-rust relay 到 x-rust final（AES-128 TCP/UDP、AES-256 TCP），以及 Xray relay 服务端 → x-rust 客户端，均通过；
  - VLESS Encryption（仅 v26.11.9）：X25519 与 ML-KEM-768 两对密钥，双向通过，每方向连续两次连接（第二次走 0-RTT 票证恢复）；v1.8.20 没有 `vlessenc`，跳过并记录。
- 互通脚本在 P3 块里按 Xray 版本选择 TLS 信任方式：v26 用 `pinnedPeerCertSha256`，v1.8.20 用 `allowInsecure`（`run_pair_p3` 在 `__main__` 中替换原 `run_pair`，原函数定义未改）。
- 原有覆盖：
  - VLESS：TCP、WS、TLS、WS+TLS、gRPC；直连 UDP over TCP、直连 UDP over WS+TLS；
  - VMess：TCP（AES）、WS（ChaCha20-Poly1305）、gRPC（ChaCha20-Poly1305）；
  - Trojan：TLS、WS+TLS、UDP over TLS、UDP over WS+TLS；
  - SOCKS5、HTTP 代理；
  - Shadowsocks：AEAD-2017 四种与 2022 三种的 TCP/UDP；2022 多用户（master PSK + user PSK，AES-128/256，TCP/UDP）；经典 AEAD 多用户（TCP/UDP）。
- 传输测试每次传输 90000 字节随机化负载并逐字节比对。Xray 侧使用 `freedom` 的 `finalRules: allow` 以允许回环目标；TLS 使用自签 ECDSA 证书，Xray 客户端用 `pinnedPeerCertSha256`（v26）或 `allowInsecure`（v1.8.20）信任该证书。
- UDP 用例经 SOCKS5 `UDP ASSOCIATE` 发送数据报并由 UDP 回显服务器逐字节校验（互通脚本每例发送两条数据报）。Xray 的 Shadowsocks 入站默认只开 TCP，脚本在服务端 `settings.network` 中写入 `"tcp,udp"`。脚本给 Xray 进程设置 `XRAY_CONE_DISABLED=true`，让直连 UDP 用例不进入 Xray 的 cone/XUDP 全局 ID 模式；Mux 用例里 Xray 客户端开启 `mux.enabled`，UDP 通过 Mux 子流发送。Xray 客户端同时开启 SOCKS `udp: true`。
- Xray v26.11.9 的配置解析器只接受 AEAD-2017 与 Shadowsocks 2022；legacy stream cipher 与 `none` 由本地集成测试验证，不能与 v26.11.9 做配置级互通。Xray 1.8.20 与 v26 都已移除 VMess legacy（alterId）与 `security: "none"`（v1.8.20 仍接受 `none`），因此 legacy VMess 只做服务端接收并由本地测试覆盖。

`tests/xray_interop.py` 不会在 `cargo test` 中自动运行，它需要外部 Xray 二进制。

## 架构

```text
src/
├── main.rs            CLI：run / check
├── config.rs          Xray 风格 JSON 配置（serde）
├── address.rs         Address/Target 与 VLESS、SOCKS 两套地址编码
├── stream.rs          BoxStream = AsyncRead + AsyncWrite + Send + Unpin
├── router.rs          域名/IP/端口/入站标签路由
├── core.rs            实例构建、监听、入站握手、出站调度、双向转发
├── protocol/
│   ├── vless.rs       VLESS 请求/响应（响应头在首次读取时剥离）
│   ├── vless_enc.rs   VLESS Encryption：mlkem768x25519plus 握手、TLS 形 AEAD 记录层、0-RTT 票证
│   ├── mux.rs         Mux.Cool/XUDP 帧编解码、客户端会话池、服务端会话循环、VLESS mux 命令
│   ├── vmess.rs       VMess AEAD/none：KDF、AuthID、记录层（字节流与数据报两种模式）、响应头延迟剥离
│   ├── legacy_vmess.rs legacy VMess（alterId）服务端接收：HMAC-MD5 认证、AES-CFB 头与 FNV 分块
│   ├── trojan.rs      Trojan SHA-224 密码、请求头、UDP 关联与报文分帧
│   ├── shadowsocks.rs Shadowsocks 全家桶：AEAD-2017、2022（TCP/UDP、多用户、PSK、relay）、legacy stream、none
│   ├── ss_plugin.rs   SIP003 插件进程管理（客户端懒启动、服务端回环转发）
│   ├── socks.rs       SOCKS5 / SOCKS4 / SOCKS4a 入站与 SOCKS5 出站（CONNECT 与 UDP ASSOCIATE）
│   └── http.rs        HTTP CONNECT / 明文转发入站（keep-alive 与帧边界）与 HTTP CONNECT 出站
├── bin/
│   └── sip003-test-plugin.rs  仅测试用的 SIP003 插件（可选 XOR）
└── transport/
    ├── mod.rs         TCP 连接 + TLS + 传输层组合
    ├── tls.rs         rustls 客户端/服务端
    ├── ws.rs          WebSocket（tokio-tungstenite）字节流适配
    ├── httpupgrade.rs HTTPUpgrade 握手
    └── grpc.rs        HTTP/2 + Hunk protobuf + gRPC 帧
```

设计要点：

1. **协议与传输分离**：代理协议只读写裸字节流，传输层负责 TCP/TLS/WS/HTTPUpgrade/gRPC 的包装，`core` 只处理“解析目标 → 选路 → 拨号 → 回包 → 双向转发”。
2. **按 Xray 的真实时序处理响应**：Xray 的 VLESS 和 VMess 响应头都会与第一份目标数据一起延迟发送。客户端不能先阻塞等待响应头，否则双方死锁；本实现把响应头校验/剥离放在读取路径上（`VlessResponseStream`、`ResponseHeaderStream`）。
3. **VMess AEAD 不做整段缓冲**：记录层在 `AsyncRead`/`AsyncWrite` 上流式处理，支持逐块补齐、认证长度、SHAKE128 长度掩码、全局填充和零长度结束记录。
4. **TLS/WS 等包装流的半关闭语义**：WebSocket 的 Close 是双向拆除，所以 `WsByteStream::poll_shutdown` 只 flush、不发 Close，避免单方向 EOF 提前终止反向数据。HTTPUpgrade 和原始 TCP 则保留真实的半关闭。
5. **gRPC 不等待响应头**：客户端先启动上传泵，再异步等待 HTTP/2 响应头；下载泵显式调用 `RecvStream::flow_control().release_capacity`，否则 64 KiB 窗口用尽后会死锁。发送侧只在 h2 已授予的容量内读取下一块，避免积压。
6. **Shadowsocks UDP 带用户上下文**：服务端一次解密得到目标、负载和回复编码器（经典方法为 method/key，2022 为客户端会话 + 用户 PSK 的服务器会话），按（对端、目标、会话/用户）维护流；回复走同一编码器，从而支持经典多用户、2022 多用户以及 legacy cipher 的 UDP。
7. **Trojan UDP 按报文目标路由**：Trojan 关联（command 3）内的每个报文都带地址与端口；服务端按报文目标分别选路并维护 UDP 流，回包帧写入实际来源地址。客户端每条流以目标地址发起关联并按同一格式收发。
8. **Mux.Cool 是协议无关的流复用层**：VLESS（命令 3）、VMess（命令 3）与 Trojan（目标 `v1.mux.cool`）的入站握手只把 `v1.mux.cool` 交给 `core`，由 `mux::serve` 统一处理子流；客户端由 `MuxClient` 池复用一条 mux 连接并按 `concurrency` 限制并发子流。子流支持半关闭（发送 `End` 后仍可接收对端数据），UDP 子流按帧携带目标地址。
9. **VLESS Encryption 在 VLESS 头之前**：加密握手在传输层之上、VLESS 请求头之前运行，`core` 只负责在入站握手前/出站拨号后包一层；`vless.rs` 的握手代码未改动。BLAKE3 的 `derive_key` 需要任意字节上下文，`vless_enc` 用 BLAKE3 压缩函数计算 context key 再交给 `blake3::hazmat`。

## 已知限制与注意

- UDP 目前打通了 SOCKS5 `UDP ASSOCIATE`（入站与出站）、freedom、VLESS 直连 UDP、VMess UDP（command 2）、Trojan UDP、Shadowsocks 全部已实现方法以及 Mux.Cool/XUDP 子流；Trojan UDP 每报文载荷上限 8192 字节，与 Xray 的 `maxLength` 一致；SOCKS4/HTTP 的 UDP 不存在或会被拒绝（HTTP 代理没有 UDP）。Xray 默认把 UDP 包进 Mux.Cool/XUDP，需设置 `XRAY_CONE_DISABLED=true` 才会发送直连 VLESS/Trojan UDP；互通脚本已设置该变量。Xray 的 XUDP 全局 ID（cone 模式）在服务端被忽略：每个 mux 连接独立维护会话，回包仍走对应子流。
- Mux.Cool：`xudpProxyUDP443` 默认 `reject`；`mux.concurrency` 为 0 时取 8（Xray v1.8.20 语义；v26 客户端会把它提升到 128，本实现不跟随）；`xudpConcurrency > 0` 时 UDP 使用独立连接池。mux 只支持 VLESS / VMess / Trojan 出站，其它协议开启 mux 会在配置阶段报错。客户端对同一目标的多次连接复用 mux 连接池；子流 ID 空间为 16 位，回绕后不会复用旧 ID。服务端在收到对端 `End` 后只关闭目标写方向，继续转发响应直到目标关闭（Xray 客户端收到 `End` 会直接关闭会话，因此与 Xray 互通时若本地先半关闭，回包可能被 Xray 丢弃；互通脚本不做半关闭）。
- VLESS Encryption：只实现 `native` 模式；`xorpub` / `random` 在配置阶段明确报错。只支持 1-RTT 与 0-RTT 票证恢复，不实现 xdrive（`testpre`）与 VLESS reverse。`encryption`/`decryption` 的 padding 规则、秒数、多公钥链（relay）按 Xray v26 语法解析。0-RTT 票证缓存在客户端实例内，服务端按票证记录已用 nonce（防重放）并在过期后清理。
- VMess：`security: "none"` 与 legacy（alterId）只能与旧版客户端互通；Xray 1.8.20 已移除 legacy、v26 又移除了 `none`，两者都无法与参考二进制做互通测试。legacy 只做服务端接收（命令 1 TCP 与命令 3 mux），不支持 legacy UDP（命令 2）。
- Shadowsocks：经典多用户仅支持 AEAD-2017；legacy stream cipher 与 `none` 只支持单用户，且 Xray v26 配置层已不接受；2022 多用户入站仅支持 AES 两种方法，chacha20 多 PSK 不支持（与 Xray 一致）；2022 relay 服务端（`clients[].address`）只支持 AES 两种方法，TCP 转发时会把客户端盐值与固定头合并为一次写入以满足下一跳的单次读取握手（SIP022 §3.1.3），UDP 转发时用下一跳 PSK 重新加密 16 字节包头并原样回传下一跳的响应。SIP003 插件只转发 TCP，UDP 会在配置阶段或拨号时明确报错；插件进程随 `Running` 存活，退出时终止。2022 TCP 盐值防重放缓存保留 60 秒；2022 UDP 服务端按会话维护 2048 个包序号的滑动重放窗口。
- HTTP 入站：普通 HTTP 请求按 `Content-Length` / `Transfer-Encoding: chunked` 帧边界转发，客户端 keep-alive 时对同一目标复用上游连接（目标变化时重新拨号）；`UntilClose` 响应（无长度、非 chunked）会在响应结束后关闭客户端连接。HTTPS 必须走 `CONNECT`；不支持 HTTP/2 入站，也不支持 `CONNECT` 之后的 HTTP/2。
- 路由只对目标地址本身做匹配；不会为了 IP 规则提前解析域名。
- 配置里 `log.loglevel` 仅控制 stderr 日志级别，不支持 `access`/`error` 输出到文件。
- 未经独立安全审计。协议实现以互通性为首要目标，未做侧信道加固、内存清零、限速、防重放之外的抗滥用设计（VMess 有 120 秒时间窗和已见 AuthID 过滤）。
- 本项目与 XTLS/Xray-core、xray-rust 项目没有隶属关系。测试向量和协议细节参考了 Xray-core 与 xray-rust（MPL-2.0）；详见 `tests/fixtures/README.md`。

## License

MPL-2.0。见 `LICENSE`。
