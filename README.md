# X-Rust

[![CI](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml)

用 Rust 编写的、与 Xray 线路格式互通的新代理内核。`x-rust` 读取 Xray 风格的 JSON 配置，同时实现了服务端入站与客户端出站，可组成完整的 SOCKS/HTTP → 代理协议 → 目标 链路。

项目路线图见 [docs/ROADMAP.md](docs/ROADMAP.md)；协议兼容性和缺口以本 README 为准。

> **状态：v0.1，能用但不是 Xray 的功能超集。** 核心代理协议、Trojan UDP、Shadowsocks（AEAD-2017、2022、legacy stream / none，TCP 与 UDP、单用户与多用户）、VLESS 直连 UDP 与常用传输已经和真实 Xray-core v26.11.9 / v1.8.20 双向互通；传输层包含 RAW/TCP、WS、HTTPUpgrade、gRPC（含 multiMode）、h2、XHTTP/SplitHTTP、mKCP、QUIC、DomainSocket 与 finalmask 的 TCP 子集；安全层包含 TLS（含 uTLS 风格 ClientHello 指纹）、REALITY（服务端/客户端）与 VLESS XTLS Vision（padding 模式）。Shadowsocks 的 legacy stream / none 仅由本地测试覆盖（Xray v26 配置层不接受）。Hysteria2、WireGuard、TUN、Mux/XUDP、VMess 等其它代理协议的 UDP、ECH 等尚未实现，详见[未实现清单](#未实现清单)。把当前版本称为“支持 Xray 所有协议”是不准确的。

## 已验证的能力

测试环境：Windows，Rust 1.100.1；对照内核为 Xray-core **v1.8.20 与 v26.11.9**（官方 Windows x64 发布包）。

| 协议 | 入站（服务端） | 出站（客户端） | 已与 Xray 对照 |
| --- | :---: | :---: | --- |
| VLESS（明文 `encryption: none`；`flow` 为空或 `xtls-rprx-vision`） | ✅ | ✅ | TCP、TLS、WS、WS+TLS、gRPC、直连 UDP；Vision over TLS、Vision over REALITY、REALITY、uTLS 指纹（chrome/firefox 等）双向通过 |
| VMess（AEAD，`auto` / `aes-128-gcm` / `chacha20-poly1305`） | ✅ | ✅ | TCP、WS、gRPC，双向通过 |
| Trojan（密码认证） | ✅ | ✅ | TLS、WS+TLS、UDP over TLS、UDP over WS+TLS、REALITY，双向通过 |
| Shadowsocks（AEAD-2017 四种、2022 三种、legacy stream 八种、`none`；TCP + UDP；单用户 + 多用户） | ✅ | ✅ | AEAD-2017 与 2022：TCP/UDP、单/多用户（2022 多用户限 AES-128/256）、master/user PSK，均双向通过；legacy stream 与 `none`（单用户）由本地 TCP/UDP 测试覆盖（Xray v26 配置层已不接受这些方法） |
| SOCKS5 / SOCKS4 / SOCKS4a | ✅ | ✅（SOCKS5） | SOCKS5 CONNECT 经 Xray 对照双向通过；SOCKS4/4a 已实现但无独立用例；SOCKS5 `UDP ASSOCIATE` 可经 freedom / VLESS / Trojan / Shadowsocks 出站转发 |
| HTTP 代理（CONNECT + 明文 HTTP 转发，可选 Basic 认证） | ✅ | ✅（CONNECT） | 双向通过 |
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

## 未实现清单

以下内容是 Xray 完整功能的一部分，v0.1 不提供，因此不能声称“全协议”：

- **VLESS**：VLESS Encryption（ML-KEM-768/X25519）、Mux/XUDP、reverse。`flow: xtls-rprx-vision` 的 padding 模式已支持，但没有直通/拼接优化；Vision 不支持 UDP。直连 UDP（命令 2 + 2 字节长度分帧）已支持，但 Xray 客户端默认（cone 开启且目标端口非 53/443）会把 VLESS UDP 包进 Mux.Cool/XUDP，这部分未实现。
- **VMess**：legacy（MD5 认证 / alterId）模式、UDP、Mux、`none` 加密。
- **Trojan**：flow 扩展不可用——Xray v26.11.9 已移除 Trojan flow，配置中出现非空 flow 时本实现同样在启动前明确报错。密码认证、TCP 与 UDP（每报文独立目标地址、回复携带源地址）均已支持。
- **Shadowsocks**：2022 多跳中继服务端（`clients[].address` 的 relay 模式）以及外部 SIP003 插件未实现。AEAD-2017、2022、legacy stream、`none`、TCP/UDP、经典多用户与 2022 多用户（AES-128/256）/PSK 列表均已实现。
- **传输**：Hysteria2、MASQUE、xdrive、XTLS Vision 的 finalmask 扩展（`udp` 侧 mask、`header-custom` 的 `transform` 表达式、`sudoku`/`xmc`/`noise`/`salamander` 等）未实现；XHTTP 的 `xmux`、`downloadSettings`、HTTP/3 与自定义 `xPaddingObfsMode` 未实现，且仅支持 HTTP/1.1；XHTTP `stream-up`/`stream-one` 目前只在 Xray 作为客户端（X-Rust 服务端）方向与 Xray 互通——Xray 服务端只在请求体与其 Go 客户端一并到达时持续读取上传流，X-Rust 客户端在这两个模式下连接 Xray 服务端会卡住，请使用默认的 `auto`/`packet-up`。Xray v1.8.20 的 `splithttp` 服务端即使配置了 TLS 也只提供明文 HTTP（Xray 自身客户端也报 `server gave HTTP response to HTTPS client`），因此 XHTTP+TLS 的互通只在 Xray v26 上验证；`mKCP`/`QUIC`/`h2` 则只在 v1.8.20 上验证（v26 已移除 QUIC 与 h2，v26 的 mKCP 不带 header/seed）。
- **TUN / 透明代理**：无 Wintun/smoltcp 用户态协议栈；无 tproxy。
- **安全层**：ECH 未实现；TLS 指纹为近似实现而非字节级 uTLS 复刻；自实现 TLS 1.3 客户端不支持 RSA 证书的 CertificateVerify（支持 ECDSA P-256/P-384 与 Ed25519）；REALITY 的 `xver` 1/2（PROXY protocol）、unix `dest`、`mldsa65Seed`/`mldsa65Verify` 未实现，配置时明确报错。
- **UDP 范围**：已支持 SOCKS5 UDP ASSOCIATE、freedom UDP、VLESS 直连 UDP、Trojan UDP（入站与出站，可用于 TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC 传输；每报文携带独立目标地址，单个载荷上限 8192 字节，与 Xray 的 `maxLength` 一致）、Shadowsocks UDP（AEAD-2017、legacy stream、`none`、2022 单用户与 AES 多用户）；VMess 的 UDP，以及 HTTP 代理的 UDP 尚未实现。
- **本地代理**：mixed 自动识别入站、Dokodemo-door、HTTP 透明代理。
- **出站/控制面**：DNS 出站与 DNS 服务、loopback、selector/fallback/URLTest/load-balance、observatory、统计/API、反向代理、Mux/XUDP。
- **路由**：geosite/geoip 数据文件、regexp、IPIfNonMatch 解析匹配、嗅探（sniffing）、fake DNS。

后续优先级建议：VMess UDP、Mux.Cool/XUDP、Vision 直通/拼接、ECH、TUN。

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

配置结构与 Xray 相同，未知字段会被忽略（因此从 Xray 配置中删掉不支持的出站/传输后通常可直接使用）。

入站通用字段：`tag`、`listen`、`port`、`protocol`、`settings`、`streamSettings`。

出站通用字段：`tag`、`protocol`、`settings`、`streamSettings`。**出站列表第一项是默认出站**，不支持 `proxySettings`、`sendThrough`、`mux`、`sockopt`、`dialerProxy`。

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

# 与真实 Xray-core 双向互通（需要下载官方 xray 可执行文件）
$env:XRAY_BIN = 'D:\tools\xray\xray.exe'
$env:XRUST_BIN = 'target\debug\x-rust.exe'
python tests\xray_interop.py
```

2026-12-16 的实测结果：

- `cargo test --lib`（P1 + P2 合并后）：**51 个测试通过**（P1 新增 Vision padding 调度与解包、shortId/密钥解析、Firefox ClientHello 固定向量、TLS/REALITY/ECH 配置校验、VLESS 动态用户接口与 addons flow 解析；P2 新增 h2/XHTTP/mKCP/QUIC/DomainSocket/finalmask 的配置校验与协议单元测试）。
- `cargo test --test integration`：9 个测试函数通过，含 53 个端到端转发用例（VLESS TCP/TLS/WS/WS+TLS/HTTPUpgrade/gRPC，VMess AES/ChaCha 的 TCP/WS+TLS/gRPC，Trojan TCP 的 TLS/WS+TLS、Trojan UDP 的 TLS/WS+TLS/HTTPUpgrade/gRPC，Shadowsocks AEAD-2017 与 2022 的 TCP/UDP，legacy stream 八种与 `none` 的 TCP/UDP，经典 AEAD 多用户与 2022 多用户 TCP/UDP；TCP 每例 120000 字节回显，UDP 逐字节校验数据报），外加 2 个 Trojan 协议/配置用例（flow 启动前拒绝、单一 Trojan UDP 关联向两个目标按报文路由）。
- `cargo test --test p1_security`：3 个用例通过（REALITY 回落把普通 TLS 客户端原样镜像到 `dest`、错误 shortId 不被接受、ECH/未知 TLS 字段/非法 flow 组合在配置阶段报错）。
- `tests/xray_interop.py`：**36 个场景 × 2 个方向 = 72 次通过**（Xray 服务端 ← X-Rust 客户端，以及 X-Rust 服务端 → Xray 客户端）。覆盖：
  - VLESS：TCP、WS、TLS、WS+TLS、gRPC；直连 UDP over TCP、直连 UDP over WS+TLS；
  - VMess：TCP（AES）、WS（ChaCha20-Poly1305）、gRPC（ChaCha20-Poly1305）；
  - Trojan：TLS、WS+TLS、UDP over TLS、UDP over WS+TLS；
  - SOCKS5、HTTP 代理；
  - Shadowsocks：AEAD-2017 四种与 2022 三种的 TCP/UDP；2022 多用户（master PSK + user PSK，AES-128/256，TCP/UDP）；经典 AEAD 多用户（TCP/UDP）。
  - **P1 追加（5 个场景 × 2 方向）**：VLESS+Vision+TLS、VLESS+Vision+REALITY、Trojan+REALITY、TLS fingerprint=chrome、TLS fingerprint=firefox。REALITY 用例的 `dest` 为 `www.apple.com:443`（需要外网），Xray 侧 `serverNames`/`serverName` 为 `www.apple.com`。
  - **P2 追加（`# --- P2 ---` 块）**：h2/http、XHTTP/SplitHTTP（packet-up、stream-up、stream-one，含 TLS）、gRPC multiMode、mKCP（含 header/seed 变体）、QUIC（含 security/header 变体，仅 v1.8.20）、DomainSocket（本地）、finalmask 的 TCP fragment/header-custom，按 Xray 版本自动跳过该版本已移除的传输。
- `tests/xray_interop.py` 在 **Xray v26.11.9** 与 **Xray v1.8.20** 上均通过；脚本按 Xray 主版本切换 TLS 客户端配置：1.8.x 使用 `allowInsecure`，26+ 使用 `pinnedPeerCertSha256`。
- 传输测试每次传输 90000 字节伪随机模式负载并逐字节比对。Xray 侧使用 `freedom` 的 `finalRules: allow` 以允许回环目标；TLS 使用自签 ECDSA 证书，Xray 客户端用 `pinnedPeerCertSha256` 固定该证书。
- UDP 用例经 SOCKS5 `UDP ASSOCIATE` 发送数据报并由 UDP 回显服务器逐字节校验（互通脚本每例发送两条数据报）。Xray 的 Shadowsocks 入站默认只开 TCP，脚本在服务端 `settings.network` 中写入 `"tcp,udp"`。脚本给 Xray 进程设置 `XRAY_CONE_DISABLED=true`，让 Xray VLESS 客户端发送直连 UDP（不包进 Mux.Cool/XUDP）；Trojan UDP 本身直接使用命令 3，不依赖该变量。Xray 默认的 Mux.Cool/XUDP 模式不在覆盖范围内。Xray 客户端同时开启 SOCKS `udp: true`。
- Xray v26.11.9 的配置解析器只接受 AEAD-2017 与 Shadowsocks 2022；legacy stream cipher 与 `none` 由本地集成测试验证，不能与 v26.11.9 做配置级互通。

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
│   ├── vless.rs       VLESS 请求/响应（响应头在首次读取时剥离；flow、动态用户表）
│   ├── vmess.rs       VMess AEAD：KDF、AuthID、ChaCha key 派生、记录层、响应头延迟剥离
│   ├── trojan.rs      Trojan SHA-224 密码、请求头、UDP 关联与报文分帧
│   ├── shadowsocks.rs Shadowsocks 全家桶：AEAD-2017、2022（TCP/UDP、多用户、PSK）、legacy stream、none
│   ├── socks.rs       SOCKS5 / SOCKS4 / SOCKS4a 入站与 SOCKS5 出站
│   └── http.rs        HTTP CONNECT / 明文转发入站与 HTTP CONNECT 出站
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
    ├── finalmask.rs   finalmask.tcp 的 fragment 与 header-custom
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

## 已知限制与注意

- UDP 目前打通了 SOCKS5 `UDP ASSOCIATE`、freedom、VLESS 直连 UDP、Trojan UDP 与 Shadowsocks 全部已实现方法；Trojan UDP 每报文载荷上限 8192 字节，与 Xray 的 `maxLength` 一致；VMess 的 UDP、Mux.Cool/XUDP、SOCKS4/HTTP 的 UDP 未实现或会被拒绝。Xray 客户端默认把 VLESS UDP（非 53/443 端口）包进 Mux.Cool/XUDP，需设置 `XRAY_CONE_DISABLED=true` 才会发送直连 VLESS UDP；Trojan UDP 直接使用命令 3。互通脚本已设置该变量。
- 安全层：ECH 未实现，`tlsSettings.ech` 非空会在 `check` 阶段报错；TLS 指纹是近似实现（扩展顺序/GREASE/ALPN/签名算法列表按常见浏览器布局），不是字节级 uTLS 复刻；自实现 TLS 1.3 客户端支持 ECDSA P-256/P-384 与 Ed25519 证书的 CertificateVerify，不支持 RSA 证书；REALITY 服务端自实现 TLS 1.3，不回放目标 ServerHello 的握手记录长度，抗主动探测能力弱于 Xray 官方实现；REALITY 服务端不协商 ALPN；`xver` 1/2、unix `dest`、`mldsa65Seed`/`mldsa65Verify` 未实现并明确报错；Vision 不支持 UDP，也没有 direct/splice；`allowInsecure` 为兼容 Xray 1.8.x 保留，Xray v26 已移除该选项。
- Shadowsocks：经典多用户仅支持 AEAD-2017；legacy stream cipher 与 `none` 只支持单用户，且 Xray v26 配置层已不接受；2022 多用户入站仅支持 AES 两种方法，chacha20 多 PSK 不支持（与 Xray 一致）；2022 多跳 relay 服务端（`clients[].address`）未实现，遇到会明确报错。2022 TCP 盐值防重放缓存保留 60 秒；2022 UDP 服务端按会话维护 2048 个包序号的滑动重放窗口。
- HTTP 入站仅对普通 HTTP 请求重建请求行并转发，连接级 keep-alive 不复用上游；HTTPS 必须走 `CONNECT`。不支持 HTTP/2 入站。
- 路由只对目标地址本身做匹配；不会为了 IP 规则提前解析域名。
- 配置里 `log.loglevel` 仅控制 stderr 日志级别，不支持 `access`/`error` 输出到文件。
- 未经独立安全审计。协议实现以互通性为首要目标，未做侧信道加固、内存清零、限速、防重放之外的抗滥用设计（VMess 有 120 秒时间窗和已见 AuthID 过滤）。
- 本项目与 XTLS/Xray-core、xray-rust 项目没有隶属关系。测试向量和协议细节参考了 Xray-core 与 xray-rust（MPL-2.0）；详见 `tests/fixtures/README.md`。

## License

MPL-2.0。见 `LICENSE`。
