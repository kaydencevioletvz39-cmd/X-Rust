# X-Rust

[![CI](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml/badge.svg)](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/workflows/ci.yml)

用 Rust 编写的、与 Xray-core 线协议互通的代理内核：读取 Xray 风格的 JSON 配置，同时提供**服务端入站**与**客户端出站**，可组成完整的 `SOCKS/HTTP → 代理协议 → 目标` 链路。

- 项目路线图：[docs/ROADMAP.md](docs/ROADMAP.md)
- 示例配置：[examples/client.json](examples/client.json)、[examples/server.json](examples/server.json)、[examples/xrayr-xray-core.json](examples/xrayr-xray-core.json)
- 协议兼容性与缺口以本 README 为准

> **状态：v0.2.0 预览版（2026-12-17，分支 `feat/p5-hardening`，代码提交 `301d4db` + 版本号/发布门禁 `134b792` + 放弃 macOS、改为 5 资产 `af364ed`（annotated tag `v0.2.0`，2026-12-17 发布为 Pre-release）；含控制面补齐、依赖审计、fuzz 与基准验证）—— 能用，但不是 Xray 的功能超集，也不是 1.0，且未经独立安全审计。自 v0.2.0 起仅支持 Linux（amd64 / arm64 / armv7）与 Windows（amd64 / arm64），不再提供 macOS 构建。**
> 核心代理协议（VLESS、VMess、Trojan、Shadowsocks，含 Mux.Cool/XUDP、VLESS Encryption `mlkem768x25519plus` native 模式、Shadowsocks 2022 relay 与 SIP003 插件）、常用传输（RAW/TCP、WS、HTTPUpgrade、gRPC、h2、XHTTP、mKCP、QUIC、DomainSocket、finalmask 的 TCP 子集）、安全层（TLS + uTLS 风格指纹、REALITY、XTLS Vision padding 模式）以及控制面（Xray 兼容的 access/error 日志、流量统计与按用户在线 IP、`/debug/vars` metrics 导出、gRPC API）已与真实 Xray-core **v1.8.20 / v26.11.9** 双向互通；互通矩阵存在低频间歇性超时（见[已知限制](#已知限制与注意事项)）。Hysteria2、WireGuard、TUN、ECH 等尚未实现，详见[未实现与已知限制](#未实现与已知限制)。把当前版本称为“支持 Xray 所有协议”是不准确的。
>
> P5 交付内容、DoD 对照与剩余项见 [docs/P5_REPORT.md](docs/P5_REPORT.md)，发布门禁见 [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)，变更记录见 [CHANGELOG.md](CHANGELOG.md)。v0.2.0 是面向 Linux ×3 + Windows ×2 共 **5 个预编译资产**的预览版，取代 2026-12-16 的 `v0.1.2`（该版只发了 5 个资产、缺 macOS 两个，属不完整发布）作为推荐预览版，详见 [docs/P5_REPORT.md](docs/P5_REPORT.md)「发布历史」。**macOS（darwin）支持自 v0.2.0 起放弃**：不再提供 `x-rust-darwin-*` 资产，CI 也不再跑 macOS 测试；`v0.1.1` 是最后一个带 darwin 资产的版本（历史版本，不再维护）。原因见[支持平台](#支持平台)。`main` 仍停在 `v0.1.1` 之后的 `74dbec2`，P5 尚未合入 `main`。

## 目录

- [支持平台](#支持平台)
- [特性概览](#特性概览)
- [快速开始](#快速开始)
- [配置参考](#配置参考)
- [控制面：日志、统计与 gRPC API](#控制面日志统计与-grpc-api)
- [测试与 Xray 互通验证](#测试与-xray-互通验证)
- [架构](#架构)
- [未实现与已知限制](#未实现与已知限制)
- [工程化：CI、发布与基准](#工程化ci发布与基准)
- [License](#license)

## 支持平台

**自 v0.2.0 起，X-Rust 只支持 Linux 与 Windows，放弃 macOS（darwin）平台。**

| 平台 | v0.2.0 起的支持状态 | 预编译资产 | 说明 |
| --- | --- | --- | --- |
| Linux x86_64 / aarch64 / armv7（musl 静态） | ✅ 支持 | `x-rust-linux-amd64`、`x-rust-linux-arm64`、`x-rust-linux-armv7` | 首选平台；CI 在 `ubuntu-latest` 跑全部测试与互通矩阵；发布用 `cross` 构建静态 musl 二进制 |
| Windows x86_64 / arm64（MSVC） | ✅ 支持 | `x-rust-windows-amd64.exe`、`x-rust-windows-arm64.exe` | 本机开发/验证环境（Windows 11 x64 + Rust 1.100.1）；CI 在 `windows-latest` 跑测试 |
| macOS（x86_64 / Apple Silicon） | ❌ **自 v0.2.0 起不再支持** | 无（`x-rust-darwin-amd64` / `x-rust-darwin-arm64` 已从发布矩阵删除） | 不再提供 darwin 构建资产；CI 测试矩阵不再包含 macOS；不在 macOS 上验证或修复问题 |
| 其它（FreeBSD、移动端 FFI 等） | — | 无 | 从未提供 |

**为什么放弃 macOS**：GitHub 托管的 macOS runner 长期不可用/排队，导致发布流水线反复无法产出 darwin 资产——
- `v0.1.2` 的 release run `49808261139`：Linux ×3、Windows ×2 构建 success，两个 darwin job 在队列里约 15 分钟未分配到 runner（`runnerName` 为空、无任何 step 执行）后被 cancelled，`verify` / `publish` 被跳过，Release 只手动补发了 5 个资产；
- `v0.2.0` 首次 tag（`134b792`）的 release run `50000928580`：attempt 1（13:28–13:43Z）与 lead 手动 `rerun --failed` 的 attempt 2（16:28–16:43Z）中两个 darwin job 始终 queued、最终被取消，`verify` failure、`Publish` skipped；
- 而同期 `workflow_dispatch` 的 release **dry-run** run `49999879115`（`134b792`，16:20Z 触发）中 `x-rust-darwin-amd64` 与 `x-rust-darwin-arm64` **都构建成功**（各约 2–3 分钟），verify 检查 7 个资产通过（darwin-amd64 12,009,464 字节、darwin-arm64 11,284,688 字节）——**证明 macOS 代码本身可编译，问题是 GitHub 托管 macOS runner 的可用性，而不是编译失败**。

**决定**：与其发布一个会随机缺两个资产的版本，不如自 v0.2.0 起明确放弃 macOS 支持。v0.2.0 只发布 **5 个资产**（Linux ×3 + Windows ×2）；`release.yml` 的 `verify` 与 `release` 硬性校验"恰好 5 个非空资产"；`ci.yml` 的测试矩阵去掉 `macos-latest`。**`v0.1.1` 是最后一个带 darwin 资产的版本**（历史版本，不再维护、不再补发）。仍在使用 macOS 的用户应停留在 `v0.1.1`（其代码与兼容性范围远早于 v0.2.0），或自行从源码构建——但 macOS 不再是受支持平台，相关构建/运行问题不在维护范围内。从 `v0.1.1` 迁移到 v0.2.0 时请改用 Linux 或 Windows 资产；`policy` 统计开关缺省值改为 `false`、`handshake` 默认 60 秒、Rust ≥ 1.85 等升级注意事项见 [CHANGELOG.md](CHANGELOG.md) 与 v0.2.0 Release Notes。

## 特性概览

验证环境：Windows，Rust 1.100.1（最低支持 Rust 1.85，`Cargo.toml` 的 `rust-version`）；对照内核为 Xray-core **v1.8.20 与 v26.11.9**（官方 Windows x64 发布包）。CI 在 `ubuntu-latest` 上同样运行互通矩阵。**v0.2.0 起 CI 测试矩阵为 `ubuntu-latest` + `windows-latest`，不含 macOS**（v0.2.0 之前的历史 CI run 曾包含 `macos-latest`）。

### 协议

| 协议 | 入站 | 出站 | 已与 Xray 对照 |
| --- | :---: | :---: | --- |
| VLESS（`encryption: none`；`flow` 为空或 `xtls-rprx-vision`；`mlkem768x25519plus` 加密） | ✅ | ✅ | TCP、TLS、WS、WS+TLS、gRPC、直连 UDP；Vision over TLS/REALITY、REALITY、uTLS 指纹双向通过；VLESS Encryption 与 v26.11.9 双向通过（X25519 与 ML-KEM-768，含 0-RTT 恢复） |
| VMess（AEAD：`auto` / `aes-128-gcm` / `chacha20-poly1305`；`none`；legacy alterId 仅入站接收） | ✅ | ✅（`none` 仅与 v1.8.20） | TCP、WS、gRPC、UDP（TCP 与 WS+TLS）、Mux 双向通过；`security: "none"` 与 v1.8.20 双向通过；legacy MD5/alterId 两个参考版本都已移除，只做服务端接收并由本地测试覆盖 |
| Trojan（密码认证） | ✅ | ✅ | TLS、WS+TLS、UDP over TLS、UDP over WS+TLS、REALITY、Mux TCP/UDP 双向通过 |
| Shadowsocks（AEAD-2017 四种、2022 三种、legacy stream 八种、`none`；TCP+UDP；单/多用户；2022 relay 服务端；SIP003 插件） | ✅ | ✅ | AEAD-2017 与 2022 的 TCP/UDP、单/多用户、PSK 列表、2022 relay（TCP/UDP）与 Mux 双向通过；legacy stream / `none`、SIP003 插件由本地测试覆盖（Xray 配置层不接受 legacy 方法，Xray-core 也不支持 SIP003） |
| SOCKS5 / SOCKS4 / SOCKS4a | ✅ | ✅（SOCKS5） | CONNECT 与 SOCKS5 `UDP ASSOCIATE` 双向通过；SOCKS5 出站 UDP 支持 freedom / VLESS / VMess / Trojan / Mux |
| HTTP 代理（CONNECT + 明文 HTTP 转发，可选 Basic 认证） | ✅ | ✅（CONNECT） | 双向通过；明文转发按 HTTP 帧边界处理，支持客户端 keep-alive 与上游连接复用 |
| freedom / blackhole 出站 | — | ✅ | freedom 支持 `settings.domainStrategy`（AsIs/UseIP/UseIPv4/UseIPv6/UseIPv4v6/UseIPv6v4 及 Force* 变体，按策略过滤/排序系统解析结果并依次尝试连接，未知值报错）与出站 `sendThrough`（绑定源 IP；空/`0.0.0.0`/`::` 视为不绑定；非 freedom 出站使用 `sendThrough` 报错）；blackhole 已实现但无独立用例 |
| selector / fallback / load-balance 出站 | — | ✅ | 委托到同实例内其它出站 tag：`selector`（可选 `default`，默认取第一项）、`fallback`（TCP dial 按顺序尝试候选项直至成功）、`load-balance`（`loadbalance` 别名，轮询）；校验空列表、重复/未知/自引用 tag，委托链有深度上限防环；UDP/非 dial 场景取首个候选（无 URLTest 延迟探测） |

### 传输与安全

| 项 | 状态 | 说明 |
| --- | :---: | --- |
| RAW TCP（`network: "tcp"` / `"raw"`） | ✅ | 对应 Xray 的 RAW |
| TLS | ✅ | rustls；支持 ALPN、SNI、`allowInsecure`（兼容 Xray 1.8.x）、`pinnedPeerCertSha256`、自定义证书（`certificateFile`/`keyFile` 或内联 `certificate`/`key` PEM）、`rejectUnknownSni`、`minVersion`/`maxVersion`（1.2/1.3）、`cipherSuites`（TLS 1.3 与常见 TLS 1.2 套件名，未知名字报错）、`disableSystemRoot`；`ocspStapling`/`usage`/`oneTimeLoading`/`buildChain`/`enableSessionResumption`/`curvePreferences`/`masterKeyLog` 接受并忽略，`verifyPeerCertByName`/`useSystemCA` 明确报错；配置 `fingerprint` 时改用自实现的 TLS 1.3 ClientHello |
| REALITY | ✅ | 服务端/客户端均实现：X25519 + X25519MLKEM768 混合密钥交换、加密 session_id 认证、Ed25519 HMAC 证书、认证失败时原样回落 `dest`；支持 `shortIds`、`serverNames`、`maxTimeDiff`、`minClientVer`/`maxClientVer` |
| uTLS 风格指纹 | ✅ | `tlsSettings.fingerprint` / `realitySettings.fingerprint`：chrome、firefox、ios、safari/apple、android、randomized；扩展顺序、GREASE、ALPN、签名算法列表与 TLS 1.3 握手 |
| ECH | ❌ | `tlsSettings.ech` 非空时在 `check` 阶段明确报错，不静默忽略 |
| WebSocket | ✅ | 路径校验、自定义 header、文本/二进制帧 |
| HTTPUpgrade | ✅ | `Connection: Upgrade` + `Upgrade: websocket`，101 后裸字节流 |
| gRPC | ✅ | HTTP/2 + gRPC 5 字节帧 + Xray `Hunk{bytes data=1}` protobuf；路径 `/{serviceName}/Tun`，`multiMode: true` 时用 `/{serviceName}/TunMulti`（`MultiHunk`，线上与 `Hunk` 兼容） |
| h2 / http（`httpSettings`） | ✅ | `path`/`host`/`headers`/`method`；仅与 Xray v1.8.x 互通（v26 已移除该传输） |
| XHTTP / SplitHTTP | ✅ | `xhttpSettings`/`splithttpSettings`：`path`/`host`/`mode`（`auto`=`packet-up`、`packet-up`、`stream-up`、`stream-one`）/`headers`/`xPaddingBytes`/`scMaxEachPostBytes`/`noSSEHeader`/`noGRPCHeader`/`extra`；HTTP/1.1（TLS 需 `alpn: ["http/1.1"]`）；不支持 `xmux`、`downloadSettings`、HTTP/3 |
| mKCP | ✅ | `kcpSettings` 全字段（`mtu`/`tti`/`uplinkCapacity`/`downlinkCapacity`/`congestion`/`readBufferSize`/`writeBufferSize`/`header`/`seed`）；`header.type` 支持 `none`/`srtp`/`utp`/`wechat-video`/`dtls`/`wireguard`；无 FEC（Xray 同样无） |
| QUIC | ✅ | `quicSettings.security`（`none`/`aes-128-gcm`/`chacha20-poly1305`）、`key`、`header.type`、`alpn`（默认 `h2`、`http/1.1`）；服务端复用 `tlsSettings.certificates`；仅与 Xray v1.8.x 互通（v26 已移除） |
| DomainSocket | ✅ | `dsSettings.path`/`abstract`（Windows 命名管道 / Unix 套接字；`abstract` 仅 Linux）；v26 已移除、v1.8.20 在 Windows 不可用，故只有本地测试覆盖 |
| finalmask | ✅ 子集 | `finalmask.tcp` 的 `fragment`（`packets`/`length`/`delay`/`lengths`/`delays`/`maxSplit`）与 `header-custom`（固定/随机/`capture`/`reuse` 字节序列）；`udp`、`transform` 与其它 mask 类型在 `check` 阶段报错 |
| XTLS Vision | ✅ | `flow: xtls-rprx-vision`；实现 padding/unpadding、UUID 首帧、TLS 记录识别与 padding 结束调度；**未实现** Xray 的直通/拼接（direct/splice）模式 |

### 路由

`routing.rules` 中按顺序匹配的首条带 `outboundTag` 或 `balancerTag` 的规则生效（两者同时出现时 `outboundTag` 优先）；`routing.domainStrategy` 支持 `AsIs`（默认）、`IPIfNonMatch`、`IPOnDemand`。支持：

- `domain`：裸域名（与 Xray `geodata.Domain_Substr` 一致：**子串匹配**，会命中 `notexample.com`、`example.com.evil.net`）/ `domain:`（标签后缀，命中 `example.com` 与 `*.example.com`）/ `full:`（精确）/ `keyword:`（子串）/ `regexp:` / `dotless:` / `geosite:CODE[@attr...]`；从旧版“裸域名 = 后缀匹配”迁移的配置请改用 `domain:`。前缀大小写敏感（`Domain:` 等同裸子串，与 Xray 一致）；`dotless:` 子串按正则原样嵌入（不转义、不做大小写折叠）；匹配只做小写化，**不裁剪尾点**（`example.com.` 不命中 `domain:example.com`，与 Xray 一致）；`ruleTag`（字符串）被接受并忽略，其余未知路由字段仍报错
- `ip`：CIDR、单个 IP、`geoip:CODE`（`!` 前缀反转）
- `source` / `sourceIP`：入站源 IP，语法与 `ip` 相同（`!` 反转）
- `sourcePort`：入站连接源端口（数字、范围或数组）
- `localIP` / `localPort`：入站监听侧地址与端口，语法分别与 `ip` / `port` 相同
- `protocol`：嗅探出的内容协议前缀（嗅探结果为 `http1` / `tls`，配置 `http` 通过前缀匹配命中 HTTP/1.x；需开启 sniffing）
- `user`：已认证用户的 email（精确匹配或 `regexp:` 正则；无认证用户时不命中）
- `attrs`：嗅探出的 HTTP 属性对象（规则键小写、值**原样按正则编译**，不做 `regexp:` 前缀剥离，与 Xray `regexp.MustCompile` 一致；每个键都必须存在且 value 正则匹配，如 `{":method": "POST"}`；无嗅探属性时不命中）
- `port`：数字、`80,443,8000-9000`、数组
- `network`：`tcp` / `raw` / `udp`
- `inboundTag`、`outboundTag`、`balancerTag`

`routing.balancers`（Xray 平衡器）支持 `tag`、`selector`（字符串或数组，按前缀匹配**显式配置 tag** 的 outbound，候选按 tag 字典序去重排序，与 Xray `Manager.Select` 一致）、`strategy.type`（`random` 默认、`roundRobin`、`leastLoad`、`leastPing`）与 `fallbackTag`。本实现没有 observatory：`leastLoad` / `leastPing` 无健康数据，按 Xray 语义总是选择空候选 → 使用 `fallbackTag`，无 `fallbackTag` 时回退默认出站；`settings` 被接受并忽略。配置校验拒绝空 tag、空 selector、重复平衡器 tag、未知策略、未知 `fallbackTag` 与规则引用未定义平衡器；规则必须至少指定 `outboundTag` 或 `balancerTag`。

入站的 `sniffing` 段（Xray 兼容）支持 TCP 首包 HTTP `Host` / TLS ClientHello SNI 嗅探：`enabled`、`destOverride`（`http` / `tls`，`https` / `ssl` 作为别名）、`domainsExcluded`、`ipsExcluded`、`routeOnly`。嗅探到的域名在命中 `destOverride` 且未被排除时替换路由目标（保留原目标端口，与 Xray 一致）；`routeOnly=true` 时嗅探域名仅用于路由，拨号仍使用原目标，`routeOnly=false`（默认）时路由与拨号都使用嗅探域名。首包通过 replay 流完整回注，不丢数据（含 `early_data` 首包：SS2022/普通 HTTP 入站的首个载荷分块也会被嗅探且只转发一次；UDP 会话不做嗅探）。HTTP 属性为 `:method`（原样 token）、`:path`（含 query）与每个请求头（键小写，含 `host`），用于 `attrs` 路由；无 `Host` 或 `Host` 端口非法的 HTTP 前缀仍会提供这些属性（不做目标覆盖、不设置 `protocol`，与 Xray sniffer 一致）；普通 HTTP 入站（无论是否开启 sniffing）始终上报 `protocol: "http/1.1"` 与请求属性和 `attrs`（Xray HTTP 入站语义）。HTTP `Host` 按 Go `SplitHostPort`/`Atoi` 解析：`example.com:` 有效、`example.com:abc` 不覆盖、`[::1]:8080` → `::1`，IP 字面量 Host（如 `10.0.0.1`）会生成 IP 目标，从而命中 `ip:` 规则；TLS SNI 校验对齐 Xray：拒绝尾点 SNI 与含控制字符/空格的 SNI。`domainsExcluded` / `ipsExcluded` 按 Xray 规则在 `check` 阶段编译并校验（与路由规则同一解析器：前缀大小写敏感、IP 条目原样不 trim、空 CIDR 前缀合法）：域名支持裸值 / `domain:` / `keyword:`（子串）、`full:`（精确）、`regexp:`、`dotless:`、`geosite:CODE[@attr]`，IP 支持 CIDR / 单 IP / `!` 反转 / `geoip:CODE`；空字符串 `domainsExcluded` 条目等同 `Substr("")`（排除所有域名），空的 `ipsExcluded` 条目与非法/`ext:` 条目直接报错。`destOverride` 中的 `quic` / `fakedns`（含 `fakedns+others`）被接受但无效果（未实现 QUIC / FakeDNS sniffing），未知 `destOverride` 协议名和未知 `sniffing` 字段在 `check` 阶段明确报错；`metadataOnly` 配置被接受但无效果，BitTorrent sniffing 仍未实现。

`geosite.dat` / `geoip.dat` 从 `XRAY_LOCATION_ASSET`（XrayR-rs 会设置为配置目录）、可执行文件目录或当前工作目录加载。引用了 `geosite:` / `geoip:` 但文件或 code 缺失，或出现 `ext:` 等不支持的条目时，`x-rust check` 会明确报错。`source`（也接受 `sourceIP`）按入站连接的源 IP 匹配，语法与 `ip` 相同（CIDR / 单 IP / `geoip:CODE` / `!` 反转）；`protocol` 匹配嗅探出的内容协议前缀（嗅探结果为 `http1` / `tls`，需开启 inbound `sniffing`，无嗅探上下文时不命中）；`user` 按认证后的用户 email 匹配（精确或 `regexp:`，同样需要认证上下文）；`attrs` 匹配嗅探出的 HTTP 属性（键小写，上下文键不 trim；`:method` 原样、`:path`、各 header 小写名如 `host`）；`vlessRoute` / `process` / `localOS` / `webhook` / `ext:` 等不支持的路由条件仍会报错；没有任何受支持条件的规则也会被拒绝（避免变成匹配全部流量的规则）。

## 快速开始

构建需要 Rust 稳定版 **≥ 1.85**（`x25519-dalek 3` / `curve25519-dalek 5.1` 的 MSRV）和一个可用的 C 编译器（`ring` 会编译少量 C/汇编；Windows 可用 MSVC Build Tools 或 MinGW-w64）。

```bash
# 构建
cargo build --release

# 校验配置（不打开端口）
./target/release/x-rust check -c examples/client.json

# 运行
./target/release/x-rust run -c examples/client.json
./target/release/x-rust run -c examples/server.json
```

Windows 下把路径换成 `target\release\x-rust.exe` 与 `examples\client.json` 即可。

`examples/client.json` 默认开启：

- `127.0.0.1:1080` SOCKS5 入站；
- `127.0.0.1:8081` HTTP 代理入站；
- 第一条出站为默认出站，示例中为 VLESS over WebSocket+TLS；
- 私网 IP 和 `domain:local` 走 `direct`。

`examples/server.json` 是对应的 VLESS over WS+TLS 服务端示例；`examples/xrayr-xray-core.json` 是 XrayR-rs 风格的配置（含 `api`、`stats`、`policy`、`log.access`/`log.error`）。

示例中的服务器地址、UUID、证书路径都是占位符，使用前替换。UUID 可用 `xray uuid` 或任意 UUID v4 工具生成。

## 配置参考

配置结构与 Xray 相同。**顶层未识别的字段会被忽略**（因此从 Xray 配置中删掉不支持的出站/传输后通常可直接使用）；**已识别的字段里取值不支持时**会在 `x-rust check -c` 阶段报错。

### 顶层字段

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
    "levels": {"0": {"handshake": 60, "connIdle": 300, "uplinkOnly": 1, "downlinkOnly": 1,
                     "statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true}},
    "system": {"statsInboundUplink": true, "statsInboundDownlink": true,
               "statsOutboundUplink": true, "statsOutboundDownlink": true}
  },
  "metrics": {"tag": "Metrics", "listen": "127.0.0.1:11111"}  // 可选：expvar 导出（见「控制面」）
}
```

`api.tag` 命中的入站是 API 入站：不参与路由，也不做代理转发。Xray 通过 `routing.rules` 里 `inboundTag: ["api"] -> outboundTag: "api"` 把 API 入站交给名为 `api` 的出站；本实现直接在该入站上提供 gRPC，但**接受**这条路由规则（XrayR-rs 生成的配置里带它），不会因为找不到名为 `api` 的出站而报错。`log.dnsLog` 会明确报错（未实现 DNS 日志）。

`policy` 的默认值与 Xray 一致：`handshake` 60 秒、`connIdle` 300 秒、`uplinkOnly` / `downlinkOnly` 1 秒（写 `0` 表示禁用对应超时）；**所有统计开关缺省为 `false`**——只写 `"stats": {}` 不会产生任何计数器，必须像上例那样在 `policy.levels."0"` / `policy.system` 中显式打开（未写出的布尔字段按 `false` 处理，与 Xray 的零值语义一致）。`statsUserOnline` 只对通过认证的 VLESS / VMess / Trojan / Shadowsocks 会话生效，且忽略回环来源（`127.0.0.1`、`[::1]`）。

`metrics`（与 Xray `infra/conf/metrics.go` 的 `MetricsConfig` 同形）：`tag` 与 `listen` 不能同时为空（否则 `check` 报 `Metrics must have a tag or listen address.`）；`tag` 为空且给了 `listen` 时默认 tag 为 `"Metrics"`。`listen` 非空时启动一个独立 HTTP 监听（`GET /debug/vars` 返回 expvar 形状 JSON，其它路径 404、非 GET 405）；`tag` 同时注册为一个伪出站，路由到它的 TCP 流会收到同一份 `/debug/vars` 响应（只支持 TCP，UDP 会报错），也可被普通出站规则按 tag 选中。tag 不能与已有入站/出站 tag 重名；`listen` 必须是合法的 `host:port`。

### 入站与出站通用字段

- 入站：`tag`、`listen`、`port`、`protocol`、`settings`、`streamSettings`
- 出站：`tag`、`protocol`、`settings`、`streamSettings`、`mux`

**出站列表第一项是默认出站**。不支持 `proxySettings`、`sockopt`、`dialerProxy`；`sendThrough` 仅在 freedom 出站支持（绑定源 IP，见下表）。

出站 mux（VLESS / VMess / Trojan，与 Xray 的 MuxConfig 同名）：

```jsonc
{"mux": {"enabled": true, "concurrency": 8,
         "xudpConcurrency": 0, "xudpProxyUDP443": "reject"}}
// concurrency < 0 或 enabled=false 关闭 mux；concurrency 为 0 时取默认 8（Xray v1.8.20 语义）
// xudpConcurrency < 0 时 UDP 不走 mux；0 或缺省时 UDP 走 mux；> 0 时 UDP 单独使用一个 mux 池
// xudpProxyUDP443: reject（默认）| allow | skip
```

### 各协议 settings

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

// freedom 出站（直连；domainStrategy 可选，支持 AsIs/UseIP/UseIPv4/UseIPv6/UseIPv4v6/UseIPv6v4/Force*）
{"protocol": "freedom", "settings": {"domainStrategy": "UseIPv4"}}
// blackhole 出站
{"protocol": "blackhole", "settings": {}}
```

### streamSettings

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

### 校验规则（`x-rust check -c` 离线执行）

- 启用 TLS 时，入站的 `tlsSettings.certificates` 必填；出站省略 `tlsSettings.serverName` 时使用服务器地址作为 SNI。
- `tlsSettings` / `realitySettings` 中的**未知**字段、`ech` 非空、`fingerprint` 与服务端选项混用、`allowInsecure` 与 `pinnedPeerCertSha256` 同时设置都会报错，不会静默忽略。Xray TLSConfig 的兼容字段（`rejectUnknownSni`、`minVersion`/`maxVersion`、`cipherSuites`、`disableSystemRoot`、内联 `certificate`/`key`、`ocspStapling`、`usage`、`oneTimeLoading`、`buildChain`、`enableSessionResumption`、`curvePreferences`、`masterKeyLog`）会被接受；其中 `ocspStapling` 等仅作兼容接受、不执行（本构建不做 OCSP stapling、会话恢复或 key log）；`verifyPeerCertByName` 非空或 `useSystemCA: true` 明确报错（未实现）。`cipherSuites` 中无法识别的套件名、rustls 不支持的 `maxVersion`（如 1.0/1.1）在配置加载时即报错。
- TLS 兼容字段的语义细节：`disableSystemRoot` 只影响客户端根证书加载，本构建客户端不支持自定义 `certificates`，因此需配合 `pinnedPeerCertSha256` 或 `allowInsecure` 使用，否则证书校验会失败；`cipherSuites` 同时过滤 TLS 1.3 与 TLS 1.2 套件（与 Go 只作用于 TLS 1.2 不同），配置 `fingerprint` 时只过滤自写 TLS 1.3 ClientHello 的套件列表；`rejectUnknownSni` 的 `*.example.com` 通配符只匹配一个最左标签，无 DNS SAN 的证书或客户端未发送 SNI 时拒绝握手。
- `security: reality` 时 `realitySettings` 必填，且不能与 `tlsSettings` 同时出现；`security: tls` 时不能出现 `realitySettings`；`xtls` 在启动前报错。
- `grpcSettings.multiMode: true` 使用 `TunMulti` 方法。
- `kcpSettings` 的 `mtu`/`tti` 必填，范围 `576..=1460` / `10..=100`；`header.type` 仅支持 `none`/`srtp`/`utp`/`wechat-video`/`dtls`/`wireguard`（`dns` 不支持）；`seed` 非空时使用 AES-128-GCM。
- `quicSettings.security` 仅支持 `none`/`aes-128-gcm`/`chacha20-poly1305`（后两者需要 `key`）；QUIC 服务端必须提供 `tlsSettings.certificates`，客户端未配置 `tlsSettings` 时与 Xray 一样不校验证书。
- `xhttpSettings.mode` 仅支持 `auto`/`packet-up`/`stream-up`/`stream-one`；`headers` 不得包含 `host`；与 TLS 搭配时 `tlsSettings.alpn` 必须是 `["http/1.1"]`（不支持 HTTP/2/HTTP/3）。
- `dsSettings` 在 Windows 上是命名管道名，`abstract` 仅 Linux。
- `finalmask` 只支持 `tcp` 的 `fragment` 与 `header-custom`；`udp`、`transform` 和其它类型都会报错。
- Trojan 的 `clients[].flow` 与 `servers[].flow` 非空时在启动前报错（Xray v26.11.9 已移除 Trojan flow）。
- VLESS 的 `flow` 必须是 `xtls-rprx-vision`（或其 `-udp443` 后缀），且只能与 `tls`/`reality` + `tcp`/`raw` 组合。
- VLESS / Trojan 入站的 `settings.fallbacks` 支持默认项以及按 TLS SNI（`name`，精确优先、必要时最长 `contains`，并复现 Xray 的默认桶继承规则）、协商 ALPN（`alpn`）与 HTTP 精确 `path`（必须为空或以 `/` 开头）匹配的项（`dest` 为端口数字或 `host:port`，端口 0 报错；`xver` 仅接受 JSON 整数 0/1/2，向 fallback 目标发送 PROXY protocol v1/v2；可选 `type` 仅接受 `tcp`；`name`/`alpn`/`path` 必须是字符串）。VLESS 非 VLESS 首字节/未知 UUID 的请求、Trojan 密码帧不匹配的请求会按 Xray 的 `name → alpn → path` 桶选择转发到 fallback 目标并回注首包；`xver` 大于 2 报错。首包预读使用单一整体 deadline：分片到达且仍可能是合法 VLESS/Trojan 首部时会回注给正常握手，不会误入 fallback。
  - **安全边界**：与 Xray 的 fallback 一样，配置了 `fallbacks` 的 VLESS/Trojan 入站端口会对任何能连到该端口的客户端开放一条“认证前”的 TCP 转发通道到 `dest`（未通过代理认证的字节会原样转发并回传响应）。因此 `dest` 必须是你信任的本地/受控目标；若 `dest` 不是回环地址，启动时会打印 `WARN` 日志提醒。

## 控制面：日志、统计与 gRPC API

| 能力 | 状态 | 说明 |
| --- | :---: | --- |
| `log.access` / `log.error` 文件 | ✅ | 与 Xray-core 相同的行格式；XrayR-rs 的 `common/accesslog.rs` 解析器可直接解析 |
| `log.loglevel` 与 `RUST_LOG` | ✅ | `RUST_LOG` 优先；Xray 的 `warning` 映射到 tracing 的 `warn`；`none` 关闭 |
| 日志轮转 / 自动重开 | ✅ | 文件被移走或截断后下一次写入自动重开；Unix 上 `SIGHUP` 与 gRPC `LoggerService.RestartLogger` 都会重开文件 |
| 流量统计（`stats` 段） | ✅ | `user>>>{email}>>>traffic>>>uplink\|downlink`、`inbound>>>{tag}>>>traffic>>>uplink\|downlink`、`outbound>>>{tag}>>>traffic>>>uplink\|downlink`；`GetStats` 支持 `reset`。`stats` 段只是总开关：每一类计数器还要由 `policy` 中对应的开关显式启用（默认全部关闭） |
| `api` 段 + `dokodemo-door` API 入站 | ✅ | 明文 HTTP/2（h2c）上的 gRPC，默认只监听 `127.0.0.1`；`api.services` 按 Xray 规则大小写不敏感匹配（`HandlerService` / `LoggerService` / `StatsService` 生效；`RoutingService` / `ObservatoryService` / `ReflectionService` 被接受但返回 UNIMPLEMENTED；未知名称忽略并记录 debug 日志） |
| `StatsService` | ✅ | `GetStats`、`QueryStats`（按计数器名子串匹配，可 reset）、`GetSysStats`（仅 `Uptime`，Go 运行时计数为 0）；在线用户：`GetStatsOnline`（`user>>>{email}>>>online` → 唯一在线 IP 数，未知 map 返回 `NOT_FOUND`）、`GetStatsOnlineIpList`（→ `name` + `ips: map<string,int64>`，值为最后活跃的 Unix 秒）、`GetAllOnlineUsers`（→ 至少有一个在线 IP 的 map 名列表）、`GetUsersStats`（`include_traffic` / `reset` → `users[email, ips[], traffic[uplink, downlink]]`，仅 `include_traffic` 时带 `traffic`，`reset` 清零流量计数） |
| `HandlerService.AlterInbound` | ✅ | `AddUserOperation` / `RemoveUserOperation`；inbound 未实现 `UserStore` 时返回 `UNIMPLEMENTED` 并说明原因 |
| `LoggerService.RestartLogger` | ✅ | 关闭并重开 `log.access` / `log.error` |
| `policy.levels."0".connIdle` | ✅ | 连接在双向都无流量达到 `connIdle` 秒后关闭（默认 300，与 Xray 相同） |
| `policy` 其余超时/开关 | ✅ | `handshake`：入站握手（传输层 + 协议层）超时，**默认 60 秒**（对齐 Xray `SessionDefault`；写 0 禁用），并发握手上限 512；`uplinkOnly`（下行关闭后保留上行多少秒，默认 1，0 禁用）、`downlinkOnly`（上行关闭后保留下行多少秒，默认 1，0 禁用）；`bufferSize`（TCP 中继缓冲 KiB，0 表示默认 32 KiB，上限 1024 KiB）。统计开关 `statsUserUplink` / `statsUserDownlink` / `statsUserOnline`、`statsInboundUplink/Downlink`、`statsOutboundUplink/Downlink` 全部生效，**缺省均为 `false`**（与 Xray 一致；只配置 `levels."0"` 而未写的布尔字段按 `false` 处理，`policy` 段整体缺省时也全部为 `false`） |
| `policy.levels."0".statsUserOnline` | ✅ | 开启后，通过认证的入站会话（VLESS / VMess / Trojan / Shadowsocks 的 TCP、UDP 与 mux 会话，按认证后的 email）按来源 IP 记入 `user>>>{email}>>>online` online map（引用计数：同一 IP 多条会话只算一个，最后一条会话结束即移除）；回环来源 `127.0.0.1` / `[::1]` / `::1` 被忽略（与 Xray 一致）；IPv6 以 `[addr]` 文本形式出现。无用户身份的 `Socks` / `HTTP` 入站与未认证或被拒绝的连接不统计；仍需同时存在 `stats` 段 |
| `metrics` 导出（expvar） | ✅ | 顶层 `"metrics": {"tag": "...", "listen": "host:port"}`；`GET /debug/vars` 返回 `{"cmdline":[...],"observatory":null,"stats":{"inbound":{tag:{uplink,downlink}},"outbound":{...},"user":{...}}}`，`stats` 字段按 `inbound` / `outbound` / `user` 分组，与 Xray `app/metrics/metrics.go` 的 expvar 形状一致（Xray 1.8.20 也有 metrics，但字段更少）。只输出已注册的流量计数器（未开启对应 `policy` 开关时分组为空）；**不含 Go 运行时的 `memstats` 等基础键，也没有 `/debug/pprof/*`**（这些仅返回 404）；`observatory` 恒为 `null` |
| `x-rust api` CLI | ✅ | 自带 gRPC 客户端：`statsquery` / `statsget` / `statssys` / `adduser` / `removeuser` / `restartlogger`，以及在线统计子命令 `statsonline <email>`（唯一在线 IP 数）、`onlineiplist <email>`（`{"email":..,"ips":{"<ip>":<last_seen>}}`）、`onlineusers`（map 名 JSON 数组）、`usersstats [--include-traffic] [--reset]`（`{"users":[{"email":..,"ips":[{"ip":..,"last_seen":..}],"traffic":{uplink,downlink}}]}`；`--reset` 必须与 `--include-traffic` 同用） |
| 其它 Xray 服务（Routing、Commander、Observatory、Reflection） | ❌ | `api.services` 中可写（配置可加载），但 gRPC 调用返回 UNIMPLEMENTED |

access 行格式与 Xray-core 一致（时间为 UTC，格式 `YYYY/MM/DD HH:MM:SS`）：

```text
2026/12/16 03:02:58 from 127.0.0.1:5897 accepted tcp:127.0.0.1:5895 [local >> direct] email: alice@example.com
```

- 接受、拒绝（出站失败/握手失败）、UDP 关联都会写一行；`[<inboundTag> >> <outboundTag>]` 中出站失败时写所选 outbound 的 tag，UDP 关联没有单一出站时只写 `[<inboundTag>]`。
- `email:` 来自已认证用户。单用户入站（`clients` 只有一个且带 `email`）会把该 email 作为流量归属，因此 `user>>>{email}>>>traffic>>>...` 与 access 日志的 `email:` 在单用户 VLESS/VMess/Trojan/Shadowsocks 入站上开箱可用；`Socks`/`HTTP` 入站为空。
- 逐用户归属：VLESS、VMess、Trojan、Shadowsocks（含 2022 多用户与动态用户）在 TCP、UDP 与 mux 子流上都会把流量计入 `user>>>{email}>>>traffic>>>uplink|downlink`，access 日志也写入该 email；Socks / HTTP 入站没有用户身份，只统计 `inbound>>>` / `outbound>>>` 计数器。
- 统计需要同时满足两个条件（与 Xray 相同）：配置里出现 `stats` 段作为总开关，并且 `policy` 中对应的统计开关为 `true`；计数器在首次使用时注册。`statsUserOnline` 只记录在线 map，不产生 `traffic` 计数器；它同样要求 `stats` 段存在。

### 动态用户（UserStore）

`HandlerService.AlterInbound` 通过 `src/protocol/users.rs` 的 `UserStore` trait 对接协议 inbound，`Instance::add_user` / `remove_user` 转发到对应 inbound：

```rust
pub struct DynamicUser { pub email: String, pub secret: String, pub flow: Option<String>, pub method: Option<String> }
pub trait UserStore: Send + Sync {
    fn add_user(&self, tag: &str, user: &DynamicUser) -> anyhow::Result<()>;
    fn remove_user(&self, tag: &str, email: &str) -> anyhow::Result<()>;
    fn user_emails(&self, tag: &str) -> Vec<String>;
}
```

- 已实现 `UserStore` 的入站：VLESS（含 flow/email 表）、VMess、Trojan、Shadowsocks。`x-rust api adduser` / `removeuser` 对它们**立即生效**，无需重启进程。
- 动态用户的 `flow` 与静态配置同样按入站的 `security` / `network` 校验：在不兼容的入站（例如明文 TCP 或 WS）上通过 `AddUser` 添加 `xtls-rprx-vision` 用户会被拒绝（gRPC `INVALID_ARGUMENT`）。
- VLESS / VMess / Trojan 入站允许空的 `clients`（与 Xray 一致）：启动后所有连接被拒，用户通过 `AlterInbound` 的 `AddUser` 在运行时加入（XrayR-rs 风格）。
- `AddUser` 账户按 Xray 的 protobuf 解码：VLESS `Account{id,flow}`、VMess `Account{id}`、Trojan `Account{password}`、Shadowsocks `Account{password, cipher_type 枚举}`（枚举映射到 AEAD-2017 方法；单方法经典入站可在没有 method 时回落到入站方法）、Shadowsocks 2022 `User{key, email}`。
- VLESS 的 TCP、UDP 与 mux（命令 3）共用同一份实时用户表；`removeuser` 后新连接（含新 mux 会话）会被拒绝，已建立的连接不受影响（与 Xray 语义一致）。
- 配置文件中声明的用户同样带 email，可被 `user_emails` 列出、被 `removeuser` 删除。
- Socks / HTTP / API 入站没有 `UserStore`，返回 gRPC `UNIMPLEMENTED`（错误信息里写明原因）。
- `Instance::register_user_store` 可供测试与嵌入方挂载自定义实现。
- 用户表为空时一律拒绝认证（不会退化为“放行任意凭证”）。

```bash
# 查看统计、重开日志、动态加用户（API 地址为 api 入站的 listen:port）
x-rust api statsquery -s 127.0.0.1:10085 -p "user>>>"
x-rust api statsget   -s 127.0.0.1:10085 "user>>>alice@example.com>>>traffic>>>uplink"
x-rust api restartlogger -s 127.0.0.1:10085
x-rust api adduser    -s 127.0.0.1:10085 --tag vless-in --protocol vless alice@example.com <uuid>
x-rust api removeuser -s 127.0.0.1:10085 --tag vless-in alice@example.com

# 在线用户统计（需 stats 段 + policy.levels."0".statsUserOnline: true）
x-rust api statsonline  -s 127.0.0.1:10085 alice@example.com
x-rust api onlineiplist -s 127.0.0.1:10085 alice@example.com
x-rust api onlineusers  -s 127.0.0.1:10085
x-rust api usersstats   -s 127.0.0.1:10085 --include-traffic

# expvar 指标（metrics.listen 上的 HTTP 端点）
curl http://127.0.0.1:11111/debug/vars
```

## 测试与 Xray 互通验证

```powershell
# 单元测试（包含来自 Go oracle 的 VMess KDF/AuthID/记录层向量）
cargo test --lib

# 自包含端到端测试：本地 SOCKS -> 代理协议 -> 回显服务器
cargo test --test integration

# 控制面端到端测试：access 日志、流量计数器、gRPC API、policy 超时与统计开关、在线用户、metrics
cargo test --test control_plane

# 安全层测试：REALITY 回落/错误 shortId、TLS/REALITY/ECH 配置校验
cargo test --test p1_security

# 与真实 Xray-core 双向互通（需要官方 xray 可执行文件；两个固定版本 1.8.20 / 26.11.9）
$env:XRAY_BIN_1_8_20 = 'D:\tools\xray-1.8.20\xray.exe'
$env:XRAY_BIN_26_11_9 = 'D:\tools\xray\xray.exe'
$env:XRUST_BIN = 'target\debug\x-rust.exe'
python tests\xray_interop.py --version both --json target\xray-interop.json

# 控制面脚本（只用构建产物）：XrayR-rs 风格配置 + access 日志 + api 统计
python scripts\verify_control_plane.py
```

Linux 上同样的命令用 `export` 与 `/` 路径即可（脚本本身是跨平台 Python，会自动补 `.exe` 后缀并识别平台；但 macOS 自 v0.2.0 起不在支持范围，见[支持平台](#支持平台)）。

### 最近一次验证结果

**v0.2.0 验证结果（2026-12-17）**

- 代码：`feat/p5-hardening` 分支；P5 硬化 `301d4db` → 版本号/发布说明/release 门禁提交 `134b792`（`release: v0.2.0 (preview)`，已推送）→ **`af364ed`（`release: drop macOS (darwin) target for v0.2.0; ship 5 assets`）**：`release.yml` 只构建/校验 5 个资产、`ci.yml` 测试矩阵去掉 macOS、`CHANGELOG.md` 与 `release-notes/v0.2.0.md` 同步；已推送并打 annotated tag **`v0.2.0`**（`432c170` → `af364ed`）。`main` 仍 `74dbec2`，未合入。本 README 所属的 docs-only 同步提交在 tag 之后，只更新文档，不改变 tag、代码或已发布资产。
- CI（GitHub Actions，真实托管 runner）：`301d4db` 的 run **49987247616** 与 `134b792` 的 run **49999808090** 均为 **10/10 个 job 全部 success**（当时测试矩阵仍含 `Test and build (macos-latest)`）：`rustfmt`、`clippy`、`Test and build`（ubuntu / macos / windows）、`Dependency audit (cargo-deny + cargo-audit)`、`Parser fuzz smoke`（ubuntu + windows）、`Xray-core interop (v1.8.20 and v26.11.9)`、`cargo-fuzz smoke (libFuzzer, ubuntu-latest)`。**自放弃 macOS 的提交起，CI 测试矩阵改为 ubuntu + windows：`test` job 少一个 macos 任务（原 10 个 job 中去掉 `Test and build (macos-latest)`），其余不变；**最终发布提交 `af364ed` 的两次 CI（分支 push run `50014687815`、tag push run `50014723151`）均为 9/9 job success**（rustfmt、clippy、Test and build ubuntu、Test and build windows、Dependency audit、Parser fuzz smoke ubuntu、Parser fuzz smoke windows、Xray-core interop、cargo-fuzz smoke libFuzzer）。** 附：`v0.2.0` tag 首次指向 `134b792` 时的 push CI run `50000928611` 因 `Test and build (macos-latest)` 无 runner 被取消而为 failure（其余 9 个 job success）——这是放弃 macOS 的直接触发因素之一。
- 本机（Windows 11 + Rust 1.100.1）release 二进制：12:51:43 的 `20B0FA9E…`（12,833,792 字节，全部 P5 功能改动）与 13:14:39 的 `00B15A8A…`（12,835,328 字节，仅多出 `vless_enc` padding 溢出修复 + 2 个回归单测）。性能/内存/稳定性取自 13:14 构建（与 12:51 同一份 relay 数据面代码）；`cargo test --locked` 的 lib **226** / integration 39 / control_plane 23 / p1_security 6 / robustness 13 在 13:14 修复后全过，fmt、clippy `-D warnings` 通过。

| 检查 | 结果 |
| --- | --- |
| CI 全部门禁 | `301d4db`（run 49987247616）与 `134b792`（run 49999808090）：**10/10 success**（含当时的 macos-latest 测试；日志核对：`audit` job 输出 `advisories ok, bans ok, licenses ok, sources ok`）。**最终发布提交 `af364ed`：run 50014687815（分支）与 run 50014723151（tag `v0.2.0`）均 9/9 success**（测试矩阵 ubuntu + windows） |
| `cargo test --locked`（本机，修复后） | lib **226**（含 `vless_enc` 2 个 padding 溢出回归单测）/ integration **39** / control_plane **23** / p1_security **6** / robustness **13**，0 failed |
| `cargo fmt --all --check` / `cargo clippy --locked --all-targets -- -D warnings` | 本机通过；CI `rustfmt`、`clippy` job 亦通过 |
| `cargo build --locked --release` | 本机通过：`20B0FA9E…`（12,833,792 字节）→ `00B15A8A…`（12,835,328 字节）；`--version` 随 0.2.0 升版 |
| `scripts/verify_control_plane.py` | **16/16**（脚本的测试配置补上 `policy.system` 四开关——统计开关缺省为 false 后不再自动计数） |
| 依赖审计（CI `audit` job + 本机） | `cargo deny check`：advisories / bans / licenses / sources 全 ok（bans 10 条重复大版本 warning）；`cargo audit --deny warnings`：188 个依赖 0 漏洞 0 告警。两条初检 advisory 已通过依赖升级根治 |
| fuzz — 本机确定性冒烟 | `fuzz_smoke` 6 目标 × 50,000 输入 = 300,000 输入 0 panic（主种子，release + debug assertions；修复后重建再跑一次仍 0 panic）；另两个附加种子各 300,000 输入 0 panic |
| fuzz — CI libFuzzer（ubuntu + nightly + cargo-fuzz 0.13.2） | **真实跑通**：6 个 target 共 **1,152,077 次输入、0 崩溃、0 超时**——`sniff`、`http_framing`、`http_authority`、`address_targets`、`vless_enc_parse` 各 200,000 次（达 `-runs` 上限），`mux_read_frame` 152,077 次（达 `-max_total_time=20` 时限）；新增覆盖语料 1,876 个单元。**仍是每目标 ≤20 s 的短时冒烟，不是持续 fuzz**；仅覆盖 6 个 parse 级入口 |
| 互通 — CI `interop` job（ubuntu） | success：下载官方 Xray v1.8.20 与 v26.11.9，跑完整主矩阵 + 26.11.9 的 P1 与 XHTTP 块（含离线 REALITY，Go dest） |
| 互通 — 本机（release，Windows） | 12:51 构建 `20B0FA9E…` 在 12:55 整跑 **144/144**（1.8.20 72/72、26.11.9 72/72），但同日 8 次完整整跑合计 1143/1152，9 个失败全部是「Xray 作客户端 → x-rust 作 VLESS 服务端」方向在 `tls`/`ws`/`ws-tls` 上的约 15.5 s 探针超时；**13:14 构建 `00B15A8A…` 未在本机重跑互通**（只差 padding 解析加固）。间歇性超时仍是未定位的已知风险 |
| 对等基准 vs Xray（`bench_compare.py`，**13:14 构建 `00B15A8A…`**，本机回环 SOCKS5→freedom，7 轮 × 4 s × 32 并发，取中位；两轮 `ok=true`、0 错误） | **vs Xray 26.11.9**：单流 **1.0171x / 1.3240x**、并发 **1.0651x / 1.0595x**、p50 建连 **0.8629x / 0.9968x**；**vs Xray 1.8.20**：单流 **1.5208x / 1.4629x**、并发 **1.0452x / 1.0404x**、p50 **0.8377x / 0.9069x**——两轮三项全部 PASS（吞吐比 ≥0.90、p50 比 ≤1.10）。**但同一 relay 代码的 12:51 构建 `20B0FA9E…` 当轮单流为 0.6640x / 0.6219x FAIL**，更早构建 0.577–1.329x；单流 4 MiB 冷流在这台共享桌面上跨时刻高度不稳定。**DoD 第 4 条不能宣布稳定通过**：结论是「13:14 最终构建两轮全过、跨时刻不稳定；默认 32 KiB relay 缓冲是可验证的主因」——诊断中仅把 `policy.levels."0".bufferSize` 设为 128 KiB 即令 4 MiB 冷流中位 +38%、64 MiB 单连接 +30%（`tmp/review/single-stream-diag.json`）。仅覆盖明文 SOCKS→freedom TCP；TLS/REALITY/Vision/XHTTP、真实网络、UDP/mux、长连接稳态与 >32 并发未测 |
| 内存足迹与体积（同配置单进程 socks→freedom；`tmp/review/memory-footprint.json`） | idle 工作集 x-rust **7.80 MiB** vs Xray 26.11.9 **21.90** / 1.8.20 **19.30** MiB；32 并发回显 8 s 期间峰值工作集 **11.43** vs **33.11 / 33.35** MiB；负载后私有提交 **5.09** vs **66.64 / 36.10** MiB（约 1/13、1/7）；二进制 **12.24 MiB**（12,835,328 B）vs **33.25 / 26.43** MiB（小 54–63%） |
| 稳定性（`20B0FA9E…`；13:14 构建未重跑） | 未修改的 `stability_smoke.py` 60 s：socks 582 请求 / vless 575 请求均 0 失败，RSS +84 / +232 KiB；150 s 长跑（25 req/s，包装器仅把监听端口移出 Windows 临时端口范围）socks 3439 / vless 3497 请求均 0 失败，RSS +288 / +432 KiB、平台化；更早 09:44 构建上 vless 50 req/s 因测试机临时端口耗尽失败 84 次（客户端侧）。**未做 72 小时实跑，未测长期泄漏** |

> 证据：CI 见 GitHub Actions run [49987247616](https://github.com/kaydencevioletvz39-cmd/X-Rust/actions/runs/49987247616)（复核快照在 `tmp/review/docs-gh-run-49987247616.json`）；本机原始数据在 `tmp/review/perf.md`、`memory-footprint.json`、`single-stream-diag.json` 与 `tmp/p5/perf-report.md` §9（均不入版本库）。
更早一次基线（2026-12-16，v0.1.1 标签后的 `74dbec2`，clippy 清零、policy/传输加固、XHTTP `stream-up`/`stream-one` 双向互通与 TLS 兼容性字段后），Windows + Rust 1.100.1（此时 `control_plane` 为 18 passed、`lib` 为 217 passed，已被上表取代；互通同样记录为 144/144）：

| 检查 | 结果 |
| --- | --- |
| `cargo test --lib` | **217 passed**（含 geosite/geoip 解析、source/sourcePort/localIP/localPort/protocol/user/attrs/balancerTag 路由、routing balancers（leastLoad/leastPing 无 observatory 回退）、bare 域名子串与尾点/大小写语义、ruleTag、routeOnly 目标拆分、sniffing 排除规则编译与 early_data/UDP 嗅探、无 Host 前缀 attrs、plain-HTTP 无条件 protocol/attrs、fallback 预读/桶继承/委托 failover/环检测、domainStrategy、freedom domainStrategy、HTTP/TLS sniff 解析与属性、selector/fallback/load-balance 出站、REALITY 回放/空闲超时/并发上限/dest 校验、RSA CertificateVerify 向量、KCP/XHTTP/TLS 缓存、policy、TLS 兼容字段、SS 动态用户、动态 flow 与 fallback 选择单测） |
| `cargo test --test integration` | **39 passed**（含域名/IPv6 目标、VLESS 动态用户 TCP+mux、Vision 流量计数、RSA 证书指纹客户端、mux 慢会话不阻塞、XrayR-rs 风格 tlsSettings、rejectUnknownSni、min/maxVersion、内联证书、cipherSuites、sniffing destOverride 与排除规则、VLESS/Trojan fallback（含 SNI 匹配）与 PROXY protocol、freedom domainStrategy/sendThrough、user 路由、attrs 路由） |
| `cargo test --test control_plane` | **18 passed**（含多用户逐用户流量计数、access log email、动态用户、mux 子流与 UDP 计数、policy 超时/单边关闭、空 clients 入站与 XrayR-rs 风格 AddUser 账户） |
| `cargo test --test p1_security` | **6 passed**（含 TLS 兼容字段接受/不支持项报错校验、VLESS/Trojan fallbacks 校验、sniffing 配置校验） |
| `cargo test --test robustness` | **13 passed**（恶意/畸形配置矩阵与线缆输入：嗅探/fallback/出站/路由非法配置、恶意 TLS/HTTP 载荷、不可达 fallback、分片 VLESS 请求、握手超时下不 panic 不挂起、无 Host 前缀 attrs 路由、plain-HTTP 无 sniffing 的 protocol/attrs、非 HTTP/TLS 流量无 200ms 嗅探等待） |
| `cargo fmt --all --check` | 通过 |
| `cargo clippy --locked --all-targets -- -D warnings` | 通过（无 `-A` 放行） |
| `tests/xray_interop.py --version both` | 主矩阵 **144/144**（1.8.20 72/72、26.11.9 72/72）；P1/P2/P3 追加块全部通过（P2 的 7 个 XHTTP 用例在 26.11.9 上双向通过，含 `stream-up`/`stream-one` 及 TLS 变体）；离线 REALITY 两个用例双向通过 |
| `scripts/verify_control_plane.py` | **16/16** 检查通过 |

### 互通矩阵覆盖

- **基础场景**（36 个场景 × 2 个方向，两个内核各跑一遍；由 `--version both --json` 驱动）：
  - VLESS：TCP、WS、TLS、WS+TLS、gRPC；直连 UDP over TCP / WS+TLS
  - VMess：TCP（AES）、WS（ChaCha20-Poly1305）、gRPC（ChaCha20-Poly1305）
  - Trojan：TLS、WS+TLS、UDP over TLS、UDP over WS+TLS
  - SOCKS5、HTTP 代理
  - Shadowsocks：AEAD-2017 四种与 2022 三种的 TCP/UDP；2022 多用户（master PSK + user PSK，AES-128/256，TCP/UDP）；经典 AEAD 多用户（TCP/UDP）
- **P1 追加**：VLESS+Vision+TLS、TLS fingerprint=chrome、TLS fingerprint=firefox（外部场景 × 2 方向）；VLESS+Vision+REALITY、Trojan+REALITY（外部场景，`dest` 为 `www.apple.com:443`，默认跳过；设置 `XRUST_INTEROP_REALITY=1` 且可访问该站点时才运行；也可用 `XRUST_INTEROP_REALITY_DEST=host:port` 指向本地 dest）。此外默认运行两个**离线 REALITY** 场景 `p1-offline-vless-vision-reality`、`p1-offline-trojan-reality`：`dest` 是 `tests/reality_dest` 的本地 Go TLS 1.3 服务（仅 X25519，`GODEBUG=tlsmlkem=0`），两个方向都跑；没有 Go 时回退到 Python 本地 TLS dest，只跑 x-rust-server 方向并 SKIP 另一方向。
- **P2 追加**：h2/http、XHTTP/SplitHTTP（packet-up、stream-up、stream-one，含 TLS；`stream-up`/`stream-one` 在 Xray 26.11.9 上双向互通）、gRPC multiMode、mKCP（含 header/seed 变体）、QUIC（含 security/header 变体，仅 v1.8.20）、DomainSocket（本地）、finalmask 的 TCP fragment/header-custom；按 Xray 版本自动跳过该版本已移除的传输。
- **P3 追加**：
  - Mux.Cool/XUDP：VLESS / VMess / Trojan 的 TCP 与 UDP（Xray 客户端开启 `mux.enabled`，x-rust 客户端同样开启）
  - VMess 直连 UDP：TCP、WS+TLS；VMess `security: "none"` 与 v1.8.20 的 TCP/UDP（v26 跳过）
  - Shadowsocks 2022 relay 服务端：Xray 客户端经 x-rust relay 到 x-rust final（AES-128 TCP/UDP、AES-256 TCP），以及 Xray relay 服务端 → x-rust 客户端
  - VLESS Encryption（仅 v26.11.9）：X25519 与 ML-KEM-768 两对密钥，双向通过，每方向连续两次连接（第二次走 0-RTT 票证恢复）；v1.8.20 没有 `vlessenc`，跳过并记录

补充说明：

- 传输测试每次传输 90000 字节随机化负载并逐字节比对；UDP 用例经 SOCKS5 `UDP ASSOCIATE` 发送两条数据报并由 UDP 回显服务器逐字节校验。
- Xray 侧使用 `freedom` 的 `finalRules: allow` 以允许回环目标；TLS 使用自签 ECDSA 证书，Xray 客户端用 `pinnedPeerCertSha256`（v26）或 `allowInsecure`（v1.8.20）信任该证书。
- Xray 的 Shadowsocks 入站默认只开 TCP，脚本在服务端 `settings.network` 中写入 `"tcp,udp"`；脚本给 Xray 进程设置 `XRAY_CONE_DISABLED=true`，让直连 UDP 用例不进入 Xray 的 cone/XUDP 全局 ID 模式。
- Xray v26.11.9 的配置解析器只接受 AEAD-2017 与 Shadowsocks 2022；legacy stream cipher 与 `none` 由本地集成测试验证。Xray 1.8.20 与 v26 都已移除 VMess legacy（alterId）与 `security: "none"`（v1.8.20 仍接受 `none`），因此 legacy VMess 只做服务端接收并由本地测试覆盖。
- P1–P3 追加块沿用旧版 `run_pair` 兼容层，使用所选内核中的第一个（`XRAY_BIN`）运行；`--version both` 时主矩阵跑两个内核，旧块只跑第一个。CI 额外用 `--version 26.11.9 … p1-` 跑一遍 P1 块（含离线 REALITY）；`vless-encryption` 这类仅 v26 支持的用例需要在 `--version 26.11.9` 下单独跑旧块。

`tests/xray_interop.py` 不会在 `cargo test` 中自动运行，它需要外部 Xray 二进制（`XRAY_BIN`、`XRAY_BIN_1_8_20`、`XRAY_BIN_26_11_9`，或 `--xray-bin` / `--xray-bin-1.8.20` / `--xray-bin-26.11.9`）：

- `--version auto`（默认）：给了哪个版本的环境变量就跑哪个版本；只有一个通用 `XRAY_BIN` 时跑一次，版本与配置语义由 `xray version` 的输出决定。
- `--version 1.8.20` / `--version 26.11.9` 强制指定；`--version both` 两个固定版本都跑。
- 每个场景两个方向各起一对进程，结果写入 JSON（`results[].ok` / `error` / `duration_ms`、按内核汇总的 `summary`），最后一行是 `XRAY_INTEROP_RESULT <json>`；退出码 0 表示全部通过。
- 端口分配会同时探测 TCP 与 UDP 可用性，并在遇到 `Address already in use` 时用新端口重试（主 harness 与旧 P1/P2/P3 块都重试），避免偶发端口竞争。

## 架构

```text
src/
├── main.rs            CLI：run / check / api
├── config.rs          Xray 风格 JSON 配置（serde）
├── address.rs         Address/Target；VMess/VLESS（1/2/3）与 SOCKS（1/3/4）两套地址编解码
├── stream.rs          BoxStream = AsyncRead + AsyncWrite + Send + Unpin
├── router.rs          域名/IP/端口/入站标签路由，geosite/geoip/regexp 匹配，domainStrategy
├── geodata.rs         geosite.dat / geoip.dat 解析（手写 protobuf）与资源查找
├── core.rs            实例构建、监听、入站握手、出站调度、双向转发、计数与 access 日志
├── accesslog.rs       Xray 兼容的 access/error 日志文件、时间戳、重开与轮转检测
├── stats.rs           计数器注册/查询/重置、online map（statsUserOnline）、policy 设置、转发路径的流量上报
├── metrics.rs         Xray expvar 兼容的 `/debug/vars` 导出（`metrics.listen` 监听与 `metrics.tag` 伪出站）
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

### 设计要点

1. **协议与传输分离**：代理协议只读写裸字节流，传输层负责 TCP/TLS/WS/HTTPUpgrade/gRPC 的包装，`core` 只处理“解析目标 → 选路 → 拨号 → 回包 → 双向转发”。
2. **按 Xray 的真实时序处理响应**：Xray 的 VLESS 和 VMess 响应头都会与第一份目标数据一起延迟发送。客户端不能先阻塞等待响应头，否则双方死锁；本实现把响应头校验/剥离放在读取路径上（`VlessResponseStream`、`ResponseHeaderStream`）。
3. **VMess AEAD 不做整段缓冲**：记录层在 `AsyncRead`/`AsyncWrite` 上流式处理，支持逐块补齐、认证长度、SHAKE128 长度掩码、全局填充和零长度结束记录。
4. **TLS/WS 等包装流的半关闭语义**：WebSocket 的 Close 是双向拆除，所以 `WsByteStream::poll_shutdown` 只 flush、不发 Close，避免单方向 EOF 提前终止反向数据；HTTPUpgrade 和原始 TCP 保留真实的半关闭。
5. **gRPC 不等待响应头**：客户端先启动上传泵，再异步等待 HTTP/2 响应头；下载泵显式调用 `RecvStream::flow_control().release_capacity`，否则 64 KiB 窗口用尽后会死锁。发送侧只在 h2 已授予的容量内读取下一块，避免积压。
6. **Shadowsocks UDP 带用户上下文**：服务端一次解密得到目标、负载和回复编码器（经典方法为 method/key，2022 为客户端会话 + 用户 PSK 的服务器会话），按（对端、目标、会话/用户）维护流；回复走同一编码器。
7. **Trojan UDP 按报文目标路由**：Trojan 关联（command 3）内的每个报文都带地址与端口；服务端按报文目标分别选路并维护 UDP 流，回包帧写入实际来源地址。
8. **REALITY 用自实现 TLS 1.3 握手**：rustls 0.23 不暴露 ClientHello random/session_id/扩展顺序，因此 REALITY 与指纹客户端使用自实现的 TLS 1.3 客户端（X25519 / X25519MLKEM768 + AES-GCM/ChaCha20 + HKDF）；REALITY 服务端同样自实现 TLS 1.3 握手以便按 Xray v26 行为发送 Ed25519 HMAC 证书。认证失败时不返回 REALITY 错误，而是把 ClientHello 及其后字节原样转发到 `dest`。
9. **Vision 只做 padding 层**：`VisionStream` 在 VLESS 头之后按 `UUID | command | content_len | padding_len | content | padding` 分帧；不做外层 TLS socket 解包，因此没有 Xray 的 direct/splice 直通模式，但可与 Xray 的 Vision 对端互通。
10. **Mux.Cool 是协议无关的流复用层**：VLESS（命令 3）、VMess（命令 3）与 Trojan（目标 `v1.mux.cool`）的入站握手只把 `v1.mux.cool` 交给 `core`，由 `mux::serve` 统一处理子流；客户端由 `MuxClient` 池复用一条 mux 连接并按 `concurrency` 限制并发子流。子流支持半关闭（发送 `End` 后仍可接收对端数据），UDP 子流按帧携带目标地址。
11. **VLESS Encryption 在 VLESS 头之前**：加密握手在传输层之上、VLESS 请求头之前运行，`core` 只负责在入站握手前/出站拨号后包一层；BLAKE3 的 `derive_key` 需要任意字节上下文，`vless_enc` 用 BLAKE3 压缩函数计算 context key 再交给 `blake3::hazmat`。
12. **控制面与转发路径解耦**：协议认证后把用户 email 写入 `Accepted.email`，转发路径只在 `relay_tracked` 的两个方向任务、`run_udp_flow` 的收发分支与 mux 子流里各加一次原子计数（`TrafficReporter::uplink/downlink`）；access 日志在选路之后、转发之前写一行（mux 子流同样写）。gRPC API 走独立的 `api` 入站（h2c），不进路由器。

## 未实现与已知限制

### 协议与功能范围

- **VLESS**：reverse 未实现。`flow: xtls-rprx-vision` 的 padding 模式已支持，但没有直通/拼接优化；Vision 不支持 UDP。VLESS Encryption 只实现 `native` 模式（`xorpub` / `random` 在配置阶段明确报错），只做 1-RTT 与 0-RTT 票证恢复（无 xdrive）。直连 UDP（命令 2 + 2 字节长度分帧）与 Mux/XUDP（命令 3，`v1.mux.cool`）均已实现。
- **VMess**：legacy（MD5 认证 / alterId）只做服务端接收（Xray 1.8.20 与 v26 都已移除，无法互通验证）；`security: "none"` 已实现（v26 已移除该模式，只能与 v1.8.20 互通）；legacy 不支持 UDP（命令 2）。
- **Trojan**：flow 扩展不可用——Xray v26.11.9 已移除 Trojan flow，配置中出现非空 flow 时本实现同样在启动前明确报错。密码认证、TCP 与 UDP（每报文独立目标地址、回复携带源地址）均已支持。
- **Shadowsocks**：2022 relay 服务端已实现（`clients[].address` / `port`，TCP 与 UDP；只支持 AES 两种方法，与 Xray 一致）；SIP003 外部插件（`plugin` / `plugin_opts`）已实现，仅转发 TCP。legacy stream 与 `none` 仍只支持单用户（Xray v26 已不接受这些方法）。
- **TUN / 透明代理**：无 Wintun/smoltcp 用户态协议栈；无 tproxy。
- **本地代理**：mixed 自动识别入站、Dokodemo-door（只支持作为 `api` 入站提供 gRPC；端口转发、followRedirect、REDIRECT/TPROXY 均未实现，其它 `dokodemo-door` 入站在 `check` 阶段报错）、HTTP 透明代理。
- **出站/控制面**：DNS 出站与 DNS 服务、loopback、URLTest（延迟探测）、observatory、反向代理。selector / fallback / load-balance 已实现基础委托（fallback 仅在 TCP dial 顺序尝试，UDP 取首个候选；selector 无 API 动态切换）。没有 Routing、Commander、Observatory、Reflection 服务。`handshake` / `connIdle` / `uplinkOnly` / `downlinkOnly` / `bufferSize`、全部统计开关（含 `statsUserOnline`）与 `metrics` 导出均已生效；它们的已知限制见下方「已知限制与注意事项」。
- **路由**：fake DNS、`ext:` 外部数据文件、`vlessRoute` / `process` / `localOS` / `webhook` 条件；sniffing 仅支持 TCP 首包 HTTP Host / TLS SNI（无 QUIC/BT/FakeDNS），因此 `protocol` matcher 仅能识别 `http` / `tls`，`attrs` 仅提供 HTTP 属性（`:method` / `:path` / `:host` 与请求头）。
- **UDP 范围**：已支持 SOCKS5 UDP ASSOCIATE（入站与出站）、freedom UDP、VLESS 直连 UDP、VMess UDP（command 2，逐记录一个数据报）、Trojan UDP（入站与出站，每报文携带独立目标地址，单个载荷上限 8192 字节，与 Xray 的 `maxLength` 一致）、Shadowsocks UDP（AEAD-2017、legacy stream、`none`、2022 单/多用户/relay）、Mux.Cool/XUDP 子流上的 UDP；HTTP 代理的 UDP 不存在。

### 传输与安全

- **传输**：Hysteria2、MASQUE、xdrive、XTLS Vision 的 finalmask 扩展（`udp` 侧 mask、`header-custom` 的 `transform` 表达式、`sudoku`/`xmc`/`noise`/`salamander` 等）未实现；XHTTP 的 `xmux`、`downloadSettings`、HTTP/3 与自定义 `xPaddingObfsMode` 未实现，且仅支持 HTTP/1.1。
- XHTTP `stream-up`/`stream-one` 已与 Xray 26.11.9 **双向互通**：X-Rust 客户端在每个 XHTTP 请求上带 `Connection: close`（与 Xray 客户端一致），Xray 服务端因此会持续读取上传流。Xray 1.8.20 的 `splithttp` 没有 `mode` 字段，所以这两个模式只在 Xray 26+ 上验证。
- Xray v1.8.20 的 `splithttp` 服务端即使配置了 TLS 也只提供明文 HTTP（Xray 自身客户端也报 `server gave HTTP response to HTTPS client`），因此 XHTTP+TLS 的互通只在 Xray v26 上验证；`mKCP`/`QUIC`/`h2` 则只在 v1.8.20 上验证（v26 已移除 QUIC 与 h2，v26 的 mKCP 不带 header/seed）。
- **安全层**：ECH 未实现；TLS 指纹为近似实现而非字节级 uTLS 复刻；自实现 TLS 1.3 客户端支持 ECDSA P-256/P-384、Ed25519 与 RSA-PSS（`rsa_pss_rsae_*` / `rsa_pss_pss_*`）证书的 CertificateVerify；`allowInsecure` 只跳过证书链校验，仍验证握手签名。REALITY 的 `xver` 1/2（PROXY protocol）、unix `dest`、`mldsa65Seed`/`mldsa65Verify` 未实现，配置时明确报错；REALITY 服务端的未认证/probe fallback 已改为连接 dest 并流式回放真实 server flight（mirror 中继有全局 512 并发上限与 300 秒空闲超时，无活动才关闭）；已认证的 REALITY 客户端仍使用自造 server flight（未实现抓取并改写 dest flight），抗主动探测能力仍弱于 Xray 官方实现；Vision 不支持 UDP，也没有 direct/splice。

### 已知限制与注意事项

- **UDP**：Xray 默认把 UDP 包进 Mux.Cool/XUDP，需设置 `XRAY_CONE_DISABLED=true` 才会发送直连 VLESS/Trojan UDP（互通脚本已设置）。Xray 的 XUDP 全局 ID（cone 模式）在服务端被忽略：每个 mux 连接独立维护会话，回包仍走对应子流。
- **Mux.Cool**：`xudpProxyUDP443` 默认 `reject`；`mux.concurrency` 为 0 时取 8（Xray v1.8.20 语义；v26 客户端会把它提升到 128，本实现不跟随）；`xudpConcurrency > 0` 时 UDP 使用独立连接池。mux 只支持 VLESS / VMess / Trojan 出站，其它协议开启 mux 会在配置阶段报错；VLESS 的 `flow: xtls-rprx-vision` 与 mux 不能同时使用。服务端在收到对端 `End` 后只关闭目标写方向，继续转发响应直到目标关闭；与 Xray 互通时若本地先半关闭，回包可能被 Xray 丢弃（互通脚本不做半关闭）。
- **VLESS Encryption**：只实现 `native` 模式；只支持 1-RTT 与 0-RTT 票证恢复，不实现 xdrive（`testpre`）与 VLESS reverse；`encryption`/`decryption` 的 padding 规则、秒数、多公钥链（relay）按 Xray v26 语法解析。0-RTT 票证缓存在客户端实例内，服务端按票证记录已用 nonce（防重放）并在过期后清理。**已修复的缺陷（P5 fuzz 定向探针动态复现，lead 落地修复）**：`PaddingSpec::parse` 原先对 padding 规则的 `max_len` 做未检查的 `i64` 累加。构造约 249 KB 的配置串（合法密钥 + 首段 `100-35-35` + 9224 条 `.50-0-0.1-0-999999999999999`）时，开启溢出检查的构建（debug、`cargo test`、fuzz harness）下 `ClientInstance::parse` / `ServerInstance::parse` 会 panic `attempt to add with overflow`；关闭溢出检查的 release 构建下累加回绕为负，超限的 padding 规格被静默接受（输入来自本地配置，不是远程未认证流量）。现已改为 `i128` 累加并拒绝负值或超过 `1 << 30` 的单个数值（`rand_between` 改用 `checked_sub` / `saturating_add`，服务端票证秒数限制在 `0..=65535`），`chance > 100` 与 `from > to` 仍按 Xray 语义接受；新增两个回归单测。`tmp/p5/fuzz-report.md`（13:05 版）记录的是修复前状态，修复细节见 `docs/P5_REPORT.md` §3.2。
- **Shadowsocks**：经典多用户仅支持 AEAD-2017；legacy stream cipher 与 `none` 只支持单用户；2022 多用户入站仅支持 AES 两种方法（chacha20 多 PSK 不支持，与 Xray 一致）；2022 relay 服务端只支持 AES 两种方法，TCP 转发时会把客户端盐值与固定头合并为一次写入以满足下一跳的单次读取握手（SIP022 §3.1.3），UDP 转发时用下一跳 PSK 重新加密 16 字节包头并原样回传下一跳的响应；SIP003 插件只转发 TCP，UDP 会在配置阶段或拨号时明确报错，插件进程随 `Running` 存活并在退出时终止；2022 TCP 盐值防重放缓存保留 60 秒，2022 UDP 服务端按会话维护 2048 个包序号的滑动重放窗口。
- **HTTP 入站**：普通 HTTP 请求按 `Content-Length` / `Transfer-Encoding: chunked` 帧边界转发，客户端 keep-alive 时对同一目标复用上游连接（目标变化时重新拨号）；`UntilClose` 响应（无长度、非 chunked）会在响应结束后关闭客户端连接。HTTPS 必须走 `CONNECT`；不支持 HTTP/2 入站，也不支持 `CONNECT` 之后的 HTTP/2。
- **路由**：`AsIs`（默认）只对目标地址本身做匹配；`IPIfNonMatch` / `IPOnDemand` 会用系统解析器解析域名后再按 IP 规则匹配（解析失败按无匹配处理）。
- **连接限制**：入站握手阶段（传输层 + 协议层）有并发上限（512）与 `policy.levels."0".handshake` 超时（**默认 60 秒**，与 Xray 的 `SessionDefault` 一致；协议层与传输层各自计时一次；写 `0` 禁用）；已建立的连接不占握手名额。`connIdle` 默认 300 秒、`uplinkOnly` / `downlinkOnly` 默认各 1 秒，写 `0` 分别禁用。mux 子流中单个不读取数据的会话在通道满时会被关闭（发送 `End`），不会阻塞同一条 mux 连接上的其它会话。`bufferSize` 只作用于 TCP 中继（UDP 与 mux 子流使用固定缓冲），上限 1024 KiB。
- **控制面**：`log.access` / `log.error` 按 Xray 的 `YYYY/MM/DD HH:MM:SS` 格式写 UTC 时间（Xray 写本地时间，字段布局相同）；`error` 日志是 tracing 的格式化输出（没有 Xray 的 `[Info]/[Warning]` 标签与 `[PID]` 前缀）。access 日志的 `email:` 与 `user>>>{email}>>>traffic>>>...` 计数器按认证用户归属（VLESS/VMess/Trojan/Shadowsocks，含多用户、动态用户、UDP 与 mux 子流）；单用户入站配置了 email 时作为兜底；Socks/HTTP 入站没有用户身份。UDP 流量（VLESS/VMess/Trojan/Shadowsocks/mux 子流）按载荷字节计入 uplink/downlink。**计数默认关闭**：`stats` 段存在但不写 `policy` 统计开关（或开关为 `false`）时不产生任何 `traffic` 计数器，access 日志的 `email:` 不受影响。gRPC API 只监听明文 h2c，没有 TLS、没有 Reflection；`HandlerService` 只支持用户增删，`AddInbound`/`RemoveInbound` 等操作返回 `UNIMPLEMENTED`；`GetSysStats` 的 Go 运行时字段为 0。
- **在线用户（statsUserOnline）**：默认关闭，需 `stats` 段 + `policy.levels."0".statsUserOnline: true`。只跟踪通过认证的入站会话（VLESS / VMess / Trojan / Shadowsocks，含 UDP 会话与 mux 会话本身），按来源 IP 做引用计数，会话结束（连接 drop，mux 以整条会话计）即移除该 IP；来源为回环地址（`127.0.0.1`、`[::1]`、`::1`）的连接不计入，因此本机回环测试看不到在线 IP，需要经非回环地址接入。`last_seen` 是该 IP 最近一次登记新会话的 Unix 秒（同一 IP 再建会话时刷新，不随流量更新）。无用户身份的 Socks / HTTP 入站不产生在线记录。**`GetAllOnlineUsers` / `onlineusers` 返回的是 online map 的名字（`user>>>{email}>>>online`），不是裸 email**——与 Xray 语义一致；`GetUsersStats` / `usersstats` 的 `email` 字段才是裸 email。`user>>>{email}>>>online` 是 online map，不出现在 `GetStats` / `QueryStats` 的计数器里，也不会出现在 `/debug/vars` 的 `stats` 中。
- **metrics 导出**：只实现 `GET /debug/vars` 的 JSON 形状（`cmdline`、`observatory: null`、`stats.{inbound,outbound,user}`）。**不提供** Go 运行时的 `memstats`、`num_goroutine` 等基础键，也没有 `/debug/pprof/*`（未命中路径返回 404，非 GET 方法返回 405；查询串被忽略，`GET /debug/vars?x=1` 同样返回 200）；`observatory` 恒为 `null`（未实现 observatory）。`stats` 只包含 `kind>>>tag>>>traffic>>>direction` 形式的已注册计数器，是否出现取决于 `policy` 开关与 `stats` 段；计数器在首次有非零流量时注册，之后即使被 reset 为 0 仍以 0 出现；未启用任何统计开关时三个分组都是空对象。响应附带 `Connection: close`，每个连接只回答一个请求，请求头超过 16 KiB 或 10 秒无完整请求头即放弃。`metrics.tag` 作为伪出站只服务 TCP（UDP 路由到它会报错）；`listen` 端点是明文 HTTP，没有鉴权，应只绑定回环或受信地址。
- **安全审计**：未经独立安全审计。协议实现以互通性为首要目标，未做侧信道加固、内存清零、限速等抗滥用设计（VMess 有 120 秒时间窗和已见 AuthID 过滤）。
- **clippy**：`cargo clippy --locked --all-targets -- -D warnings` 已清零（全仓无告警），CI 直接以 `-D warnings` 运行、不再用 `-A` 放行任何 lint；出现新告警即门禁失败。
- **归属声明**：本项目与 XTLS/Xray-core、xray-rust 项目没有隶属关系。测试向量和协议细节参考了 Xray-core 与 xray-rust（MPL-2.0）；详见 `tests/fixtures/README.md`。

**后续优先级建议**：Vision 直通/拼接、ECH、TUN、WireGuard。

## 工程化：CI、发布与基准

- `.github/workflows/ci.yml`：
  - `rustfmt`：`cargo fmt --all --check`
  - `clippy`：`cargo clippy --locked --all-targets -- -D warnings`（无 `-A` 放行，告警即失败）
  - `test`（**v0.2.0 起 ubuntu / windows**；此前含 macOS，历史 CI run 中的 `Test and build (macos-latest)` 即由此而来，自放弃 macOS 的提交起移除）：`cargo test --lib`、`--test integration`、`--test control_plane`、`--test p1_security`、`--test robustness`、debug/release 构建、Python 辅助脚本语法、`scripts/verify_control_plane.py`
  - `interop`（ubuntu）：下载 Xray-core v1.8.20 与 v26.11.9 官方发布包，跑完整互通矩阵；用 `setup-go` 提供 Go 以运行离线 REALITY dest（`tests/reality_dest`），并额外用 `--version 26.11.9 … p1-` 跑一遍 P1 块、用 `xhttp` 过滤跑一遍 XHTTP 块（含 `stream-up`/`stream-one` 双向）
  - `audit`（ubuntu）：`cargo deny --color never check`（advisories / bans / licenses / sources，`deny.toml`、`ignore = []`）+ `cargo audit --color never --deny warnings`，工具钉在 cargo-deny 0.22.3 / cargo-audit 0.23.0
  - `fuzz-smoke`（ubuntu + windows，稳定版）：构建 `fuzz_smoke` 并每目标 50,000 输入（确定性冒烟）
  - `fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2）：对 `cargo +nightly fuzz list` 的 6 个目标逐个 `cargo fuzz run … -- -max_total_time=20 -runs=200000 -max_len=8192 -timeout=10`，失败时上传 `fuzz/artifacts/` 与 `fuzz/corpus/`
  - run 49987247616（`301d4db`）与 run 49999808090（`134b792`）上，以上 job 连同当时仍存在的 `Test and build (macos-latest)` 共 10 个全部 success。**放弃 macOS 的提交之后**：`test` 矩阵只保留 ubuntu / windows，job 总数变为 9 个（rustfmt、clippy、Test and build ubuntu、Test and build windows、Dependency audit、Parser fuzz smoke ubuntu、Parser fuzz smoke windows、Xray-core interop、cargo-fuzz smoke）；**最终发布提交 `af364ed`：run 50014687815（分支 push）与 run 50014723151（tag push）均 9/9 job 全部 success**
- `.github/workflows/release.yml`：**v0.2.0 起只构建并发布 5 个预编译资产（Linux ×3 + Windows ×2；macOS 自 v0.2.0 起不再支持）**。推送 `v*` 标签，或 `workflow_dispatch`（`dry_run` 默认 true 的 dry-run），触发流水线：

  | 资产 | Rust target | 构建方式 |
  | --- | --- | --- |
  | `x-rust-linux-amd64` | `x86_64-unknown-linux-musl` | `cross`（静态 musl） |
  | `x-rust-linux-arm64` | `aarch64-unknown-linux-musl` | `cross`（静态 musl） |
  | `x-rust-linux-armv7` | `armv7-unknown-linux-musleabihf` | `cross`（静态 musl） |
  | `x-rust-windows-amd64.exe` | `x86_64-pc-windows-msvc` | 原生 `cargo build` |
  | `x-rust-windows-arm64.exe` | `aarch64-pc-windows-msvc` | 原生 `cargo build` |

  Linux 三个资产是静态 musl 二进制，与 XrayR-rs `install.sh` 下载的 `x-rust-linux-<arch>`（`amd64` / `arm64` / `armv7`）同名，可直接被其安装脚本使用。流水线的 job：
  - `validate`：校验 tag 与 `Cargo.toml` 版本一致、`docs/release-notes/v<version>.md` 存在（手写发布说明为必需）；对 `0.x` 版本自动置 `prerelease=true`、`make_latest=false`（正式版则 `prerelease=false`、`make_latest=true`）。
  - `build`：上述 5 个 target 的矩阵（`timeout-minutes: 45`）；每个 job 上传一个以资产名命名的 artifact，`if-no-files-found: error`。
  - `verify`：`needs: build`、`if: always()`，聚合 artifact 并检查**恰好 5 个非空资产、名字与上表完全一致、无多余资产**；任一构建失败或被取消都会让 `verify` 失败（不再出现"缺资产却绿灯"的部分成功）。
  - `release`：`needs: [verify, validate]`，仅当 tag push、非 dry-run 且 `verify` success 时运行；**发布前再次校验恰好 5 个非空资产**；说明取自 `docs/release-notes/<tag>.md`（`body_path`），标题 `X-Rust <tag>`，`prerelease` / `make_latest` 取自 `validate` 输出，`fail_on_unmatched_files`。
  - **状态（已发布）**：annotated tag `v0.2.0`（`432c170` → `af364ed`）的 release run **`50014723025` success**（2026-12-17T08:54:05Z 起，3m21s）：`validate` success（`prerelease=true`、`make_latest=false`）→ 5 个构建 success → `Verify the 5 release assets` success → `Publish GitHub Release` success。Release **`v0.2.0`**（名称 `X-Rust v0.2.0`）已发布为 **Pre-release**（`draft=false`，published 2026-12-17T08:57:20Z，发布者 `github-actions[bot]`），附件恰好 5 个：`x-rust-linux-amd64` 13,082,336 B、`x-rust-linux-arm64` 11,193,408 B、`x-rust-linux-armv7` 10,537,212 B、`x-rust-windows-amd64.exe` 14,278,144 B、`x-rust-windows-arm64.exe` 12,238,848 B；各附件的 `sha256` 摘要见 [docs/P5_REPORT.md](docs/P5_REPORT.md) §9.6。GitHub 的 `releases/latest` 仍为 `v0.1.2`（非 prerelease），即 `v0.2.0` 是 Pre-release、没有顶替 Latest。
  - **历史**：`v0.1.0`/`v0.1.1`/`v0.1.2` 及 `301d4db`、`134b792` 时代的 `release.yml` 曾把 macOS 两个 target 列入矩阵（共 7 个资产名字）。`v0.1.1` 成功产出全部 7 个资产（最后一个带 darwin 的版本）；`v0.1.2` 因两个 macOS job 无 runner 被取消只发出 5 个资产；`v0.2.0` tag 首次指向 `134b792` 的 run `50000928580` 同样因 macOS runner 长期排队（attempt 1 13:28–13:43Z、attempt 2 16:28–16:43Z 均被取消）而失败。同期 dry-run run `49999879115`（`workflow_dispatch`，`134b792`）曾 7/7 构建成功（darwin-amd64、darwin-arm64 均 success，verify 通过、Publish 按 dry-run 设计 skipped），证明 macOS 代码可编译，问题是 GitHub 托管 macOS runner 的可用性——这是自 v0.2.0 起放弃 macOS 的原因。详见[支持平台](#支持平台)。
- `scripts/verify_control_plane.py`：只用构建好的 `x-rust` 验证 XrayR-rs 风格配置的 `check`/`run`、access 日志（用 XrayR-rs 解析器的 Python 移植断言字段）、`x-rust api` 的统计读取/reset 与 `RestartLogger`、`AlterInbound` 的 `AddUser`/`RemoveUser`（对实现了 `UserStore` 的 VLESS 入站返回成功）以及 `--version`，共 16 项检查。
- `scripts/bench.py`：回环吞吐（单流 + 并发）与连接建立延迟（p50/p95/p99），输出 `BENCH_RESULT <json>`。
- `scripts/stability_smoke.py`：持续建连/回显并采样 RSS，默认 72 小时，可用 `--seconds` 缩短为冒烟。注意：在 Windows 默认动态端口范围较小（如 1024–15000）的机器上，脚本用 `bind(0)` 选的监听端口可能与客户端临时端口冲突，且高频短连接长跑会耗尽临时端口——这只影响压测客户端，不是 x-rust 报错；高频长跑请降低频率或使用非临时端口段。
- **P5 新增的工程化产物**（2026-12-17，已随 v0.2.0 提交于 `feat/p5-hardening` @ `301d4db` 并在 CI run 49987247616 通过；详细结果见 [docs/P5_REPORT.md](docs/P5_REPORT.md)）：
  - `scripts/bench_compare.py`：x-rust 与真实 Xray-core 的对等回环基准（相同 SOCKS→freedom 配置、同一个 echo 与压测器、7 轮交替引擎顺序取中位），输出 `BENCH_COMPARE_RESULT <json>`，按 DoD 判定单流吞吐 / 32 并发吞吐 / p50 连接延迟；只覆盖明文 SOCKS→freedom，不代表 TLS/REALITY/Vision 场景。
  - `deny.toml` + CI `audit` job：`cargo-deny 0.22.3`（advisories / bans / licenses / sources，`ignore = []`，禁止 OpenSSL/native-tls）+ `cargo-audit 0.23.0 --deny warnings`。首次审计的 2 条 advisory（`curve25519-dalek 4.1.3` RUSTSEC-2026-0620、`rustls-pemfile 2.2.0` RUSTSEC-2025-0134）已通过依赖升级根治：`x25519-dalek 3.0.0 → curve25519-dalek 5.1.0`、移除 `rustls-pemfile` 改用 `rustls::pki_types::pem::PemObject`；`rust-version` 随之升到 1.85。
  - `fuzz/` + CI `fuzz-smoke`（ubuntu + windows，稳定版确定性冒烟，每目标 50,000 输入）与 `fuzz`（ubuntu + nightly + cargo-fuzz，每目标 20 秒 / 200,000 runs 上限）job：6 个 cargo-fuzz 目标（`sniff`、`http_framing`、`http_authority`、`address_targets`、`mux_read_frame`、`vless_enc_parse`）与共享 harness crate `x-rust-fuzz-harness`（含 `fuzz_smoke` 二进制）。本机 Windows 不能构建 libFuzzer，本机只做确定性冒烟与 `cargo +nightly check`；**libFuzzer 已在 CI（ubuntu）真实跑通：6 个目标共 1,152,077 次输入、0 崩溃，新增语料 1,876 个单元**（`mux_read_frame` 152,077 次达 20 s 时限，其余 5 个各 200,000 次达上限；`vless_enc` padding 溢出缺陷由人工定向探针发现并已修复，其复现输入目前只在 Rust 单测中，未加入 fuzz 语料）。
  - **P5 状态 / v0.2.0 预览版**：控制面补齐（metrics / statsUserOnline / policy 默认值）、依赖审计、fuzz 目标与 CI 门禁、对等基准、内存/体积对比与短时稳定性冒烟已落地；`301d4db` 与 `134b792` 上 CI 10/10 通过（含当时的 macOS 测试），最终发布提交 `af364ed` 的 CI 为 9/9（run 50014687815 / 50014723151），`v0.2.0` 的 release run `50014723025` success：5 个资产齐全、`verify` 与 `Publish` 成功（Pre-release，`make_latest=false`）。**仍未解决 / 未完成**：VLESS 服务端（Xray 作客户端 → x-rust 作服务端）间歇性约 15.5 s 超时待排查；单流吞吐在 13:14 构建两轮全过但跨时刻不稳定（12:51 同代码 0.664x / 0.622x），DoD 第 4 条不作稳定通过结论；外部独立安全评审、72 小时稳定性实跑、真机 CDN 与抗主动探测评估未做；发布流水线已改为 **5 资产（Linux ×3 + Windows ×2）**，自 v0.2.0 起放弃 macOS 支持；v0.2.0 的发布记录（run 50014723025、5 个资产大小与 GitHub 计算的 SHA-256）见 [docs/P5_REPORT.md](docs/P5_REPORT.md) §9 与 [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) §7。**1.0 尚不具备发布条件。**

## License

MPL-2.0。见 [LICENSE](LICENSE)。
