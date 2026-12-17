# X-Rust 项目规划

> 用 Rust 实现一个与 Xray-core 协议字节级互通、可沿用现有配置与客户端/服务端生态的新内核。
> 参照基线：锁定某个 Xray-core 版本（建议最新稳定版并记录 commit），所有“兼容”以该版本的源码和实测为准。

## 1. 目标与非目标

### 目标

1. **协议互通**：新内核的客户端能被 Xray-core 服务端识别，新内核的服务端能被 Xray-core 客户端连接。
2. **配置兼容**：尽量直接运行现有 Xray JSON 配置；不支持的字段显式报错，不静默降级。
3. **功能覆盖**：入站、出站、传输层、安全层、路由、DNS、观测、系统特性分阶段全覆盖。
4. **质量**：内存安全（在 Rust 允许的范围内）、可审计的密码学实现、可复现的性能数据。
5. **平台**：Linux 优先（服务端 + 透明代理），随后 Windows；**macOS 原列为后续目标，但自 v0.2.0 起放弃（2026-12-17 决定：GitHub 托管 macOS runner 长期不可用，v0.1.1 是最后一个带 darwin 资产的版本；详见 §10.1 与 README「支持平台」）**；移动端通过库 + FFI 作为后续阶段。

### 非目标

- 不做 GUI、订阅管理、节点分享格式转换。
- 不重新发明密码学原语，只使用成熟 crate 或上游已审计实现。
- 不承诺复制 Xray 的所有内部调试接口和实验性/已弃用特性；以“兼容矩阵”明确列出覆盖与缺口。

## 2. 范围分层

### L1 代理协议

| 协议 | 入站 | 出站 | 难点 |
|---|---|---|---|
| VLESS | ✓ | ✓ | Vision flow、VLESS Encryption（mlkem768x25519plus）、fallback、UDP |
| VMess | ✓ | ✓ | AEAD 头、时间窗口、请求/响应头、分块流、旧版兼容 |
| Trojan | ✓ | ✓ | SHA224 密码、请求头、UDP associate、fallback、TLS 伪装 |
| Shadowsocks | ✓ | ✓ | 传统流密码（仅兼容）、AEAD、2022（blake3 会话与填充） |
| SOCKS | ✓ | ✓ | SOCKS4/4a/5、用户名密码认证、UDP ASSOCIATE |
| HTTP | ✓ | ✓ | CONNECT、普通 HTTP 代理、认证头 |
| WireGuard | ✓ | ✓ | NoiseIK、用户态 TCP/IP 栈、密钥与 AllowedIPs |
| Dokodemo-door | ✓ | — | REDIRECT/TPROXY、followRedirect、超时 |
| Freedom | — | ✓ | 直连、域名策略、fragment/noises |
| Blackhole / Loopback | — | ✓ | 丢弃 / 回环 |
| DNS | — | ✓ | 旧式 DNS 出站兼容 |

### L2 传输层

- RAW / TCP（含 HTTP 头伪装及自定义头）
- WebSocket（Host/Path/自定义头、early data、permessage-deflate）
- HTTP/2（h2、host/path、TLS 或 h2c）
- gRPC（gun / multi 两种模式，精确的 HTTP/2 帧与 gRPC 封装）
- HTTPUpgrade
- XHTTP / SplitHTTP（auto、stream-one、stream-up、packet-up；xmux；CDN 场景）
- mKCP（header 混淆类型、seed、拥塞控制）
- Domain Socket
- QUIC（若基线版本仍保留，实现为 legacy 可选特性；若上游已移除则记录为不支持）

传输层当前实现状态（见 README 能力表）：RAW/TCP、WS、HTTPUpgrade、gRPC（含 `multiMode`）、h2（仅 Xray v1.8.x）、XHTTP/SplitHTTP（HTTP/1.1：`auto`/`packet-up`/`stream-up`/`stream-one`）、mKCP（`header`/`seed`，无 FEC）、QUIC（仅 Xray v1.8.x）、DomainSocket、`finalmask.tcp` 的 `fragment`/`header-custom` 已实现并离线校验；`xmux`、XHTTP over HTTP/2/HTTP/3、Hysteria2、MASQUE、finalmask 的 UDP 侧及其余 mask 类型仍未实现。

### L3 安全层

- TLS 1.2/1.3：证书校验、SNI、ALPN、pinned cert、系统根证书、会话恢复
- uTLS 指纹模拟（Chrome/Firefox/Safari/iOS/Android/Edge/随机等）
- REALITY（客户端与服务端；shortId、spiderX、target/dest，跟进基线版本新增的后量子校验字段）
- XTLS Vision（padding、splice；Linux 下零拷贝）
- VLESS Encryption（native 模式已实现，见 `src/protocol/vless_enc.rs`；xorpub/random 与 xdrive 未实现）
- none

**P1 当前实现状态（2026-12-16）**：

- TLS：rustls 标准栈 + 自实现 TLS 1.3 客户端（用于 `fingerprint` / REALITY）；支持 `pinnedPeerCertSha256`、`allowInsecure`（兼容 Xray 1.8.x）、SNI、ALPN。
- REALITY：服务端与客户端均实现，支持 X25519 / X25519MLKEM768、shortId/serverNames/maxTimeDiff/minClientVer/maxClientVer，认证失败回落 `dest`；`xver` 1/2、unix dest、mldsa65 字段未实现并明确报错。
- XTLS Vision：`flow: xtls-rprx-vision` padding/unpadding 已实现并与 Xray 互通；direct/splice 直通模式未实现。
- uTLS 指纹：chrome/firefox/ios/safari/android/randomized 的 ClientHello 布局（扩展顺序、GREASE、ALPN、签名算法）近似实现，非字节级复刻。
- ECH：未实现，配置非空时在 `check` 阶段明确报错。

### L4 核心功能

- 路由：domain/ip/port/source/inboundTag/network/protocol/attrs 等规则，geosite/geoip，ext 文件，domainMatcher
- 均衡器：roundRobin、leastPing、leastLoad；Observatory / BurstObservatory
- DNS：UDP/TCP/DoH/DoQ、hosts、查询策略、fallback、缓存、tag、FakeDNS
- Sniffing：HTTP、TLS、QUIC；routeOnly、override
- Mux.Cool / XUDP（已实现，见 `src/protocol/mux.rs`）
- Fallbacks
- sockopt：mark、interface、TFO、拥塞控制、Happy Eyeballs、MPTCP、transparent（tproxy）、acceptProxyProtocol 等
- Policy / levels —— 完成（P4 起，P5 补齐并默认值对齐 Xray）：`levels."0"` 的 `connIdle`（默认 300 s）、`handshake`（默认 60 s）、`uplinkOnly` / `downlinkOnly`（默认各 1 s）、`bufferSize`（KiB，0=默认 32 KiB）与统计开关 `statsUserUplink/Downlink/Online`、`system.statsInbound*/statsOutbound*` 全部生效；所有统计开关缺省为 `false`（与 Xray 一致）；用户只能使用 level 0（其它 level 被忽略）
- 反向代理（reverse 的 bridge/portal）
- Stats / Metrics / gRPC API —— 完成（P4 起，P5 补齐在线统计与 Metrics）：`StatsService` 的 `GetStats` / `QueryStats` / `GetSysStats`，P5 新增 `GetStatsOnline` / `GetStatsOnlineIpList` / `GetAllOnlineUsers` / `GetUsersStats`；`HandlerService.AlterInbound`（仅 `AddUserOperation` / `RemoveUserOperation`）、`LoggerService.RestartLogger`；计数器名与 Xray 一致（`user>>>{email}>>>traffic>>>uplink|downlink`、`inbound>>>{tag}>>>...`、`outbound>>>{tag}>>>...`）与 online map `user>>>{email}>>>online`；Metrics 导出（`src/metrics.rs`，`metrics` 段 `{tag, listen}`，`GET /debug/vars` 的 expvar 形状 `stats.{inbound,outbound,user}`，不含 Go 运行时 `memstats`/pprof，`observatory` 恒 `null`）。仍未实现：`RoutingService`、`Commander`、`ObservatoryService`、gRPC Reflection；动态用户的协议侧实现依赖各协议 inbound 实现 `UserStore`（契约在 `src/protocol/users.rs`）
- 日志与访问日志 —— 完成（P4）：`log.access` / `log.error` 文件（Xray 行格式，XrayR-rs 解析器可读）、`log.loglevel` 与 `RUST_LOG`、日志轮转自动重开、`SIGHUP` 与 `LoggerService.RestartLogger` 重开

### L5 配置与运维

- Xray JSON 字段名、默认值、校验规则与错误提示
- geoip.dat / geosite.dat protobuf 读取
- CLI：run、-test、-version、-format 等常用能力 —— 部分完成（P4 起，P5 扩充 `api`）：`run`、`check`（= `-test`）、`--version`、`api`（`statsquery` / `statsget` / `statssys` / `adduser` / `removeuser` / `restartlogger`，P5 新增 `statsonline` / `onlineiplist` / `onlineusers` / `usersstats [--include-traffic] [--reset]`，自写 h2c gRPC 客户端）；没有 `-format`
- 与 Xray 相同的监听、再加载/关闭行为（按基线能支持的范围）

## 3. 架构设计

### 3.1 Workspace 布局

```text
x-rust/
├─ Cargo.toml                  # workspace
├─ crates/
│  ├─ core/                    # 配置模型、会话上下文、Dispatcher、错误、统计
│  ├─ net/                     # dialer/listener、sockopt、splice、tproxy、sniffer
│  ├─ transport/               # raw、ws、h2、grpc、httpupgrade、xhttp、kcp、ds
│  ├─ security/                # tls、utls、reality、vision、vless-encryption
│  ├─ proxy/                   # vless、vmess、trojan、shadowsocks、socks、http、wireguard、freedom...
│  ├─ router/                  # 路由、geo、balancer、observatory、dns、fakedns、reverse
│  ├─ api/                     # gRPC API、stats、metrics
│  ├─ cli/                     # 二进制入口 x-rust
│  └─ testkit/                 # 互通测试辅助
├─ docs/specs/                 # 每个协议/传输的规格笔记与抓包向量
├─ tests/interop/              # 与真实 Xray-core 的互通矩阵
└─ xtask/                      # 构建、抓包、基准任务
```

### 3.2 核心抽象

```rust
// 入站：接受连接并产出代理请求
trait Inbound {
    async fn accept(&self, ctx: SessionCtx) -> Result<ProxyRequest>;
}

// 出站：拨号并返回可读写链路
trait Outbound {
    async fn dial(&self, ctx: SessionCtx, dest: Destination) -> Result<Link>;
}

// 传输：负责握手后的字节流
trait StreamTransport {
    async fn dial(&self, ctx: &SessionCtx, target: &Target) -> Result<Box<dyn AsyncStream>>;
    async fn listen(&self, ...) -> Result<Box<dyn TransportListener>>;
}

// 安全层：包装传输
trait Security {
    async fn wrap_client(&self, inner: Box<dyn AsyncStream>, host: &str) -> Result<Box<dyn AsyncStream>>;
    async fn wrap_server(&self, inner: Box<dyn AsyncStream>) -> Result<(Box<dyn AsyncStream>, TlsInfo)>;
}

// 双向链路，同时承载 TCP 流和 UDP 数据报
struct Link {
    // AsyncRead + AsyncWrite + close / abort / UDP send/recv
}
```

### 3.3 数据流

```text
监听/入站
  → 安全层解密（TLS/REALITY/XTLS）
  → 传输层解帧（WS/H2/gRPC/XHTTP/KCP…）
  → 入站协议解析（VLESS/VMess/Trojan/SS/WireGuard…）
  → Sniffer / FakeDNS 还原目标
  → Dispatcher
      → Router 选 outbound 或 balancer
      → Outbound: 安全层 → 传输层 → 协议头 → 目标
  → 双向拷贝（能 splice 时走 splice）
```

关键实现原则：

- 每个连接一个 Tokio task，使用取消令牌实现优雅关闭。
- 缓冲使用 `BytesMut`/对象池，避免频繁分配；TLS 记录层之后可 vectored IO。
- 在“两端都是明文 TCP 且中间没有安全层或仅 Vision splice 条件满足”时使用 `splice`；其余场景用 `copy_bidirectional`，保证正确性优先。
- 解析器全部无 panic，长度字段、UTF-8、UUID、时间戳都做边界检查。
- 密钥、密码、会话 ID 使用 `zeroize`；比较使用常量时间函数。
- 错误携带协议阶段与上下文，默认日志不输出任何密钥或完整凭据。

### 3.4 关键技术选型（初版，PoC 后定稿）

| 方向 | 候选 crate | 说明 |
|---|---|---|
| 运行时 | tokio | 多线程 runtime、time、net |
| TLS | rustls | 普通 TLS 客户端/服务端，证书校验 |
| uTLS/REALITY | boring（BoringSSL）、rustls fork 或自研 ClientHello 层 | 需精确控制扩展顺序、GREASE、指纹；**P0 必须做 PoC 后决策** |
| QUIC | quinn | 若需要 QUIC 传输/DoQ |
| HTTP | hyper、h2、http、http-body-util | H2、XHTTP、HTTPUpgrade 的基础 |
| WebSocket | tokio-tungstenite 或自研薄封装 | 需 early data、表单头控制，必要时自研 |
| gRPC/Protobuf | prost、tonic（或直接用 h2 + 手写 gRPC 帧） | 优先保证 Xray 的路径和方法名/帧格式精确兼容 |
| DNS | hickory-dns / hickory-proto | DoH/DoQ/递归解析 |
| WireGuard | boringtun + smoltcp / netstack-smoltcp | 协议栈与用户态 TCP/IP 分离实现 |
| 密码学 | RustCrypto：aes-gcm、chacha20poly1305、sha2、sha3、blake3、hkdf、x25519-dalek、ml-kem、subtle、zeroize | 不使用自研原语；必要时选 aws-lc-rs |
| 配置 | serde、serde_json、serde_with | 与 Xray 字段语义逐项对照 |
| geo | prost、memmap2、aho-corasick、regex、ipnet | geoip/geosite 数据与匹配器 |
| 可观测 | tracing、tracing-subscriber、metrics、prometheus | 日志 + 指标 + gRPC API |
| CLI | clap | |
| 测试 | cargo-nextest、proptest、cargo-fuzz、criterion | 互通、属性、模糊、性能 |

## 4. 阶段与里程碑

假设团队 4–5 人，以下周期可部分重叠。

| 阶段 | 周期 | 主要交付 | 退出标准 |
|---|---|---|---|
| P0 规范与探索 | 4 周 | 锁定基线 commit；每个协议/传输/安全层一份 `docs/specs/*.md`；互通测试框架原型；4 个风险 PoC（uTLS、REALITY、Vision、XHTTP）；基准基线 | 技术决策记录完成；每个 PoC 给出可行/不可行结论与备选方案；CI 能启动真实 Xray-core 对照 |
| P1 骨架与基础转发 | 6–8 周 | workspace、配置解析、日志、Dispatcher、RAW TCP、rustls TLS、SOCKS5/HTTP 入出站、Freedom/Blackhole/Loopback、CLI | `xray-rs run` 可直接作为 SOCKS5/HTTP 代理；配置校验可用；并发与关闭测试通过 |
| P2 核心协议与传输 | 10–12 周 | VLESS（基础）、VMess、Trojan、Shadowsocks（AEAD + 2022）、基础路由/DNS、WS、H2、gRPC、TCP/UDP、fallbacks | Rust↔Xray 互通矩阵覆盖 4 种协议 × TLS/WS/H2/gRPC × TCP/UDP，全部通过；首个压测报告 |
| P3 高级安全与传输 | 12–14 周 | uTLS 指纹、REALITY、XTLS Vision、VLESS Encryption、HTTPUpgrade、XHTTP 全模式 + xmux、mKCP、WireGuard 入出站、Domain Socket、gRPC multi、QUIC（若适用）、freedom fragment/noises | L1/L2/L3 兼容矩阵全部绿灯，缺口有书面记录与替代方案；CDN 场景实测 |
| P4 完整核心能力 | 8–10 周 | 完整路由 + geosite/geoip + balancer/observatory、完整 DNS + FakeDNS、sniffing、Policy、Stats/Metrics/gRPC API、sockopt/tproxy、Dokodemo-door、reverse、Mux.Cool/XUDP | 现有 Xray 配置样本集可运行；运维 API 与指标字段核对通过 |
| P5 硬化与发布 | 8–12 周 | fuzz、依赖审计、外部安全评审、性能优化、跨平台打包、文档、兼容性看板、1.0 发布 | 发布检查单全部满足；性能目标达标；1.0 说明明确列出已支持与未支持项 |

**总计约 48–60 周（约 11–14 个月）**，即约 60 多人月。若只有 2 名工程师，按 18–24 个月规划，并优先砍掉 QUIC legacy、部分平台与 API。

### 里程碑示例

- **M1（P1 末）**：`socks5 inbound → freedom outbound` 可用，HTTP 代理可用，TLS 握手正常。
- **M2（P2 末）**：新内核作为客户端可连接 Xray 服务端的 VLESS/VMess/Trojan/SS；作为服务端可接受 Xray 客户端。
- **M3（P3 末）**：VLESS+REALITY+Vision、XHTTP、WireGuard、uTLS 指纹互通；视为“协议全覆盖”。
- **M4（P4 末）**：路由/DNS/均衡/观测/API 等运行能力对齐。
- **M5（P5 末）**：通过安全评审与性能门槛，发布 1.0。

## 5. 测试与质量保证

### 5.1 互通测试矩阵

每个组合至少覆盖：

- 角色：Rust 作客户端 / Rust 作服务端
- 协议：VLESS / VMess / Trojan / Shadowsocks / SOCKS / HTTP / WireGuard / Dokodemo / Freedom…
- 传输：RAW / WS / H2 / gRPC / HTTPUpgrade / XHTTP / mKCP / DS
- 安全：none / TLS / REALITY / Vision，以及 uTLS 指纹各取值
- 网络：TCP、UDP、IPv4、IPv6、并发多条、大流量、半关闭、超时、错误凭据、时间偏斜

方式：CI 中运行固定版本的 Xray-core 二进制作为对照；Rust 与 Xray 双向组合跑 echo/echo-over-UDP/大文件/并发。结果写入兼容性看板（通过/失败/未实现）。

### 5.2 其它测试

- **抓包/向量测试**：关键握手和头部解析用固定字节序列做 golden test，防止无意间改变 wire format。
- **差分测试**：同一配置分别启动 Rust 与 Xray，比较监听行为、日志级别语义、路由选择结果。
- **属性测试**：所有长度/字段解析器用 proptest 生成异常输入。
- **模糊测试**：VMess 头、SS 头、SOCKS、HTTP、XHTTP 会话、TLS 前握手解析等 `cargo-fuzz` 目标。
- **密码学测试**：使用上游测试向量与 RustCrypto 的已知答案测试；严禁自写 AEAD/KDF/握手原语。
- **性能测试**：与 Xray 同机、同配置、同内核参数对比吞吐、连接建立延迟、CPU、RSS；每次发布保留基准曲线。
- **主动探测测试**：REALITY 与 TLS 伪装在主动探测/重放下与真实站点不可区分；异常输入不 crash。
- **CI 门禁**：`fmt`、`clippy -D warnings`、`cargo-deny`、`audit`、单测、互通子集；每晚跑完整矩阵。

## 6. 团队与职责

| 角色 | 人数 | 职责 |
|---|---|---|
| 架构/技术负责人 | 1 | 架构、抽象、里程碑、代码评审、与上游规格对齐 |
| 协议工程师 | 2 | VLESS/VMess/Trojan/SS/WireGuard 等协议客户端与服务端 |
| 网络与安全工程师 | 1 | TLS/uTLS/REALITY/Vision/加密细节、系统网络特性、性能路径 |
| 平台/测试/发布工程师 | 1 | 互通测试框架、CI、跨平台打包、基准、文档、发布 |
| 外部安全审计 | 按需 | 密码学使用、TLS/REALITY、解析器与内存安全评审 |

跨职能约定：任何协议实现必须同时提交规格笔记、互通测试和故障注入用例，否则不予合入。

## 7. 主要风险与应对

| 风险 | 影响 | 应对 |
|---|---|---|
| 上游快速演进（XHTTP、VLESS Encryption、REALITY 新字段） | 兼容目标漂移 | 锁定基线 commit；每周同步上游 diff；兼容性 CI 阻止回归；按里程碑发版；新特性先以 feature flag 隔离 |
| Rust 下 TLS 指纹/ClientHello 精确控制困难 | uTLS 与 REALITY 受阻 | P0 做 boring、rustls fork、自研握手层三种 PoC，按指纹通过率、构建复杂度、维护成本决策 |
| REALITY 协议与抗主动探测复杂 | 安全性与兼容性风险 | 严格按上游源码实现；抓包对照；主动探测与重放测试；外部审计 |
| XTLS Vision 的 padding/splice 语义 | 性能与互通 | 独立 crate 实现；Linux splice 与普通拷贝两条路径；与 Xray 双向长连接压测 |
| XHTTP 模式多、依赖 CDN 行为 | 进度 | 独立 crate、分模式交付；优先 auto/stream-one/stream-up/packet-up 中真实使用最多的组合；CI 增加 CDN 回源模拟 |
| WireGuard 需要用户态 TCP/IP 栈 | 复杂度与性能 | boringtun + smoltcp；先保证互通正确性，再做性能；评估现成 netstack crate |
| 配置面极广 | 隐性缺口 | 自动生成配置项清单与测试；未知字段报错；兼容矩阵公开；分 Tier 定义“完成” |
| 透明代理/系统特性跨平台差异 | 平台进度 | Linux 优先（REDIRECT/TPROXY 等）；Windows 单列里程碑；**macOS 已自 v0.2.0 起放弃（不再支持/不再发布 darwin 资产）**；移动端只做库与 FFI |
| 密码学或解析器缺陷 | 安全 | 仅用成熟 crate；常量时间比较；zeroize；fuzz；外部审计；禁止自研原语 |
| 范围蔓延 | 延期 | 以本文件的分层与里程碑为基线；新增范围必须置换等量工作或延期 |
| 许可证（Xray-core 为 MPL-2.0） | 合规 | 参考/移植代码前做许可证审查；保留 NOTICE 与版权声明；必要时采用净室实现或保持文件级 MPL 合规 |

## 8. 1.0 完成定义（DoD）

1. L1 全部协议、L2 全部传输、L3 全部安全层在双向互通矩阵中通过；QUIC legacy 等若上游已移除或无法互通，必须在兼容矩阵中明确标注并给出版本与替代建议。
2. 目标版本能解析的 Xray 配置样本全部可运行，或在 `-test` 阶段给出明确的“不支持字段”错误。
3. 路由、DNS、FakeDNS、Sniffing、Mux/XUDP、均衡器、Observatory、Policy、stats/metrics/API、reverse 等 P4 范围通过对照测试。
4. 与 Xray 同机对比：核心场景吞吐不低于基线的 90%，p50 连接建立延迟不高于 1.1 倍（具体数值在 P0 根据基准数据确定）。
5. 完成 fuzz 持续运行、依赖安全审计与一次外部评审，无未解决的严重/高危问题。
6. 发布 Linux（首选）、Windows 构建（**2026-12-17 修订：自 v0.2.0 起放弃 macOS，darwin 构建不再属于 1.0 范围**）；文档包含架构、协议实现说明、兼容矩阵、部署与故障排查。
7. 建立稳定分支、发布节奏、问题响应流程和上游同步流程。

## 9. 前 30 天行动清单

1. 选定并记录基线 commit，生成配置项与协议特性清单。
2. 搭建 workspace、CI、Xray-core 对照测试框架。
3. 完成四个 PoC：Rust uTLS 指纹、REALITY 客户端/服务端、Vision splice、XHTTP 握手；产出技术决策文档。
4. 制定互通矩阵格式与兼容性看板。
5. 建立基准测试环境，记录 Xray 在 RAW/TLS/Vision 下的吞吐与延迟基线。
6. 冻结“1.0 范围”，按本文件的分层定义完成标准。

## 10. 当前进度（P4 控制面与工程化 → P5 硬化与发布）

分支 `feat/p4-control`（合并顺序 P4 → P1 → P2 → P3）交付的内容与勾选状态：

- [x] access/error 日志文件：`log.access` / `log.error`，Xray 行格式（`<date> from <ip>:<port> accepted tcp:<host>:<port> [<inbound> >> <outbound>] email: <email>`），接受/拒绝/直连/UDP 关联都写；`log.loglevel` 与 `RUST_LOG`；文件被移走或截断后自动重开；Unix `SIGHUP` 与 gRPC `RestartLogger` 重开
- [x] 流量统计：`stats` 段开启；按用户 email、入站 tag、出站 tag 计数；`GetStats` / `QueryStats` 支持 reset；`policy` 段解析，`connIdle` 与 stats 开关生效
- [x] gRPC API（`src/api/`）：`api` 段与 `dokodemo-door` API 入站（明文 h2c，默认 `127.0.0.1`），`StatsService` / `HandlerService.AlterInbound` / `LoggerService.RestartLogger`，未知服务或操作返回 `UNIMPLEMENTED`；`x-rust api` CLI
- [x] 动态用户契约（`src/protocol/users.rs`）：`DynamicUser` / `UserStore`，`Instance::add_user` / `remove_user` 转发，无 `UserStore` 的入站返回 `UNIMPLEMENTED`；协议 inbound 的 `impl UserStore` 由 P1/P3 各自补齐（未实现前多用户入站只有入站/出站 tag 计数）
- [x] 工程化：`.github/workflows/ci.yml`（fmt、clippy 门禁含基线 `-A`、lib/integration/control_plane 测试、三平台构建、互通矩阵下载 Xray v1.8.20 与 v26.11.9）；`.github/workflows/release.yml`（`v*` 标签或 dry-run；**自 v0.2.0 起为 5 个固定名字资产 `x-rust-linux-amd64|arm64|armv7`、`x-rust-windows-amd64.exe|arm64.exe`，darwin 两个已删除**；P4 时期为 7 个）
- [x] `tests/xray_interop.py`：跨平台（Linux/macOS/Windows）、固定 Xray-core 1.8.20 与 26.11.9、机器可读 JSON 报告、保留并统一 P1–P3 的场景扩展点（`register(...)` / `CASES`）
- [x] 基准与稳定性脚本：`scripts/bench.py`（吞吐/并发/延迟）、`scripts/stability_smoke.py`（默认 72 小时，可 `--seconds` 冒烟）、`scripts/verify_control_plane.py`（XrayR-rs 风格配置 + access 日志 + api 统计自检）
- [x] 依赖审计（`cargo-deny`、`audit`）：仓库根 `deny.toml`（advisories / bans / licenses / sources，`ignore = []`，禁止 `openssl` / `openssl-sys` / `native-tls`）；CI 新增 `audit` job（`cargo-deny 0.22.3` + `cargo-audit 0.23.0 --deny warnings`）。首次审计的 2 条 advisory 已通过升级依赖根治：`x25519-dalek 3.0.0 → curve25519-dalek 5.1.0`（RUSTSEC-2026-0620，仅 AVX-512 后端的漏洞）、移除 `rustls-pemfile 2.2.0`（RUSTSEC-2025-0134，不再维护）改用 `rustls::pki_types::pem::PemObject`；`rust-version` 升至 1.85，`Cargo.lock` 重锁为 188 个包。最终结果：`cargo deny check` 四项全 ok（bans 10 条重复大版本 warning），`cargo audit` 0 漏洞 0 告警。详见 `tmp/p5/audit-report.md` 与 `docs/P5_REPORT.md` §3
- [x] fuzz 目标：`fuzz/` 独立 workspace（cargo-fuzz 0.13.2 布局），6 个目标 `sniff`、`http_framing`、`http_authority`、`address_targets`、`mux_read_frame`、`vless_enc_parse`，覆盖 `sniff::sniff` / `sniff_attrs`、HTTP framing / keep-alive / `parse_authority`、SOCKS 与 VMess 地址解析及重编码、Mux.Cool `read_frame`、VLESS Encryption 配置解析与 `derive_key`；共享 harness crate 提供稳定版可运行的 `fuzz_smoke`。CI 新增 `fuzz-smoke`（ubuntu + windows，每目标 50,000 输入）与 `fuzz`（ubuntu + nightly + cargo-fuzz，每目标 20 s / 200,000 runs 上限）。本机实测：主种子 6 × 50,000 = 300,000 输入 0 panic，另两个种子各 300,000 输入 0 panic；**本机 Windows 未能构建/运行 libFuzzer 二进制**（ASan 不受支持、MinGW 无法编译 libFuzzer 运行时），本机只做了 `cargo +nightly check --bins --locked`（链接桩）与确定性冒烟。**CI 的 libFuzzer job 已在真实 runner 上跑通**（run `49987247616`，ubuntu + nightly + cargo-fuzz 0.13.2）：6 个目标共 **1,152,077 次输入、0 崩溃**（`mux_read_frame` 152,077 次达 20 s 时限，其余 5 个各 200,000 次达上限），新增语料 1,876 个单元；后续 `134b792` 与 `af364ed` 的 CI 中该 job 亦通过。详见 `tmp/p5/fuzz-report.md`（记录修复前状态）与本报告 §3.2。
- [x] Metrics 导出：`src/metrics.rs` + 顶层 `metrics: {tag, listen}`（`src/config.rs` 的 `MetricsConfig`，`Instance::from_config` 校验 `tag` / `listen` 不能同时为空、tag 不得与已有入站/出站重名、`listen` 必须为 `host:port`；`tag` 为空且 `listen` 非空时默认 `"Metrics"`）。`listen` 非空时 `start()` 启动独立 HTTP 监听并暴露 `Running.metrics_addr`；`tag` 注册为伪出站 `OutboundKind::Metrics`，路由到它的 TCP 流收到同样的响应。`GET /debug/vars` → `{"cmdline":[...],"observatory":null,"stats":{"inbound":{tag:{uplink,downlink}},"outbound":{...},"user":{...}}}`；其它路径 404、非 GET 405；无 `memstats`/pprof。与 Xray 26.11.9 `app/metrics/metrics.go` 的 expvar 形状一致（Xray 1.8.20 也有 metrics，但字段更少）
- [x] `policy` 的其余超时/开关：`handshake`（默认 **60 s**，原实现为 4 s）、`connIdle`（300 s）、`uplinkOnly` / `downlinkOnly`（1 s）、`bufferSize`（KiB，上限 1024 KiB）生效；统计开关 `statsUserUplink/Downlink/Online` 与 `statsInbound*/statsOutbound*` 缺省全部为 `false`（对齐 Xray 零值语义；`policy.system` 改为 `Option<PolicySystem>`），显式配置的字段覆盖默认。**行为变化**：只写 `"stats": {}` 而未在 `policy` 中打开开关时不再产生流量计数器（此前用户/系统统计默认开启）；`control_plane.rs`、`integration.rs` 与 `scripts/verify_control_plane.py` 的测试配置已补上 `policy.system` 开关
- [x] `statsUserOnline` 与在线统计 RPC/CLI：`policy.levels."0".statsUserOnline: true` 时，通过认证的入站会话按 email 与来源 IP（忽略 `127.0.0.1` / `[::1]` / `::1`；IPv6 用 `[addr]` 形式）维护 `user>>>{email}>>>online` online map，会话结束即移除（引用计数）。`StatsService` 新增 `GetStatsOnline`、`GetStatsOnlineIpList`、`GetAllOnlineUsers`、`GetUsersStats`（与 Xray v26 `command.proto` 一致）；`x-rust api` 新增 `statsonline <email>`、`onlineiplist <email>`、`onlineusers`、`usersstats [--include-traffic] [--reset]`

### 10.1 P5（硬化与发布）进度 — v0.2.0 预览版（2026-12-17，Linux + Windows 5 资产；macOS 已放弃）

交付报告见 [P5_REPORT.md](P5_REPORT.md)，1.0 发布门禁见 [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)。以下为 2026-12-17 的事实摘要：**P5 硬化改动 `301d4db` → 版本号/发布说明/发布门禁提交 `134b792`（`release: v0.2.0 (preview)`）已推送分支 `feat/p5-hardening`；`main` 仍为 `v0.1.1` 之后的 `74dbec2`，尚未合入**。用户要求「放弃 macOS 平台、完成未完成任务」后，追加「删除 darwin 构建、改为 5 个资产、CI 测试矩阵去掉 macOS」的发布调整，已提交为 **`af364ed`**（`release.yml`、`ci.yml`、`CHANGELOG.md`、`docs/release-notes/v0.2.0.md`），并重新打 annotated tag **`v0.2.0`**（`432c170` → `af364ed`）→ release run **`50014723025` success**：`v0.2.0` 于 2026-12-17T08:57:20Z 发布为 **Pre-release**（5 个资产齐全，见下）。本文件与 README/P5_REPORT/RELEASE_CHECKLIST/TEAM 随后同步更新（docs-only 提交，不改变 tag、代码或已发布资产）。原始证据在未跟踪的 `tmp/p5/`、`tmp/review/`。

- **平台范围（决定）**：**自 v0.2.0 起放弃 macOS（darwin）支持**——不再提供 `x-rust-darwin-amd64` / `x-rust-darwin-arm64` 资产，CI 不再跑 macOS 测试，不在 macOS 上验证或修复问题。`v0.1.1` 是最后一个带 darwin 资产的版本（历史、不再维护）。原因：GitHub 托管 macOS runner 长期不可用/排队——`v0.1.2` 的 release run 49808261139 两个 darwin job 未获 runner 被取消（只发出 5/7 资产）；`v0.2.0` 首次 tag（`134b792`）的 release run `50000928580` attempt 1（13:28–13:43Z）与手动重跑 attempt 2（16:28–16:43Z）中两个 darwin job 始终 queued、`runnerName` 空，最终被取消，`verify` failure、`Publish` skipped；而同期 release dry-run run `49999879115`（`workflow_dispatch`，`134b792`）中 darwin-amd64（07:21:05–07:23:18Z）与 darwin-arm64（07:21:03–07:24:17Z）**都构建成功**、verify 通过 7 个资产（darwin-amd64 12,009,464 字节、darwin-arm64 11,284,688 字节；Publish 按 dry-run 设计 skipped）→ **代码可编译，问题是托管 runner 可用性**。详细资产表见 P5_REPORT §9。
- **CI（真实 GitHub Actions runner）**：run **49987247616**（`301d4db`）与 run **49999808090**（`134b792`）均 **10/10 job success**（当时测试矩阵仍含 `Test and build (macos-latest)`）：`rustfmt`、`clippy`、`Test and build`（ubuntu / macos / windows）、`Dependency audit`、`Parser fuzz smoke`（ubuntu + windows）、`Xray-core interop`（ubuntu，真实 Xray 1.8.20 / 26.11.9 + Go dest）、`cargo-fuzz smoke`（ubuntu + nightly + libFuzzer）。`v0.2.0` 首次 tag 的 push CI run `50000928611`（`134b792`）为 failure：9 个 job success，仅 `Test and build (macos-latest)` 无 runner 被 cancelled（07:27:51Z→07:42:53Z）——与 release 同一原因。**追加「放弃 macOS」提交 `af364ed` 后：CI 测试矩阵为 ubuntu + windows，分支 push run `50014687815` 与 tag `v0.2.0` push run `50014723151` 均 9/9 job success**（rustfmt、clippy、Test and build ubuntu/windows、Dependency audit、Parser fuzz smoke ubuntu/windows、Xray-core interop、cargo-fuzz smoke libFuzzer）。
- **代码质量（本机 Windows 11 + Rust 1.100.1）**：修复后最终代码 `cargo test --locked` 的 lib **226**（含 `vless_enc` 2 个 padding 溢出回归单测）/ integration 39 / control_plane 23 / p1_security 6 / robustness 13 全部通过；`cargo fmt --all --check` 与 `cargo clippy --locked --all-targets -- -D warnings` 通过；`scripts/verify_control_plane.py` 16/16；本机 release 构建：12:51:43 `20B0FA9E…`（12,833,792 字节）→ 修复后 13:14:39 `00B15A8A…`（12,835,328 字节）。
- **依赖审计**：全绿（`deny.toml` 四项 + `cargo audit --deny warnings` 0 漏洞 0 告警，188 个 lock 包；两条初检 advisory 已升级根治）；CI `audit` job 在 `301d4db` 与 `134b792` 上均 success。剩余：10 个重复大版本 warning 仅记录不阻断；机器审计不等于人工安全评审。
- **fuzz**：确定性冒烟 `fuzz_smoke` 主种子 6 × 50,000 = 300,000 输入 0 panic（另两种子各 300,000 输入 0 panic；修复后重建再跑一次仍 0 panic）。**libFuzzer 已在 CI 真实跑通**：6 个目标共 **1,152,077 次输入、0 崩溃**（`mux_read_frame` 152,077 次达 20 s 时限，其余 5 个各 200,000 次达上限），新增语料 1,876 个单元。**仍是每目标 ≤20 s 的短时运行，不是持续 fuzz（DoD 第 5 条"持续运行"未满足）**；仅覆盖 6 个 parse 级入口。fuzz 定向探针动态复现的 `vless_enc` `PaddingSpec::parse` 整数溢出缺陷（约 249 KB 配置串在 debug/overflow-checks 构建 panic、普通 release 回绕后绕过 65553 总长上限；输入来自本地配置，非远程未认证输入）已由 lead 修复并随 `301d4db` 提交：`max_len` 改 `i128` 累加；`MAX_PADDING_VALUE = 1 << 30` 拒绝负值与超大单值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改 `checked_sub`/`saturating_add`；`ServerInstance::parse` 票证秒数限制 `0..=65535`；新增回归单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`。详见 `tmp/p5/fuzz-report.md` §3.1-5（13:05 版记录修复前状态）、[P5_REPORT.md](P5_REPORT.md) §3.2。
- **性能（DoD 第 4 条）**：`scripts/bench_compare.py` 对等回环基准（SOCKS5 入站 → freedom 出站，loopback TCP，7 轮 × 4 s × 32 并发，取中位）。**13:14 构建 `00B15A8A…` 两轮独立运行三项全部 PASS**（`tmp/review/bench-compare-00B15A8A.json`、`…-run2.json`；`tmp/review/perf.md`）：对 Xray 26.11.9 单流 **1.0171x / 1.3240x**、并发 1.0651x / 1.0595x、p50 0.8629x / 0.9968x；对 Xray 1.8.20 单流 **1.5208x / 1.4629x**、并发 1.0452x / 1.0404x、p50 0.8377x / 0.9069x。**但同一 relay 代码在 12:51 构建 `20B0FA9E…` 当轮单流为 0.6640x / 0.6219x FAIL**，更早构建 0.577–1.329x；单流 4 MiB 冷流在这台共享桌面上跨时刻高度不稳定。**结论：DoD 第 4 条不能宣布稳定通过**；默认 32 KiB relay 缓冲是可验证的主因——诊断中仅设 `policy.levels."0".bufferSize = 128`（KiB）即令 4 MiB 冷流中位 +38%、64 MiB 单连接 +30%（`tmp/review/single-stream-diag.json`），把默认缓冲调大是后续候选优化（本次未改代码）。仅覆盖明文 SOCKS→freedom；TLS/REALITY/Vision/XHTTP、真实网络、UDP/mux、长连接稳态与 >32 并发未测。
- **内存足迹与体积**（同配置单进程 socks→freedom，`tmp/review/memory-footprint.json`）：idle 工作集 x-rust **7.80 MiB** vs Xray 26.11.9 **21.90** / 1.8.20 **19.30** MiB；32 并发回显 8 s 期间峰值工作集 **11.43** vs **33.11 / 33.35** MiB；负载后私有提交 **5.09** vs **66.64 / 36.10** MiB；二进制 **12.24 MiB**（12,835,328 B）vs **33.25 / 26.43** MiB（小 54–63%）。这是 x-rust 的确定优势（仅为 8 s 负载的稳态驻留，不是泄漏结论）。
- **稳定性**：12:51 构建 `20B0FA9E…` 上，未修改的 `scripts/stability_smoke.py`（60 s，`--interval 0.1`）socks 582 请求 / vless 575 请求均 0 失败，RSS 分别 +84 KiB / +232 KiB；仅替换端口分配的包装器 150 s（25 req/s）socks 3439 请求、vless 3497 请求均 0 失败，RSS +288 KiB（100 s 后平台化）/ +432 KiB（两进程合计）。更早 09:44 构建的 50 req/s 高频长跑中 vless 出现 84 次失败，根因是测试机 Windows 临时端口池（1024–15000）TIME_WAIT 耗尽而非 x-rust 报错，降速 25 req/s 后 0 失败。**13:14 构建未重跑稳定性；72 小时连续实跑未完成。**
- **互通回归**：CI `interop` job（ubuntu，run 49987247616 与 49999808090）success。本机 12:51 构建 `20B0FA9E…` 在 12:55 单独整跑 `--version both` 得到 **144/144**（1.8.20 72/72、26.11.9 72/72，exit 0）；但同日 5 个 release 构建共 8 次完整整跑只有 2 次 144/144，其余 6 次为 141–143/144，合计 **1143/1152** 方向通过；**9 个失败全部是「真实 Xray 作客户端 → x-rust 作 VLESS 服务端」方向**在 `vless-tls`（2 次）/ `vless-ws`（4 次）/ `vless-ws-tls`（3 次）上的约 15.5 s 探针超时，两版 Xray 都出现过；x-rust 作客户端方向 0 失败，非 VLESS 协议 0 失败；另在首轮构建上定向复测 95/96。**13:14 构建未在本机重跑互通。属低频间歇性卡住，根因未定位，不能把互通矩阵记为稳定 144/144。**
- **发布流水线（`release.yml`）与 v0.2.0 发布状态**：详见 [P5_REPORT.md](P5_REPORT.md) §9 与 [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) §7。摘要：`release.yml` 现有 `validate`（tag 与 `Cargo.toml` 版本一致、`docs/release-notes/v<version>.md` 存在、`0.x` 自动 `prerelease=true`/`make_latest=false`）→ `build`（**5 个 target：Linux musl ×3（cross）+ Windows ×2（原生），`timeout-minutes: 45`**）→ `verify`（`needs: build`、`if: always()`，校验**恰好 5 个非空资产**，名字为 `x-rust-linux-amd64|arm64|armv7`、`x-rust-windows-amd64.exe|arm64.exe`，无多余资产）→ `release`（`needs: [verify, validate]`，仅 tag push、非 dry-run 且 `verify` success；发布前再校验恰好 5 个非空资产；说明 `body_path: docs/release-notes/<tag>.md`，标题 `X-Rust <tag>`，`prerelease`/`make_latest` 来自 `validate`，`fail_on_unmatched_files`）。`v0.2.0` 首次 tag（`134b792`）的 run `50000928580` 因两个 darwin job 无 runner 被取消而失败、未发布，该 tag 与 run 已删除；`af364ed`（放弃 macOS、改为 5 资产）重新打 annotated tag `v0.2.0`（`432c170` → `af364ed`）→ **release run `50014723025` success**（2026-12-17T08:54:05Z 起，3m21s；validate success → 5 个构建 success → `Verify the 5 release assets` success → `Publish GitHub Release` success）。**`v0.2.0` 已发布为 Pre-release**（`prerelease=true`、`make_latest=false`、`draft=false`，published 2026-12-17T08:57:20Z，发布者 `github-actions[bot]`），附件恰好 5 个且全部 `uploaded`：`x-rust-linux-amd64` 13,082,336 B、`x-rust-linux-arm64` 11,193,408 B、`x-rust-linux-armv7` 10,537,212 B、`x-rust-windows-amd64.exe` 14,278,144 B、`x-rust-windows-arm64.exe` 12,238,848 B（SHA-256 见 P5_REPORT §9.6）；GitHub 上的 Latest 仍为 `v0.1.2`（5 资产、非 prerelease、缺 darwin），`v0.2.0` 自身 5/5 资产齐全，作为推荐预览版取代 `v0.1.2`；发布页正文为手写 Release Notes（9,696 字符）。历史：`v0.1.0` 旧命名 6 资产、`v0.1.1` 7 资产（最后带 darwin 的版本）、`v0.1.2` 5/7（手动补发）。
- **未在本环境完成 / 1.0 剩余项**：外部独立安全评审；72 小时（或更久）稳定性实跑与长期泄漏观察；覆盖率引导/持续时长 fuzz 与握手级 target；已发布 5 个资产的运行冒烟（v0.2.0 已成功发布，仅核对名称/大小/摘要，未在真机运行）；真机 CDN 前置下的 XHTTP/WS/gRPC 实测与 REALITY/指纹抗主动探测评估；VLESS 服务端间歇性超时与单流吞吐的根因定位（默认 relay 缓冲调优需完整回归与复测）；`SECURITY.md` / 部署与故障排查文档 / 校验和与签名 / 稳定分支与问题响应流程。**1.0 尚不具备发布条件。**