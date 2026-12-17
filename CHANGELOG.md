# Changelog

本文件记录 X-Rust 的重要变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

- `0.1.x` 是开发预览版：核心协议/传输/控制面可用，但功能范围与 Xray-core 不等价，详见 [README](README.md#未实现与已知限制)。
- `[Unreleased]` 汇总 `v0.1.1` 之后 `main` 上的变更（含 2026-12-17 的 P5 硬化改动；截至该日这些改动仍在工作树中、尚未提交与升版）。交付细节与未完成项见 [docs/P5_REPORT.md](docs/P5_REPORT.md)。

## [Unreleased]

### Added

- **控制面（P5）**：顶层 `metrics` 配置与 `GET /debug/vars` expvar 导出（`src/metrics.rs`）；`statsUserOnline` 在线 IP 统计；`StatsService` 新增 `GetStatsOnline`、`GetStatsOnlineIpList`、`GetAllOnlineUsers`、`GetUsersStats`；`x-rust api` 新增 `statsonline`、`onlineiplist`、`onlineusers`、`usersstats [--include-traffic] [--reset]`。
- **依赖审计与 fuzz（P5）**：`deny.toml`；`fuzz/` cargo-fuzz 工程（6 个目标 + 共享 harness crate + 稳定版确定性冒烟二进制 `fuzz_smoke`）；CI 新增 `audit`、`fuzz-smoke`、`fuzz` 三个 job；`scripts/bench_compare.py` 对等基准脚本；`CHANGELOG.md`、`docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`。
- **路由**：`source` / `sourceIP`（CIDR、单 IP、`geoip:`、`!` 反转）、`sourcePort`、`localIP` / `localPort`、`protocol`（嗅探结果前缀匹配）、`user`（认证 email 精确 / `regexp:`）、`attrs`（嗅探到的 HTTP 属性逐键正则匹配）规则；`network: "udp"`；`geosite:CODE[@attr]`、`geoip:CODE`、`regexp:`、`dotless:`；`routing.domainStrategy` 的 `AsIs` / `IPIfNonMatch` / `IPOnDemand`；`routing.balancers`（`random` / `roundRobin` / `leastLoad` / `leastPing`、`selector`、`fallbackTag`）。
- **Sniffing**：入站 `sniffing` 段（HTTP `Host` / TLS SNI），`destOverride`、`domainsExcluded`、`ipsExcluded`、`routeOnly`；首包通过 replay 回注不丢数据；HTTP 属性（`:method` / `:path` / 请求头）用于 `attrs` 路由；`check` 阶段校验排除规则。
- **Fallbacks**：VLESS 与 Trojan 入站 `settings.fallbacks`（默认项与按 SNI / ALPN / HTTP 精确 path 匹配，`xver` 0/1/2 的 PROXY protocol v1/v2），未知 UUID / 密码不匹配的流量同样按桶转发并回注首包。
- **出站**：`selector`、`fallback`、`load-balance`（`loadbalance`）委托出站；`freedom.settings.domainStrategy`（`AsIs` / `UseIP*` / `Force*` 等）；freedom `sendThrough` 源 IP 绑定。
- **TLS 兼容字段**：`rejectUnknownSni`、`minVersion` / `maxVersion`、`cipherSuites`、`disableSystemRoot`、内联 `certificate` / `key` PEM，以及 `ocspStapling` / `usage` / `oneTimeLoading` / `buildChain` / `enableSessionResumption` / `curvePreferences` / `masterKeyLog`（接受并忽略）；`verifyPeerCertByName` / `useSystemCA` 明确报错。
- **测试**：新增 `tests/robustness.rs`（恶意/畸形配置与线缆输入矩阵）；`tests/control_plane.rs` 扩展逐用户计数、动态用户、mux 子流与 UDP 归属；`tests/reality_dest`（Go，仅标准库）作为离线 REALITY dest。

### Changed

- **`policy` 默认值对齐 Xray（P5，行为变化）**：`handshake` 默认由 4 秒改为 **60 秒**；`connIdle` 300 秒、`uplinkOnly` / `downlinkOnly` 各 1 秒不变（写 0 禁用）。**所有统计开关缺省改为 `false`**（`statsUserUplink/Downlink/Online`、`statsInbound*/statsOutbound*`）：只写 `"stats": {}` 不再产生任何流量计数器，必须在 `policy.levels."0"` / `policy.system` 显式打开；显式写出的字段覆盖默认，未写出的布尔字段按 `false` 处理。依赖旧默认值的配置需要补开关（仓库内 `tests/control_plane.rs`、`tests/integration.rs`、`scripts/verify_control_plane.py` 的测试配置已同步）。
- **依赖升级（P5，审计处置）**：`x25519-dalek` 2 → **3.0.0**（`features = ["static_secrets", "getrandom"]`，解析到 `curve25519-dalek 5.1.0`），修复 RUSTSEC-2026-0620（仅 AVX-512 后端的标量乘漏洞）；移除 `rustls-pemfile`（RUSTSEC-2025-0134，不再维护），PEM 解析改用 `rustls::pki_types::pem::PemObject`；`vless_enc.rs` 改用 `StaticSecret::random()`；`Cargo.lock` 重锁为 188 个包。**最低 Rust 版本 `rust-version` 由 1.80 升至 1.85**。
- **CI（P5）**：新增 `audit`（cargo-deny 0.22.3 + cargo-audit 0.23.0，fail-closed）、`fuzz-smoke`（ubuntu + windows，每目标 50,000 输入）、`fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2，每目标 20 秒）。原有 `fmt` / `clippy` / `test` / `interop` 未改动。
- **逐用户归属**：VLESS / VMess / Trojan / Shadowsocks（含 2022 多用户、relay、动态用户）在 TCP、UDP 与 mux 子流上把流量计入 `user>>>{email}>>>traffic>>>uplink|downlink`，access 日志写入该 email；单用户入站配置了 email 时作为兜底。
- **XrayR-rs 兼容**：VLESS / VMess / Trojan 入站允许空 `clients`（启动后拒绝连接，直到 `AddUser`）；`AlterInbound.AddUser` 按 Xray protobuf 解码账户（含 Shadowsocks `cipher_type` 枚举与 2022 `User`）；动态用户的 `flow` 按入站 `security` / `network` 校验，不兼容时返回 `INVALID_ARGUMENT`。
- **policy 执行**：`handshake`、`uplinkOnly`、`downlinkOnly`、`bufferSize` 生效；入站握手阶段并发上限 512；mux 慢子流不再阻塞同连接的其它子流（队列满时关闭该子流）。
- **XHTTP**：客户端每个请求带 `Connection: close`（与 Xray 一致），`stream-up` / `stream-one` 与 Xray v26.11.9 双向互通。
- **REALITY 服务端**：未认证/探测流量改为连接 `dest` 并流式回放真实 server flight（全局 512 并发上限、300 秒空闲超时）。
- **文档**：README 重构为当前的分层能力表 + 未实现清单；`docs/ROADMAP.md` 增补实现状态；新增 `docs/TEAM.md`（团队协作用）。
- **CI**：`clippy` 清零并移除全部 `-A` 放行，`--locked --all-targets -- -D warnings` 作为门禁；`test` job 增加 `p1_security` 与 `robustness`；`interop` job 增加离线 REALITY、Xray 26.11.9 的 P1 与 XHTTP 块。

### Fixed

- mKCP 按对端记录 plain 分帧状态，不再因单个未认证数据报翻转共享混淆模式；并修正 plain 对端与 legacy AuthID 的查找顺序。
- XHTTP 增量读取 chunked 请求体，不再按宣告的分块大小预分配。
- TLS 服务端优先 X25519，避免只发送 X25519/MLKEM key share 的指纹客户端触发 HelloRetryRequest；服务端配置按证书 mtime/size + ALPN 缓存。
- 自实现 TLS 1.3 客户端支持 RSA-PSS CertificateVerify；`allowInsecure` / `pinnedPeerCertSha256` 仍验证握手签名。
- `AddUser` 显式拒绝不支持的 Shadowsocks `cipher_type`，不再静默回落到入站默认方法。
- 互通脚本对 Go 风格小写 `address already in use` 也重试新端口；TCP/UDP 端口成对分配避免竞争。
- `src/transport/kcp.rs` 两处 `repeat().take()` 改为 `repeat_n()`，恢复 `clippy -D warnings` 全绿（P5 工作树首次运行 clippy 时报出）。
- `src/accesslog.rs` 的单测不再硬编码日期前缀，改为断言 `YYYY/MM/DD HH:MM:SS` 形状（避免跨日失效）。

### Security

- 新增 `deny.toml`：`advisories`（`unmaintained = "all"`、`unsound = "all"`、`yanked = "deny"`、`ignore = []`）、`bans`（禁止 `openssl` / `openssl-sys` / `native-tls`，`wildcards = "deny"`）、`sources`（仅 crates.io）、`licenses`（13 种 SPDX 白名单）；CI `audit` job 运行 `cargo-deny 0.22.3` 与 `cargo-audit 0.23.0 --deny warnings`。最终结果：四项全 ok（bans 10 条重复大版本 warning），188 个依赖 0 漏洞 0 告警。
- 新增 `fuzz/` 解析器模糊测试：`sniff`、`http_framing`、`http_authority`、`address_targets`、`mux_read_frame`、`vless_enc_parse` 6 个目标；本机确定性冒烟 6 × 50,000 = 300,000 输入 0 panic（另两个种子各 300,000 输入 0 panic）；本机 Windows 未构建/运行 libFuzzer 二进制，覆盖率引导 fuzz 留给 CI 的 `fuzz` job（尚未在真实 runner 验证）。
- 仍未经过独立外部安全评审；REALITY 已认证客户端使用自造 server flight，抗主动探测弱于 Xray 官方实现（见 [README](README.md#未实现与已知限制)）。
- **已修复缺陷（fuzz 定向探针动态复现，lead 落地）**：`src/protocol/vless_enc.rs` 的 `PaddingSpec::parse` 原先用未检查的 `i64` 加法累加 `max_len`。构造约 249 KB 的合法密钥 + 9224 条 `lens` 规则（每条 `to=999999999999999`）的 VLESS Encryption 配置串，在开启 overflow-checks 的构建（debug / `cargo test` / fuzz harness）下 `ClientInstance::parse` 与 `ServerInstance::parse` 会 panic `attempt to add with overflow`；在关闭溢出检查的普通 release 构建下 `max_len` 回绕为负，绕过 65553 总长上限被接受（输入来自本地配置，并非远程未认证输入）。**P5 内已修复**：`max_len` 改用 `i128` 累加；新增 `MAX_PADDING_VALUE = 1 << 30`，拒绝负的 `from`/`to` 与超过上限的单个数值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改用 `checked_sub` / `saturating_add`；`ServerInstance::parse` 把票证秒数限制在 `0..=65535`。新增回归单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`。（`tmp/p5/fuzz-report.md` 13:05 版记录的是修复前状态。）

### P5（硬化与发布）验证结果与未完成项

> 2026-12-17，`main` @ `74dbec2` + 未提交的 P5 工作树，Windows 11 + Rust 1.100.1 本机结果；原始证据在未跟踪的 `tmp/p5/`。完整报告见 [docs/P5_REPORT.md](docs/P5_REPORT.md)，发布门禁见 [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)。**1.0 尚不具备发布条件。**

- **代码质量**：修复后最终工作树 `cargo test --locked` 的 lib **226**（含 `vless_enc` 2 个新增回归单测）/ integration 39 / control_plane 23 / p1_security 6 / robustness 13 全部通过；`cargo fmt --all --check` 与 `cargo clippy --locked --all-targets -- -D warnings` 通过；`scripts/verify_control_plane.py` 16/16；release 构建成功（13:14:39，12,835,328 字节，SHA-256 `00B15A8A…`）。性能/稳定性/互通数字取自 12:51:43 的 `20B0FA9E…`（与最终构建只差 padding 溢出修复与 2 个单测；13:14 构建未重跑 bench / interop / stability）。P5 改动尚未在 GitHub Actions 三平台矩阵上运行。
- **依赖审计**：全绿（见上）；本机 cargo-audit 的 yanked 校验未独立执行（由 cargo-deny 的 `yanked = "deny"` 覆盖）。
- **fuzz**：见上；修复后重建的 `fuzz_smoke` 6 × 50,000 输入再次 0 panic（`tmp/p5/fuzz-smoke-after-fix.json`）；没有持续时长 fuzz。
- **性能（DoD 第 4 条）**：最终 release 对 Xray 26.11.9 / 1.8.20：32 并发吞吐 1.077x / 1.045x（PASS ≥ 0.90）、p50 连接建立 0.900x / 0.890x（PASS ≤ 1.10）、**单流吞吐 0.664x / 0.622x（FAIL < 0.90）**；更早运行单流在 0.577–1.329x 间波动。**DoD 第 4 条未达标**（仅 SOCKS5→freedom 明文回环场景）。
- **稳定性**：最终 release 上未修改的 `stability_smoke.py` 60 s：socks 582 请求 / vless 575 请求，均 0 失败，RSS +84 / +232 KiB；150 s 长跑（25 req/s，包装器仅调整端口）socks 3439 请求、vless 3497 请求均 0 失败，RSS +288 / +432 KiB。更早 09:44 构建的 vless 50 req/s 高频长跑因测试机 Windows 临时端口耗尽失败 84 次（客户端侧），降速 25 req/s 后 0 失败。**72 小时实跑未完成。**
- **互通**：最终 release 单独整跑一次 144/144（1.8.20 72/72、26.11.9 72/72）；但同日 5 个 release 构建共 8 次完整整跑只有 2 次 144/144，合计 1143/1152 方向通过，9 个失败全部是 Xray 作客户端 → x-rust 作 VLESS 服务端方向的约 15.5 s 超时（`vless-tls` ×2、`vless-ws` ×4、`vless-ws-tls` ×3），根因未定位，**不能记为稳定全通过**。
- **未完成（1.0 剩余项）**：对 padding 溢出修复做独立复核并在最终二进制上复跑互通/基准；外部独立安全评审；覆盖率引导 fuzz 的真实运行与持续时长；72 小时稳定性实跑；GitHub Actions 上 `release.yml` 七资产真实构建与跨平台冒烟；真机 CDN 与 REALITY/指纹抗探测评估；单流吞吐与 VLESS 服务端间歇性超时的根因定位；`SECURITY.md`、部署/故障排查文档、校验和/签名、稳定分支与发布/响应/上游同步流程。

## [0.1.1] - 2026-12-16

`v0.1.1` 是第一个把 P1–P4 四条支线合入 `main` 的预览版：在 `v0.1.0` 的基础上补齐了安全层、传输层、Mux/XUDP 与控制面。

### Added

- **安全层（P1）**：REALITY 客户端与服务端（X25519 / X25519MLKEM768、加密 session_id、Ed25519 HMAC 证书、认证失败回落 `dest`）；XTLS Vision padding 模式（`flow: xtls-rprx-vision`）；uTLS 风格 TLS 指纹（chrome / firefox / ios / safari / android / randomized）；ECH 配置明确拒绝。
- **传输（P2）**：XHTTP / SplitHTTP（`packet-up`、`stream-up`、`stream-one`、`auto`，HTTP/1.1）、mKCP（`header.type`、`seed`）、QUIC（仅 Xray v1.8.x）、h2（`httpSettings`，仅 v1.8.x）、DomainSocket、gRPC `multiMode`、`finalmask.tcp` 的 `fragment` 与 `header-custom`。
- **协议（P3）**：Shadowsocks 2022 relay 服务端、SIP003 外部插件（仅 TCP）、VLESS Encryption `mlkem768x25519plus` native 模式（X25519 / ML-KEM-768，1-RTT 与 0-RTT 票证恢复）、Mux.Cool / XUDP（VLESS / VMess / Trojan 的 TCP 与 UDP 子流）、VMess 直连 UDP 与 `security: "none"`（仅 v1.8.20）。
- **控制面（P4）**：Xray 兼容的 `log.access` / `log.error` 文件（轮转自动重开、`SIGHUP` 与 `LoggerService.RestartLogger`）、`stats` 段流量计数（`user>>>` / `inbound>>>` / `outbound>>>`）、明文 h2c gRPC API（`StatsService` 的 `GetStats` / `QueryStats` / `GetSysStats`、`HandlerService.AlterInbound` 的 `AddUser` / `RemoveUser`、`LoggerService.RestartLogger`）、动态用户 `UserStore`、`x-rust api` 子命令（`statsquery` / `statsget` / `statssys` / `adduser` / `removeuser` / `restartlogger`）。
- **工程化**：`.github/workflows/ci.yml`（fmt、clippy、三平台测试与构建、互通矩阵）、`.github/workflows/release.yml`（`v*` 标签或 dry-run，7 个固定命名的预编译资产）、`scripts/verify_control_plane.py`、`scripts/bench.py`、`scripts/stability_smoke.py`、跨平台 `tests/xray_interop.py`（固定 Xray-core v1.8.20 与 v26.11.9，输出 JSON）。

### Changed

- 版本号升至 `0.1.1`；README 重构为分层能力表与「未实现与已知限制」。
- 互通脚本按 TCP+UDP 可用性分配端口并对端口竞争重试；外部 `dest` 的 REALITY 用例改为需显式开启。
- VLESS Vision 经 mux 入口路径恢复 flow 处理；修复合并后发现的若干高优先级协议/核心缺陷。

### Known limitations

- 仍不是 Xray 的功能超集：Hysteria2、WireGuard、TUN/透明代理、ECH、DNS / FakeDNS / observatory / reverse、XTLS Vision 的 direct/splice 直通、Routing / Commander / Observatory / Reflection gRPC 服务等未实现。详见 [README](README.md#未实现与已知限制)。
- 未经独立安全审计。

## [0.1.0] - 2026-12-16

首个预览版：`x-rust` 可读取 Xray 风格 JSON 配置，同时提供入站与出站。

### Added

- VLESS（`encryption: none`，`flow` 为空；TCP、TLS、WS、WS+TLS、gRPC 与直连 UDP）、VMess AEAD（`auto` / `aes-128-gcm` / `chacha20-poly1305`，TCP / WS / gRPC）、Trojan（TLS、WS+TLS、UDP over TLS / WS+TLS）、Shadowsocks（AEAD-2017、2022、legacy stream、`none`；TCP + UDP；单用户与多用户）。
- SOCKS5 / SOCKS4 / SOCKS4a 入站、SOCKS5 出站（CONNECT 与 UDP ASSOCIATE）、HTTP 代理入站（CONNECT + 明文转发，可选 Basic 认证）与 HTTP CONNECT 出站；freedom / blackhole 出站。
- 传输：RAW TCP、WebSocket、HTTPUpgrade、gRPC（`Hunk`）。
- 基础路由（`domain` / `ip` / `port` / `network` / `inboundTag` / `outboundTag`）；`x-rust run` / `check` / `--version`。
- 与真实 Xray-core v26.11.9 的基础双向互通脚本、CI 与标签触发的 Release 工作流。

### Known limitations

- XTLS Vision、REALITY、TLS 指纹、XHTTP、mKCP、QUIC、DomainSocket、Mux/XUDP、VMess UDP、Shadowsocks 2022 relay 与 SIP003 插件、控制面（日志文件、统计、gRPC API）均未实现。

[Unreleased]: https://github.com/kaydencevioletvz39-cmd/X-Rust/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.1.1
[0.1.0]: https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.1.0
