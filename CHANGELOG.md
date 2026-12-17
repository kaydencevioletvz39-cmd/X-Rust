# Changelog

本文件记录 X-Rust 的重要变更。格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

- `0.x` 是开发预览版：核心协议/传输/控制面可用，但功能范围与 Xray-core 不等价、**未经独立安全审计**，详见 [README](README.md#未实现与已知限制) 与每个版本的 Release Notes。
- `[Unreleased]` 汇总 `v0.2.0` 之后的新变更（目前为空）。

## [Unreleased]

（暂无未发布的变更。）

## [0.2.0] - 2026-12-17

**预览版（Pre-release）。** `v0.2.0` 是 P5「硬化与发布」的交付版本，基于分支 `feat/p5-hardening`（代码提交 `301d4db` → 版本号/发布门禁/Release Notes `134b792` → 放弃 macOS、改为 5 资产 `af364ed`；annotated tag `v0.2.0` `432c170` → `af364ed`）。`v0.2.0` 已于 2026-12-17T08:57:20Z 由 release run `50014723025` 发布为 **Pre-release**（`prerelease=true`、`make_latest=false`），5 个资产全部产出（大小与 SHA-256 见 docs/P5_REPORT.md §9.6）。它把 GitHub 上早先只发布了 5/7 资产的 `v0.1.2`（仅版本号提交 `d876954`）与其全部代码改动重新打包，并新增 P5 的控制面补齐、依赖审计、fuzz、发布门禁、对等基准与文档。**本版本取代 `v0.1.2`，并自本版本起放弃 macOS（darwin）平台：发布资产固定为 5 个（Linux musl ×3、Windows ×2），CI 测试矩阵不再包含 macOS（原因见下方 Changed「平台范围」）。**

> **升级前必读（行为变化）**：`policy` 统计开关的缺省值改为 `false`（与 Xray 一致）。只写 `"stats": {}` 的配置升级到 `v0.2.0` 后将**不再产生任何流量计数器 / access 日志 email 归属**，必须在 `policy.levels."0"` 与 `policy.system` 中显式打开需要的开关（见下方 Changed 第一条）。`handshake` 默认超时由 4 秒改为 60 秒。最低 Rust 版本变为 **1.85**。

> **已知限制与未审计声明**：本版本**未经独立外部安全评审**，不建议用于高风险/对抗环境；VLESS 入站存在低频间歇性约 15.5 s 探针超时（互通整跑约 4.8% 的 VLESS 方向，根因未定位）；单流吞吐在共享主机上不稳定（同一代码曾在两轮运行中 0.62–0.66x FAIL、另两轮 1.02–1.52x PASS）；仍有大量 Xray 功能未实现（DNS/FakeDNS、TUN/透明代理、WireGuard、ECH、observatory、reverse、XTLS Vision splice 等）。完整已知问题见 Release Notes（`docs/release-notes/v0.2.0.md`）与 [README](README.md#未实现与已知限制)。**1.0 尚不具备发布条件。**

### Added

- **控制面（P5）**：顶层 `metrics` 配置与 `GET /debug/vars` expvar 导出（`src/metrics.rs`）；`statsUserOnline` 在线 IP 统计；`StatsService` 新增 `GetStatsOnline`、`GetStatsOnlineIpList`、`GetAllOnlineUsers`、`GetUsersStats`；`x-rust api` 新增 `statsonline`、`onlineiplist`、`onlineusers`、`usersstats [--include-traffic] [--reset]`。
- **依赖审计与 fuzz（P5）**：`deny.toml`；`fuzz/` cargo-fuzz 工程（6 个目标 + 共享 harness crate + 稳定版确定性冒烟二进制 `fuzz_smoke`）；CI 新增 `audit`、`fuzz-smoke`、`fuzz` 三个 job；`scripts/bench_compare.py` 对等基准脚本；`CHANGELOG.md`、`docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`、`docs/release-notes/v0.2.0.md`。
- **发布门禁（P5）**：`.github/workflows/release.yml` 新增 `validate` job（tag 必须等于 `Cargo.toml` 版本；`docs/release-notes/<tag>.md` 必须存在）；`verify` job 加 `if: always()` 并检查 5 个资产存在且非空；`release` job 在发布前再次核对恰好这 5 个资产，使用仓库内手写 Release Notes（`body_path`），`fail_on_unmatched_files: true`，并按 `validate` 的输出设为 Pre-release（`0.x`）。缺任何资产时流水线失败、不发布。

### Changed

- **`policy` 默认值对齐 Xray（P5，行为变化）**：`handshake` 默认由 4 秒改为 **60 秒**；`connIdle` 300 秒、`uplinkOnly` / `downlinkOnly` 各 1 秒不变（写 0 禁用）。**所有统计开关缺省改为 `false`**（`statsUserUplink/Downlink/Online`、`statsInbound*/statsOutbound*`）：只写 `"stats": {}` 不再产生任何流量计数器，必须在 `policy.levels."0"` / `policy.system` 显式打开；显式写出的字段覆盖默认，未写出的布尔字段按 `false` 处理。依赖旧默认值的配置需要补开关（仓库内 `tests/control_plane.rs`、`tests/integration.rs`、`scripts/verify_control_plane.py` 的测试配置已同步）。
- **依赖升级（P5，审计处置）**：`x25519-dalek` 2 → **3.0.0**（`features = ["static_secrets", "getrandom"]`，解析到 `curve25519-dalek 5.1.0`），修复 RUSTSEC-2026-0620（仅 AVX-512 后端的标量乘漏洞）；移除 `rustls-pemfile`（RUSTSEC-2025-0134，不再维护），PEM 解析改用 `rustls::pki_types::pem::PemObject`；`vless_enc.rs` 改用 `StaticSecret::random()`；`Cargo.lock` 重锁为 188 个包。**最低 Rust 版本 `rust-version` 由 1.80 升至 1.85**。
- **CI（P5）**：新增 `audit`（cargo-deny 0.22.3 + cargo-audit 0.23.0，fail-closed）、`fuzz-smoke`（ubuntu + windows，每目标 50,000 输入）、`fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2，每目标 20 秒）。原有 `fmt` / `clippy` / `test` / `interop` 未改动。
- **发布流水线（P5）**：`.github/workflows/release.yml` 新增 `validate` job（tag 必须等于 `Cargo.toml` 版本，且 `docs/release-notes/<tag>.md` 必须存在；输出 `prerelease` / `make_latest`）；`verify` 加 `if: always()` 并检查 5 个资产非空；`release` job 在发布前再次核对资产清单，使用 `body_path` 读取手写 Release Notes，`prerelease` 由版本号规则决定（`0.x` 为 `true`，`make_latest=false`）。`v0.1.2` 的资产缺失问题由此不再可能被静默放行：缺任何资产时流水线失败、不发布。`v0.2.0` tag 上的实跑记录见 Release Notes 与 docs/P5_REPORT.md §9。


### Changed — 平台范围（v0.2.0 决定）

- **自 `v0.2.0` 起放弃 macOS（darwin）平台**：不再构建或发布 `x-rust-darwin-amd64` / `x-rust-darwin-arm64`，CI 测试矩阵不再包含 `macos-latest`。发布资产固定为 5 个：`x-rust-linux-amd64`、`x-rust-linux-arm64`、`x-rust-linux-armv7`、`x-rust-windows-amd64.exe`、`x-rust-windows-arm64.exe`。
- **原因**：GitHub 托管 macOS runner 长时间不可用。`v0.1.2` 的 tag run 中两个 darwin 构建排队约 15 分钟未获 runner 被取消（导致 5/7 资产）；`v0.2.0` 的 tag run（attempt 1：15:27:59→15:43:00）两个 darwin 构建同样始终 `queued`、`runnerName` 为空，到 15:43 被取消，重跑（16:28:46→16:43:48）再次被取消；而同一提交的 `workflow_dispatch` dry-run 中两个 darwin 构建都成功（各约 2–3 分钟），证明代码可编译，问题是托管 runner 可用性而非编译失败。为避免发布长期被不可用 runner 阻塞或再次产出残缺资产，项目决定放弃 macOS 支持。
- `v0.1.1` 是最后一个带 darwin 资产的版本。macOS 用户请使用 `v0.1.1`（旧版本，无 P5 内容）或自行从源码构建；上游未对 macOS 的 P5 改动做过实机验证。
- 说明：更早的提交 `134b792`（版本号与发布门禁）与 `49987247616` / `49999808090` 两次 CI run 曾包含 `macos-latest` 测试 job 并全部通过；自「放弃 macOS」提交起 CI 只跑 ubuntu 与 windows。
### Fixed

- mKCP 按对端记录 plain 分帧状态，不再因单个未认证数据报翻转共享混淆模式；并修正 plain 对端与 legacy AuthID 的查找顺序。
- XHTTP 增量读取 chunked 请求体，不再按宣告的分块大小预分配。
- TLS 服务端优先 X25519，避免只发送 X25519/MLKEM key share 的指纹客户端触发 HelloRetryRequest；服务端配置按证书 mtime/size + ALPN 缓存。
- 自实现 TLS 1.3 客户端支持 RSA-PSS CertificateVerify；`allowInsecure` / `pinnedPeerCertSha256` 仍验证握手签名。
- `AddUser` 显式拒绝不支持的 Shadowsocks `cipher_type`，不再静默回落到入站默认方法。
- 互通脚本对 Go 风格小写 `address already in use` 也重试新端口；TCP/UDP 端口成对分配避免竞争。
- `src/transport/kcp.rs` 两处 `repeat().take()` 改为 `repeat_n()`，恢复 `clippy -D warnings` 全绿（P5 分支首次运行 clippy 时报出）。
- `src/accesslog.rs` 的单测不再硬编码日期前缀，改为断言 `YYYY/MM/DD HH:MM:SS` 形状（避免跨日失效）。

### Security

- 新增 `deny.toml`：`advisories`（`unmaintained = "all"`、`unsound = "all"`、`yanked = "deny"`、`ignore = []`）、`bans`（禁止 `openssl` / `openssl-sys` / `native-tls`，`wildcards = "deny"`）、`sources`（仅 crates.io）、`licenses`（13 种 SPDX 白名单）；CI `audit` job 运行 `cargo-deny 0.22.3` 与 `cargo-audit 0.23.0 --deny warnings`。最终结果：四项全 ok（bans 10 条重复大版本 warning），188 个依赖 0 漏洞 0 告警。
- 新增 `fuzz/` 解析器模糊测试：`sniff`、`http_framing`、`http_authority`、`address_targets`、`mux_read_frame`、`vless_enc_parse` 6 个目标；本机确定性冒烟 6 × 50,000 = 300,000 输入 0 panic（另两个种子各 300,000 输入 0 panic）；覆盖率引导的 libFuzzer 在 CI `fuzz` job 真实运行（run `49987247616`：6 个目标共 1,152,077 次输入 0 崩溃，每目标上限 20 秒/200,000 次，属短时冒烟而非持续 fuzz）。
- 仍未经过独立外部安全评审；REALITY 已认证客户端使用自造 server flight，抗主动探测弱于 Xray 官方实现（见 [README](README.md#未实现与已知限制)）。
- **已修复缺陷（fuzz 定向探针动态复现，lead 落地）**：`src/protocol/vless_enc.rs` 的 `PaddingSpec::parse` 原先用未检查的 `i64` 加法累加 `max_len`。构造约 249 KB 的合法密钥 + 9224 条 `lens` 规则（每条 `to=999999999999999`）的 VLESS Encryption 配置串，在开启 overflow-checks 的构建（debug / `cargo test` / fuzz harness）下 `ClientInstance::parse` 与 `ServerInstance::parse` 会 panic `attempt to add with overflow`；在关闭溢出检查的普通 release 构建下 `max_len` 回绕为负，绕过 65553 总长上限被接受（输入来自本地配置，并非远程未认证输入）。**P5 内已修复**：`max_len` 改用 `i128` 累加；新增 `MAX_PADDING_VALUE = 1 << 30`，拒绝负的 `from`/`to` 与超过上限的单个数值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改用 `checked_sub` / `saturating_add`；`ServerInstance::parse` 把票证秒数限制在 `0..=65535`。新增回归单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`。（`tmp/p5/fuzz-report.md` 13:05 版记录的是修复前状态。）

### v0.2.0 验证结果与未完成项

> 2026-12-17，提交 `301d4db`（分支 `feat/p5-hardening`），Windows 11 + Rust 1.100.1 本机结果与 GitHub Actions run `49987247616` 的托管 runner 结果；本地原始证据在未跟踪的 `tmp/p5/`、`tmp/review/`。完整报告见 [docs/P5_REPORT.md](docs/P5_REPORT.md)，发布门禁见 [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md)。**1.0 尚不具备发布条件。**

- **代码质量（本机）**：提交 `301d4db` 上 `cargo test --locked` 的 lib **226**（含 `vless_enc` 2 个新增回归单测）/ integration 39 / control_plane 23 / p1_security 6 / robustness 13 全部通过；`cargo fmt --all --check` 与 `cargo clippy --locked --all-targets -- -D warnings` 通过；`scripts/verify_control_plane.py` 16/16；release 构建成功（13:14:39，12,835,328 字节，SHA-256 `00B15A8A…`，SHA-256 随版本号变更后重建会不同）。**GitHub Actions run `49987247616`**：10/10 job success（rustfmt、clippy、Test and build × ubuntu/macos/windows、Dependency audit、Parser fuzz smoke × ubuntu/windows、Xray-core interop、cargo-fuzz libFuzzer ubuntu-latest）。
- **依赖审计**：全绿（见上）；CI `audit` job 在真实 runner 通过；本机 cargo-audit 的 yanked 校验未独立执行（由 cargo-deny 的 `yanked = "deny"` 覆盖）。
- **fuzz**：见上；修复后重建的 `fuzz_smoke` 6 × 50,000 输入再次 0 panic（`tmp/p5/fuzz-smoke-after-fix.json`）；CI 的 `fuzz` job 真实运行 6 个 libFuzzer 目标共 1,152,077 次输入 0 崩溃（每目标 ≤20 秒，**不是持续 fuzz**）。
- **性能（DoD 第 4 条）**：同一 `00B15A8A…` 二进制上两轮 `bench_compare.py`（7 轮×4 s×32 并发）vs Xray 26.11.9：单流吞吐 **1.0171x / 1.3240x**、32 并发 **1.0651x / 1.0595x**、p50 连接建立 **0.8629x / 0.9968x**；vs Xray 1.8.20：单流 **1.5208x / 1.4629x**、并发 **1.0452x / 1.0404x**、p50 **0.8377x / 0.9069x**——两轮三项全部 PASS。但同一 relay 代码在 12:51 的 `20B0FA9E…` 构建上两轮单流为 **0.664x / 0.622x FAIL**，更早 0.577–1.329x，方差极大；因此**不能宣布 DoD 第 4 条稳定通过**（仅覆盖 SOCKS5→freedom 明文回环）。诊断显示默认 32 KiB relay 缓冲是可验证主因（仅改 `bufferSize=128` 单流 +30–38%），留待下一版本优化。
- **稳定性**：`20B0FA9E…` 上未修改的 `stability_smoke.py` 60 s：socks 582 请求 / vless 575 请求，均 0 失败，RSS +84 / +232 KiB；150 s 长跑（25 req/s，包装器仅调整端口）socks 3439 请求、vless 3497 请求均 0 失败，RSS +288 / +432 KiB。更早 09:44 构建的 vless 50 req/s 高频长跑因测试机 Windows 临时端口耗尽失败 84 次（客户端侧），降速 25 req/s 后 0 失败。**72 小时实跑未完成。**
- **互通**：`20B0FA9E…` 单独整跑一次 144/144（1.8.20 72/72、26.11.9 72/72）；但同日 5 个 release 构建共 8 次完整整跑只有 2 次 144/144，合计 1143/1152 方向通过，9 个失败全部是 Xray 作客户端 → x-rust 作 VLESS 服务端方向的约 15.5 s 超时（`vless-tls` ×2、`vless-ws` ×4、`vless-ws-tls` ×3），根因未定位，**不能记为稳定全通过**。CI `interop` job 在 run `49987247616` 通过（ubuntu-latest）。
- **未完成（1.0 剩余项）**：对 padding 溢出修复做独立动态复核；外部独立安全评审；持续 fuzz（夜间/定时 + 持久语料 + 握手级目标）；72 小时稳定性实跑；真机 CDN 与 REALITY/指纹抗探测评估；单流吞吐稳定达标与 VLESS 服务端间歇性超时的根因定位；`SECURITY.md`、部署/故障排查文档、校验和/签名、稳定分支与发布/响应/上游同步流程；各发布资产的跨平台运行冒烟（当前只在 CI 构建/校验，未在 Linux/Windows arm 真机运行）；macOS 平台支持（已放弃）。

## [0.1.2] - 2026-12-16

**预览版；发布不完整（仅 5/7 个预编译资产），已被 `v0.2.0` 取代。** `v0.1.2` 聚焦 XrayR-rs gRPC 兼容、TLS 兼容字段、逐用户流量归属与传输加固（tag 提交 `d876954`）。它包含的代码改动（TLS 兼容字段、geosite/geoip 路由、sniffing、fallbacks、委托出站、逐用户流量归属、动态用户、XHTTP `stream-up`/`stream-one`、REALITY 服务端回放等）已全部包含在 `v0.2.0` 中，变更条目见上方 `[0.2.0]`。

发布情况：其 tag 触发的 release 工作流 run `49808261139` 中 Linux ×3 与 Windows ×2 构建成功，两个 macOS job 在排队约 15 分钟后因未分配到 `macos-latest` runner 被取消，`verify` / `publish` 被跳过；随后由维护者人工补发 Release（说明中注明 macOS 未构建）。

### Known limitations

- 仅含 `x-rust-linux-amd64` / `x-rust-linux-arm64` / `x-rust-linux-armv7` / `x-rust-windows-amd64.exe` / `x-rust-windows-arm64.exe` 5 个资产，缺 `x-rust-darwin-amd64` / `x-rust-darwin-arm64`；请改用 `v0.2.0`。
- 仍不是 Xray 的功能超集，且未经独立安全审计。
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

[Unreleased]: https://github.com/kaydencevioletvz39-cmd/X-Rust/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/kaydencevioletvz39-cmd/X-Rust/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.1.2
[0.1.1]: https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.1.1
[0.1.0]: https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.1.0
