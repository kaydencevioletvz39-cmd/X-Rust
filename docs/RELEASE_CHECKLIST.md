# X-Rust 发布检查单（1.0）

> 对应 [ROADMAP.md](ROADMAP.md) §4 P5 退出标准、§8「1.0 完成定义（DoD）」与 §5 测试门禁；交付证据汇总见 [P5_REPORT.md](P5_REPORT.md)。
>
> **图例**：✅ 已完成并可在仓库内/本机复核；⚠️ 部分完成（有证据但未闭环）；⬜ 未完成 / 未验证；➖ 不适用（N/A）或需外部决定。
>
> **怎么用**：每次准备发版（预发布 `v0.x` 或正式 `1.0.0`）都从「状态」一列重新核对；✅ 必须有可复现的命令或文件证据，不接受“应该可以”。标「本机」的项在本次开发机（Windows 11 x64 + Rust 1.100.1）验证过；标「CI」的项在 GitHub Actions 真实 runner（run 49987247616）通过。

## 0. 当前状态一页纸

**检查单基线**：2026-12-17 19:50（Asia/Hong_Kong）。**v0.2.0 预览版已发布（GitHub Pre-release，2026-12-17T08:57:20Z）；自 v0.2.0 起放弃 macOS，发布资产为 5 个（Linux musl ×3 + Windows ×2）**。分支 `feat/p5-hardening`（已推送；`main` 仍为 `v0.1.1` 之后的 `74dbec2`，尚未合入）：P5 硬化 `301d4db` → 版本号/Release Notes/发布门禁 `134b792`（`release: v0.2.0 (preview)`）→ 放弃 macOS、改为 5 资产 `af364ed`（annotated tag `v0.2.0` `432c170` → `af364ed`）。版本号 `0.2.0`；发布说明 `docs/release-notes/v0.2.0.md`。原始证据在未跟踪的 `tmp/p5/`、`tmp/review/`。**最终发布记录：CI run `50014687815`（分支 push）/ `50014723151`（tag push）均 9/9 success；release run `50014723025` success（validate → 5 个构建 → `Verify the 5 release assets` → `Publish GitHub Release`）；Release `v0.2.0` 为 Pre-release，附件恰好 5 个（大小与 SHA-256 见 `docs/P5_REPORT.md` §9.6）。** 本文件所属的 docs-only 同步提交在发布之后，只改文档。

**两个本机 release 构建**：12:51:43 的 `20B0FA9E…`（12,833,792 字节）含全部 P5 功能改动，稳定性、本机互通、`bench.py` 与 12:52 那轮基准取自它（`tmp/p5/perf-report.md` §9）；13:14:39 的 `00B15A8A…`（12,835,328 字节）仅多出 `vless_enc` padding 溢出修复与 2 个回归单测，最终测试计数（lib 226）、重建后的 fuzz 冒烟、**新的两轮对等基准、内存/体积与单流诊断**（`tmp/review/perf.md`）取自它；13:14 构建**未重跑稳定性与本机互通**。

| 结论 | 说明 |
| --- | --- |
| **1.0 是否可发布** | **否。** 仓库内可完成的 P5 工程项已落地并提交，CI 10/10 在真实 runner 通过，依赖审计全绿，libFuzzer 已在 CI 真实运行，13:14 构建两轮对等基准确三项全过且内存/体积显著优于 Xray。但 DoD 第 4 条跨时刻不稳定（12:51 同代码单流 0.664x / 0.622x FAIL）不能宣布稳定通过；第 5 条的持续 fuzz 与外部独立评审未完成；第 6 条的发布范围自 v0.2.0 起改为 Linux ×3 + Windows ×2 共 5 个资产（放弃 macOS），`v0.2.0` 已由 5 资产版流水线成功发布（run `50014723025`，Pre-release，5/5 附件），但各资产的运行冒烟仍未做、从未在 macOS 上验证；第 7 条流程未建立；VLESS 服务端低频卡死根因未定位。**`v0.2.0` 作为预览版（Pre-release）发布并明确标注已知限制，不是 1.0。** |
| 版本号 | `Cargo.toml` = **`0.2.0`**，已提交于 `134b792`（`release: v0.2.0 (preview)`）；`CHANGELOG.md` 含 `[0.2.0] - 2026-12-17` 与 `[0.1.2]`，并已随 `af364ed` 写入「自 v0.2.0 起放弃 macOS、发布 5 个资产」；`docs/release-notes/v0.2.0.md` 同为 `af364ed` 版本，即已发布 Release 的正文。GitHub tags：`v0.1.0`（`2580818`）、`v0.1.1`（`c133e60`）、`v0.1.2`（`d876954`）、`v0.2.0`（annotated `432c170` → `af364ed`）。GitHub Releases：**`v0.2.0`（Pre-release，`prerelease=true`、`draft=false`，published 2026-12-17T08:57:20Z，发布者 `github-actions[bot]`，5 个附件）**、`v0.1.2`（**Latest**，5 资产、非 prerelease）、`v0.1.1`（7 资产）、`v0.1.0`（6 资产）。`v0.2.0` 为 Pre-release，Latest 仍为 `v0.1.2` |
| 提交与 CI 状态 | ✅ 已提交并推送：`301d4db`（P5 硬化）→ `134b792`（版本号/发布说明/发布门禁）→ `af364ed`（放弃 macOS、改为 5 资产）。CI：run **49987247616**（`301d4db`）与 **49999808090**（`134b792`）均 **10/10 job success**（当时测试矩阵仍含 `macos-latest`）；`v0.2.0` 首次 tag（`134b792`）的 push CI run `50000928611` 为 failure：仅 `Test and build (macos-latest)` 无 runner 被取消，其余 9 个 job success。**最终发布提交 `af364ed` 的 CI 测试矩阵为 ubuntu + windows：run `50014687815`（分支 push，4m23s）与 run `50014723151`（tag `v0.2.0` push，4m1s）均 9/9 job success**（`tmp/p5/ci-50014687815.json`、`tmp/p5/ci-50014723151.json`）。`main` 尚未合入 P5（仍 `74dbec2`）——按分支预览版发布，tag `v0.2.0` → `af364ed` |
| 最低 Rust 版本 | **1.85**（`Cargo.toml` `rust-version`，因 `x25519-dalek 3.0.0` / `curve25519-dalek 5.1.0`）；本机 stable 1.100.1 验证；未在 1.85 工具链实测 |

## 1. 版本、变更记录与分支

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 1.1 | `Cargo.toml` 版本号与即将打的 tag 一致 | ✅ | `Cargo.toml` = `0.2.0`（`Cargo.lock`、`fuzz/Cargo.lock` 同步）已提交于 `134b792`；最终 annotated tag `v0.2.0`（`432c170`）指向 `af364ed`（`Cargo.toml` 仍为 `0.2.0`）。`release.yml` 的 `validate` job 在 dry-run `49999879115` 与 tag release run `50014723025` 中均 success（日志：`Cargo.toml version: 0.2.0`、`Release notes: docs/release-notes/v0.2.0.md`、`Publish as prerelease=true make_latest=false`）。首次 tag `v0.2.0 → 134b792` 的 run `50000928580` 因 macOS job 无 runner 失败，已删除重打 |
| 1.2 | `CHANGELOG.md` 含该版本条目（新增 / 变更 / 修复 / 安全） | ✅ | `[0.2.0] - 2026-12-17`（含验证结果、平台范围变更与未完成项）、新增 `[0.1.2] - 2026-12-16`、`[0.1.1]`、`[0.1.0]`；另有手写 `docs/release-notes/v0.2.0.md`（升级前必读：`policy` 统计默认关闭、handshake 60 s、Rust ≥ 1.85；平台变更：自 v0.2.0 起放弃 macOS、仅 5 个资产）。两处均已写入「放弃 macOS、5 资产」并以 `af364ed` 提交；已发布 Release 的正文即该 Release Notes（9,696 字符） |
| 1.3 | P5 改动经评审后由 `lead` 提交并打 tag | ✅（预览版已打 tag 并发布；未合入 `main`） | 代码 `301d4db`、版本号/发布说明/发布门禁 `134b792`、放弃 macOS/5 资产 `af364ed` 均已提交并推送；annotated tag `v0.2.0`（`432c170` → `af364ed`）已推送，release run `50014723025` success，Release `v0.2.0` 已发布为 Pre-release（见 §7.3、§8.8）。首次 `v0.2.0` tag（`134b792`）的失败 run `50000928580` 及其 tag 已删除。合入 `main` 未做（由维护者决定） |
| 1.4 | `Cargo.lock` 与 `Cargo.toml` 同步、`--locked` 构建通过 | ✅（本机） | 重锁为 188 个包；`cargo build --locked --release` 成功（`tmp/p5/logs/build-release-final2.log`，12,833,792 字节，SHA-256 `20B0FA9E…`）；padding 修复后 `--locked --release` 再次构建成功（`tmp/p5/logs/build-release-final3.log`，12,835,328 字节，SHA-256 `00B15A8A…`）；升 `0.2.0` 只改版本号，发版构建需重新确认 `--locked` |
| 1.5 | 稳定分支、发布节奏（如 `release/x.y` 或 `v*` 维护分支） | ⬜ | 只有 `main`、`feat/*`；v0.2.0 将发布自 `feat/p5-hardening`，尚未合入 `main`；`v0.1.x` 未建维护分支；尚无书面发布节奏 |
| 1.6 | 上游同步流程（锁定 Xray-core 基线并定期对照 diff） | ⬜ | 对照版本为 v1.8.20 / v26.11.9（CI `interop` job 固定下载这两个版本），但仓库没有书面的同步节奏 / 负责人 / checklist |
| 1.7 | 问题响应流程（issue 分级、SLA、安全报告渠道 `SECURITY.md`） | ⬜ | 仓库没有 `SECURITY.md` / `CONTRIBUTING.md` / issue 模板 |
## 2. 代码质量门禁

结果：本机（Windows 11 + Rust 1.100.1，2026-12-17 12:43–13:14；日志在 `tmp/p5/logs/`）＋ **CI run 49987247616（`301d4db`）与 49999808090（`134b792`）均 10/10 job success**（当时测试矩阵仍含 `Test and build (macos-latest)`；`v0.2.0` 首次 tag 的 CI run `50000928611` 仅 macos 测试 job 被取消而为 failure，其余 9 个 success）；**最终发布提交 `af364ed` 的 CI run `50014687815`（分支 push）与 `50014723151`（tag push）均 9/9 success（ubuntu + windows）**（`tmp/review/docs-gh-run-49987247616.json`、`tmp/p5/ci-50014687815.json`、`tmp/p5/ci-50014723151.json`）：`rustfmt`、`clippy`、`Test and build (ubuntu-latest)`、`Test and build (windows-latest)`、`Dependency audit (cargo-deny + cargo-audit)`、`Parser fuzz smoke (deterministic, ubuntu-latest)`、`Parser fuzz smoke (deterministic, windows-latest)`、`Xray-core interop (v1.8.20 and v26.11.9)`、`cargo-fuzz smoke (libFuzzer, ubuntu-latest)`，均 `completed/success`（`301d4db` / `134b792` 的 run 另含当时的 `Test and build (macos-latest)`，共 10 个）。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 2.1 | `cargo fmt --all --check` | ✅（本机 + CI） | `tmp/p5/logs/fmt-check.log` 为空（通过）；CI `rustfmt` job success |
| 2.2 | `cargo clippy --locked --all-targets -- -D warnings` 零告警、无 `-A` 放行 | ✅（本机 + CI） | CI `clippy` job success。首次在 P5 工作树运行时报 `src/transport/kcp.rs` 两处 `manual_repeat_n`（`tmp/p5/logs/clippy.log`），修复后复跑通过（`tmp/p5/logs/clippy2.log`）；padding 修复后再次复跑通过（`tmp/p5/logs/clippy3.log`：`Finished dev profile`，无告警） |
| 2.3 | `cargo test --locked --lib` | ✅（本机） | **226 passed**, 0 failed（修复后最终工作树，`tmp/p5/logs/test-all-locked-2.log`；修复前 12:55 为 224，README 旧基线为 217；新增 2 个为 `vless_enc` padding 溢出回归单测） |
| 2.4 | `cargo test --locked --test integration` | ✅（本机） | **39 passed** |
| 2.5 | `cargo test --locked --test control_plane` | ✅（本机） | **23 passed**（旧 18；新增 `metrics_configuration_is_validated`、`metrics_listener_serves_expvar_stats`、`metrics_outbound_tag_serves_expvar_over_routed_stream`、`stats_user_online_tracks_active_sessions_per_ip`、`stats_user_online_ignores_loopback_sources_and_is_off_by_default` 及在线统计 RPC 端到端用例） |
| 2.6 | `cargo test --locked --test p1_security` | ✅（本机） | **6 passed** |
| 2.7 | `cargo test --locked --test robustness` | ✅（本机） | **13 passed** |
| 2.8 | `scripts/verify_control_plane.py` 端到端自检 | ✅（本机） | **16/16**（`tmp/p5/control-plane-final.json`、`tmp/p5/logs/verify-control-plane-final.log`）；脚本测试配置已补 `policy.system` 四开关以适配新的默认关闭语义 |
| 2.9 | 在线统计 / metrics 端到端脚本 | ✅（本机） | `tmp/p5/e2e_online_metrics.py` 实测：`statsonline` = 1、`onlineiplist` 返回 `{"email", "ips": {"<非回环 IP>": ts}}`、`onlineusers` 返回 `["user>>>alice@example.com>>>online"]`、`usersstats --include-traffic` 返回含 `ips` 与 `traffic` 的 JSON；`/debug/vars` 返回 `{"cmdline", "observatory": null, "stats": {"inbound", "outbound", "user"}}`；会话关闭后 `onlineusers` 为 `[]`、`statsonline` 为 0。该脚本用回环例外测试，非回环 IP 用本机局域网地址 |
| 2.10 | `cargo build --locked --release` | ✅（本机 Windows x64） | 12:51:43 完成，耗时 53.86 s（`tmp/p5/logs/build-release-final2.log`），`20B0FA9E…`；修复后 13:14:39 重建成功，耗时 47.78 s（`tmp/p5/logs/build-release-final3.log`），`00B15A8A…` |
| 2.11 | `fmt` / `clippy` / `test`（**v0.2.0 起 ubuntu、windows；此前含 macos**）在 CI 上全绿 | ✅ | **run 49987247616（`301d4db`）与 49999808090（`134b792`）全部 success**：rustfmt、clippy、Test and build（ubuntu / macos / windows）、audit、fuzz-smoke ×2、interop、libFuzzer fuzz 共 10 个 job。`v0.2.0` 首次 tag（`134b792`）的 push CI run `50000928611` 为 **failure**：仅 `Test and build (macos-latest)` 07:27:51Z→07:42:53Z 无 runner 被取消，其余 9 个 job success。**最终发布提交 `af364ed` 的 `ci.yml` 测试矩阵为 ubuntu + windows：run `50014687815`（分支 push，08:53:52Z 起，4m23s，success）与 run `50014723151`（tag `v0.2.0` push，08:54:05Z 起，4m1s，success）均 9/9 job success**（rustfmt、clippy、Test and build ubuntu/windows、Dependency audit、Parser fuzz smoke ubuntu/windows、Xray-core interop、cargo-fuzz smoke libFuzzer）；`tmp/p5/ci-50014687815.json`、`tmp/p5/ci-50014723151.json` |

## 3. 互操作矩阵

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 3.1 | 主矩阵 `tests/xray_interop.py --version both` 通过 | ⚠️（CI ✅ / 本机间歇） | **CI `interop` job（run 49987247616 @ `301d4db`、49999808090 @ `134b792`，ubuntu-latest）success**：真实 Xray v1.8.20 与 v26.11.9 主矩阵 + 追加块在 Linux 上通过。**本机 Windows release**：12:51 构建 `20B0FA9E…` 单独整跑 **144/144**（`tmp/p5/xray-interop-final.json`，12:55，1.8.20 72/72、26.11.9 72/72，exit 0，正常方向 0.47–0.64 s）；但这是间歇性结果：同日 5 个 release 构建共 8 次完整整跑只有 2 次 144/144，其余 6 次为 141–143/144，合计 1143/1152 方向通过，9 个失败全部是 Xray 作客户端 → x-rust 作 VLESS 服务端方向的 15.5 s 超时（`vless-tls` ×2、`vless-ws` ×4、`vless-ws-tls` ×3；另有首轮定向复测 95/96）。**13:14 构建 `00B15A8A…` 未在本机重跑互通**。不能记为稳定通过 |
| 3.2 | P1/P2/P3 追加块（离线 REALITY、XHTTP `stream-up`/`stream-one`、VLESS Encryption、Mux、SS2022 relay） | ✅（CI `interop` job 真实通过；本机 12:51 构建 144/144 那次全部通过） | `ci.yml` 的 `interop` job 未改动，在 run 49987247616 上 success（含 `setup-go` 提供的 Go 离线 REALITY dest、26.11.9 的 P1 与 XHTTP 块）。本机无 Go 时离线 REALITY 走 Python fallback（只跑 x-rust-server 方向，另一方向 SKIP）。x25519-dalek 3 / curve25519-dalek 5.1 升级后的 VLESS Encryption 与 REALITY 由 CI 互通与本机单测覆盖 |
| 3.3 | 仅单版本支持的传输在兼容矩阵中标注版本与替代建议 | ✅ | README：h2 / QUIC 仅 v1.8.x（v26 已移除）；XHTTP `stream-up`/`stream-one` 仅 v26；DS 仅本地测试；legacy SS/VMess 仅本地测试或仅 v1.8.20 |
| 3.4 | 外部 `dest` 的 REALITY（如 `www.apple.com:443`）实测 | ⬜ | 默认跳过（需 `XRUST_INTEROP_REALITY=1` 与外网）；只验证了离线本地 TLS 1.3 dest |
| 3.5 | 真机 CDN 前置下的 XHTTP / WS / gRPC 实测 | ⬜ | 本环境没有真实 CDN；仅回环互通 |
| 3.6 | 主动探测 / 抗审查评估（REALITY 已认证 flight、TLS 指纹保真度） | ⬜ | REALITY 已认证客户端仍是自造 server flight；指纹是近似实现而非字节级 uTLS 复刻；需外部/人工评估 |
| 3.7 | DoD-1 的“L1/L2/L3 全部通过”按字面判定 | ⬜ | 已实现的协议/传输/安全层通过互通；但 WireGuard、ECH、TUN、DNS、XTLS splice 等 ROADMAP L1–L3 条目**未实现**——1.0 要么补齐，要么由 lead 修订 1.0 范围并在兼容矩阵与发布说明中明确列出 |

## 4. 依赖安全审计

来源：`tmp/p5/audit-report.md`、`tmp/p5/logs/{deny-check-final,deny-stats-final,audit-final}.log`、`audit-final.json`。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 4.1 | 仓库根有 `deny.toml`（`advisories` / `bans` / `sources` / `licenses`） | ✅ | `advisories`：`unmaintained = "all"`、`unsound = "all"`、`yanked = "deny"`、`ignore = []`；`bans`：禁止 `openssl` / `openssl-sys` / `native-tls`、`wildcards = "deny"`、`multiple-versions = "warn"`；`sources`：仅 crates.io、无 git；`licenses`：13 种 SPDX 白名单、`exceptions = []` |
| 4.2 | `cargo deny check` 本地通过 | ✅（本机 + CI） | CI `audit` job 日志 `advisories ok, bans ok, licenses ok, sources ok`（在线 advisory-db，run 49987247616）；本机 exit 0：`advisories ok, bans ok, licenses ok, sources ok`；advisories 0 errors / 0 warnings；bans 0 errors / **10 warnings**（重复大版本：chacha20、cpufeatures、getrandom、rand、rand_core、syn、thiserror、thiserror-impl、windows-link、windows-sys）；licenses 0 errors / 166 notes；sources 0 errors |
| 4.3 | `cargo audit` 本地与 CI 通过 | ✅（本机 advisory 扫描；CI 在线 job success） | `--deny warnings` exit 0；188 个 lock 依赖，`vulnerabilities.count = 0`，`warnings = {}`。本机 `~/.cargo` 只读，使用本地克隆的 RustSec/advisory-db（提交 `34c4348`，1654 条）离线读取；**yanked 校验未由 cargo-audit 在本机独立执行**，由 `cargo deny` 的 `yanked = "deny"` 覆盖 |
| 4.4 | 初次审计的 2 条 advisory 已根治（非 ignore） | ✅ | RUSTSEC-2026-0620（`curve25519-dalek 4.1.3` vulnerability）→ `x25519-dalek 3.0.0` / `curve25519-dalek 5.1.0`；RUSTSEC-2025-0134（`rustls-pemfile 2.2.0` unmaintained）→ 移除依赖，改用 `rustls::pki_types::pem::PemObject`。`rust-version` 1.80 → 1.85 |
| 4.5 | 新增/变更依赖许可证仍在白名单内 | ✅ | 最终图 13 种 SPDX 全部在 `licenses.allow`；无 GPL/AGPL/LGPL |
| 4.6 | CI 有 `audit` job 并在 `push` / `pull_request` 上运行 | ✅（配置 + 真实运行通过） | `.github/workflows/ci.yml` `audit` job：`taiki-e/install-action@v2` 安装 `cargo-deny@0.22.3,cargo-audit@0.23.0`（`fallback: none`），运行 `cargo deny --color never check` 与 `cargo audit --color never --deny warnings`；YAML 经 PyYAML `safe_load` 校验；**已在 GitHub Actions 真实运行通过**（run 49987247616：`Dependency audit (cargo-deny + cargo-audit)` success；该 job 本地无法执行的在线拉取与 cargo-audit yanked 校验由 CI 覆盖） |
| 4.7 | 无未解决的严重/高危，且审计为机器检查 | ✅（机器审计）/ ⬜（人工评审） | 见 §8 外部安全评审；10 条 duplicate warning 与未来新 advisory 属持续维护项 |

## 5. 模糊测试（fuzz）

来源：`tmp/p5/fuzz-report.md`、`tmp/p5/fuzz-smoke*.json`、`tmp/p5/logs/fuzz-*.log`。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 5.1 | `fuzz/` 独立 workspace，含 `fuzz_targets/*.rs` 与 `.gitignore`（忽略 `target/`、`corpus/`、`artifacts/`、`coverage/`） | ✅ | `fuzz/Cargo.toml`（`[workspace] members = [".", "harness"]`、`cargo-fuzz = true`、6 个 `[[bin]]`）、`fuzz/Cargo.lock`（提交以支持 `--locked`）、`fuzz/harness/`（`x-rust-fuzz-harness` + `fuzz_smoke` 二进制）。主包与 `cargo deny` 图不包含它 |
| 5.2 | 覆盖公共纯解析入口 | ✅ | 6 个目标：`sniff`（`sniff::sniff` / `sniff_attrs`）、`http_framing`（`request_framing` / `response_framing` / `request_wants_keep_alive` / `response_allows_keep_alive`）、`http_authority`（`parse_authority`、`Address::parse`）、`address_targets`（`parse_target_socks` / `parse_target_vmess` + 重编码 oracle）、`mux_read_frame`（`mux::read_frame` + 构造器 oracle）、`vless_enc_parse`（`ClientInstance::parse` / `ServerInstance::parse` / `derive_key`） |
| 5.3 | 本机确定性冒烟：固定种子 + 伪随机变异，每目标 ≥ 50,000 输入，无 panic | ✅ | 主种子 `0x5852555354000001`：6 × 50,000 = **300,000 输入，0 panic**，exit 0（`tmp/p5/fuzz-smoke.json`，lead 复跑 2,476 ms，accepted 80,748）；另两个种子 `…0002`、`0xDEADBEEFCAFEBABE` 各 300,000 输入 0 panic（`tmp/p5/fuzz-smoke-{alt,deadbeef}.json`）。release + `debug-assertions` / `overflow-checks` |
| 5.4 | libFuzzer 风格 `cargo +nightly fuzz build` / `run` | ✅（CI ubuntu）/ ⬜（本机 Windows 不能构建） | **CI `cargo-fuzz smoke (libFuzzer, ubuntu-latest)` job success**（run 49987247616）：6 个目标共 **1,152,077 次输入、0 崩溃、0 超时**，新增覆盖语料 **1,876 个单元**；`mux_read_frame` 152,077 次达 `-max_total_time=20` 时限，其余 5 个各 200,000 次达 `-runs` 上限。本机 Windows GNU 不能构建 libFuzzer（ASan 不受支持；`-s none` 时 libfuzzer-sys 的 C++ 运行时无法被 MinGW g++ 编译），本机仅 `cargo +nightly check --bins --locked` 与确定性冒烟 |
| 5.5 | CI `fuzz-smoke`（ubuntu + windows）与 `fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2）job | ✅（真实运行通过） | `ci.yml` 末尾追加；`fuzz-smoke` ubuntu 日志 `total_runs=300000 total_panics=0`、windows 亦 success；`fuzz` 每目标 `-max_total_time=20 -runs=200000 -max_len=8192 -timeout=10` 真实运行 6 目标共 1,152,077 次输入 0 崩溃（见 5.4）。**注意**：`-max_len=8192` 不会生成约 249 KB 的 padding 溢出复现输入；该缺陷由人工定向探针发现 |
| 5.6 | **持续时长**：DoD-5 要求“完成 fuzz 持续运行”；P5 计划 ≥ 72 小时或持续 fuzz 基础设施 | ⬜ | CI libFuzzer 已真实运行，但只是每目标 20 s / 上限 200,000 runs 的短时冒烟（实际 6 个目标合计约 1–21 s/目标）；没有持久语料库、没有夜间/定时长时间 fuzz、没有覆盖率报告 |
| 5.7 | 已知崩溃/挂起已修复并加入回归语料 | ✅ **已修复并随 `301d4db` 提交、经 CI 验证（待独立复核；fuzz 语料回归未加）** | 三个种子下确定性冒烟无 panic / 断言违例。fuzz 报告 §3.1 第 5 条（13:05 版，记录**修复前**状态）的人工定向探针动态复现了真实缺陷：约 249 KB 的配置串（合法 X25519 key + `100-35-35` + 9224 条 `.50-0-0.1-0-999999999999999`）在开启 overflow-checks 的构建（debug / `cargo test` / fuzz harness）下使 `ClientInstance::parse` 与 `ServerInstance::parse` **panic：`attempt to add with overflow`**（修复前日志 `tmp/p5/logs/probe-vless-padding-overflowchecked.log`）；普通 release 构建下 `max_len` 回绕为负，绕过 65553 上限，超限配置被接受（`tmp/p5/logs/probe-vless-padding.log`）。输入来自本地配置（入站 `decryption` / 出站 `encryption`），本地配置可控、非远程未认证输入。**修复（lead，2026-12-17 13:11–13:14 落地于 `src/protocol/vless_enc.rs`，已随 `301d4db` 提交）**：`max_len` 改用 `i128` 累加；新增 `MAX_PADDING_VALUE = 1 << 30`，拒绝负的 `from`/`to` 与超过上限的单个数值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改用 `checked_sub` / `saturating_add`；`ServerInstance::parse` 把票证秒数限制在 `0..=65535`。新增两个回归单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`（1 万条大规则、边界 65518/65519、负数、超大秒数等）；`cargo test --locked --lib vless_enc` 5/5（`tmp/p5/logs/test-vless-enc-fix.log`），全量 lib 226 等全过（`tmp/p5/logs/test-all-locked-2.log`），release 重建为 `00B15A8A…`，重建的 `fuzz_smoke` 6 × 50,000 再次 0 panic（`tmp/p5/fuzz-smoke-after-fix.json`）。**差距**：该修复尚未经 lead 之外成员独立复核；修复后的输入目前只在 Rust 单测 `padding_spec_rejects_overflowing_and_invalid_numbers` / `server_spec_rejects_out_of_range_seconds_and_padding_overflow` 中，未加入 `fuzz/harness` 的回归种子（冒烟与 CI `-max_len=8192` 不会生成它）；13:14 构建已重跑基准（§6）但未重跑本机互通/稳定性。其它非崩溃类宽松观察：`mux::read_frame` 接受未知 `status`（调用方会关闭该 mux 连接）、`parse_authority` 对 `[::1]junk` 尾部宽松、`Address::parse` 纯语法分类、`chance > 100` 被接受 |
| 5.8 | fuzz 仅覆盖 parse 级入口 | ⚠️ | `vless_enc` 握手、Mux 状态机、TLS/REALITY 解析器不在目标内 |

## 6. 性能与稳定性（与 Xray 同机对比）

来源：`tmp/review/perf.md`（13:14 构建 `00B15A8A…` 的性能/内存/诊断，v0.2.0 新实测）、`tmp/review/{bench-compare-00B15A8A,bench-compare-00B15A8A-run2,memory-footprint,single-stream-diag}.json`；以及 `tmp/p5/perf-report.md` §9、`tmp/p5/bench-compare-final.{json,log}`、`tmp/p5/stability-*-final.json`（12:51 构建 `20B0FA9E…`）。**性能/内存取自 13:14 构建 `00B15A8A…`；稳定性与 `bench.py` 自基准取自 12:51 构建 `20B0FA9E…`**（两者只差 `vless_enc` padding 解析加固与 2 个单测，relay 数据面代码相同）。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 6.1 | 可复现的对等基准脚本 `scripts/bench_compare.py` | ✅ | 纯标准库；同一份 `SOCKS5 入站 → freedom 出站` 配置（去端口 SHA-256 相同）、同一个 echo 与压测逻辑；7 轮交替引擎顺序取中位；监听与 echo 端口分配到 Windows 临时端口范围（1024–15000）之外；输出 `BENCH_COMPARE_RESULT <json>` 与逐基线 DoD 判定；失败轮次不崩溃 |
| 6.2 | **DoD-4 单流吞吐** ≥ 基线的 90% | ⚠️ **跨时刻不稳定，不宣布稳定通过** | **13:14 构建 `00B15A8A…` 两轮独立运行全部 PASS**：主运行（14:00）x-rust 152.735 MiB/s vs Xray 26.11.9 150.160 = **1.0171x**、vs 1.8.20 100.433 = **1.5208x**；复核（14:05）125.521 vs 94.805 = **1.3240x**、vs 85.800 = **1.4629x**。**但同一 relay 代码的 12:51 构建 `20B0FA9E…` 当轮为 0.6640x / 0.6219x FAIL**（112.74 vs 169.79 / 181.29），更早构建 0.577–1.329x；单流 4 MiB 冷流 7 轮在 x-rust 80.7–234.8 MiB/s、基线 55–252 MiB/s 间摆动（无代理直连 127–284 MiB/s）。**可验证主因：默认 32 KiB relay 缓冲**——诊断仅把 `policy.levels."0".bufferSize` 设为 `128`（KiB）即令 4 MiB 冷流中位 100.31→138.77 MiB/s（+38%）、64 MiB 单连接 104.15→135.69（+30%）；回退 8 KiB `copy_bidirectional` 更慢（55.27 / 99.91）。调默认缓冲属候选优化，本次未改代码 |
| 6.3 | **DoD-4 32 并发吞吐** ≥ 基线的 90% | ✅ | 13:14 构建两轮：450.658/486.907 vs 26.11.9 423.129/459.549 = **1.0651x / 1.0595x**；vs 1.8.20 431.187/468.008 = **1.0452x / 1.0404x**。全部有效运行（含 12:51 构建 1.077x / 1.045x）在 1.038–1.160x，稳定达标 |
| 6.4 | **DoD-4 p50 连接建立延迟** ≤ 基线的 1.1 倍 | ✅ | 13:14 构建两轮：0.862/0.935 ms vs 26.11.9 0.999/0.938 = **0.8629x / 0.9968x**；vs 1.8.20 1.029/1.031 = **0.8377x / 0.9069x**（x-rust 快 0–17%，绝对差 0.003–0.167 ms）。全部有效运行在 0.8377–1.011x，稳定达标；p95/p99 在两档间跳动且与无代理直连同量级，不作 DoD 指标 |
| 6.5 | 基准覆盖“核心场景” | ⚠️ | 只覆盖明文 SOCKS5→freedom 回环 TCP；TLS / REALITY / Vision / XHTTP / WS / gRPC / mKCP / QUIC、VLESS 端到端对等吞吐、真实网络（RTT/丢包/高 BDP）、UDP/mux、开启 `stats`/`metrics` 后开销、>32 并发、CPU/能耗、跨平台均未测。汇总：截至 12:51 构建的 12 个判定 + 13:14 构建两轮 4 个判定 = 16 个有效判定中并发 16/16、p50 16/16 达标，单流 7/16 达标（12:51 构建 0/2，13:14 构建 4/4）。结论口径：「13:14 最终构建两轮三项全过；跨时刻不稳定；默认 32 KiB relay 缓冲是可验证主因」；需空载专用机 + 原生压测器 + ≥64 MiB 长单流复核，并评估默认缓冲调优 |
| 6.5a | 内存足迹与二进制体积（v0.2.0 新增；同配置单进程 socks→freedom，`tmp/review/memory-footprint.json`） | ✅（x-rust 优势） | idle 工作集 **7.80** vs Xray 26.11.9 **21.90** / 1.8.20 **19.30** MiB；32 并发回显 8 s 期间峰值工作集 **11.43** vs **33.11 / 33.35** MiB；负载后私有提交 **5.09** vs **66.64 / 36.10** MiB；二进制 **12.24 MiB**（12,835,328 B）vs **33.25 / 26.43** MiB（小 54–63%）。仅 8 s 负载的稳态驻留，不是泄漏结论 |
| 6.6 | 稳定性冒烟（未修改的 `scripts/stability_smoke.py`，12:51 构建 `20B0FA9E…`，60 s，`--interval 0.1`） | ✅ | socks：582 请求 / **0 失败**，RSS 8356 → 8440 KiB（+84）；vless：575 请求 / **0 失败**，RSS 8392 → 8624 KiB（+232，client + server 两进程）。`tmp/p5/stability-{socks,vless}-final.json`。13:14 构建未重跑 |
| 6.7 | 150 s 长跑（25 req/s，包装器仅把监听端口移出临时范围；12:51 构建） | ✅（短时）/ ⚠️（高频失败留证） | socks 3439 请求 / **0 失败**，RSS 8396 → 8684 KiB（+288，100 s 后平台化）`stability-socks-long-final.json`；vless 3497 请求 / **0 失败**，RSS 8424 → 8856 KiB（+432，两进程合计）`stability-vless-long-final.json`。更早 09:44 构建上 vless 在 50 req/s 下出现 84 次失败（`stability-vless-long-rate50-failed.json`），根因是测试机 Windows 临时端口池（13,977 个）TIME_WAIT 耗尽，属压测客户端/OS 侧资源耗尽，非 x-rust 报错；`stability_smoke.py` / `bench.py` 用 `bind(0)` 选端口的缺陷仍在（未修改脚本），最终构建的 50 req/s vless 长跑未重跑。13:14 构建未重跑稳定性 |
| 6.8 | **72 小时连续稳定性实跑**（含长连接、UDP、mux、内存/句柄采样） | ⬜ | 最长仅 150 s；内存探针只 8 s 负载 + 2 s 回落；无长期泄漏结论；需专用/常驻机器与时间 |
| 6.9 | 基准曲线随版本保留（每次发布留档） | ⚠️ | `tmp/review/` 与 `tmp/p5/` 有本次全部 JSON/日志，`docs/P5_REPORT.md` 与 `docs/release-notes/v0.2.0.md` 有摘要；原始 JSON 仍未纳入发布资产或 CI artifact |
| 6.10 | 在 13:14 构建 `00B15A8A…` 上重跑基准/互通/稳定性 | ⚠️ | 基准（两轮 `bench_compare`）、内存/体积、单流诊断已重跑（本表 6.2–6.5a）；**互通与稳定性未在 13:14 构建上重跑**——互通证据为 CI `interop` job（构建自同一提交的 debug 二进制）与 12:51 构建的本机 144/144；稳定性为 12:51 构建的结果 |
## 7. 发布构建与分发

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 7.1 | `.github/workflows/release.yml`：`v*` tag 或 `workflow_dispatch`（dry-run）触发；版本号/发布说明一致校验；失败/取消时硬门禁；**自 v0.2.0 起只构建 5 个资产（Linux ×3 + Windows ×2）** | ✅（已按 5 资产改并在 `v0.2.0` tag 上实跑通过） | `validate` job 校验 tag 与 `Cargo.toml` 版本一致、`docs/release-notes/v<version>.md` 存在，输出 `prerelease`（`0.x` → `true`）/ `make_latest`（`0.x` → `false`）；`build` 矩阵 5 个 target：Linux musl ×3（`cross`）+ Windows MSVC ×2（原生），`timeout-minutes: 45`；`verify`（job 名 `Verify the 5 release assets`）`needs: build`、`if: always()`，校验**恰好 5 个非空资产**且名字为 `x-rust-linux-amd64` / `linux-arm64` / `linux-armv7` / `windows-amd64.exe` / `windows-arm64.exe`、无多余资产；`release` `needs: [verify, validate]`、仅 tag push 且 `verify` success 时运行、发布前再校验恰好 5 个非空资产、`body_path: docs/release-notes/<tag>.md`、标题 `X-Rust <tag>`、`prerelease`/`make_latest` 来自 `validate`、`fail_on_unmatched_files`。**`134b792` 时代在 dry-run `49999879115` 真实运行并通过（当时 7 资产）；`af364ed` 删 darwin 改为 5 资产后在 `v0.2.0` tag 的 run `50014723025` 上全流程 success（validate → 5 个构建 → verify → publish）**；旧 tag（`134b792`）的 run `50000928580` 在 macOS job 无 runner 被取消时 `verify` 如实 failure、未发布，随后该 tag 与 run 被删除 |
| 7.2 | **5 个**固定命名资产与 Rust target 一一对应（v0.2.0 起） | ✅（配置 + 实物） | `x-rust-linux-amd64`（`x86_64-unknown-linux-musl`）、`x-rust-linux-arm64`（`aarch64-unknown-linux-musl`）、`x-rust-linux-armv7`（`armv7-unknown-linux-musleabihf`）、`x-rust-windows-amd64.exe`（`x86_64-pc-windows-msvc`）、`x-rust-windows-arm64.exe`（`aarch64-pc-windows-msvc`）。`x-rust-darwin-amd64` / `x-rust-darwin-arm64` 已从 `release.yml` 删除（env、build 矩阵、verify/release 期望列表均无）。**历史**：`v0.1.1` Release 上传过 7 个资产（含 darwin，最后一个带 darwin 的版本，`tmp/review/docs-gh-release-v0.1.1.json`）；`v0.1.0` 旧命名 6 个；`v0.1.2` 只有 5 个（缺 darwin，见 7.3）。**`v0.2.0` Release 实际附件恰好 5 个（2026-12-17T08:57:20Z 发布，`github-actions[bot]`，全部 `uploaded`）**：`x-rust-linux-amd64` **13,082,336 B**、`x-rust-linux-arm64` **11,193,408 B**、`x-rust-linux-armv7` **10,537,212 B**、`x-rust-windows-amd64.exe` **14,278,144 B**、`x-rust-windows-arm64.exe` **12,238,848 B**；各附件的 SHA-256 见 `docs/P5_REPORT.md` §9.6 与 `tmp/p5/gh-release-v0.2.0.json`（GitHub Release API `digest` 字段） |
| 7.3 | **真跑** `release.yml` 产出资产并验证 | ✅（`v0.2.0` 5/5 资产发布成功；历史：`v0.1.1` 7 资产成功、`v0.1.2` 与 `v0.2.0` 首次 tag 失败） | **历史**：`v0.1.1` → run `49733920496` success（7 资产）。`v0.1.2` → run `49808261139` **failure**：Linux ×3、Windows ×2 success，两个 macOS job 启动后约 15 分钟未获 runner 被 cancelled，`verify`/`publish` skipped；Release 仅 5 资产，维护者手动补发。旁证 run `49814731578`（`ci/macos-v0.1.2`）：`darwin-amd64` success、`darwin-arm64` 再次被取消。**dry-run（7 资产时代）**：run `49999879115`（`workflow_dispatch`，`134b792`，`dry_run=true`，07:20:51Z–07:25:23Z）`validate` success、7 个构建全部 success（darwin-arm64 07:21:03–07:24:17Z、darwin-amd64 07:21:05–07:23:18Z，Linux/Windows 均 success）、`Verify the 7 release assets` success、`Publish` 按 dry-run skipped → 证明 macOS 代码可编译，失败在托管 runner 可用性。**`v0.2.0` 首次 tag（`134b792`）的 run `50000928580`**：attempt 1（13:28–13:43Z）与 attempt 2（16:28–16:43Z）中两个 darwin job 始终 queued、`runnerName` 空，最终被 cancelled；`verify` failure、`Publish` skipped；该 tag 与 run 已删除。**最终（5 资产版）**：annotated tag `v0.2.0`（`432c170` → `af364ed`）触发的 release run **`50014723025`**（2026-12-17T08:54:05Z 起，3m21s）**success**：`Validate version and release notes` success（08:54:08–08:54:11Z）；5 个 `Build` job 全部 success（linux-amd64 08:54:13–08:55:50Z、linux-arm64 08:54:32–08:56:34Z、linux-armv7 08:54:16–08:56:01Z、windows-amd64 08:54:13–08:56:49Z、windows-arm64 08:54:13–08:56:53Z）；`Verify the 5 release assets` success（08:56:56–08:57:04Z）；`Publish GitHub Release` success（08:57:07–08:57:26Z）。发布结果：Release `v0.2.0`（名称 `X-Rust v0.2.0`）`prerelease=true`、`draft=false`、published `2026-12-17T08:57:20Z`、发布者 `github-actions[bot]`、正文为手写 `docs/release-notes/v0.2.0.md`（9,696 字符）；附件恰好 5 个、大小见 §7.2；`releases/latest` 仍为 `v0.1.2`（非 prerelease）。证据：`tmp/p5/release-50014723025.json`、`tmp/p5/gh-release-v0.2.0.json`、`tmp/p5/gh-release-latest.json` |
| 7.4 | 各平台产物冒烟（`--version`、`check -c examples/client.json`、最小 echo） | ⬜ | 仅 Windows x64 本机有从源码构建与测试的记录；**`v0.2.0` 已发布但从未对 5 个已发布二进制做下载后运行冒烟**（只核对了资产名、大小、非空与 GitHub 计算的 SHA-256 摘要；CI 的 ubuntu / windows `Test and build` job 只证明源码能构建与测试，不等于 release 资产可运行）。应对 5 个资产至少分别做 `--version`、`check` 与最小回显冒烟（需 Linux/Windows 对应架构真机或自托管 runner）；macOS 已不在支持范围（不再有 darwin 资产） |
| 7.5 | Release 说明写明已支持 / 未支持项、已知限制、Rust ≥ 1.85 与行为变化 | ✅（v0.2.0 预览版，已发布） | `docs/release-notes/v0.2.0.md` 已手写：升级前必读（`policy` 统计开关缺省 `false` 且 access 日志 `email:` 归属随之需要开关、`handshake` 4 s→60 s、Rust 1.80→1.85）、平台变更（自 v0.2.0 起放弃 macOS、5 个资产）、已知限制与未审计声明、验证结果；`release.yml` 以 `body_path` 取它。`af364ed` 已把「放弃 macOS / 5 资产」写入；公开发布页正文即该手写说明（9,696 字符，`tmp/p5/gh-release-v0.2.0.json`）。旧版 `v0.1.2` 说明为人工补写且不含完整兼容矩阵 |
| 7.6 | 校验和 / 签名（SHA-256 `checksums.txt`、Sigstore/cosign、GPG 或 GitHub build provenance 任选其一并写入文档） | ⬜ | `release.yml` 的发布资产仍是 5 个裸二进制，无项目生成的 checksum 文件 / 签名 / provenance 步骤，README 也未提供官方校验说明。GitHub Release API 为每个附件返回平台计算的 `digest: sha256:…`（已记入 `docs/P5_REPORT.md` §9.6，可用于核对下载内容），但这不等于项目签名的校验和清单或签名 |
| 7.7 | 安装与升级说明（含 XrayR-rs `install.sh` 使用的 `x-rust-linux-<arch>` 命名） | ✅（README + v0.2.0 Release Notes + 已发布 Release 页面） | README「支持平台」节：Linux ×3 + Windows ×2 为 v0.2.0 支持平台与资产，macOS 自 v0.2.0 起放弃，`v0.1.1` 是最后带 darwin 的版本；`docs/release-notes/v0.2.0.md` 写明 `policy` 统计开关需显式打开等升级事项及放弃 macOS、仅 5 个资产的说明；已发布的 `v0.2.0` Release 页面正文包含这些内容。v0.2.0 不再要求 darwin 资产，5 个资产齐全即完整 |

## 8. 文档、安全评审与发布后

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 8.1 | README：能力表、配置参考、控制面、互通矩阵、未实现与已知限制与实际一致 | ✅ | 已更新为 v0.2.0：状态行、`metrics` / `statsUserOnline` / `policy` 默认值、CLI、最低 Rust 1.85、CI 10/10 与 libFuzzer 实测、13:14 构建基准与内存/体积、发布历史指向；架构清单加入 `src/metrics.rs` |
| 8.2 | 架构说明与协议实现说明 | ✅ | README「架构」「设计要点」 |
| 8.3 | 部署与故障排查文档（配置排错、日志含义、常见错误、systemd/服务化示例） | ⬜ | README 有 `check` 校验规则与 access 日志格式，但没有独立部署/故障排查章节或 `docs/DEPLOY.md` |
| 8.4 | `docs/P5_REPORT.md` 交付报告（DoD 对照、审计/fuzz/性能证据、剩余风险） | ✅ | 已更新为 v0.2.0 定稿：13:14 构建 §4.1a、CI 结果、发布历史 §9 |
| 8.5 | `docs/ROADMAP.md` §10 勾选与 §10.1 P5 进度与实际一致 | ✅ | 本次更新 |
| 8.5a | `CHANGELOG.md` 与 `docs/P5_REPORT.md`、`README.md`、`docs/ROADMAP.md`、`docs/TEAM.md` 反映最终事实 | ✅ | `CHANGELOG.md` 由 lead 改写为 `[0.2.0] - 2026-12-17` 并新增 `[0.1.2]`；文档由 p5-docs 更新（已提交 `301d4db`、CI 10/10、libFuzzer 实测、13:14 构建两轮 PASS 但跨时刻不稳定、内存/体积、发布历史）。`tmp/p5/fuzz-report.md` 13:05 版与 `audit-report.md` 属过程报告，其中“未修复”表述为修复前状态，未改动 |
| 8.6 | **外部独立安全评审**（密码学使用、TLS/REALITY、解析器与内存安全） | ⬜ | DoD-5 明确要求“一次外部评审”；目前只有团队内部审计与自动化检查，无第三方评审报告或问题关闭记录。**无法在本环境完成** |
| 8.7 | 安全披露渠道（`SECURITY.md`）与发布后回滚预案 | ⬜ | 均无 |
| 8.8 | 发布后：tag 对应的 GitHub Release 已发布、附件可下载、CI badge 绿 | ✅（v0.2.0 预览版，2026-12-17） | tag `v0.2.0`（annotated `432c170` → `af364ed`）的 release run `50014723025` success；Release `v0.2.0` 已发布为 **Pre-release**（`prerelease=true`、`make_latest=false`、`draft=false`、published 2026-12-17T08:57:20Z、`github-actions[bot]`），附件恰好 5 个且全部 `uploaded`（大小见 §7.2），正文为手写 Release Notes；`releases/latest` 仍为 `v0.1.2`（非 prerelease，5 资产）。**注意：`v0.2.0` 是 Pre-release、不是 Latest——这是 `validate` 对 `0.x` 的自动规则（此前草稿中「为 Latest 并替换 v0.1.2」的预期有误，已更正）**；`main` 尚未合入 P5，Latest 正式版仍是缺 darwin 的 `v0.1.2`。CI：`af364ed` 的分支/tag run 均 9/9 success。资产仅在 API 层核对（名称/大小/sha256 摘要），未逐一下载运行 |
| 8.9 | 已知功能缺口写入发布说明 | ✅（v0.2.0 预览版）/ ⬜（1.0） | `docs/release-notes/v0.2.0.md` 写明预览版、非 1.0、未经独立安全审计、功能范围与 Xray 不等价；1.0 发布时仍需按最终范围更新 |

## 9. 发布前命令清单（本机复核用）

```powershell
$env:PATH = "C:\Users\15793\.cargo\bin;$env:PATH"
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib                 # 期望 226（修复后最终工作树；修复前 224）
cargo test --locked --test integration    # 期望 39
cargo test --locked --test control_plane  # 期望 23
cargo test --locked --test p1_security    # 期望 6
cargo test --locked --test robustness     # 期望 13
cargo build --locked --release
python scripts\verify_control_plane.py --json tmp\release\control-plane-report.json   # 16/16
python tmp\p5\e2e_online_metrics.py        # 在线统计 + /debug/vars 端到端

# 依赖审计（工具在 tmp/p5/tools；本机 ~/.cargo 只读，需可写 CARGO_HOME 与本地 advisory-db，见 tmp/p5/audit-report.md §6）
#   cargo deny --color never check        # advisories ok, bans ok, licenses ok, sources ok
#   cargo-audit audit -d tmp\p5\advisory-db --no-fetch --deny warnings -f Cargo.lock   # 0 vulnerabilities

# fuzz 确定性冒烟（稳定版；fuzz_smoke 产物路径取决于是否设置 CARGO_TARGET_DIR）
cargo build --locked --release --manifest-path fuzz/harness/Cargo.toml --bin fuzz_smoke
.\fuzz\target\release\fuzz_smoke.exe --runs 50000 --seed 0x5852555354000001 --json tmp\p5\fuzz-smoke.json --verbose

# 基准、稳定性、互通（请串行运行，避免相互争抢 CPU 污染基准）
python scripts\bench_compare.py --rounds 7 --duration 4 --connections 32 --payload-kib 4096 --json tmp\release\bench-compare.json
python scripts\stability_smoke.py --mode socks --seconds 60 --interval 0.1 --rss-interval 10 --json tmp\release\stability-socks.json
python scripts\stability_smoke.py --mode vless --seconds 60 --interval 0.1 --rss-interval 10 --json tmp\release\stability-vless.json
$env:XRAY_BIN_1_8_20 = 'D:\tools\xray-1.8.20\xray.exe'; $env:XRAY_BIN_26_11_9 = 'D:\tools\xray\xray.exe'
$env:XRUST_BIN = 'target\release\x-rust.exe'
python tests\xray_interop.py --version both --json tmp\release\xray-interop.json
```

> Windows 上临时端口范围较小时（本机 1024–15000），`bench.py` / `stability_smoke.py` 的 `free_port()` 可能把监听端口分配到临时端口范围内导致压测客户端报 `WinError 10048` 等——属脚本/环境问题；高频长跑请降速或使用 `tmp/p5/stability_safeports.py` 这类把端口移出临时范围的包装。共享 `target/` 时注意 cargo 锁，不要 `cargo clean`。

## 10. 发版步骤

### 10.1 已发布预览版：`v0.2.0`（状态：已发布为 Pre-release；分支 `feat/p5-hardening`，未合入 `main`）

1. ✅ `lead` 已提交 P5 硬化改动为 `301d4db`（`src/` 含 `src/metrics.rs`、`tests/`、`scripts/verify_control_plane.py`、`scripts/bench_compare.py`、`deny.toml`、`fuzz/` 含 `fuzz/Cargo.lock`、`.github/workflows/ci.yml`、`CHANGELOG.md`、`docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`、`docs/ROADMAP.md`、`docs/TEAM.md`、`README.md` 等），推送 `origin/feat/p5-hardening`；CI run `49987247616` **10/10 success**（当时含 macOS 测试）。
2. ✅ `Cargo.toml` / `Cargo.lock` / `fuzz/Cargo.lock` 升至 `0.2.0`；`CHANGELOG.md` 的 `[Unreleased]` 改为 `[0.2.0] - 2026-12-17` 并新增 `[0.1.2] - 2026-12-16`；新增手写 `docs/release-notes/v0.2.0.md`；以上提交于 `134b792`（`release: v0.2.0 (preview)`），其 push CI run `49999808090` **10/10 success**（当时含 macOS）。随后 `af364ed`（`release: drop macOS (darwin) target for v0.2.0; ship 5 assets`）删除 darwin 构建与 macOS 测试矩阵、`verify`/`release` 改为校验恰好 5 个非空资产、`CHANGELOG.md` 与 `docs/release-notes/v0.2.0.md` 写明平台范围变更。
3. ✅ 最终发布提交 `af364ed` 的 CI：run `50014687815`（分支 push，4m23s，success）与 run `50014723151`（tag `v0.2.0` push，4m1s，success）均 **9/9 job success**（ubuntu + windows 测试，再次通过 rustfmt、clippy、audit、fuzz-smoke ×2、interop、libFuzzer）。
4. ✅ 发布流水线：`workflow_dispatch` dry-run run `49999879115`（`134b792`，7 资产时代）validate + 7 个构建 + verify 全部 success、Publish 按 dry-run skipped；首次 tag `v0.2.0 → 134b792` 的 run `50000928580` 因两个 darwin job 无 runner 两次被取消而失败，`verify` 按设计 failure、`Publish` skipped、**未发布**，该 tag 与 run 已删除。按用户决定**放弃 macOS** 后，`af364ed` 重新打 annotated tag `v0.2.0`（`432c170` → `af364ed`），release run **`50014723025` success**：validate success（`prerelease=true`、`make_latest=false`）→ 5 个构建 success → `Verify the 5 release assets` success → `Publish GitHub Release` success。
5. ✅（已核对发布结果）GitHub API：Release `v0.2.0`（名称 `X-Rust v0.2.0`）`prerelease=true`、`draft=false`、published `2026-12-17T08:57:20Z`、作者 `github-actions[bot]`、正文为手写 Release Notes（9,696 字符）；附件恰好 5 个且全部 `uploaded`（大小与 GitHub 计算的 SHA-256 见 `docs/P5_REPORT.md` §9.6）；`releases/latest` 仍为 `v0.1.2`（非 prerelease）。⬜ 尚未做：把 5 个附件逐一下载并在对应架构真机/runner 上做 `--version`、`check -c examples/client.json`、最小 echo 冒烟（见 §7.4）。
6. ⚠️ 公告口径：发布页正文（Release Notes）已写明预览版、非 1.0、未经独立安全审计、`policy` 统计开关默认关闭等行为变化、Rust ≥ 1.85、已知限制（VLESS 服务端间歇超时、单流吞吐跨时刻不稳定等）、放弃 macOS 与 `v0.1.2` 被取代；仓库之外的独立公告尚未发布。
7. 待办（维护者）：① 决定是否 / 何时把 `feat/p5-hardening` 合入 `main`（`main` 当前仍 `74dbec2`、版本 `0.1.1`；`v0.2.0` 为分支上的 Pre-release，Latest 正式版仍是仅 5 资产的 `v0.1.2`）；② 给 5 个资产做真机运行冒烟；③ 评估是否把 `v0.2.0` 设为 Latest 或在合入 `main` 后重发正式预览。tag `v0.2.0` 之后仅有一个 docs-only 同步提交（本检查单所在提交），不改变 tag、代码或已发布资产。
### 10.2 正式 `1.0.0`（在预发布之后）

1. 确认 §1–§8 全部 ✅ 或经 `lead` 书面接受的 ➖；任何 ⬜ 都必须有明确处置（补齐，或由 lead 修订 1.0 范围并以书面缺口清单写入 Release Notes），否则不发 1.0。
2. 特别地，以下硬性缺口必须闭环：单流吞吐在空载专用机上可复现达标（或修订 DoD 数值与「核心场景」口径并记录理由；13:14 构建两轮 PASS 但 12:51 同代码 FAIL，且默认 32 KiB relay 缓冲是可验证主因，见 §6.2/§6.5）；VLESS 服务端超时根因定位并修复、互通连续多次整跑全绿；持续时长 / 覆盖率引导 fuzz 与握手级 target（短时 libFuzzer 已在 CI 跑通，§5.4–5.6）；外部独立安全评审完成且问题关闭（§8.6）；`release.yml` 五资产已在 `v0.2.0` tag 上真实产出并发布（run `50014723025`，§7.3、§8.8），但 5 个已发布资产的真机运行冒烟未做（§7.4）；`SECURITY.md`、部署/故障排查、校验和/签名、稳定分支与发布/响应/上游同步流程建立；对 `vless_enc` padding 溢出修复做独立复核并将复现输入加入 fuzz 回归语料（§5.7）；在最终发布二进制上重跑互通与稳定性（§6.10）。
3. 重跑 §9 全部门禁并把原始输出（测试计数、审计报告、fuzz 报告、基准 JSON、稳定性 JSON）归档为发布资产或附在 Release 说明中。
4. `lead` 打带签名的 `v1.0.0` tag；人工下载复核 `--version` 与校验和。
5. 发布 Release Notes（已支持 / 未支持 / 已知风险 / 升级说明 / 安全披露渠道），更新 README 状态行与 `docs/ROADMAP.md` §10。
6. 发布后 7 天内：监控 issue、确认回滚路径（上一个可用版本的资产仍可下载）、启动下一轮上游同步。
