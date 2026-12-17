# X-Rust 发布检查单（1.0）

> 对应 [ROADMAP.md](ROADMAP.md) §4 P5 退出标准、§8「1.0 完成定义（DoD）」与 §5 测试门禁；交付证据汇总见 [P5_REPORT.md](P5_REPORT.md)。
>
> **图例**：✅ 已完成并可在仓库内/本机复核；⚠️ 部分完成（有证据但未闭环）；⬜ 未完成 / 未验证；➖ 不适用（N/A）或需外部决定。
>
> **怎么用**：每次准备发版（预发布 `v0.x` 或正式 `1.0.0`）都从「状态」一列重新核对；✅ 必须有可复现的命令或文件证据，不接受“应该可以”。标「本机」的项只在本次开发机（Windows 11 x64 + Rust 1.100.1）验证过，尚未在 GitHub Actions 上跑过。

## 0. 当前状态一页纸

**检查单基线**：2026-12-17（Asia/Hong_Kong），`main` @ `74dbec2` + 未提交的 P5 工作树；`Cargo.toml` 版本仍是 `0.1.1`。原始证据在 `tmp/p5/`（未跟踪）。

**两个最终构建**：12:51:43 的 `20B0FA9E…`（12,833,792 字节）含全部 P5 功能改动，性能 / 稳定性 / 互通数字取自它（`tmp/p5/perf-report.md` §9）；13:14:39 的 `00B15A8A…`（12,835,328 字节）仅在此基础上多出 `vless_enc` padding 溢出修复与 2 个回归单测，最终测试计数（lib 226）与重建后的 fuzz 冒烟以它为准，但**未在它上面重跑 bench / interop / stability**。

| 结论 | 说明 |
| --- | --- |
| **1.0 是否可发布** | **否。** 仓库内可完成的 P5 工程项已落地并有本机证据：代码门禁本机全过、依赖审计全绿、fuzz 目标与确定性冒烟完成、对等基准与稳定性冒烟完成、控制面补齐；fuzz 定向探针发现的 `vless_enc` padding 解析整数溢出已由 lead 修复并有回归单测（§5.7）。但 DoD 第 4 条（单流吞吐）未达标、第 5 条的持续 fuzz 与外部评审未完成、第 6 条跨平台 release 未真实构建、第 7 条流程未建立；另有 VLESS 服务端低频卡住的未定位风险。`0.1.x` 可继续作为预览版，P5 改动应作为新的预发布版本（建议 `0.2.0`，因含 `policy` 统计默认值的行为变化）提交并打 tag，而不是 1.0。 |
| 版本号 | `Cargo.toml` = `0.1.1`；`CHANGELOG.md` 的 `[Unreleased]` 已记录 P5 变更；尚无 `0.2.0` / `1.0.0` 版本条目与 tag。历史 tag：`v0.1.0`、`v0.1.1` |
| P5 改动是否已提交 | ⬜ 未提交：`src/`（含新增 `src/metrics.rs`）、`tests/`、`scripts/verify_control_plane.py`、`Cargo.toml` / `Cargo.lock`、`.github/workflows/ci.yml` 为工作树修改；`deny.toml`、`fuzz/`、`scripts/bench_compare.py`、`CHANGELOG.md`、`docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`、`docs/TEAM.md` 未跟踪。由 `lead` 统一提交 |
| 最低 Rust 版本 | **1.85**（`Cargo.toml` `rust-version`，因 `x25519-dalek 3.0.0` / `curve25519-dalek 5.1.0`）；本机 stable 1.100.1 |

## 1. 版本、变更记录与分支

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 1.1 | `Cargo.toml` 版本号与即将打的 tag 一致 | ⬜ | 仍为 `0.1.1`；P5 含行为变化（`policy` 统计默认关闭），发版时需升版（建议 `0.2.0`） |
| 1.2 | `CHANGELOG.md` 含该版本条目（新增 / 变更 / 修复 / 安全） | ⚠️ | `[0.1.0]`、`[0.1.1]` 已按 git 历史整理；P5 变更在 `[Unreleased]`，发版时需改为具体版本号与日期并更新 compare 链接 |
| 1.3 | P5 改动经评审后由 `lead` 合入 `main` 并打 tag | ⬜ | 本次任务约束不提交；P5 改动尚未入库 |
| 1.4 | `Cargo.lock` 与 `Cargo.toml` 同步、`--locked` 构建通过 | ✅（本机） | 重锁为 188 个包；`cargo build --locked --release` 成功（`tmp/p5/logs/build-release-final2.log`，12,833,792 字节，SHA-256 `20B0FA9E…`）；padding 修复后 `--locked --release` 再次构建成功（`tmp/p5/logs/build-release-final3.log`，12,835,328 字节，SHA-256 `00B15A8A…`） |
| 1.5 | 稳定分支、发布节奏（如 `release/x.y` 或 `v*` 维护分支） | ⬜ | 只有 `main` 与若干 `feat/*`；`v0.1.x` 未建维护分支 |
| 1.6 | 上游同步流程（锁定 Xray-core 基线并定期对照 diff） | ⬜ | 对照版本为 v1.8.20 / v26.11.9，但仓库没有书面的同步节奏 / 负责人 / checklist |
| 1.7 | 问题响应流程（issue 分级、SLA、安全报告渠道 `SECURITY.md`） | ⬜ | 仓库没有 `SECURITY.md` / `CONTRIBUTING.md` / issue 模板 |

## 2. 代码质量门禁

本机最终结果（Windows 11 + Rust 1.100.1，2026-12-17 12:43–12:55；日志在 `tmp/p5/logs/`）：

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 2.1 | `cargo fmt --all --check` | ✅（本机）/ ⬜（CI 待跑） | `tmp/p5/logs/fmt-check.log` 为空（通过）；CI `fmt` job 存在，但 P5 改动尚未推送验证 |
| 2.2 | `cargo clippy --locked --all-targets -- -D warnings` 零告警、无 `-A` 放行 | ✅（本机）/ ⬜（CI 待跑） | 首次在 P5 工作树运行时报 `src/transport/kcp.rs` 两处 `manual_repeat_n`（`tmp/p5/logs/clippy.log`），修复后复跑通过（`tmp/p5/logs/clippy2.log`）；padding 修复后再次复跑通过（`tmp/p5/logs/clippy3.log`：`Finished dev profile`，无告警） |
| 2.3 | `cargo test --locked --lib` | ✅（本机） | **226 passed**, 0 failed（修复后最终工作树，`tmp/p5/logs/test-all-locked-2.log`；修复前 12:55 为 224，README 旧基线为 217；新增 2 个为 `vless_enc` padding 溢出回归单测） |
| 2.4 | `cargo test --locked --test integration` | ✅（本机） | **39 passed** |
| 2.5 | `cargo test --locked --test control_plane` | ✅（本机） | **23 passed**（旧 18；新增 `metrics_configuration_is_validated`、`metrics_listener_serves_expvar_stats`、`metrics_outbound_tag_serves_expvar_over_routed_stream`、`stats_user_online_tracks_active_sessions_per_ip`、`stats_user_online_ignores_loopback_sources_and_is_off_by_default` 及在线统计 RPC 端到端用例） |
| 2.6 | `cargo test --locked --test p1_security` | ✅（本机） | **6 passed** |
| 2.7 | `cargo test --locked --test robustness` | ✅（本机） | **13 passed** |
| 2.8 | `scripts/verify_control_plane.py` 端到端自检 | ✅（本机） | **16/16**（`tmp/p5/control-plane-final.json`、`tmp/p5/logs/verify-control-plane-final.log`）；脚本测试配置已补 `policy.system` 四开关以适配新的默认关闭语义 |
| 2.9 | 在线统计 / metrics 端到端脚本 | ✅（本机） | `tmp/p5/e2e_online_metrics.py` 实测：`statsonline` = 1、`onlineiplist` 返回 `{"email", "ips": {"<非回环 IP>": ts}}`、`onlineusers` 返回 `["user>>>alice@example.com>>>online"]`、`usersstats --include-traffic` 返回含 `ips` 与 `traffic` 的 JSON；`/debug/vars` 返回 `{"cmdline", "observatory": null, "stats": {"inbound", "outbound", "user"}}`；会话关闭后 `onlineusers` 为 `[]`、`statsonline` 为 0。该脚本用回环例外测试，非回环 IP 用本机局域网地址 |
| 2.10 | `cargo build --locked --release` | ✅（本机 Windows x64） | 12:51:43 完成，耗时 53.86 s（`tmp/p5/logs/build-release-final2.log`），`20B0FA9E…`；修复后 13:14:39 重建成功，耗时 47.78 s（`tmp/p5/logs/build-release-final3.log`），`00B15A8A…` |
| 2.11 | `fmt` / `clippy` / `test`（ubuntu、macos、windows）在 P5 改动后的 CI 上全绿 | ⬜ | **未推送、未在 GitHub Actions 上运行**；本机只有 Windows 结果，不能替代 Linux/macOS 实跑 |

## 3. 互操作矩阵

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 3.1 | 主矩阵 `tests/xray_interop.py --version both` 通过 | ⚠️ | 最终 release（`20B0FA9E…`）单独整跑 **144/144**（`tmp/p5/xray-interop-final.json`，12:55，1.8.20 72/72、26.11.9 72/72，exit 0，正常方向 0.47–0.64 s）。但这是间歇性结果：同日 5 个 release 构建共 8 次完整整跑只有 2 次 144/144（09:44 构建 Run A、最终构建），其余 6 次为 141–143/144，合计 **1143/1152** 方向通过，**9 个失败全部是 Xray 作客户端 → x-rust 作 VLESS 服务端方向的 15.5 s 超时**（`vless-tls` ×2、`vless-ws` ×4、`vless-ws-tls` ×3；按内核 1.8.20 5 次、26.11.9 4 次；另有首轮定向复测 95/96）。**不能记为稳定通过**；最终构建只有一次整跑记录，不能据此宣称问题已修复 |
| 3.2 | P1/P2/P3 追加块（离线 REALITY、XHTTP `stream-up`/`stream-one`、VLESS Encryption、Mux、SS2022 relay） | ✅（本机最终构建 144/144 那次全部通过）/ ⬜（CI `interop` job 待跑） | `ci.yml` 的 `interop` job 未改动、未在 P5 改动后运行；本机无 Go，离线 REALITY 走 Python fallback（只跑 x-rust-server 方向，另一方向 SKIP）。x25519-dalek 3 / curve25519-dalek 5.1 升级后的 VLESS Encryption 与 REALITY 由该次整跑和本地单测覆盖 |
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
| 4.2 | `cargo deny check` 本地通过 | ✅ | exit 0：`advisories ok, bans ok, licenses ok, sources ok`；advisories 0 errors / 0 warnings；bans 0 errors / **10 warnings**（重复大版本：chacha20、cpufeatures、getrandom、rand、rand_core、syn、thiserror、thiserror-impl、windows-link、windows-sys）；licenses 0 errors / 166 notes；sources 0 errors |
| 4.3 | `cargo audit` 本地通过 | ✅（advisory 扫描） | `--deny warnings` exit 0；188 个 lock 依赖，`vulnerabilities.count = 0`，`warnings = {}`。本机 `~/.cargo` 只读，使用本地克隆的 RustSec/advisory-db（提交 `34c4348`，1654 条）离线读取；**yanked 校验未由 cargo-audit 在本机独立执行**，由 `cargo deny` 的 `yanked = "deny"` 覆盖 |
| 4.4 | 初次审计的 2 条 advisory 已根治（非 ignore） | ✅ | RUSTSEC-2026-0620（`curve25519-dalek 4.1.3` vulnerability）→ `x25519-dalek 3.0.0` / `curve25519-dalek 5.1.0`；RUSTSEC-2025-0134（`rustls-pemfile 2.2.0` unmaintained）→ 移除依赖，改用 `rustls::pki_types::pem::PemObject`。`rust-version` 1.80 → 1.85 |
| 4.5 | 新增/变更依赖许可证仍在白名单内 | ✅ | 最终图 13 种 SPDX 全部在 `licenses.allow`；无 GPL/AGPL/LGPL |
| 4.6 | CI 有 `audit` job 并在 `push` / `pull_request` 上运行 | ✅（配置）/ ⬜（未实跑） | `.github/workflows/ci.yml` `audit` job：`taiki-e/install-action@v2` 安装 `cargo-deny@0.22.3,cargo-audit@0.23.0`（`fallback: none`），运行 `cargo deny --color never check` 与 `cargo audit --color never --deny warnings`；YAML 经 PyYAML `safe_load` 校验；**未在 GitHub Actions 上真实运行**，其中 cargo-audit 在线拉取 advisory-db 与 crates.io 索引的行为属推断 |
| 4.7 | 无未解决的严重/高危，且审计为机器检查 | ✅（机器审计）/ ⬜（人工评审） | 见 §8 外部安全评审；10 条 duplicate warning 与未来新 advisory 属持续维护项 |

## 5. 模糊测试（fuzz）

来源：`tmp/p5/fuzz-report.md`、`tmp/p5/fuzz-smoke*.json`、`tmp/p5/logs/fuzz-*.log`。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 5.1 | `fuzz/` 独立 workspace，含 `fuzz_targets/*.rs` 与 `.gitignore`（忽略 `target/`、`corpus/`、`artifacts/`、`coverage/`） | ✅ | `fuzz/Cargo.toml`（`[workspace] members = [".", "harness"]`、`cargo-fuzz = true`、6 个 `[[bin]]`）、`fuzz/Cargo.lock`（提交以支持 `--locked`）、`fuzz/harness/`（`x-rust-fuzz-harness` + `fuzz_smoke` 二进制）。主包与 `cargo deny` 图不包含它 |
| 5.2 | 覆盖公共纯解析入口 | ✅ | 6 个目标：`sniff`（`sniff::sniff` / `sniff_attrs`）、`http_framing`（`request_framing` / `response_framing` / `request_wants_keep_alive` / `response_allows_keep_alive`）、`http_authority`（`parse_authority`、`Address::parse`）、`address_targets`（`parse_target_socks` / `parse_target_vmess` + 重编码 oracle）、`mux_read_frame`（`mux::read_frame` + 构造器 oracle）、`vless_enc_parse`（`ClientInstance::parse` / `ServerInstance::parse` / `derive_key`） |
| 5.3 | 本机确定性冒烟：固定种子 + 伪随机变异，每目标 ≥ 50,000 输入，无 panic | ✅ | 主种子 `0x5852555354000001`：6 × 50,000 = **300,000 输入，0 panic**，exit 0（`tmp/p5/fuzz-smoke.json`，lead 复跑 2,476 ms，accepted 80,748）；另两个种子 `…0002`、`0xDEADBEEFCAFEBABE` 各 300,000 输入 0 panic（`tmp/p5/fuzz-smoke-{alt,deadbeef}.json`）。release + `debug-assertions` / `overflow-checks` |
| 5.4 | libFuzzer 风格 `cargo +nightly fuzz build` / `run` | ⬜（本机未完成） | `cargo +nightly fuzz list` exit 0 列出 6 个目标；`cargo +nightly fuzz build sniff` 在本机 Windows GNU 失败（ASan 不受支持；`-s none` 时 libfuzzer-sys 的 C++ 运行时无法被 MinGW g++ 编译）。仅完成 `cargo +nightly check --manifest-path fuzz/Cargo.toml --bins --locked`（空归档桩，类型检查，不是运行）。**本机没有任何覆盖率引导 fuzz 记录** |
| 5.5 | CI `fuzz-smoke`（ubuntu + windows）与 `fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2）job | ✅（配置）/ ⬜（未实跑） | `ci.yml` 末尾追加；`fuzz-smoke` 稳定版每目标 50,000 输入并上传 JSON；`fuzz` 每目标 `-max_total_time=20 -runs=200000 -max_len=8192 -timeout=10`，失败上传 `fuzz/artifacts/`、`fuzz/corpus/`；YAML 校验通过；**未在真实 runner 运行**，libFuzzer job 首次可构建性属推断 |
| 5.6 | **持续时长**：DoD-5 要求“完成 fuzz 持续运行”；P5 计划 ≥ 72 小时或持续 fuzz 基础设施 | ⬜ | 只有秒级确定性冒烟（2.5–3 s）与 CI 规划中的每目标 20 s；没有持久语料库、没有夜间/定时长时间 fuzz、没有覆盖率报告 |
| 5.7 | 已知崩溃/挂起已修复并加入回归语料 | ✅ **已修复（lead 落地，待独立复核）** | 三个种子下确定性冒烟无 panic / 断言违例。fuzz 报告 §3.1 第 5 条（13:05 版，记录**修复前**状态）的人工定向探针动态复现了真实缺陷：约 249 KB 的配置串（合法 X25519 key + `100-35-35` + 9224 条 `.50-0-0.1-0-999999999999999`）在开启 overflow-checks 的构建（debug / `cargo test` / fuzz harness）下使 `ClientInstance::parse` 与 `ServerInstance::parse` **panic：`attempt to add with overflow`**（修复前日志 `tmp/p5/logs/probe-vless-padding-overflowchecked.log`）；普通 release 构建下 `max_len` 回绕为负，绕过 65553 上限，超限配置被接受（`tmp/p5/logs/probe-vless-padding.log`）。输入来自本地配置（入站 `decryption` / 出站 `encryption`），本地配置可控、非远程未认证输入。**修复（lead，13:11–13:14 落地于 `src/protocol/vless_enc.rs`，尚未提交）**：`max_len` 改用 `i128` 累加；新增 `MAX_PADDING_VALUE = 1 << 30`，拒绝负的 `from`/`to` 与超过上限的单个数值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改用 `checked_sub` / `saturating_add`；`ServerInstance::parse` 把票证秒数限制在 `0..=65535`。新增两个回归单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`（1 万条大规则、边界 65518/65519、负数、超大秒数等）；`cargo test --locked --lib vless_enc` 5/5（`tmp/p5/logs/test-vless-enc-fix.log`），全量 lib 226 等全过（`tmp/p5/logs/test-all-locked-2.log`），release 重建为 `00B15A8A…`，重建的 `fuzz_smoke` 6 × 50,000 再次 0 panic（`tmp/p5/fuzz-smoke-after-fix.json`）。**差距**：该修复尚未经 lead 之外成员独立复核；修复后的输入目前只在 Rust 单测中，未加入 `fuzz/harness` 的回归种子（冒烟 8192 字节变异上限不会生成它）；13:14 构建未重跑 bench / interop。其它非崩溃类宽松观察：`mux::read_frame` 接受未知 `status`（调用方会关闭该 mux 连接）、`parse_authority` 对 `[::1]junk` 尾部宽松、`Address::parse` 纯语法分类、`chance > 100` 被接受 |
| 5.8 | fuzz 仅覆盖 parse 级入口 | ⚠️ | `vless_enc` 握手、Mux 状态机、TLS/REALITY 解析器不在目标内 |

## 6. 性能与稳定性（与 Xray 同机对比）

来源：`tmp/p5/perf-report.md` §9（最终二进制复验）、`tmp/p5/bench-compare-final.{json,log}`、`tmp/p5/stability-*-final.json`、`tmp/p5/final-20b0/bench-*.json`。**以下数字均取自 12:51:43 的 `20B0FA9E…`**；13:14:39 的 `00B15A8A…` 只多出 `vless_enc` padding 修复与 2 个单测，未重跑本节任何基准/稳定性/互通命令。

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 6.1 | 可复现的对等基准脚本 `scripts/bench_compare.py` | ✅ | 纯标准库；同一份 `SOCKS5 入站 → freedom 出站` 配置（去端口 SHA-256 相同）、同一个 echo 与压测逻辑；7 轮交替引擎顺序取中位；监听与 echo 端口分配到 Windows 临时端口范围（1024–15000）之外；输出 `BENCH_COMPARE_RESULT <json>` 与逐基线 DoD 判定；已内置失败轮次不崩溃 |
| 6.2 | **DoD-4 单流吞吐** ≥ 基线的 90% | ❌ **FAIL** | 最终 release 主运行（12:52，7 轮 × 4 s，`tmp/p5/bench-compare-final.json`，`ok=true`、0 错误）：x-rust 112.74 MiB/s vs Xray 26.11.9 169.79 = **0.664x**；vs Xray 1.8.20 181.29 = **0.622x**。历史运行：首轮构建 0.911x / 1.329x；09:44 构建主运行 0.577x / 0.710x、复核 0.746x / 0.946x。单流比值在 0.577–1.329x 间大幅波动，**不能稳定达标** |
| 6.3 | **DoD-4 32 并发吞吐** ≥ 基线的 90% | ✅ | 最终 release：481.19 vs 446.81 = **1.077x**；vs 460.66 = **1.045x**。全部有效运行均在 1.038–1.160x，稳定达标 |
| 6.4 | **DoD-4 p50 连接建立延迟** ≤ 基线的 1.1 倍 | ✅ | 最终 release：0.906 ms vs 1.007 ms = **0.900x**；vs 1.018 ms = **0.890x**。全部有效运行在 0.857–0.972x，稳定达标 |
| 6.5 | 基准覆盖“核心场景” | ⚠️ | 只覆盖明文 SOCKS5→freedom 回环 TCP；TLS / REALITY / Vision / XHTTP 等没有对比数据。汇总全部 5 个 release 构建的 12 个有效判定：并发 12/12 达标（0.986–1.209x）、p50 12/12 达标（0.857–1.011x）、单流仅 3/12 达标（0.9111×2 来自最早的首轮构建、0.9460×1；其余 9 次 0.5774–0.8533），最终构建 0/2。单流为 4 MiB 冷启动单次计时，受 Python 压测器与共享主机调度噪声影响大（无代理直连上限在中位 156–268 MiB/s 间摆动，本轮 245 MiB/s），x-rust 慢回合比快回合多约 20–55 ms/条。建议空载专用机 + 更长单流（64–512 MiB）+ 原生压测器复测并 profile 单流路径（`tmp/p5/perf-report.md` §9.3、§9.6） |
| 6.6 | 稳定性冒烟（未修改的 `scripts/stability_smoke.py`，最终 release，60 s，`--interval 0.1`） | ✅ | socks：582 请求 / **0 失败**，RSS 8356 → 8440 KiB（+84）；vless：575 请求 / **0 失败**，RSS 8392 → 8624 KiB（+232，client + server 两进程）。`tmp/p5/stability-{socks,vless}-final.json` |
| 6.7 | 150 s 长跑（25 req/s，包装器仅把监听端口移出临时范围） | ✅（短时）/ ⚠️（高频失败留证） | 最终 release：socks 3439 请求 / **0 失败**，RSS 8396 → 8684 KiB（+288，100 s 后平台化）`stability-socks-long-final.json`；vless 3497 请求 / **0 失败**，RSS 8424 → 8856 KiB（+432，两进程合计）`stability-vless-long-final.json`。09:44 构建：socks 50 req/s 0 失败；vless 25 req/s 0 失败；**vless 50 req/s 出现 84 次失败**（`stability-vless-long-rate50-failed.json`），根因是测试机 Windows 临时端口池（13,977 个）TIME_WAIT 耗尽，属压测客户端/OS 侧资源耗尽，非 x-rust 报错；但 `stability_smoke.py` / `bench.py` 用 `bind(0)` 选端口的缺陷仍在（未修改脚本），且最终 release 的 50 req/s vless 长跑未重跑 |
| 6.8 | **72 小时连续稳定性实跑**（含长连接、UDP、mux、内存/句柄采样） | ⬜ | 最长仅 150 s；无长期泄漏结论；需专用/常驻机器与时间 |
| 6.9 | 基准曲线随版本保留（每次发布留档） | ⬜ | 目前只有 `tmp/p5/` 下的本次产物，未纳入发布资产或 CI artifact |
| 6.10 | 在修复后的最终构建 `00B15A8A…` 上重跑基准/互通/稳定性 | ⬜ | 13:14:39 重建只跑了测试、fmt、clippy 与 fuzz_smoke（`tmp/p5/logs/build-release-final3.log`、`tmp/p5/fuzz-smoke-after-fix.json`）；§6、§3 的数字来自 `20B0FA9E…`。发版前在最终二进制上复跑一次即可闭环 |

## 7. 发布构建与分发

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 7.1 | `.github/workflows/release.yml` 存在：`v*` tag 或 `workflow_dispatch`（`dry_run` 默认 true）触发 | ✅（配置存在） | `.github/workflows/release.yml`（未改动） |
| 7.2 | 7 个固定命名资产与 Rust target 一一对应 | ✅（配置存在） | `x-rust-linux-amd64` / `linux-arm64` / `linux-armv7`（musl，`cross`）；`x-rust-windows-amd64.exe` / `windows-arm64.exe`；`x-rust-darwin-amd64` / `darwin-arm64`；`verify` job 检查恰好这 7 个名字 |
| 7.3 | **真跑** `release.yml` 产出 7 个资产并验证 | ⬜ | 本环境无法运行 GitHub Actions 或交叉编译 macOS/arm；只人工核对了 YAML。`v0.1.0` / `v0.1.1` 的实际 Release 附件是否齐全需在 GitHub 上确认。依赖升级后 MSRV 1.85 对各目标工具链的影响未验证 |
| 7.4 | 各平台产物冒烟（`--version`、`check -c examples/client.json`、最小 echo） | ⬜ | 仅 Windows x64 本机有构建与测试记录；Linux/macOS/arm 二进制未运行验证 |
| 7.5 | Release 说明写明已支持 / 未支持项、已知限制、Rust ≥ 1.85 与行为变化 | ⬜ | `release.yml` 用 `generate_release_notes: true` 自动生成，不会带入兼容矩阵与 `policy` 默认值变化说明；发版前应手写说明 |
| 7.6 | 校验和 / 签名（SHA-256 `checksums.txt`、Sigstore/cosign、GPG 或 GitHub build provenance 任选其一并写入文档） | ⬜ | `release.yml` 目前只上传裸二进制，无 checksum / 签名 / provenance 步骤，README 也未说明如何校验 |
| 7.7 | 安装与升级说明（含 XrayR-rs `install.sh` 使用的 `x-rust-linux-<arch>` 命名） | ✅（README）/ ⬜（1.0 发布页） | README 记录命名映射；发版时 Release Notes 需重复并说明从 `0.1.x` 升级时 `policy` 统计开关需显式打开 |

## 8. 文档、安全评审与发布后

| # | 检查项 | 状态 | 证据 / 差距 |
| --- | --- | :---: | --- |
| 8.1 | README：能力表、配置参考、控制面、互通矩阵、未实现与已知限制与实际一致 | ✅ | 已按 P5 实际落地更新：`metrics`、`statsUserOnline`、`policy` 默认值（handshake 60 s、统计开关默认 false）、CLI、最低 Rust 1.85、CI / 审计 / fuzz / 基准 / P5 状态 |
| 8.2 | 架构说明与协议实现说明 | ✅ | README「架构」「设计要点」 |
| 8.3 | 部署与故障排查文档（配置排错、日志含义、常见错误、systemd/服务化示例） | ⬜ | README 有 `check` 校验规则与 access 日志格式，但没有独立部署/故障排查章节或 `docs/DEPLOY.md` |
| 8.4 | `docs/P5_REPORT.md` 交付报告（DoD 对照、审计/fuzz/性能证据、剩余风险） | ✅ | 本次新增 |
| 8.5 | `docs/ROADMAP.md` §10 勾选与 §10.1 P5 进度与实际一致 | ✅ | 本次更新 |
| 8.5a | `CHANGELOG.md` 的 `[Unreleased]` 与 `docs/P5_REPORT.md`、`README.md` 反映最终事实（含 padding 溢出已修复、两版最终构建的差异） | ✅ | 本次更新；`tmp/p5/fuzz-report.md` 13:05 版与 `audit-report.md` 属 p5-audit-fuzz 的过程报告，其中“未修复”表述为修复前状态，未改动 |
| 8.6 | **外部独立安全评审**（密码学使用、TLS/REALITY、解析器与内存安全） | ⬜ | DoD-5 明确要求“一次外部评审”；目前只有团队内部审计与自动化检查，无第三方评审报告或问题关闭记录。**无法在本环境完成** |
| 8.7 | 安全披露渠道（`SECURITY.md`）与发布后回滚预案 | ⬜ | 均无 |
| 8.8 | 发布后：tag 对应的 GitHub Release 已发布、附件可下载、CI badge 绿 | ⬜ | 发版后人工核对 |
| 8.9 | 已知功能缺口写入发布说明 | ⚠️ | README「未实现与已知限制」已列；1.0 Release Notes 需重复 |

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

### 10.1 下一个预发布（建议 `v0.2.0`，包含 P5 改动）

1. `lead` 评审并提交 P5 工作树：`src/`（含 `src/metrics.rs`）、`tests/`、`scripts/verify_control_plane.py`、`scripts/bench_compare.py`、`Cargo.toml` / `Cargo.lock`、`deny.toml`、`fuzz/`（含 `fuzz/Cargo.lock`）、`.github/workflows/ci.yml`、`CHANGELOG.md`、`docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`、`docs/ROADMAP.md`、`README.md`。
2. 把 `Cargo.toml` 版本升到 `0.2.0`（或 lead 决定只发 `0.1.2` 并说明为何不需要 minor 升级）；`CHANGELOG.md` 的 `[Unreleased]` 改为 `[0.2.0] - YYYY-MM-DD`。
3. 推送后确认 GitHub Actions 上 `fmt` / `clippy` / `test`（三平台）/ `interop` / `audit` / `fuzz-smoke` / `fuzz` 全部首次真实跑通——**这七个 job 中只有前四个曾经存在，三个新 job 尚未运行过**。
4. `lead` 打 `v0.2.0` tag，确认 `release.yml` 产出 7 个资产并在 Release Notes 中写明：`policy` 统计开关默认关闭的行为变化、Rust ≥ 1.85、已知限制与失败项（单流吞吐未达标、VLESS 服务端间歇性超时、metrics 无 memstats/pprof 等）。

### 10.2 正式 `1.0.0`（在预发布之后）

1. 确认 §1–§8 全部 ✅ 或经 `lead` 书面接受的 ➖；任何 ⬜ 都必须有明确处置（补齐，或由 lead 修订 1.0 范围并以书面缺口清单写入 Release Notes），否则不发 1.0。
2. 特别地，以下硬性缺口必须闭环：单流吞吐在空载机可复现达标（或修订 DoD 数值并记录理由）；VLESS 服务端超时根因定位并修复、互通连续多次整跑全绿；覆盖率引导 fuzz 真实运行并有持续时长记录；外部独立安全评审完成且问题关闭；`release.yml` 七资产真实产出并冒烟；`SECURITY.md`、部署/故障排查、校验和/签名、稳定分支与发布/响应/上游同步流程建立。此外：对 lead 的 `vless_enc` padding 溢出修复做独立复核（已修复，§5.7），并在修复后的 `00B15A8A…`（或更新的）二进制上重跑 §9 的 bench / interop / stability（§6.10）。
3. 重跑 §9 全部门禁并把原始输出（测试计数、审计报告、fuzz 报告、基准 JSON、稳定性 JSON）归档为发布资产或附在 Release 说明中。
4. `lead` 打带签名的 `v1.0.0` tag；人工下载复核 `--version` 与校验和。
5. 发布 Release Notes（已支持 / 未支持 / 已知风险 / 升级说明 / 安全披露渠道），更新 README 状态行与 `docs/ROADMAP.md` §10。
6. 发布后 7 天内：监控 issue、确认回滚路径（上一个可用版本的资产仍可下载）、启动下一轮上游同步。
