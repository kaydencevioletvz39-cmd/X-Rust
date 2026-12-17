# X-Rust P5（硬化与发布）交付报告

> 日期：2026-12-17（Asia/Hong_Kong）　角色：p5-docs（技术文档与发布工程师，task-8）
> 代码基线：**v0.2.0 预览版（仅 Linux ×3 + Windows ×2 共 5 个资产；自 v0.2.0 起放弃 macOS）** —— P5 硬化 `301d4db` → 版本号/发布说明/发布门禁 `134b792`（`release: v0.2.0 (preview)`），均在分支 `feat/p5-hardening`（已推送；`main` 仍为 `v0.1.1` 之后的 `74dbec2`，尚未合入）；之后追加「放弃 macOS、改为 5 资产」的发布调整（`release.yml`、`ci.yml`、CHANGELOG、Release Notes 由 lead 改）。本报告最初基于 `74dbec2` + 未提交工作树写成，v0.2.0 定稿时已把「未提交 / CI 未跑 / 13:14 构建未复测」等状态更新为事实；16:48 再按「放弃 macOS」的决定更新平台范围与发布历史。**最终发布提交 `af364ed`（放弃 macOS、改为 5 资产）→ annotated tag `v0.2.0`（`432c170` → `af364ed`）；CI run `50014687815`（分支 push）与 `50014723151`（tag push）均 9/9 job success；release run `50014723025` success（validate → 5 个构建 → `Verify the 5 release assets` → `Publish GitHub Release`），`v0.2.0` 于 2026-12-17T08:57:20Z 以 Pre-release 发布、5/5 资产齐全（大小与 SHA-256 见 §9.1 / §9.6）。此后仅有一个 docs-only 同步提交（本报告所在提交），只改文档，不改变 tag、代码或已发布资产。**
> 原始证据位于未跟踪的 `tmp/p5/`、`tmp/review/`（不随版本库分发）；本报告只引用其中实际存在的内容，未完成的项一律标为未完成。
> 配套文档：[ROADMAP.md](ROADMAP.md) §10、[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)、[CHANGELOG.md](../CHANGELOG.md)、[README.md](../README.md)。
> **定稿说明（v0.2.0，2026-12-17 19:50 终稿更新）**：① CI：run **49987247616**（`feat/p5-hardening` @ `301d4db`）**10/10 job success**，其中 `audit`、`fuzz-smoke`（ubuntu + windows）、`fuzz`（ubuntu + nightly + libFuzzer）、`interop` 均为首次在真实托管 runner 上运行并通过；libFuzzer 6 个 target 共 **1,152,077 次输入、0 崩溃**（`mux_read_frame` 152,077 次达 20 s 时限，其余 5 个各 200,000 次达上限），新增语料 1,876 个单元。② 修复 `vless_enc` padding 解析整数溢出的改动已随 `301d4db` 提交（不再是"工作树"），修复后 lib **226** / integration 39 / control_plane 23 / p1_security 6 / robustness 13 全过。③ 性能、内存与单流诊断更新为 **13:14:39 构建 `00B15A8A…`** 的新实测（`tmp/review/perf.md`）：两轮 `bench_compare` 三项全 PASS（单流 1.0171x/1.3240x 与 1.5208x/1.4629x），但 12:51 的 `20B0FA9E…` 同代码单流 0.664x/0.622x FAIL，DoD 第 4 条仍**不宣布稳定通过**；内存/体积显著优于 Xray。④ 稳定性数字仍取自 12:51 构建 `20B0FA9E…`（13:14 构建未重跑稳定性）；本机互通取自 12:51 构建（13:14 构建未在本机重跑互通，CI `interop` job 通过）。⑤ 新增「发布历史」一节（§9，16:48 按放弃 macOS 的决定重写）：`v0.1.2` 只有 5/7 资产的原因、`v0.2.0` 首次 tag（`134b792`）的 2 次 attempt 均因 darwin job 无 runner 被取消而失败、同期 dry-run `49999879115` 7/7 构建成功证明代码可编译；**决定：自 v0.2.0 起放弃 macOS，发布资产为 5 个（Linux musl ×3 + Windows ×2），`release.yml` 校验恰好 5 个非空资产；`v0.1.1` 是最后一个带 darwin 的版本**。最终发布提交 `af364ed` 的 CI 9/9 通过、`v0.2.0` 发布 run `50014723025` success，结果见 §9。

## 0. 结论摘要

| 问题 | 结论 |
| --- | --- |
| P5 做完了什么 | 控制面补齐：`metrics` expvar 导出、`statsUserOnline` 与 4 个在线统计 RPC / CLI 子命令、`policy` 超时与统计开关默认值对齐 Xray；工程化：`deny.toml` + CI `audit` job、`fuzz/` 6 个目标 + 确定性冒烟 harness + CI `fuzz-smoke` / `fuzz` job、`scripts/bench_compare.py` 对等基准、稳定性与互通复验 |
| 依赖审计 | ✅ 全绿：`cargo deny check` advisories / bans / licenses / sources 全 ok（bans 10 条重复大版本 warning）；`cargo audit` 188 个依赖 0 漏洞 0 告警。初次审计的 2 条 advisory（1 漏洞 + 1 不再维护）已通过升级依赖根治，`ignore` 为空 |
| fuzz | ⚠️ 部分：本机确定性冒烟 6 目标 × 50,000 输入 0 panic（另两个种子各 300,000 输入也 0 panic）；本机 Windows 不能构建 libFuzzer，但 **CI 的 libFuzzer job 已在真实 ubuntu runner 跑通**：6 目标共 1,152,077 次输入、0 崩溃、新增语料 1,876 单元（`mux_read_frame` 152,077 次达 20 s 时限，其余 5 个各 200,000 次达上限）；仍是 ≤20 s/目标的短时冒烟，**没有持续时长 fuzz** |
| 性能 DoD（第 4 条） | ⚠️ **跨时刻不稳定，不宣布稳定通过**：12:51 构建 `20B0FA9E…` 对 Xray 26.11.9 / 1.8.20 并发 1.077x / 1.045x、p50 0.900x / 0.890x PASS，但**单流 0.664x / 0.622x FAIL**；**13:14 构建 `00B15A8A…` 两轮复测三项全 PASS**——单流 1.0171x/1.3240x 与 1.5208x/1.4629x，并发 1.0651x/1.0595x 与 1.0452x/1.0404x，p50 0.8629x/0.9968x 与 0.8377x/0.9069x。同一 relay 代码在不同时刻翻转 → 仅能说并发与 p50 稳定不劣于 Xray、单流本次两轮不低于 Xray；默认 32 KiB relay 缓冲是可验证主因（`bufferSize=128` 诊断 +30–38%）。仅覆盖 SOCKS5→freedom 明文回环场景。另：内存 idle 7.80 vs 21.90/19.30 MiB、二进制 12.24 vs 33.25/26.43 MiB，x-rust 明显更省 |
| 稳定性 | ⚠️ 部分：12:51 构建上，未修改的冒烟脚本 60 s：socks 582 请求、vless 575 请求，均 0 失败，RSS +84 / +232 KiB；150 s 长跑（25 req/s，包装器仅调整端口）socks 3439 请求、vless 3497 请求也均 0 失败，RSS +288 / +432 KiB、平台化。更早 09:44 构建的 vless 50 req/s 高频长跑因测试机 Windows 临时端口耗尽出现 84 次失败（客户端侧，非 x-rust 报错），降速 25 req/s 后 0 失败。**72 小时实跑未做** |
| 互通 | ⚠️ 不稳定：**CI `interop` job（run 49987247616，ubuntu，构建自 `301d4db`）success**——真实 Xray 1.8.20 / 26.11.9 主矩阵与追加块在 Linux 上通过。本机 Windows：12:51 构建 `20B0FA9E…` 单独整跑一次 **144/144**（1.8.20 72/72、26.11.9 72/72）；但同日 5 个 release 构建共 8 次完整整跑中只有 2 次 144/144，其余 6 次为 141–143/144，合计 1143/1152 方向通过，**9 个失败方向全部是「Xray 作客户端 → x-rust 作 VLESS 服务端」的 15.5 s 探针超时**（另有定向复测 95/96），根因未定位。**13:14 构建未在本机重跑互通** |
| 1.0 是否可发布 | **否。** DoD 七条中 0 条完全满足、5 条部分满足、2 条未满足（详见 §2）。仓库内可完成的 P5 工程项已落地，fuzz 发现的 padding 溢出也已修复；但外部安全评审、72 小时稳定性、各发布资产的运行冒烟（`v0.2.0` 已成功发布、5 资产齐全，但仅核对名称/大小/摘要，未在真机运行；macOS 已放弃）、真机 CDN/抗探测评估、VLESS 服务端间歇性超时与单流吞吐均未闭环 |

## 1. 交付清单（本次 P5 改动）

### 1.1 控制面（lead 实现，p5-docs 按实际代码与测试整理）

| 能力 | 实现位置 | 行为要点 |
| --- | --- | --- |
| `metrics` 配置 | `src/config.rs`（`MetricsConfig { tag, listen }`、`Config.metrics`、`effective_tag()`）、`src/core.rs`（`Instance::from_config` 校验与伪出站注册、`start()` 绑定监听、`Running.metrics_addr`）、`src/metrics.rs`（新模块） | `tag` 与 `listen` 不能同时为空，否则 `Metrics must have a tag or listen address.`；`tag` 为空且 `listen` 非空时默认 `"Metrics"`；tag 与已有入站/出站重名报错；`listen` 必须是 `host:port`。`listen` 非空时启动明文 HTTP 监听；`tag` 注册为 `OutboundKind::Metrics` 伪出站，路由到它的 TCP 流收到同样的响应，UDP 路由到它报错 |
| `GET /debug/vars` | `src/metrics.rs` `expvar_json` / `http_response` | `{"cmdline":[...],"observatory":null,"stats":{"inbound":{tag:{uplink,downlink}},"outbound":{...},"user":{...}}}`；只收 `kind>>>tag>>>traffic>>>direction` 形式且 kind 为 inbound/outbound/user 的已注册计数器；`GET /debug/vars`（查询串忽略）200 + `application/json`，其它路径 404，非 GET/HEAD 405，HEAD 仅对未命中路径返回无体 404；`Connection: close`，每连接一个请求，请求头上限 16 KiB / 10 s。**无 Go 运行时 `memstats` 等键、无 `/debug/pprof/*`**。与 Xray 26.11.9 `app/metrics/metrics.go` 的 expvar 形状一致（Xray 1.8.20 也有 metrics，字段更少） |
| `statsUserOnline` | `src/stats.rs`（`OnlineMap`、`OnlineGuard`、`Stats::{online_add_ip,online_remove_ip,online_count,online_ip_list,online_users,users_stats}`）、`src/core.rs`（`client_ip`、`Instance::track_user_online`，在入站协议握手成功、转发/mux 之前建立 RAII guard） | `policy.levels."0".statsUserOnline` 缺省 `false`；开启且 `stats` 段存在时，通过认证的入站会话按 email 与来源 IP 登记 `user>>>{email}>>>online`；同一 IP 引用计数，会话结束（guard drop）即移除；忽略 `127.0.0.1` / `[::1]` / `::1`；IPv6 以 `[addr]` 形式记录；`last_seen` 为最近一次登记会话的 Unix 秒。Socks/HTTP 入站无用户身份不产生记录 |
| `StatsService` 新 RPC | `src/api/mod.rs`（`stats_online`、`stats_online_ip_list`、`stats_users_stats`、`GetAllOnlineUsers`）、`src/api/proto.rs`（在线相关消息编解码） | `GetStatsOnline(name)` → `GetStatsResponse{name, stat}` 为唯一在线 IP 数，空 name 返回 `INVALID_ARGUMENT`，未知 map 返回 `NOT_FOUND`；`GetStatsOnlineIpList(name)` → `name` + `ips: map<string,int64>`；`GetAllOnlineUsers()` → `repeated string users`，元素是 online map 名 `user>>>{email}>>>online`（与 Xray 一致，不是裸 email）；`GetUsersStats(include_traffic, reset)` → `users[email, ips[], traffic[uplink,downlink]]`，仅 `include_traffic` 时带 `traffic` 子消息，`reset` 清零流量计数 |
| `x-rust api` 新子命令 | `src/main.rs`、`src/api/client.rs` | `statsonline <email>`、`onlineiplist <email>`（输出 `{"email":..,"ips":{"<ip>":<last_seen>}}`）、`onlineusers`（map 名 JSON 数组）、`usersstats [--include-traffic] [--reset]`（输出 `{"users":[{"email":..,"ips":[{"ip":..,"last_seen":..}],"traffic":{uplink,downlink}}]}`；`--reset` 不带 `--include-traffic` 时报错） |
| `policy` 默认值对齐 | `src/stats.rs`（`PolicySettings::default/from_config`）、`src/config.rs`（`PolicyConfig.system: Option<PolicySystem>`、`PolicyLevel::stats_user_online_enabled` 及各开关 `unwrap_or(false)`） | 超时：`handshake` **60 s**（原 4 s）、`connIdle` 300 s、`uplinkOnly` 1 s、`downlinkOnly` 1 s，写 0 禁用；`bufferSize` KiB（0=默认 32 KiB，上限 1024 KiB）。统计开关 `statsUserUplink/Downlink/Online`、`statsInboundUplink/Downlink`、`statsOutboundUplink/Downlink` **缺省全部 `false`**；只配置 `levels."0"` 时未写出的布尔字段为 `false`；`policy` 段整体缺省时也全为 `false`。显式写出的字段覆盖默认 |

**行为变化（需要写进发布说明）**：旧版在 `stats` 段存在时默认开启用户与系统流量统计；P5 之后与 Xray 一致——只写 `"stats": {}` 不产生任何 `traffic` 计数器，必须在 `policy.levels."0"` / `policy.system` 显式打开。依赖这一默认值的配置需要补开关。`control_plane.rs`、`integration.rs` 与 `scripts/verify_control_plane.py` 的测试配置已相应补上 `policy.system`。

### 1.2 依赖审计与 fuzz（p5-audit-fuzz 产出；lead 落地依赖升级）

- 新增 `deny.toml`、`fuzz/`（`Cargo.toml`、`Cargo.lock`、`.gitignore`、6 个 `fuzz_targets/*.rs`、`harness/` 共享 crate 与 `fuzz_smoke` 二进制）；修改 `Cargo.toml` / `Cargo.lock`、`src/protocol/vless_enc.rs`、`src/transport/tls.rs`、`tests/integration.rs`；`.github/workflows/ci.yml` 追加 `audit`、`fuzz-smoke`、`fuzz` 三个 job（原有 `fmt` / `clippy` / `test` / `interop` 未动）。
- 原始报告：`tmp/p5/audit-report.md`、`tmp/p5/fuzz-report.md`（两份均在 2026-12-17 12:56–12:57 更新为最终版）。

### 1.3 性能、稳定性、互通（p5-perf 产出）

- 新增 `scripts/bench_compare.py`（纯 Python 标准库，对等回环基准，输出 `BENCH_COMPARE_RESULT <json>`）；`scripts/bench.py`、`scripts/stability_smoke.py` 未改；`tmp/p5/stability_safeports.py` 等为证据辅助脚本。
- 原始报告：`tmp/p5/perf-report.md`（13:06 最终版；**§9「最终二进制复验」是最终结论**，基于 12:51 构建 `20B0FA9E…`；§0–§8 是首轮 `B62BB7D5…`、09:44 `C22508BF…`、10:25 `D837A65A…`、10:30 `8B5C4B84…` 等更早构建的留痕，仅作历史与风险证据）与顶层 `tmp/p5/*-final.json`、`final-20b0/`。早期构建的证据已归档到 `tmp/p5/first-build-0221/`、`build-0944-c225/`、`final-d837/`、`final-8b5c/`。

### 1.4 文档（p5-docs 产出）

- 更新 [README.md](../README.md)（2026-12-17 16:48 追加放弃 macOS 的平台范围：新增「支持平台」节——Linux ×3 + Windows ×2 为支持平台，macOS 自 v0.2.0 起放弃，`v0.1.1` 为最后带 darwin 的版本，含原因与证据；release.yml 改为 5 资产；CI test 矩阵改为 ubuntu + windows）：状态行、控制面表格（`metrics`、`StatsService`、`policy`、CLI）、配置参考（`policy` 默认值、`metrics` 示例与语义）、未实现与已知限制（删除 `statsUserOnline` 不生效 / Metrics 未实现的旧表述，补充在线 map、metrics 与握手默认值的准确限制）、最近一次验证结果、工程化（audit / fuzz / 基准 / P5 状态）、最低 Rust 版本 1.85。
- 更新 [docs/ROADMAP.md](ROADMAP.md)：L4/L5 实现状态行、§10 勾选四项、新增 §10.1 P5 进度。
- 新增本报告、[docs/RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)、[CHANGELOG.md](../CHANGELOG.md)。

## 2. DoD 对照（ROADMAP §8 七条）

图例：✅ 满足并有证据；⚠️ 部分满足；❌ 未满足。

| # | DoD 条文（摘要） | 状态 | 证据与差距 |
| --- | --- | :---: | --- |
| 1 | L1 全部协议、L2 全部传输、L3 全部安全层在双向互通矩阵中通过；上游已移除或无法互通的项在兼容矩阵中标注版本与替代建议 | ⚠️ | **已实现部分的互通**：最终 release 单独整跑 144/144（`tmp/p5/xray-interop-final.json`，1.8.20 72/72、26.11.9 72/72，exit 0，正常方向 0.47–0.64 s）；P1/P2/P3 追加块（离线 REALITY、XHTTP `stream-up`/`stream-one`、VLESS Encryption、Mux、SS2022 relay 等）在该次运行中全部通过。**差距**：(a) 同日的 8 次完整整跑只有 2 次 144/144，其余 6 次为 141–143/144，合计 1143/1152 方向通过，9 个失败全部是 Xray client → x-rust VLESS server 的 15.5 s 超时（`vless-tls` / `vless-ws` / `vless-ws-tls`），低频但真实，不能记为稳定全通过；(b) ROADMAP L1–L3 列出的 WireGuard、ECH、TUN/Dokodemo、XTLS Vision splice、DNS 等**未实现**，不是“通过”；(c) 外部 `dest` 的 REALITY、真机 CDN 场景未测；(d) 本机无 Go，离线 REALITY 走 Python fallback（只跑 x-rust-server 方向）。兼容矩阵对 h2 / QUIC / DS / legacy SS / VMess legacy 的版本与替代说明已在 README 给出 |
| 2 | 目标版本能解析的 Xray 配置样本全部可运行，或在 `-test` 阶段给出明确的“不支持字段”错误 | ⚠️ | 仓库内没有独立的“Xray 配置样本集”与逐样本对照结果，只有 `examples/` 三个示例、`tests/control_plane.rs` / `tests/robustness.rs` 的配置校验用例与 `scripts/verify_control_plane.py` 的 XrayR-rs 风格配置。已验证：不支持的 TLS 字段、`ech`、`verifyPeerCertByName` / `useSystemCA`、`log.dnsLog`、`finalmask` 未支持类型、`metrics` 空配置 / tag 冲突 / 非法 listen 等会在 `check` 阶段报错。差距：没有对目标 Xray 版本全部配置样本的系统性核对，顶层未识别字段按设计被忽略，是否覆盖“全部样本”未证实 |
| 3 | 路由、DNS、FakeDNS、Sniffing、Mux/XUDP、均衡器、Observatory、Policy、stats/metrics/API、reverse 等 P4 范围通过对照测试 | ⚠️ | 已实现并通过本地测试：路由（domain/ip/port/source/sourcePort/localIP/localPort/protocol/user/attrs、geosite/geoip、domainStrategy）、Sniffing（HTTP/TLS，destOverride、排除规则、routeOnly、attrs）、Mux.Cool/XUDP、均衡器（random/roundRobin/leastLoad/leastPing，无 observatory 时按 Xray 语义回退）、Policy（超时、bufferSize、全部统计开关含 `statsUserOnline`）、stats/metrics/API（含 4 个新 RPC 与 CLI）、动态用户。测试（修复后的最终代码，即 `301d4db`）：lib **226**、integration 39、control_plane 23、p1_security 6、robustness 13 全过；`verify_control_plane.py` 16/16；新增的在线统计与 metrics 端到端脚本实测通过（§3.3）。**未实现**：DNS、FakeDNS、Observatory、reverse、Routing/Commander/Observatory gRPC 服务——这些 P4 条目不在“通过对照测试”之列 |
| 4 | 与 Xray 同机对比：核心场景吞吐不低于基线的 90%，p50 连接建立延迟不高于 1.1 倍 | ⚠️ **不能宣布稳定通过** | 见 §4.1（12:51 构建 `20B0FA9E…`：并发 1.077x / 1.045x PASS、p50 0.900x / 0.890x PASS，**单流 0.664x / 0.622x FAIL**，多轮单流 0.577–1.329x 波动）与 §4.1a（**13:14 最终构建 `00B15A8A…` 两轮三项全 PASS**：单流 1.0171x/1.3240x 与 1.5208x/1.4629x，并发 1.0651x/1.0595x 与 1.0452x/1.0404x，p50 0.8629x/0.9968x 与 0.8377x/0.9069x）。同一 relay 代码在两个构建、不同时刻结果相反 → 只测了 SOCKS5→freedom 明文回环一个场景，单流受共享主机噪声与默认 32 KiB relay 缓冲影响，DoD 第 4 条不作稳定通过结论 |
| 5 | 完成 fuzz 持续运行、依赖安全审计与一次外部评审，无未解决的严重/高危问题 | ⚠️（实质未满足） | 依赖审计 ✅ 全绿（§3，CI `audit` job 真实通过）。fuzz：本机确定性冒烟 300,000 输入 × 3 种子 0 panic，且 **CI 的 libFuzzer job 已在真实 runner 跑通**（6 目标共 1,152,077 次输入 0 崩溃，新增语料 1,876 单元）；但仍是每目标 ≤20 s 的短时运行，**没有持续时长 fuzz，只有 6 个 parse 级目标**；外部独立安全评审**完全未做**。`vless_enc` padding 解析整数溢出缺陷（本地配置可控，非远程未认证输入）已修复并随 `301d4db` 提交、带回归单测（§3.2）；修复尚未经独立复核 |
| 6 | 发布 Linux（首选）、Windows、macOS 构建；文档包含架构、协议实现说明、兼容矩阵、部署与故障排查 | ⚠️ | **发布范围 2026-12-17 修订：自 v0.2.0 起放弃 macOS，只发布 Linux（首选，musl ×3）+ Windows（×2）共 5 个资产**——`release.yml` 的 `build` 矩阵、`verify`/`release` 的资产校验均为恰好 5 个非空资产，`ci.yml` 测试矩阵去掉 macOS。已核对 GitHub Release 历史：`v0.1.0`（旧命名 6 资产）、`v0.1.1`（**7 资产，最后一个带 darwin 的版本**，workflow success）、`v0.1.2`（run 失败，仅 5/7 资产）；`v0.2.0` 首次 tag run `50000928580` 因两个 darwin job 无 runner 被取消而失败，同期 dry-run `49999879115` 7/7 构建成功（含两个 darwin，证明代码可编译）→ 见「发布历史」§9。**`v0.2.0` 最终发布成功**：run `50014723025`（08:54:05Z–08:57:26Z）validate success → 5 个构建 success → `Verify the 5 release assets` success → `Publish GitHub Release` success；Release `v0.2.0`（Pre-release，`github-actions[bot]`，2026-12-17T08:57:20Z）恰好 5 个资产（大小与 SHA-256 见 §9.1 / §9.6）。**从未对已发布二进制做各平台运行冒烟**。文档：架构、设计要点、协议/传输/安全能力表、互通矩阵、未实现与已知限制已有（README）；**没有独立的部署与故障排查文档**，没有校验和/签名说明 |
| 7 | 建立稳定分支、发布节奏、问题响应流程和上游同步流程 | ❌ | 只有 `main` 与若干 `feat/*`；没有发布节奏文档、`SECURITY.md`、issue 模板或 SLA；上游 Xray-core 同步仅体现为对照 v1.8.20 / v26.11.9 两个固定版本，没有书面同步流程。`CHANGELOG.md` 与 `docs/RELEASE_CHECKLIST.md` 是本条的唯一新增基础工作 |

**统计**：✅ 0 条；⚠️ 5 条（1、2、3、5、6）；❌ 2 条（4、7）。其中第 5 条虽标 ⚠️，但“外部评审”与“持续 fuzz”两项硬性要求均未满足，实质为未完成。

## 3. 依赖审计与 fuzz

### 3.1 依赖审计（来源：`tmp/p5/audit-report.md`、`tmp/p5/logs/*final*`）

- 工具：cargo-deny **0.22.3**、cargo-audit **0.23.0**；RustSec/advisory-db 提交 `34c4348`（1654 条 advisory；滚动更新）。
- **初次审计（重锁前，`Cargo.lock` 190 包）**：advisories FAILED，2 errors：
  - `RUSTSEC-2026-0620`（vulnerability）`curve25519-dalek 4.1.3`，经 `x25519-dalek 2.0.1` 引入。仅 AVX-512 后端（需 nightly + 运行时具备 avx512ifma/avx512vl）的标量乘算术错误；advisory 明确 x25519-dalek 使用的 x-only 乘法不受影响。X-Rust 用 stable 构建、只用 X25519，现实可利用性极低，但属 RustSec 认证漏洞，修复版本 `>= 5.1.0`。
  - `RUSTSEC-2025-0134`（unmaintained）`rustls-pemfile 2.2.0` 直接依赖，仓库已归档，无修复版本；建议改用 `rustls-pki-types` 的 `PemObject`。
- **处置（根治，未 ignore）**：`x25519-dalek = "3"`（features `static_secrets`, `getrandom`）→ `curve25519-dalek 5.1.0`；`vless_enc.rs` 的 `StaticSecret::random_from_rng(OsRng)` 改为 `StaticSecret::random()`。删除 `rustls-pemfile`，`src/transport/tls.rs` 改用 `rustls::pki_types::pem::PemObject` 解析 PEM（文件路径先读入内存）。`Cargo.lock` 重锁为 188 个包；`rust-version` 由 1.80 升到 **1.85**（x25519-dalek 3 / curve25519-dalek 5.1 的 MSRV）。
- **最终结果（重锁后）**：

  | 检查 | 结果 |
  | --- | --- |
  | `cargo deny --color never check` | exit 0；`advisories ok, bans ok, licenses ok, sources ok` |
  | advisories | 0 errors / 0 warnings / 0 notes（`ignore = []`，`unmaintained = "all"`、`unsound = "all"`、`yanked = "deny"`） |
  | bans | 0 errors / **10 warnings**（`chacha20`、`cpufeatures`、`getrandom`、`rand`、`rand_core`、`syn`、`thiserror`、`thiserror-impl`、`windows-link`、`windows-sys` 各有两个大版本并存，均为 crates.io 正式包）；禁止 `openssl` / `openssl-sys` / `native-tls`、`wildcards = "deny"` |
  | licenses | 0 errors / 0 warnings / 166 notes；白名单覆盖最终图中的全部 13 种 SPDX 标识（Apache-2.0、Apache-2.0 WITH LLVM-exception、BSD-2-Clause、BSD-3-Clause、CC0-1.0、CDLA-Permissive-2.0、ISC、MIT、MIT-0、MPL-2.0、Unicode-3.0、Unlicense、Zlib），无 GPL/AGPL/LGPL |
  | sources | 0 errors；仅允许 crates.io registry，无 git 依赖 |
  | `cargo-audit audit … --deny warnings` | exit 0；扫描 188 个 lock 依赖，`vulnerabilities.count = 0`，`warnings = {}` |

- **本机限制（如实记录）**：共享机的 `~/.cargo` 部分只读，首次直接运行两工具都因 advisory-db 锁文件失败；最终用本地克隆的 advisory-db（`-d tmp/p5/advisory-db --no-fetch`）与可写的 `CARGO_HOME` 完成。因此本机 cargo-audit 完成的是 RustSec advisory 扫描，**yanked 校验未由 cargo-audit 独立执行**（由 cargo-deny 的 `yanked = "deny"` 覆盖）。cargo-deny 的 10 条 duplicate 仅为 warning，不阻断。
- **剩余风险**：RustSec 每日更新，未来新 advisory 可能使 fail-closed 的 CI 红灯；x25519-dalek / curve25519-dalek 跨大版本升级的密码学正确性依赖互通回归（最终 release 的 VLESS Encryption / REALITY / TLS 方向在 144/144 那次整跑中通过，但该次运行是间歇性结果之一）；10 个重复大版本增大二进制与审计面；机器审计不覆盖 ring 等 vendored C/汇编代码，也不等于人工安全评审。

### 3.2 Fuzz（来源：`tmp/p5/fuzz-report.md`、`tmp/p5/fuzz-smoke*.json`）

- 结构：`fuzz/` 为独立 cargo-fuzz workspace（自带 `[workspace]`，主包与 `cargo deny` 图看不到它）；每个目标的逻辑只在 `fuzz/harness/src/<target>.rs` 写一次，`fuzz_targets/*.rs` 的 libFuzzer 入口与稳定版 `fuzz_smoke` 二进制调用同一份 `run(data)`。release profile 开启 `debug-assertions` 与 `overflow-checks`。`fuzz/Cargo.lock` 随仓库提交以支持 `--locked`；`target/`、`corpus/`、`artifacts/`、`coverage/` 已忽略。

  | 目标 | 覆盖的公开入口 | 种子数 | 主种子 50,000 输入：接受数 / panic |
  | --- | --- | ---: | --- |
  | `sniff` | `sniff::sniff`、`sniff::sniff_attrs`（HTTP 前缀与 TLS ClientHello） | 26 | 14,022 / 0 |
  | `http_framing` | `protocol::http::{request_framing, response_framing, request_wants_keep_alive, response_allows_keep_alive}` | 22 | 7,788 / 0 |
  | `http_authority` | `protocol::http::parse_authority`、`Address::parse` | 35 | 40,901 / 0 |
  | `address_targets` | `address::{parse_target_socks, parse_target_vmess}` 及对应编码器往返、`Address::parse`、`Target::from_host_port` | 32 | 9,795 / 0 |
  | `mux_read_frame` | `protocol::mux::read_frame`（内存 `AsyncRead`）与公开帧构造器 oracle | 24 | 5,529 / 0 |
  | `vless_enc_parse` | `ClientInstance::parse`、`ServerInstance::parse`、`derive_key` | 45 | 2,713 / 0 |

- **本机实际运行**：主种子 `0x5852555354000001`：6 × 50,000 = **300,000 输入，0 panic，exit 0**（lead 复跑 2,476 ms，`tmp/p5/fuzz-smoke.json`；p5-audit-fuzz 首跑 3,107 ms，各目标 accepted 与最终 RNG 状态逐项一致）。附加种子 `0x5852555354000002` 与 `0xDEADBEEFCAFEBABE` 各 300,000 输入、0 panic（合计 900,000 输入）。输入由固定种子 SplitMix64 + 种子原文 / 单字节变异 / havoc / 全随机四阶段生成，确定性可复现。
- **libFuzzer 本机未跑**：`cargo +nightly fuzz list` exit 0 列出 6 个目标；`cargo +nightly fuzz build sniff` 失败（`address sanitizer is not supported for this target`，Windows GNU）；`-s none` 时 `libfuzzer-sys 0.4.13` 的 C++ 运行时无法被 MinGW g++ 编译。仅用空归档桩完成 `cargo +nightly check --manifest-path fuzz/Cargo.toml --bins --locked`（exit 0，类型检查，不是链接/运行）。**本机没有产出或运行过任何 libFuzzer 二进制，没有覆盖率引导 fuzz。**
- **CI**：`fuzz-smoke`（ubuntu + windows，稳定版，每目标 50,000 输入，上传 JSON）；`fuzz`（ubuntu + nightly + cargo-fuzz 0.13.2，每目标 `-max_total_time=20 -runs=200000 -max_len=8192 -timeout=10`，失败时上传 artifacts/corpus）。YAML 用 PyYAML `safe_load` 校验通过。**三个新 job 已在 GitHub Actions（run 49987247616，`feat/p5-hardening` @ `301d4db`）全部真实运行并通过**：`audit` 日志 `advisories ok, bans ok, licenses ok, sources ok`；`fuzz-smoke` ubuntu 日志 `total_runs=300000 total_panics=0`（windows 亦 success）；`fuzz`（libFuzzer，ubuntu + nightly + cargo-fuzz 0.13.2）实际加载 6 个插桩模块并逐个运行：`mux_read_frame` 152,077 次输入（达 `-max_total_time=20` 时限），其余 5 个各 200,000 次（达 `-runs` 上限），合计 **1,152,077 次输入、0 崩溃、0 超时**，libFuzzer 新增覆盖语料 1,876 个单元。整个 run 10/10 job success（rustfmt、clippy、Test and build ubuntu/macos/windows、audit、fuzz-smoke ×2、interop、fuzz）。同一提交 `134b792` 的 push CI run **49999808090** 同样 10/10 success（当时仍含 `Test and build (macos-latest)`）；`v0.2.0` 首次 tag 的 push CI run `50000928611` 为 failure——仅 `Test and build (macos-latest)` 无 runner 被取消，其余 9 个 job success。**追加「放弃 macOS」提交 `af364ed` 后 CI 测试矩阵为 ubuntu + windows（去掉 macOS 测试 job），该提交的两次 CI——分支 push run `50014687815`（4m23s）与 tag `v0.2.0` push run `50014723151`（4m1s）——均 9/9 job 全部 success**。
- **已动态复现并已修复的真实缺陷（fuzz 报告 §3.1 第 5 条 / §8）**：`tmp/p5/fuzz-report.md`（13:05 版）记录的是**修复前状态**（其中“未修复/建议修复”的表述针对 p5-audit-fuzz 13:04 交稿时的代码）。lead 随后在 `src/protocol/vless_enc.rs` 落地修复并随 `301d4db` 提交（详见本节末尾「修复情况」）。修复前的复现与影响如下：`src/protocol/vless_enc.rs:430` 的 `max_len += std::cmp::max(rule.from, rule.to);` 使用未检查的 `i64` 加法。`PaddingSpec::parse` 允许任意有符号 64 位整数的 lens 规则，循环结束后才检查 `max_len > 65553`。p5-audit-fuzz 用人工定向构造的约 249 KB 配置串（合法 X25519 密钥 + 首段 `100-35-35` + 9224 条 `.50-0-0.1-0-999999999999999` 规则）复现：
  - **复现 A（panic）**：开启 `overflow-checks` 的构建（debug / `cargo test` / fuzz harness 的 release profile）下，`ServerInstance::parse` 与 `ClientInstance::parse` 均 panic：`attempt to add with overflow`（`tmp/p5/logs/probe-vless-padding-overflowchecked.log`）；9223 条同规则时被正常拒绝。
  - **复现 B（release 回绕绕过）**：关闭溢出检查的普通 release 构建下，同一输入使 `max_len` 回绕为负，`max_len > 65553` 不成立，超限配置被**接受**（`tmp/p5/logs/probe-vless-padding.log`：`ACCEPT Server/Client 9224 huge lens rules`）。
  - **影响分级（如实）**：输入来自本地配置字符串（入站 `decryption` / 出站用户 `encryption`，在配置加载/校验时调用 `parse`），**本地配置可控，不是远程未认证输入**；debug 构建遇到这种配置会 panic 中止而不是返回错误，release 构建则静默接受非法配置。被接受的超大 padding 规格在握手时会导致巨量内存分配 / `seal_length` 的 `u16` 截断不一致，这是**源码静态推断，未经动态执行**（握手函数不在 6 个 parse 级 target 内）。90 万次确定性冒烟未命中它，是因为复现需要约 249 KB 输入而变异上限为 8192 字节；CI 的 `-max_len=8192` 短 fuzz 同样不保证发现。
  - **修复情况（由 lead 于 2026-12-17 13:11–13:13 落地，已随 `301d4db` 提交并在 CI run 49987247616 验证）**：`PaddingSpec::parse` 的 `max_len` 改用 `i128` 累加（万级大规则只会触发 `65553` 总长上限错误，不再溢出）；新增 `MAX_PADDING_VALUE = 1 << 30`，拒绝负的 `from`/`to` 与超过该上限的单个数值（`chance > 100`、`from > to` 仍按 Xray 语义接受）；`rand_between` 改为 `checked_sub` + `saturating_add`；`ServerInstance::parse` 把票证秒数限制在 `0..=65535`（`MAX_TICKET_SECONDS = u16::MAX`，覆盖 ticket 的 `u16` 编码与 `Duration`）。新增两个单测 `padding_spec_rejects_overflowing_and_invalid_numbers`、`server_spec_rejects_out_of_range_seconds_and_padding_overflow`（1 万条大规则、边界 65518/65519、负数与超大秒数等）。lead 运行 `cargo test --locked --lib vless_enc` 得到 5 passed / 0 failed（`tmp/p5/logs/test-vless-enc-fix.log`）；修复后全量 `cargo test --locked` 为 lib **226**（原 224 + 2 个新回归单测）/ integration 39 / control_plane 23 / p1_security 6 / robustness 13 全过（`tmp/p5/logs/test-all-locked-2.log`），fmt 与 `cargo clippy --locked --all-targets -- -D warnings` 通过（`tmp/p5/logs/clippy3.log`），release 重建成功（13:14:39，12,835,328 字节，SHA-256 `00B15A8A…`，`tmp/p5/logs/build-release-final3.log`），重建的 `fuzz_smoke` 6 目标 × 50,000 输入再次 0 panic（`tmp/p5/fuzz-smoke-after-fix.json`）。**状态：已修复并已提交（`301d4db`）；尚未经过 lead/p5-docs 之外成员的独立复核。** 12:51:43 的 `20B0FA9E…` 与 13:14:39 的 `00B15A8A…` 只差该修复与 2 个单测；**13:14 构建未重跑稳定性与本机互通**，§4.2 稳定性与 §5 的本机互通数字来自 12:51 构建（修复只涉及配置解析的数值校验，不触及基准所走的 SOCKS→freedom 路径）。**性能已在 13:14 构建上重测**（§4.1a：两轮全 PASS，但 DoD 不宣布稳定通过）；互通由 CI `interop` job（ubuntu，构建自 `301d4db` 的 debug 二进制）通过。
- **其它非崩溃类宽松行为观察（fuzz 报告 §3.1，供后续评估）**：`mux::read_frame` 不拒绝未知 `status`（调用方遇到未知 status 会关闭该 mux 连接）；`parse_authority` 对 `[::1]junk` 这类尾部宽松；`Address::parse` 纯语法分类；`chance > 100` 被接受、gap 规则可写超大正数（`rand_between` 的 `span = to - from` 在极负 `from` 时可能溢出属未证实的静态风险）。
- **未完成**：持续时长 fuzz（DoD 第 5 条）、持久语料库、握手级 target（TLS/REALITY 解析器、mux 状态机不在范围内）。已修复的 padding 溢出输入（约 249 KB）目前只在 `vless_enc.rs` 的两个单测里覆盖，尚未加入 `fuzz/harness` 的回归种子；`fuzz_smoke` 的 8192 字节变异上限也不会生成它，建议后续补充。

## 4. 性能与稳定性（来源：`tmp/p5/perf-report.md`、`tmp/p5/bench-compare-final.{json,log}`、`tmp/p5/stability-*-final.json`；v0.2.0 新增 `tmp/review/perf.md`、`tmp/review/{bench-compare-00B15A8A,bench-compare-00B15A8A-run2,memory-footprint,single-stream-diag}.json`）

### 4.1 对等基准 vs 真实 Xray-core（DoD 第 4 条）

方法：`scripts/bench_compare.py`，x-rust 与两个 Xray 内核各用同一份 `SOCKS5 入站(127.0.0.1) → freedom 出站` 配置（去端口后 SHA-256 相同），同一个 Python echo 与同一套压测逻辑（复用 `scripts/bench.py`），7 轮交替引擎顺序取中位；单流 = 单条 4 MiB 上传并回显，并发 = 32 条长连接 × 4 s，p50 = 200 次 SOCKS CONNECT + 1 字节回显。监听端口分配在 Windows 临时端口范围之外。主机：Windows 11，AMD Ryzen 9 5900X（24 逻辑核），共享桌面（非空载）。

**最终 release（12,833,792 字节，mtime 12:51:43，SHA-256 `20B0FA9E…`）主运行**（12:52:56 起，128 s，`ok=true`，所有引擎 0 错误，`tmp/p5/bench-compare-final.json`）：

| 引擎 | 单流吞吐中位 MiB/s | 32 并发吞吐中位 MiB/s | p50 中位 ms |
| --- | ---: | ---: | ---: |
| x-rust 0.1.1 | 112.74 | 481.19 | 0.906 |
| Xray 26.11.9 | 169.79 | 446.81 | 1.007 |
| Xray 1.8.20 | 181.29 | 460.66 | 1.018 |
| direct-echo（无代理，压测器上限参照，非基线） | 245.14 | 826.69 | 0.537 |

| 基线 | 单流吞吐比（要求 ≥ 0.90） | 32 并发吞吐比（要求 ≥ 0.90） | p50 延迟比（要求 ≤ 1.10） | DoD 第 4 条 |
| --- | --- | --- | --- | --- |
| Xray 26.11.9 | **0.664x ❌ FAIL** | 1.077x ✅ PASS | 0.900x ✅ PASS | ❌ 未达标 |
| Xray 1.8.20 | **0.622x ❌ FAIL** | 1.045x ✅ PASS | 0.890x ✅ PASS | ❌ 未达标 |

**`scripts/bench.py` 自基准（最终 release，默认参数，`tmp/p5/final-20b0/bench-{socks,vless}.json`）**：socks 模式 p50 0.861 ms、单流 66.9 MiB/s、32 并发 738.4 MiB/s、0 错误；vless 模式 p50 1.232 ms、单流 39.7 MiB/s、32 并发 658.8 MiB/s、0 错误。单流同样呈大方差（只作自身回归，不涉及 Xray 对比）。

**历史运行（说明方差与演进；全部有效运行 7 轮 × 4 s，见 `tmp/p5/perf-report.md` §3、§9.3 与 `first-build-0221/`、`build-0944-c225/`、`final-d837/`、`final-8b5c/` 归档）**：

| 构建（mtime / SHA-256 前 8 位） | 对比基线 | 单流吞吐比（≥0.90） | 并发吞吐比（≥0.90） | p50 延迟比（≤1.10） | 判定 | 证据 |
| --- | --- | --- | --- | --- | --- | --- |
| 首轮 02:21 `B62BB7D5…` | Xray 26.11.9 | 0.9111 ✅ | 1.0877 ✅ | 0.8629 ✅ | PASS（单流贴近门槛） | `first-build-0221/bench-compare.json` |
| 同上 | Xray 1.8.20 | 1.3289 ✅ | 1.0288 ✅ | 0.8571 ✅ | PASS | 同上 |
| 09:44 `C22508BF…` 主运行 | Xray 26.11.9 | **0.5774 ❌** | 1.0895 ✅ | 0.9720 ✅ | MISS | `build-0944-c225/bench-compare.json` |
| 同上 | Xray 1.8.20 | **0.7096 ❌** | 1.0378 ✅ | 0.8991 ✅ | MISS | 同上 |
| 09:44 `C22508BF…` 复核 | Xray 26.11.9 | **0.7463 ❌** | 1.1597 ✅ | 0.9234 ✅ | MISS | `build-0944-c225/bench-compare-run2.json` |
| 同上 | Xray 1.8.20 | 0.9460 ✅ | 1.0663 ✅ | 0.9208 ✅ | PASS | 同上 |
| 10:25 `D837A65A…` | Xray 26.11.9 | **0.8324 ❌** | 1.2088 ✅ | 0.8911 ✅ | MISS | `final-d837/bench-compare.json` |
| 同上 | Xray 1.8.20 | **0.8533 ❌** | 0.9857 ✅ | 0.9990 ✅ | MISS | 同上 |
| 10:30 `8B5C4B84…` | Xray 26.11.9 | **0.8066 ❌** | 1.1171 ✅ | 1.0110 ✅ | MISS | `final-8b5c/bench-compare.json` |
| 同上 | Xray 1.8.20 | **0.6207 ❌** | 1.0541 ✅ | 0.9474 ✅ | MISS | 同上 |
| **最终 12:51 `20B0FA9E…`** | Xray 26.11.9 | **0.6640 ❌** | 1.0770 ✅ | 0.8997 ✅ | MISS | `bench-compare-final.json` |
| **同上** | Xray 1.8.20 | **0.6219 ❌** | 1.0446 ✅ | 0.8900 ✅ | MISS | 同上 |

（02:24–02:33 首轮的早期运行因与其它负载并发、脚本分类 bug、Windows 端口冲突或结果被后续取代而作废/归档，不用于结论。**截至 12:51 构建**：5 个 release 构建的 12 个有效判定中，并发 12/12 达标、p50 12/12 达标、单流仅 3/12 达标且都在更早的构建上；12:51 构建 0/2。**13:14 最终构建的复测见 §4.1a**：另加两轮 4 个判定单流全部达标——合计 16 个判定中单流 7/16 达标，且结果随运行时刻翻转。）

**解读**：
- 并发吞吐与 p50 连接建立延迟在全部 5 个 release 构建的 12 个判定中稳定达标且有余量（并发 0.986–1.209x，p50 0.857–1.011x），是最有把握的结论。
- 单流（冷启动第一条 4 MiB 流，12:51 构建 `20B0FA9E…`）：中位 112.74 MiB/s，对比 26.11.9 的 169.79 为 0.664x、对比 1.8.20 的 181.29 为 0.622x，慢约 34%–38%（13:14 构建两轮反转为 1.017–1.521x，见 §4.1a）；x-rust 自身 7 轮在 72.3–220.7 MiB/s 间摆动（快回合可达直连上限 245.14 的 90%，慢回合多出约 20–55 ms/条），基线自身也在 62.5–269.3 间大幅摆动，单次 4 MiB 的计时受 Python 线程压测器与共享主机调度噪声影响极大。12:51 构建的该轮单流不达标；13:14 构建两轮全过（§4.1a）但同一代码跨时刻翻转，**DoD 第 4 条既不能写"未达标"了事、也不能宣布"稳定通过"**：准确表述是「13:14 最终构建两轮三项全过；跨时刻不稳定；默认 32 KiB relay 缓冲是可验证主因（`bufferSize=128` 诊断 +30–38%）」，需在空载专用机用更长单流与原生压测器复测，并评估默认缓冲调优后重新取证。
- 局限：仅覆盖明文 SOCKS5→freedom 回环 TCP；TLS / REALITY / Vision / XHTTP 等“核心场景”没有对比数据；单流测试时长偏短，需要空载专用机、更长单流（64–512 MiB）与原生压测器复核并 profile 单流路径。

### 4.1a 13:14 最终构建 `00B15A8A…` 的复测（v0.2.0 新增；来源 `tmp/review/perf.md`、`tmp/review/bench-compare-00B15A8A.json`、`…-run2.json`、`memory-footprint.json`、`single-stream-diag.json`）

被测二进制：`target/release/x-rust.exe`，12,835,328 字节，mtime 2026-12-17T13:14:39+08:00，SHA-256 `00B15A8A…F176596`（`301d4db` 的 release 构建；含 padding 修复；运行前后哈希未变）。同机同参数（7 轮 × 4 s × 32 并发、4 MiB 单流、200 次延迟采样、1 s 预热），两次独立运行均 `ok=true`、四引擎 0 错误、7/7 轮完整：

| 运行（证据） | 对比基线 | 单流吞吐比（≥0.90） | 32 并发吞吐比（≥0.90） | p50 建连比（≤1.10） | 本轮判定 |
| --- | --- | --- | --- | --- | --- |
| 主运行 14:00（`bench-compare-00B15A8A.json`） | Xray 26.11.9 | 152.735 / 150.160 = **1.0171x** ✅ | 450.658 / 423.129 = **1.0651x** ✅ | 0.862 / 0.999 ms = **0.8629x** ✅ | PASS |
| 同上 | Xray 1.8.20 | 152.735 / 100.433 = **1.5208x** ✅ | 450.658 / 431.187 = **1.0452x** ✅ | 0.862 / 1.029 ms = **0.8377x** ✅ | PASS |
| 复核 14:05（`…-run2.json`） | Xray 26.11.9 | 125.521 / 94.805 = **1.3240x** ✅ | 486.907 / 459.549 = **1.0595x** ✅ | 0.935 / 0.938 ms = **0.9968x** ✅ | PASS |
| 同上 | Xray 1.8.20 | 125.521 / 85.800 = **1.4629x** ✅ | 486.907 / 468.008 = **1.0404x** ✅ | 0.935 / 1.031 ms = **0.9069x** ✅ | PASS |

- **方差极大，不能据此宣布 DoD 稳定通过**：主运行 x-rust 单流 7 轮为 80.7–234.8 MiB/s（2.9x），Xray 26.11.9 为 58.1–252.1、1.8.20 为 55.3–175.0，连无代理直连都是 127.5–284.2 MiB/s；复核运行 Xray 26.11.9 有一轮仅 12.3 MiB/s 的离群值拉低了其基线中位。**同一份 relay 数据面代码**（`git diff 74dbec2 301d4db -- src/core.rs` 未触及 `relay_tracked`/`copy_counted`/`buffer_size`）在 12:51 的 `20B0FA9E…` 上单流为 0.6640x / 0.6219x FAIL，更早构建 0.577–1.329x；13:14 相对 12:51 只多了 VLESS Encryption 握手解析的数值校验，不在 SOCKS→freedom 路径上。因此这是**同一代码在不同时刻的测量波动，不是修复带来的性能提升**。可下的结论：并发吞吐（+4.0%～+7.7%）与 p50 建连延迟（x-rust 快 0–17%，绝对差 0.003–0.167 ms）两轮稳定不劣于 Xray，是可信的小幅优势；单流吞吐只能说「本次两轮中位不低于两个 Xray」，**跨时刻不稳定**。
- **默认 32 KiB relay 缓冲是可验证的主因（诊断，`single-stream-diag.json`；只改 x-rust 配置，不改代码）**：同一份 13:14 二进制，默认（`bufferSize` 未设 → 32 KiB，`copy_counted` 每方向独立缓冲 + 每方向一个 tokio 任务 + 每块一次 `timeout` 定时器）时 4 MiB 冷流 15 次中位 **100.31 MiB/s**、64 MiB 单连接 7 次中位 **104.15 MiB/s**；仅把 `policy.levels."0".bufferSize` 设为 `128`（KiB）后为 **138.77 MiB/s（+38%）** 与 **135.69 MiB/s（+30%）**，达到/略超 Xray 同轮 64 MiB 中位（131.6 / 134.1）。回退到 `copy_bidirectional` 捷径（`connIdle=0,uplinkOnly=0,downlinkOnly=0`，tokio 默认 8 KiB）反而更慢（冷流 55.27、64 MiB 99.91）。默认配置下 `relay_tracked` 的 `copy_bidirectional` 捷径因 `idle/uplink_only/downlink_only` 默认非空而永远不命中（`src/core.rs` L4430–4437、L4418–4470、L4547）。**把默认缓冲调到 128 KiB 是候选优化，本次未改代码**，需评估每连接瞬时内存与 `bufferSize` 语义并做完整回归/复测。
- **内存足迹与体积**（同配置单进程 socks→freedom；独立 Python 进程用 `GetProcessMemoryInfo` 采样，idle 静置 2 s，负载为 32 条持久连接 × 64 KiB 回显 × 8 s，负载后 2 s 再采；`tmp/review/memory-footprint.json`）：

  | 引擎 | idle 工作集 | 32 并发期间峰值工作集 | 负载后私有提交 | 二进制大小 |
  | --- | ---: | ---: | ---: | ---: |
  | x-rust `00B15A8A…` | **7.80 MiB** | **11.43 MiB** | **5.09 MiB** | **12.24 MiB**（12,835,328 B） |
  | Xray 26.11.9 | 21.90 MiB | 33.11 MiB | 66.64 MiB | 33.25 MiB |
  | Xray 1.8.20 | 19.30 MiB | 33.35 MiB | 36.10 MiB | 26.43 MiB |

  x-rust 常驻工作集约为 Xray 的 1/2.8–1/2.5，私有提交约 1/13–1/7，二进制小 54–63%——这是确定、可复现的优势（仅 8 s 负载的稳态驻留，不是泄漏结论）。
- **未测**：TLS / REALITY / Vision / XHTTP / WS / gRPC / mKCP / QUIC、VLESS 端到端对等吞吐、真实网络（RTT/丢包/高 BDP）、UDP/mux、开启 `stats`/`metrics` 后的开销、>32 并发、CPU/能耗、跨平台；p95/p99 在两档间跳动且与直连同量级，属压测器/共享桌面噪声。

### 4.2 稳定性冒烟（来源：`tmp/p5/stability-{socks,vless}-final.json`、`tmp/p5/perf-report.md` §4）

| 运行 | 脚本 | 二进制 | 时长 / 间隔 | 请求 | 失败 | RSS first → last（KiB） | 结果 |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| socks | `scripts/stability_smoke.py`（未修改） | 最终 release | 60 s / 0.1 s | 582 | **0** | 8356 → 8440（+84） | ok |
| vless（client + server 两进程） | 同上 | 最终 release | 60 s / 0.1 s | 575 | **0** | 8392 → 8624（+232） | ok |
| socks 长跑 | 包装器 `tmp/p5/stability_safeports.py`（导入未修改的脚本，仅把监听端口改到 16000–60000 并记录诊断） | 最终 release | 150 s / 0.04 s（25 req/s） | 3439 | **0** | 8396 → 8684（+288，100 s 后平台化） | ok（`tmp/p5/stability-socks-long-final.json`） |
| vless 长跑（client + server 两进程） | 同上 | 最终 release | 150 s / 0.04 s（25 req/s） | 3497 | **0** | 8424 → 8856（+432，两进程合计；末段平台化） | ok（`tmp/p5/stability-vless-long-final.json`） |
| socks 长跑 | 包装器（仅替换端口分配） | 09:44 release | 150 s / 0.02 s（50 req/s） | 6304 | **0** | 8380 → 8656（+276） | ok |
| vless 长跑 | 包装器 | 09:44 release | 150 s / 0.04 s（25 req/s） | 3404 | **0** | 8436 → 8824（+388） | ok |
| vless 高频长跑（失败留证） | 包装器 | 09:44 release | 150 s / 0.02 s（50 req/s） | 6231 | **84** | 8456 → 8876（+420） | **fail** |
| socks 高频（未修改脚本） | `scripts/stability_smoke.py` | 首轮 release | 150 s / 0.02 s | 6096 | **65** | 8432 → 8824（+392） | **fail** |

- 60 s 冒烟（未修改脚本）两种模式 0 失败，RSS 增长 84 / 232 KiB（相对 8 MiB 量级工作集属启动期分配器缓存，采样序列进入平台期，无单调泄漏迹象）。最终 release 的 150 s 长跑在 25 req/s 下 socks（3439 请求）与 vless（3497 请求）均 0 失败，RSS +288 KiB（socks，100 s 后平台化）与 +432 KiB（vless，两进程合计）；均远低于 72 小时，不构成长期无泄漏的结论。
- 高频失败是测试机 Windows 临时端口池小（`netsh int ipv4 show dynamicport tcp`：1024–15000，共 13,977 个）+ 压测器 50 次/秒新建并关闭短连接 + vless 双进程放大了每请求 TIME_WAIT 消耗；失败明细为客户端侧 `WinError 10048`、SOCKS 通用失败应答、连接建立后立即被重置，期间 x-rust 进程无崩溃、RSS 平稳。未修改脚本的 `free_port()` 用 `bind(0)` 还可能把监听端口分配到该范围而与客户端临时端口冲突。**这是压测客户端/OS 侧的资源耗尽，不是 x-rust 协议错误或内存问题**；但说明在 Windows 默认动态端口范围下不应把 `--interval 0.02` 长跑当作通过标准，脚本本身的端口选择缺陷建议后续修复。
- **未完成**：72 小时连续稳定性实跑、长期内存/句柄泄漏观察、UDP/mux 长时间负载。

## 5. 互通回归

**CI（v0.2.0 新增事实）**：GitHub Actions run **49987247616**（`feat/p5-hardening` @ `301d4db`）的 `interop` job 在 ubuntu-latest 上 **success**：下载官方 Xray-core v1.8.20 与 v26.11.9，跑完整主矩阵与追加块（P1 含 Go 离线 REALITY dest、XHTTP 块；日志见 `tmp/review/` 阶段产物与 run 页面）。CI 构建的是该提交的 debug 二进制；本机 Windows release 二进制的整跑记录见下表——**13:14 构建 `00B15A8A…` 未在本机重跑互通**，其互通证据为 CI job（debug 构建自同一提交）与 12:51 构建 `20B0FA9E…` 的本机 144/144。

以下为 2026-12-17 当天 5 个 release 构建上的全部 8 次本机 `--version both` 完整整跑（Windows，release 二进制；结果逐条核对自各 JSON 的 `summary` 与 `results[].ok`）：

| # | 运行 | 二进制 | 1.8.20 | 26.11.9 | 总计 | 失败条目（全部为 `direction = x-rust-server` 的 VLESS 用例，15.5 s 探针超时） |
| ---: | --- | --- | ---: | ---: | ---: | --- |
| 1 | 02:25 首轮第 1 次（与基准/冒烟并发） | 首轮 `B62BB7D5…`（02:21 构建） | 71/72 | 72/72 | 143/144 | `[1.8.20] vless-tls` |
| 2 | 02:33 首轮第 2 次（单独） | 首轮 | 71/72 | 72/72 | 143/144 | `[1.8.20] vless-ws` |
| 3 | 02:37 首轮第 3 次（单独） | 首轮 | 72/72 | 71/72 | 143/144 | `[26.11.9] vless-ws` |
| 4 | 10:01 Run A | 09:44 `C22508BF…` | 72/72 | 72/72 | **144/144** | 无 |
| 5 | 10:03 Run B | 09:44 `C22508BF…` | 71/72 | 71/72 | 142/144 | `[1.8.20] vless-tls`、`[26.11.9] vless-ws-tls` |
| 6 | 10:30 后 Run A | 10:30 `8B5C4B84…` | 71/72 | 72/72 | 143/144 | `[1.8.20] vless-ws-tls`（`tmp/p5/final-8b5c/xray-interop.json`） |
| 7 | 10:30 后 Run B | 10:30 `8B5C4B84…` | 71/72 | 70/72 | 141/144 | `[1.8.20] vless-ws`、`[26.11.9] vless-ws`、`[26.11.9] vless-ws-tls`（`tmp/p5/final-8b5c/xray-interop-runB.json`） |
| 8 | 12:55 最终整跑 | **最终 `20B0FA9E…`**（12:51:43 构建） | 72/72 | 72/72 | **144/144** | 无（`tmp/p5/xray-interop-final.json`，exit 0，正常方向 0.47–0.64 s） |

- **合计**：8 次 × 144 = 1152 个方向，通过 **1143**，失败 **9**（143+143+143+144+142+143+141+144）；只有 09:44 与最终构建各出现过一次 144/144。失败分布：`vless-tls` 2 次（#1、#5）、`vless-ws` 4 次（#2、#3、#7 两次）、`vless-ws-tls` 3 次（#5、#6、#7）；按内核 1.8.20 5 次、26.11.9 4 次。另有首轮构建上 12 次定向复测（仅 1.8.20 作 client 的 VLESS 四用例）95/96 方向通过，唯一失败为第 11 次 `vless-ws-tls (x-rust-server)` 超时 15.5 s（其余正常方向 475–514 ms）。
- **模式**：9 个失败全部是「真实 Xray 作客户端 → x-rust 作 VLESS 服务端」，传输 `tls` / `ws` / `ws-tls` 都出现过；正常方向约 0.47–0.64 s，失败固定为约 15.5 s 的探针超时，没有中间态。x-rust 作客户端（`xray-server`）方向 0 失败，非 VLESS 协议 0 失败；最终构建那次整跑 72 个 x-rust-server 方向耗时 474–590 ms，没有接近超时的慢方向。
- 失败时 x-rust 服务端日志只有启动两行、无报错，Xray 客户端日志显示 SOCKS 请求已被接受并尝试转发但 15 s 内未取回 90,000 字节回显数据。失败不局限于单一 Xray 版本或单一传输层，也出现在单独运行（无并发）时，升级依赖前后都存在，因此不是单纯的主机并发抢占，也不是依赖升级引入的新问题。
- 结论：不能记为“稳定 144/144”。这是真实用户可能遇到的“偶尔连上不返回数据直到超时”，优先级应高于性能数字；根因未定位（可能涉及 x-rust 服务端 TLS/WS 读路径与时序，或 harness 探针时序），建议另立任务用 debug 日志/抓包复现。
- 环境：本机无 Go 工具链，离线 REALITY 走 Python fallback（只跑 x-rust-server 方向，另一方向 SKIP）；外部 `dest` 的 REALITY 用例需显式开启且依赖外网，未跑；未做真机 CDN 前置测试。

## 6. 已支持 / 未支持清单摘要

**已支持（经本地测试与/或与 Xray 双向互通验证）**
- 协议：VLESS（TCP/TLS/WS/WS+TLS/gRPC、直连 UDP、Vision over TLS/REALITY、REALITY、uTLS 风格指纹、VLESS Encryption `mlkem768x25519plus` native 1-RTT/0-RTT、fallbacks、Mux.Cool/XUDP）；VMess（AEAD `auto`/`aes-128-gcm`/`chacha20-poly1305`、`none` 仅 v1.8.20、legacy alterId 仅入站接收、UDP、Mux）；Trojan（TLS/WS+TLS/REALITY/UDP/Mux/fallbacks）；Shadowsocks（AEAD-2017、2022、legacy stream、`none`、单/多用户、2022 relay 服务端、SIP003 插件仅 TCP）；SOCKS5/SOCKS4/4a 入站与 SOCKS5 出站（含 UDP ASSOCIATE）；HTTP 代理入站与 CONNECT 出站；freedom（`domainStrategy`、`sendThrough`）/ blackhole / selector / fallback / load-balance 出站。
- 传输：RAW/TCP、WS、HTTPUpgrade、gRPC（`multiMode`）、h2（仅 v1.8.x）、XHTTP（`auto`/`packet-up`/`stream-up`/`stream-one`，HTTP/1.1）、mKCP（header/seed，无 FEC）、QUIC（仅 v1.8.x）、DomainSocket（本地测试）、`finalmask.tcp` 的 `fragment` / `header-custom`。
- 安全层：rustls TLS（ALPN、SNI、`allowInsecure`、`pinnedPeerCertSha256`、自定义证书、`rejectUnknownSni`、版本/套件过滤、`disableSystemRoot`）、REALITY 客户端与服务端、uTLS 风格指纹（chrome/firefox/ios/safari/android/randomized，近似而非字节级）、XTLS Vision padding 模式。
- 路由与嗅探：domain/ip/port/network/inboundTag/outboundTag/balancerTag/source/sourceIP/sourcePort/localIP/localPort/protocol/user/attrs；geosite/geoip、regexp/dotless、domainStrategy；balancers（random/roundRobin/leastLoad/leastPing、fallbackTag）；入站 sniffing（HTTP Host / TLS SNI、destOverride、domainsExcluded/ipsExcluded、routeOnly、HTTP attrs）。
- 控制面：Xray 兼容 access/error 日志与轮转重开、`SIGHUP`、`RestartLogger`；流量统计（`stats` 段 + `policy` 开关）；`statsUserOnline` 在线 IP；`StatsService`（`GetStats`/`QueryStats`/`GetSysStats`/`GetStatsOnline`/`GetStatsOnlineIpList`/`GetAllOnlineUsers`/`GetUsersStats`）、`HandlerService.AlterInbound`（AddUser/RemoveUser，动态用户立即生效）、`LoggerService.RestartLogger`；`metrics` expvar 导出（`listen` 与 `tag` 两种入口）；`x-rust api` 全部子命令。

**未支持（配置时明确报错或返回 UNIMPLEMENTED，或仅记录为缺口）**
- 协议/功能：WireGuard、TUN/透明代理（tproxy、REDIRECT）、Hysteria2、MASQUE、ECH、DNS 出站与 DNS 服务、FakeDNS、loopback 出站、URLTest、observatory、reverse、XTLS Vision 的 direct/splice、Dokodemo-door 端口转发（仅支持作为 API 入站）、mixed 自动识别入站、HTTP 透明代理、Socks/HTTP 入站无用户身份。
- 传输：XHTTP `xmux` / `downloadSettings` / HTTP/3 / 自定义 `xPaddingObfsMode`；finalmask 的 `udp`、`transform` 与其它 mask 类型；VLESS Encryption `xorpub`/`random`/xdrive。
- 安全层：ECH；REALITY 的 `xver`、unix `dest`、`mldsa65*`；TLS `verifyPeerCertByName` / `useSystemCA`；`ocspStapling` 等仅接受不执行。REALITY 已认证客户端使用自造 server flight，抗主动探测弱于 Xray 官方实现。
- 控制面：`RoutingService`、`Commander`、`ObservatoryService`、gRPC Reflection；metrics 无 `memstats` / pprof，`observatory` 恒 `null`；gRPC API 仅明文 h2c，`HandlerService` 只支持用户增删；policy 仅 level 0；`-format` CLI 不存在。
- 运维/工程：外部安全评审、72 小时稳定性实跑、已发布 5 个资产的运行冒烟（`v0.2.0` 发布已由 run `50014723025` 确认；macOS 自 v0.2.0 起不再是支持平台）、真机 CDN/抗探测评估、项目自有的校验和/签名与发布文档、`SECURITY.md`、部署与故障排查文档、稳定分支与发布/响应/上游同步流程。

## 7. 已知风险与后续建议

| 优先级 | 风险 / 缺口 | 建议 | 能否在本环境完成 |
| :---: | --- | --- | --- |
| P0 | Xray 作客户端 → x-rust 作 VLESS 服务端低频卡住至探针超时（8 次完整整跑 1152 个方向中 9 个失败，占全部 VLESS 方向约 4.8%；两版 Xray、`tls`/`ws`/`ws-tls` 均出现；定向复测 1/96） | 另立任务：debug 日志 + 抓包复现，检查服务端 TLS/WS 读路径、首包调度与握手超时；修复后把互通整跑连续多次纳入发布门禁 | 需要运行时间与后续开发，本次未做 |
| P0 | 外部独立安全评审未做（DoD-5） | 由项目方聘请第三方评审密码学使用、TLS/REALITY、解析器与内存安全；预留问题修复与复审时间 | 否，需外部人员 |
| P1 | 单流冷启动吞吐跨时刻不稳定：12:51 构建 0.664x/0.622x FAIL，13:14 构建两轮 1.017–1.521x PASS；诊断显示默认 32 KiB relay 缓冲是主因（`bufferSize=128` 使冷流 +38%、64 MiB 单连接 +30%） | 评估把默认 relay 缓冲提到 128 KiB（需评估每连接瞬时内存与 `bufferSize` 语义、完整回归与复测）；在空载专用机用原生压测器与更长单流（64–512 MiB、≥ 15 次）复测；降低每块 `elapsed()`/原子/定时器开销 | 部分（调优可在仓库内做；取证需专用机与时间） |
| 已关闭（待独立复核） | **`vless_enc::PaddingSpec::parse` 整数溢出（已动态复现，已由 lead 修复并随 `301d4db` 提交）**：修复前 debug/overflow-checks 构建 panic、release 构建回绕后接受超限配置；超大 padding 在握手路径的后果为静态推断 | 已做：`max_len` 改 `i128` 累加；拒绝负值与超过 `1 << 30` 的单值；`rand_between` 改 `checked_sub` + `saturating_add`；票证秒数限制 `0..=65535`；新增两个回归单测（`cargo test --lib vless_enc` 5/5）；全量测试 lib 226 / 39 / 23 / 6 / 13、fmt、clippy 通过；release 重建为 `00B15A8A…`（13:14:39）并复跑 fuzz_smoke 0 panic。已提交入库（`301d4db`）；待做：独立动态复核、在 `00B15A8A` 构建上补跑互通与稳定性（对等基准已两轮复跑）、把复现输入加入 fuzz 语料 | 已修复（lead 落地）；独立复核与最终二进制复跑未做 |
| P1 | fuzz 仅 6 个 parse 级目标、每目标 ≤20 s 的短时 libFuzzer（CI 已跑通），无持续 fuzz 与持久语料；padding 溢出复现输入只在单测中，未加入 fuzz 种子 | 设夜间/定时长跑并缓存语料；调大 `-max_len` 或加入结构化长输入；增加握手级 target（TLS/REALITY 解析器、mux 状态机）；把约 249 KB 复现输入纳入回归语料 | 短时已由 CI 覆盖；持续 fuzz 需 CI/专用机 |
| P1 | 72 小时稳定性实跑未做；`stability_smoke.py` / `bench.py` 的端口选择在 Windows 默认动态端口范围下有缺陷 | 修复 `free_port()` 避开临时端口范围；在专用机跑 ≥ 72 h 并记录 RSS/句柄曲线 | 72 h 需常驻机器与时间 |
| P1 | 发布流水线可靠性：`v0.1.2` 与 `v0.2.0` 首次 tag（`134b792`）的 release run 均因 macOS job 长期无 runner 被取消而失败（`v0.1.2` 只手动补发 5/7 资产）；**已决定自 v0.2.0 起放弃 macOS、改为 5 个资产**并更新 `release.yml`（validate / 5×build / verify `always()` / release 再校验恰好 5 个非空资产 / 手写说明 / `0.x` 自动 prerelease+make_latest=false）；**`v0.2.0` 最终 5 资产版已于 run `50014723025` 成功发布**（见 §9.6）；但从未对已发布二进制做各平台运行冒烟；MSRV 1.85 只声明未在 1.85 工具链实测；macOS 不再是支持平台（v0.1.1 是最后带 darwin 的版本） | 下载 5 个已发布的 Linux/Windows 资产做 `--version`、`check`、最小 echo 冒烟；Release Notes / CHANGELOG 写明放弃 macOS、Rust ≥ 1.85、升级说明与已知限制；加 MSRV 1.85 CI job | 发布已由 GitHub Actions 完成（run `50014723025`）；各架构资产的运行冒烟需对应真机或自托管 runner；macOS 支持为产品决策，已决定放弃 |
| P2 | 真机 CDN 下的 XHTTP/WS/gRPC 实测、REALITY 与 TLS 指纹抗主动探测评估未做 | 在真实 CDN 与受控探测环境评估；继续改进 REALITY 已认证 flight 与指纹保真度 | 否，需外部环境 |
| P2 | 文档与流程缺口：部署/故障排查、`SECURITY.md`、校验和/签名、稳定分支、发布节奏、问题响应与上游同步流程 | 1.0 前补齐 `docs/DEPLOY.md` / `SECURITY.md`、在 release 流程加 checksums 与签名、约定发布节奏与响应时限 | 可写文档，流程需项目方决定 |
| P2 | 依赖面：RustSec 每日更新、10 个重复大版本 warning、cargo-audit 本机未做 yanked 校验 | 保持 fail-closed、出现新 advisory 时升级而非 ignore；逐步收敛重复版本；CI 上 cargo-audit 默认行为覆盖 yanked | 后续维护 |
| P2 | 证据未入库：`tmp/p5/` 未跟踪，提交时需决定哪些报告/JSON 固化到仓库或发布资产 | 提交 `deny.toml`、`fuzz/`（含 `fuzz/Cargo.lock`）、`scripts/bench_compare.py` 与文档；把关键 JSON 摘要附在 Release 说明 | lead 提交时处理 |

## 8. 证据索引（`tmp/p5/`，未跟踪）

| 内容 | 路径 |
| --- | --- |
| 性能/稳定性/互通总报告（09:44 构建 `C22508BF…` 的完整复验） | `tmp/p5/perf-report.md` |
| 最终 release（12:51:43，`20B0FA9E…`）对等基准 | `tmp/p5/bench-compare-final.json`、`bench-compare-final.log` |
| 最终 release 互通整跑 | `tmp/p5/xray-interop-final.json`、`xray-interop-final.log` |
| 最终 release 稳定性冒烟 | `tmp/p5/stability-socks-final.json`、`stability-vless-final.json`、`stability-release-final.log`、`stability-safeports-final.log`、`stability-socks-long-final.stderr.log` |
| 最终 release 的 `bench.py` 自基准与产物副本 | `tmp/p5/final-20b0/bench-socks.json`、`final-20b0/bench-vless.json`、`final-20b0/bench-py-release.log`、`final-20b0/x-rust-tested-release-20261217-125143.exe` |
| 早期构建归档（历史与风险证据，非最终结论） | `tmp/p5/first-build-0221/`（首轮 `B62BB7D5…`：`bench-compare*.json`、`xray-interop*.json`、`interop-repeat-*.json`、`interop-repeat-summary.json`）、`tmp/p5/build-0944-c225/`（09:44 `C22508BF…`：`bench-compare.json`、`bench-compare-run2.json`、`xray-interop.json`、`xray-interop-runB.json`、`stability-*-long*.json`、`stability-vless-long-rate50-failed.json` 等）、`tmp/p5/final-d837/`、`tmp/p5/final-8b5c/`（10:25 / 10:30 中间构建） |
| 依赖审计报告与日志 | `tmp/p5/audit-report.md`、`tmp/p5/logs/deny-check-final.log`、`deny-stats-final.log`、`audit-final.log`、`audit-final.json`、`deny-licenses-final.txt` |
| fuzz 报告与冒烟结果 | `tmp/p5/fuzz-report.md`（13:05 版，记录修复前状态：§3.1-5 的 padding 溢出发现；修复情况见 §3.2 与文首定稿说明）、`tmp/p5/fuzz-smoke.json`、`fuzz-smoke-{default,alt,deadbeef}.json`、`tmp/p5/logs/fuzz-*.log`、`probe-vless-padding-overflowchecked.log`、`probe-vless-padding.log`、`probe-vless-padding-negatives.log` |
| 测试与构建日志（12:51 构建 `20B0FA9E…`） | `tmp/p5/logs/test-all-locked.log`（lib 224 / integration 39 / control_plane 23 / p1_security 6 / robustness 13）、`clippy2.log`、`fmt-check.log`、`build-release-final2.log`、`verify-control-plane-final.log`、`control-plane-final.json` |
| 修复后最终工作树（即 v0.2.0 的 13:14:39 构建 `00B15A8A…`，12,835,328 字节） | `tmp/p5/logs/test-vless-enc-fix.log`（vless_enc 5/5）、`test-all-locked-2.log`（lib 226 / 39 / 23 / 6 / 13）、`clippy3.log`、`build-release-final3.log`、`tmp/p5/fuzz-smoke-after-fix.json`（6 × 50,000，0 panic，2,517 ms）、`tmp/p5/fuzz-smoke-build2.log`。**该构建未重跑 bench / interop / stability** |
| 在线统计 / metrics 端到端脚本 | `tmp/p5/e2e_online_metrics.py`（实测：`statsonline` 返回 1、`onlineiplist` 返回 `{"email":..,"ips":{"<非回环 IP>":<ts>}}`、`onlineusers` 返回 `["user>>>alice@example.com>>>online"]`、`usersstats` 返回含 `ips` 与 `traffic` 的 JSON；`/debug/vars` 返回 `{"cmdline":[..],"observatory":null,"stats":{"inbound":{tag:{downlink,uplink}},"outbound":{..},"user":{email:{..}}}}`；会话关闭后 `onlineusers` 为空、`statsonline` 为 0） |

> 注：`tmp/p5/perf-report.md` 已于 13:06 更新：§9「最终二进制复验」是最终结论（12:51:43 构建 `20B0FA9E…`，含 lead 全部 metrics / statsUserOnline / policy 改动；运行期间二进制 SHA-256 五次核对未变）；§0–§8 是更早构建的留痕，文中出现的旧顶层路径（如 `tmp/p5/bench-compare.json`、`tmp/p5/xray-interop.json`、`tmp/p5/stability-*-long.json`）现已归档到 `tmp/p5/build-0944-c225/`。本报告 §4–§5 的最终数字直接取自已核对的顶层 `*-final.json`，与 perf-report §9 一致。
**v0.2.0 新增证据（`tmp/review/`，未跟踪）**：`perf.md`（13:14 构建 `00B15A8A…` 的性能、内存、单流诊断总报告）、`bench-compare-00B15A8A.json/.log`、`bench-compare-00B15A8A-run2.json/.log`、`memory-footprint.json`、`memory_probe.py`、`single-stream-diag.json`、`single_stream_diag.py`、`docs-gh-run-49987247616.json`（`gh run view --json`：10 个 job success 及时间戳）、`docs-gh-{release-runs,releases,release-v0.1.2,release-v0.1.1,release-v012-run}.json`（发布历史与 v0.1.2 / v0.1.1 资产）、`readiness.md`（生产就绪评审）、`security-release.md`（安全与发布评审）。

## 9. 发布历史、macOS 的放弃与 5 资产门禁（2026-12-17 19:50 定稿；`v0.2.0` 已发布）

### 9.1 发布历史一览

| 版本 | 日期（UTC） | 资产 | release 流水线 | 备注 |
| --- | --- | ---: | --- | --- |
| `v0.1.0` | 2026-12-16T02:02Z | 6（旧命名：4 个 Linux tar.gz / 2 个 Windows zip） | run 49697920164 success | 首个预览版 |
| `v0.1.1` | 2026-12-16T06:24Z | **7**：`x-rust-linux-amd64/arm64/armv7`、`x-rust-windows-amd64.exe/arm64.exe`、`x-rust-darwin-amd64/arm64` | run 49733920496 success | **最后一个带 darwin 资产的版本**（发布者 `github-actions[bot]`）；历史版本，不再维护；`main` 当前仍停在此版本之后的 `74dbec2` |
| `v0.1.2` | 2026-12-16T14:14Z | **5**（缺 `x-rust-darwin-amd64`、`x-rust-darwin-arm64`） | run **49808261139 failure** | 5 个构建 job success；两个 macOS job 启动后约 15 分钟未分配到 runner（`runnerName` 空、无 step 执行记录）被 cancelled；`verify` / `publish` skipped；Release 由维护者手动补发（说明：「macOS 资产本次未构建（GitHub macOS runner 排队超时，已按维护者要求跳过）」）；仍是 GitHub 上当前 `isLatest=true` 的正式 Release（非 prerelease） |
| `v0.2.0` 首次 tag（`134b792`） | 2026-12-17 | 期望 7（当时仍含 darwin） | run **50000928580** attempt 1：**failure**；lead `rerun --failed` 的 attempt 2：仍失败；attempt 3 放弃并取消 | attempt 1（13:28–13:43Z）与 attempt 2（16:28–16:43Z）中两个 darwin job 始终 queued、`runnerName` 空，最终被 cancelled；`verify` failure、`Publish` skipped；该 tag 与其 release run 已删除（tag push 的 CI run `50000928611` 亦为 failure：仅 `Test and build (macos-latest)` 无 runner 被取消，其余 9 个 job success）；提交放弃 macOS 的 `af364ed` 后重新打 tag |
| `v0.2.0` 预览版（最终） | 2026-12-17 | **5**（全部成功）：`x-rust-linux-amd64`、`x-rust-linux-arm64`、`x-rust-linux-armv7`、`x-rust-windows-amd64.exe`、`x-rust-windows-arm64.exe` | **run 50014723025 success**（tag push `v0.2.0` → `af364ed`，08:54:05Z–08:57:26Z；validate success → 5 个构建 success → `Verify the 5 release assets` success → `Publish GitHub Release` success） | 发布为 **Pre-release**（`prerelease=true`、`make_latest=false`），发布者 `github-actions[bot]`，published 2026-12-17T08:57:20Z；GitHub 上的 Latest 仍为 `v0.1.2`（5 资产、非 prerelease）；`v0.2.0` 自身 5/5 资产齐全，作为推荐预览版取代不完整的 `v0.1.2`；**自 v0.2.0 起放弃 macOS**；正文取自手写 `docs/release-notes/v0.2.0.md`（9,696 字符）|

### 9.2 关键证据：macOS 代码可编译，失败在托管 runner 可用性

- **同期 dry-run 7/7 成功（历史事实）**：`workflow_dispatch` 的 release dry-run run **49999879115**（`feat/p5-hardening` @ `134b792`，2026-12-17T07:20:51Z→07:25:23Z，`dry_run=true`）中 `validate` success、7 个构建全部 success：`x-rust-darwin-arm64` 07:21:03–07:24:17Z、`x-rust-darwin-amd64` 07:21:05–07:23:18Z（各约 2–3 分钟），Linux ×3 与 Windows ×2 同样 success；`Verify the 7 release assets` success（7 个资产字节数：`x-rust-linux-amd64` 13,082,336、`x-rust-linux-arm64` 11,193,408、`x-rust-linux-armv7` 10,537,212、`x-rust-windows-amd64.exe` 14,278,144、`x-rust-windows-arm64.exe` 12,238,848、`x-rust-darwin-amd64` 12,009,464、`x-rust-darwin-arm64` 11,284,688）；`Publish GitHub Release` 按 dry-run 设计 skipped（`evidence: tmp/review/docs-gh-run-49999879115.json`）。该次 7 资产记录是**历史事实**：随后按用户要求改为 5 资产，`release.yml` 不再构建 darwin。
- 更早的旁证：`workflow_dispatch` run 49814731578（分支 `ci/macos-v0.1.2`，sha `12e12e6`）中 `darwin-amd64` 构建 **success**，`darwin-arm64` 再次因无 runner 被 cancelled；`v0.1.2` 的 run 49808261139 中 5 个 Linux/Windows job 全部 success。
- 结论：两个 darwin target（`x86_64-apple-darwin`、`aarch64-apple-darwin`）在拿到 macOS runner 时都能编译出资产；失败模式固定为「macOS job 排队 15 分钟后被取消、`runnerName` 为空、0 步执行」，而同时段 Linux/Windows runner 正常。**问题是 GitHub 托管 macOS runner 的长期不可用/排队，不是编译失败**——发布流水线无法可靠产出 darwin 资产。

### 9.3 决定：自 v0.2.0 起放弃 macOS（darwin）平台支持

- **范围**：v0.2.0 起不再提供 `x-rust-darwin-amd64` / `x-rust-darwin-arm64` 构建资产；`ci.yml` 测试矩阵不再包含 `macos-latest`；macOS 不再是受支持平台（不验证、不修复该平台问题）。`v0.1.1` 是最后一个带 darwin 资产的版本，已被 `v0.1.2`、`v0.2.0` 的 Linux/Windows 资产在功能上取代，不再维护或补发。
- **理由**：与其发布一个会随机缺两个资产的版本（`v0.1.2` 手动补发 5/7、`v0.2.0` 首次 tag 两轮 attempt 均失败），不如明确收窄平台范围、保证每次发布资产完整。
- **用户影响**：macOS 用户应停留在历史版本 `v0.1.1`（其功能范围远早于 v0.2.0，不含 P5 的控制面/审计/修复）或自行从源码构建（不受支持）；Linux / Windows 用户使用 v0.2.0 的 5 个资产。该决定由用户指示、lead 执行；`CHANGELOG.md` 与 `docs/release-notes/v0.2.0.md` 由 lead 同步写明。

### 9.4 `release.yml` 的 5 资产门禁（已提交于 `af364ed`，并在 `v0.2.0` tag 上实跑通过）

- `validate`：tag 名与 `Cargo.toml` 版本一致；`docs/release-notes/v<version>.md` 必须存在且非空；`0.x` 自动 `prerelease=true`、`make_latest=false`（否则 `prerelease=false`、`make_latest=true`）。
- `build`：矩阵为 5 个 target——Linux musl ×3（`cross`，`x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` / `armv7-unknown-linux-musleabihf`）+ Windows ×2（原生，`x86_64-pc-windows-msvc` / `aarch64-pc-windows-msvc`）；`timeout-minutes: 45`；env 中删除 `ASSET_DARWIN_*`。
- `verify`（job 名 `Verify the 5 release assets`）：`needs: build`、`if: always()`，聚合 artifact 后检查**恰好 5 个非空资产**、名字与上表完全一致、无多余文件；任何构建失败/取消都会让它失败。
- `release`（`Publish GitHub Release`）：`needs: [verify, validate]`；仅 tag push、非 dry-run 且 `verify` success 时运行；**发布前再次校验恰好 5 个非空资产**；`body_path: docs/release-notes/<tag>.md`，标题 `X-Rust <tag>`，`prerelease` / `make_latest` 取自 `validate` 输出，`fail_on_unmatched_files`。
- **最终状态（2026-12-17 19:50 定稿）**：`ci.yml` / `release.yml` 的 5 资产改动已提交于 `af364ed` 并推送；旧 tag `v0.2.0`（`9fe83cd…`，指向 `134b792`）与其 release run `50000928580` 已删除；新 annotated tag `v0.2.0`（`432c170`）指向 `af364ed`。release run **`50014723025` success**（详见 §9.6）；`af364ed` 上的 CI run **`50014687815`（分支 push）与 `50014723151`（tag push）均 9/9 job success**。此后只有一个 docs-only 同步提交（本报告所在提交），不改变 tag、代码或已发布资产。

### 9.5 相关证据文件（`tmp/review/`，未跟踪）

`docs-gh-run-49999879115.json`（dry-run 10 个 job 及时间戳）、`docs-gh-run-49999808090.json`（`134b792` push CI 10/10）、`docs-gh-run-50000928611.json`（tag push CI：macos job cancelled）、`docs-gh-{release-runs,releases,release-v0.1.2,release-v0.1.1,release-v012-run}.json`（较早抓取的 release 列表与 v0.1.x 资产）。注意：run 50000928580 在 tag 被删除后 `gh run view` 返回 404，其失败细节（attempt 1/2 的 darwin job 排队与取消、verify failure、Publish skipped）来自 lead 的观察与上表记录，未在本目录保留独立 JSON。


### 9.6 最终发布记录：`v0.2.0`（2026-12-17 19:50 核对）

**提交与 tag**：分支 `feat/p5-hardening` 的 `af364ed`（`release: drop macOS (darwin) target for v0.2.0; ship 5 assets`）→ annotated tag `v0.2.0`（tag 对象 `432c170cd7301d9a2bbdc9fb8591780735744076`，peeled `af364edacc8f27328b4ebcbfdd2d75b8dcae9e2b`），`git ls-remote` 已核对；`refs/heads/main` 仍为 `74dbec2`。

**release run `50014723025`**（event `push` tag `v0.2.0`，`completed / success`，3m21s，2026-12-17T08:54:05Z 起）：

| job | 结论 | 开始 – 完成（UTC） |
| --- | --- | --- |
| Validate version and release notes | success | 08:54:08 – 08:54:11 |
| Build x-rust-linux-amd64 (`x86_64-unknown-linux-musl`) | success | 08:54:13 – 08:55:50 |
| Build x-rust-linux-arm64 (`aarch64-unknown-linux-musl`) | success | 08:54:32 – 08:56:34 |
| Build x-rust-linux-armv7 (`armv7-unknown-linux-musleabihf`) | success | 08:54:16 – 08:56:01 |
| Build x-rust-windows-amd64.exe (`x86_64-pc-windows-msvc`) | success | 08:54:13 – 08:56:49 |
| Build x-rust-windows-arm64.exe (`aarch64-pc-windows-msvc`) | success | 08:54:13 – 08:56:53 |
| Verify the 5 release assets | success | 08:56:56 – 08:57:04 |
| Publish GitHub Release | success | 08:57:07 – 08:57:26 |

`validate` 的日志输出（`gh run view --log` 核对）：`Cargo.toml version: 0.2.0`、`Release notes: docs/release-notes/v0.2.0.md`、`Publish as prerelease=true make_latest=false`。

**Release（`GET /repos/kaydencevioletvz39-cmd/X-Rust/releases/tags/v0.2.0`，2026-12-17 16:58 CST 核对）**

- `tag_name=v0.2.0`、`name="X-Rust v0.2.0"`、`prerelease=true`、`draft=false`、`published_at=2026-12-17T08:57:20Z`、`author=github-actions[bot]`、URL <https://github.com/kaydencevioletvz39-cmd/X-Rust/releases/tag/v0.2.0>。
- 正文为手写 `docs/release-notes/v0.2.0.md`（`body_path`，9,696 字符）：包含平台变更（自 v0.2.0 起放弃 macOS、5 个资产）、升级前必读（`policy` 统计开关缺省 `false`、`handshake` 60 s、Rust ≥ 1.85）、已知限制与未审计声明、验证结果、同一提交上的发布经过说明；发布正文中没有任何未填写的占位符。
- `GET /repos/.../releases/latest` 返回 **`v0.1.2`**（`prerelease=false`）——`v0.2.0` 作为 Pre-release 没有顶替 Latest；GitHub 上 Latest 正式版仍是只有 5/7 资产的 `v0.1.2`，`v0.2.0` 是推荐的预览版并声明取代 `v0.1.2`。

**Release 附件（恰好 5 个，全部 `state=uploaded`；大小单位字节；SHA-256 取自 GitHub Release API 的 `digest` 字段，由 GitHub 对上传内容计算）**

| 资产 | 字节 | SHA-256 |
| --- | ---: | --- |
| `x-rust-linux-amd64` | 13,082,336 | `483fb01ab0fa32d9570421578a4c2fa1827b9e5ae6c86b0ba15aa59fcf674cb3` |
| `x-rust-linux-arm64` | 11,193,408 | `256c90b1498263ef9ac41847a2ad3de60dbb3af3190060ed19bd937b5421cdb5` |
| `x-rust-linux-armv7` | 10,537,212 | `24774948e2f1843090cc3cdcf2d0269c91e0e1e6b4ad825d647135b30455f2d9` |
| `x-rust-windows-amd64.exe` | 14,278,144 | `f3a73767b5ea686e516de9dc726596a596e91728939d43878249d63022f56c75` |
| `x-rust-windows-arm64.exe` | 12,238,848 | `553b52e17df86509deeea4e5b670e2cd391c05938817e1a658e15863e5104ee4` |

未提供 `checksums.txt` 或签名/证明文件；需要核对时可用 GitHub Release API 返回的 `digest` 与上表比对。**未对已发布资产做下载后运行冒烟**（`--version` / `check` / 最小 echo 均未在 Linux/Windows 真机或自托管 runner 上对附件执行；本机测试用的是自编译的 Windows x64 release/debug 构建）。

**最终发布提交 `af364ed` 的 CI（采集自 GitHub Actions API）**

- run `50014687815`（`push` 分支 `feat/p5-hardening`，08:53:52Z 起，4m23s）：**success**。
- run `50014723151`（`push` tag `v0.2.0`，08:54:05Z 起，4m1s）：**success**。
- 两次运行均为 **9 个 job 全部 success**：`rustfmt`、`clippy`、`Test and build (ubuntu-latest)`、`Test and build (windows-latest)`、`Dependency audit (cargo-deny + cargo-audit)`、`Parser fuzz smoke (deterministic, ubuntu-latest)`、`Parser fuzz smoke (deterministic, windows-latest)`、`Xray-core interop (v1.8.20 and v26.11.9)`、`cargo-fuzz smoke (libFuzzer, ubuntu-latest)`。此前 `301d4db`（run `49987247616`）与 `134b792`（run `49999808090`）的 10/10（含 `Test and build (macos-latest)`）为历史记录；`134b792` 首次 tag 的 run `50000928611` 仅因 `macos-latest` 测试 job 被取消而 failure（其余 9 个 success）。

**遗留说明**

1. 上述发布结果通过 `gh api` / `gh run view` 核对：Release 元数据、附件清单、大小与摘要来自 GitHub API；未逐一下载附件。
2. tag 之后追加的 docs-only 同步提交只改 `README.md`、`docs/**`（含本报告、发布检查单、ROADMAP、TEAM）；不改变 tag、代码或已发布资产。该 docs-only 提交的 CI run 以 GitHub Actions 页面为准。
3. `main` 仍为 `74dbec2`（`0.1.1`），P5 与 `v0.2.0` 仅在 `feat/p5-hardening` 分支与 `v0.2.0` tag 上；是否合入 `main`、何时将 `v0.2.0` 提升为 Latest 由维护者决定。
4. 证据文件（`tmp/p5/`，未跟踪）：`release-50014723025.json`（release run 的 job 列表）、`gh-release-v0.2.0.json`（Release API 原始响应，含 `digest`）、`gh-release-latest.json`（`releases/latest` 仍为 `v0.1.2`）、`ci-50014687815.json`、`ci-50014723151.json`（最终 CI job 列表）、`ci-oldtag-50000928611.json`（旧 tag 的 CI）。更早的 `tmp/review/docs-gh-*.json` 为 16:48 之前抓取的状态快照，当时 `v0.2.0` 尚未发布，仅作历史留痕；发布结论以 `tmp/p5/` 中 16:58 之后抓取的文件为准。
