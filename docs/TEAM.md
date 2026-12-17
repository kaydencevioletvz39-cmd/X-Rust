# X-Rust 开发团队（Agent Teams）

本项目由 root agent `lead`（架构/技术负责人）与 5 名长期协作者（子代理）组成，职责对齐 [ROADMAP.md](ROADMAP.md) §6。
所有成员共享同一工作目录 `D:\xingneihe` 与文件系统；写作用域按目录/文件划分，跨域修改必须先与 `lead` 协调。

## 成员与写作用域

| 成员 | 角色 | 默认写作用域 | 关注点 |
|---|---|---|---|
| `lead` | 架构 / 技术负责人 | 集成、`Cargo.toml`、`Cargo.lock`、`docs/TEAM.md`、git 历史 | 架构、任务拆分、代码评审、合并与提交、对外交付 |
| `proto-stream` | 协议工程师 A（流式协议） | `src/protocol/vless.rs`、`vmess.rs`、`legacy_vmess.rs`、`trojan.rs`、`mux.rs`、`users.rs` | VLESS（含 Vision flow、fallback、UDP）、VMess、Trojan、Mux.Cool/XUDP、动态用户 |
| `proto-data` | 协议工程师 B（数据报/本地代理/出站） | `src/protocol/shadowsocks.rs`、`socks.rs`、`http.rs`、`ss_plugin.rs`，`src/address.rs`，出站部分（freedom/blackhole/loopback/selector/fallback/load-balance） | Shadowsocks（AEAD/2022/relay/SIP003）、SOCKS、HTTP、出站实现 |
| `netsec` | 网络与安全工程师 | `src/transport/**`、`src/protocol/vless_enc.rs` | TLS/uTLS 指纹、REALITY、Vision、VLESS Encryption、WS/HTTPUpgrade/gRPC/h2/XHTTP/mKCP/QUIC/DS/finalmask |
| `core` | 核心/控制面工程师 | `src/router.rs`、`src/sniff.rs`、`src/geodata.rs`、`src/config.rs`、`src/stats.rs`、`src/accesslog.rs`、`src/api/**`、`src/main.rs`、`src/core.rs`（经协调） | 路由/均衡、Sniffing、geo、Policy、Stats/Metrics、gRPC API、CLI、配置校验 |
| `platform` | 平台 / 测试 / 发布工程师 | `tests/**`、`scripts/**`、`.github/**`、`README.md`、`docs/ROADMAP.md`、`examples/**` | 互通矩阵、单测/鲁棒性测试、CI、基准、发布、文档 |

`src/lib.rs`、`src/core.rs` 是多人共用的核心文件：改动前先在共享任务里声明，由 `lead` 协调顺序，避免并行覆盖。

## 工作流程

1. 任务在共享任务板（team task board）上创建，带 `write_scopes`（相对工作区根的路径前缀）与验收标准。
2. 成员先 `list`/`get`，用最新 revision `claim`，完成工作后 `complete`；阻塞或范围变化时通知 `lead`。
3. 写代码前先 `read` 目标文件；跨文件改动优先 `apply_patch`；不格式化、不重命名自己作用域之外的文件。
4. 构建/测试使用 `C:\Users\15793\.cargo\bin\cargo.exe`（`cargo` 不在默认 PATH 中，必要时把该目录加入 `$env:PATH`）。
   共享 `target/` 目录，cargo 会自行加锁；测试请使用脚本里的随机端口，避免固定端口冲突。
5. 约定：任何协议/传输改动同时提交实现、测试与文档更新；不能静默降级，配置不支持要在 `check` 阶段明确报错。
6. 提交由 `lead` 统一执行（或经 `lead` 明确授权后由任务负责人提交），提交信息沿用仓库风格（`Area: summary`）。
7. 完成后向 `lead` 汇报：改动文件、测试命令与结果、未决问题。独立评审由不负责该改动的成员执行。

## 当前状态速览

- **v0.1.1** 曾发布在 `main`（`c133e60`，7 个预编译资产）；`main` 已合并 P1–P4 与多轮审计修复（见 `git log` 与 `README.md`），当前 `main` = `74dbec2`，尚未合入 P5。
- **v0.1.2**（2026-12-16）由维护者基于 `d876954` 手动发布，只含 Linux ×3 + Windows ×2 共 5 个资产（缺 macOS 两个）：其 `release.yml` run 的两个 macOS job 因 GitHub 托管 macOS runner 排队超时被取消；一次试验性 `workflow_dispatch` 中 `darwin-amd64` 构建成功，证明代码可编译，问题在 runner 可用性。
- **v0.2.0 预览版（2026-12-17 已发布，GitHub Pre-release）**：P5 硬化 `301d4db` → 版本号/发布门禁/Release Notes `134b792` → 放弃 macOS、改为 5 资产 `af364ed`，均在分支 `feat/p5-hardening`（已推送；`main` 仍 `74dbec2`，未合入）。CI：`301d4db`（run 49987247616）与 `134b792`（run 49999808090）各 10/10 success（当时测试含 macOS）；最终发布提交 `af364ed` 的分支 push run `50014687815` 与 tag push run `50014723151` 均 9/9 success（ubuntu + windows）。release run `50014723025` success（validate → 5 个构建 → `Verify the 5 release assets` → `Publish GitHub Release`）：`v0.2.0` 发布为 **Pre-release**（`prerelease=true`、`make_latest=false`，published 2026-12-17T08:57:20Z），5 个资产齐全（`x-rust-linux-amd64` 13,082,336 B、`x-rust-linux-arm64` 11,193,408 B、`x-rust-linux-armv7` 10,537,212 B、`x-rust-windows-amd64.exe` 14,278,144 B、`x-rust-windows-arm64.exe` 12,238,848 B）；Latest 仍为 `v0.1.2`。内容：metrics 导出、statsUserOnline、policy 默认值对齐 Xray、`deny.toml` 依赖审计（两条 advisory 升级根治，MSRV 升至 1.85）、6 个 fuzz 目标（CI libFuzzer 已真实跑通）、`scripts/bench_compare.py` 对等基准。**自 v0.2.0 起放弃 macOS（darwin）**：不再提供 darwin 资产、CI 不再跑 macOS 测试；`v0.1.1` 是最后一个带 darwin 的版本。剩余缺口见 `docs/P5_REPORT.md` / `docs/RELEASE_CHECKLIST.md`；1.0 尚不具备发布条件。
- P5 已补齐的控制面：`metrics`（`/debug/vars` expvar 形状）、`statsUserOnline` 与 4 个在线统计 RPC / CLI 子命令、`policy` 的 `handshake`（默认 60 s）等其余超时；统计开关缺省为 `false`（行为变化，配置需显式打开）。
- 仍缺（1.0 阻断或剩余项，详见 `docs/P5_REPORT.md`、`docs/RELEASE_CHECKLIST.md`、`README.md`「未实现与已知限制」）：DNS / FakeDNS、TUN / tproxy、WireGuard、ECH、observatory / URLTest、reverse、Dokodemo 端口转发、mixed 入站、Vision splice、xmux / HTTP3、finalmask UDP、xorpub / random / xdrive、Routing / Commander / Reflection gRPC；VLESS 服务端间歇性超时根因；单流吞吐跨时刻不稳定；外部独立安全评审、持续 fuzz、72 小时稳定性实跑、各资产运行冒烟、`SECURITY.md`、部署/排查文档、校验和/签名与发布/响应流程。
- 协作提醒：过程证据在未跟踪的 `tmp/p5/`、`tmp/review/`（不随仓库分发）；提交由 `lead` 统一执行。