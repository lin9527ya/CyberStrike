# CyberStrike 植入体 Rust 重构方案

> 日期：2026-12-31  
> 适用：`implant/workhorse`（Go Workhorse）→ Rust Workhorse 重构  
> 定位：仅用于有明确授权的红队演练与渗透测试；控制面/策略/RoE/审批/租约/审计边界不变。
>
> 状态（2027-01-01）：Phase 0–4 已完成并收口；Phase 1 已将 `tests/e2e` 全部迁移到 Rust Workhorse；Phase 2 已移除 Go 植入体构建路径（`--implant-lang go` 报错）；Phase 3 已删除 `implant/workhorse/`、`internal/beacon/`、`internal/coffload/` Go 源码/单测，Rust Workhorse 成为仓库唯一植入体实现。Linux 端已在 WSL2 Ubuntu 26.04.1 实机完成构建、Rust 单测、Go 全包短测、全量 e2e（含安装 Wine 与 Windows GNU target 后的 Wine 用例）与 Rust opt-in e2e 验证（见文末 Linux 实证小节）。

## 1. 背景与目标

当前 `implant/workhorse` 是 112 个 Go 文件、约 1.77 万行代码的 Go 植入体，已承载 Noise_IK、HTTP/WS/TCP/DoH/DNS、边缘与塑形、出站代理链、TLS 指纹、任务运行时、41+ 原生能力、Blob/OOB、Pivot/P2P/Relay、PTY、BOF/BOF-PE、Bytecode VM、睡眠保护、塑形金丝雀发布、密钥轮换与遥测等大量功能。`c2ctl build`、BuildFactory、Web 构建/预检和 e2e 均以 Go 源码路径及 `-ldflags -X main.embeddedConfigB64` 方式构建。

设计文档（`Docs/2-架构选择.md`、`Docs/22-架构不足分析.md`、`Docs/全面拓展方案-1230.md`）明确推荐 **Go 控制面 + C/ASM Stage-0/Stage-1 + Rust 微内核/工兵型植入体** 的组合：Rust 无 GC 运行时、内存安全、LLVM 后端便于后续编译期变异与特性裁剪，能够减少复杂加密/协议解析的崩溃风险并缩小二进制特征。本方案在保持 Teamserver、边缘、协议契约和治理体系不变的前提下，将植入体逐步重构为 Rust。

目标：

1. **协议零变更**：沿用现有 protobuf 契约、L3 帧格式、Noise_IK 参数、配置 JSON schema、密钥轮换/冷端信封与任务/结果语义；不需要修改 Teamserver 或重做 DB 迁移。
2. **治理不弱化**：任务、审批、RoE、租约、fencing、EDR 矩阵、AI 禁用、清理足迹和审计由控制面继续强制执行；Rust 植入体只执行已下发任务，不内置绕过服务端策略的能力。
3. **渐进可验证**：Rust 与 Go 植入体双轨并行，按传输/能力矩阵分批迁移；真实 Teamserver 上双跑对比后再切换默认，不一次性大爆炸替换。
4. **工程可维护**：目录、生成物、依赖锁、离线构建、测试矩阵和文档同步收口，避免多语言漂移（见 `Docs/23-隐患分析.md` 的双线维护风险）。

## 2. 路线评估：原生 Go、BOF、Rust 与 PTY

先给出对“命令应该用原生还是 BOF”的结论，再说明 Rust 重构与它们的关系：

| 形态 | 适合场景 | 优点 | 限制 | 在本项目中的定位 |
|---|---|---|---|---|
| **原生结构化能力**（Go 现状 / Rust 重构后） | 第一方常用命令、跨平台只读/清理/治理能力 | 跨平台、无目标端编译/上传、结构化结果可进世界模型/脱敏/清理、天然受策略/审批/租约/EDR/AI 矩阵约束、可单元测试 | 每个能力需要内置实现与版本更新，二进制随内置能力增长 | **第一方命令主体**；Rust 重构的核心目标 |
| **BOF/BOF-PE**（`linux.bof` / `linux.bof_pe` / 模块包） | Windows x64 社区 BOF、专项原生代码、快速复用第三方生态 | 复用 C/C++/COFF 生态、按需上传/内存执行、插件化 | 主要限 Windows x64；需 mingw 编译 COFF；Beacon API 兼容面有限；原生异常/崩溃风险；Linux 不适用；治理元数据需单独声明 | **扩展生态**，不是通用命令底座；后续以签名模块包 + 包装 capability 接入 |
| **Bytecode VM**（`linux.bytecode`） | 纯数据计算、解析、受限脚本 | 无目标 IO/RX 页、服务端编译 lint、确定性强 | 无系统/网络/进程访问 | 纯计算轨道，不替代系统命令 |
| **PTY 终端**（`terminal` 页签 / Linux PTY / Windows ConPTY） | 人工交互式 shell、临时复杂命令链 | 真正 `/bin/sh`/`cmd.exe`，适合人工即席操作 | 仅人工（AI/MCP 拒绝），需强制确认/包络，录像；不适合自动化/精确台账 | 人工交互兜底，不作结构化命令台账替代 |

**结论：不要把常用命令全部改成 BOF。** 第一方常用命令以原生实现（Rust 重构后为目标形态）为主；BOF 用于第三方/社区生态与 Windows 专项扩展；PTY 负责人工任意交互；控制面通过 capability 注册表 + schema 驱动命令目录/别名/表单，而不是无限扩张硬编码命令表。

## 3. 为什么改用 Rust

依据设计文档和当前代码约束：

- **内存安全与稳定性**：Noise_IK、cipher state、任务并发、流控、协议状态机均由 Rust 所有权/类型系统约束，减少复杂协议解析中的崩溃风险（目标机崩溃等同于掉线或暴露）。
- **无 GC 运行时、体积与特征可控**：Rust 可裁剪 `std`/`no_std`（后续阶段）、`LTO + panic=abort + strip`，可结合 LLVM 后端的编译期变异管线（`Docs/10-构建与对抗验证工厂分析.md`），比 Go 更便于后续 Obfs/多态构建。
- **三轨执行与插件化一致**：`EXEC_UNIT_NATIVE`、`COFF_BOF`、`BOF_PE`、`BYTECODE_VM` 契约已存在；Rust 核心负责原生执行/协议，BOF/PE 继续作为插件执行轨道，边界清晰。
- **平台能力**：Windows Win32 API（`windows-sys`）与 Linux procfs/libc 可直接调用；Rust 对 Windows PE/LLVM 工具链适配更自然。
- **风险与成本**：Rust 生态依赖引入供应链审计（crates/Cargo.lock/vendor）；异步运行时（tokio）与跨平台构建增加工程复杂度；高功能密度（PTY/BOF/PE/睡眠掩码/P2P）迁移成本高。因此采用渐进双轨、保留 Go 回退直到 parity 验收。

## 4. 重构策略

**渐进双轨、协议兼容、按能力矩阵分批迁移，最终 Rust 成为默认植入体并保留 Go 实现作为兼容回退直至验收。**

- Rust 版放在独立目录 `implant/workhorse-rs/`；Go Workhorse 保持 `--implant-lang go` 可用。
- `c2ctl build`/BuildFactory/Web 构建增加植入体语言选择，先默认 Go；Rust 达到验收门槛后切换默认。
- 真实临时 Teamserver + `c2ctl` + 双植入体（Rust/Go）做互通与结果对比；e2e 增加 Rust 选择能力。
- 阶段推进记录到 README、CLAUDE.md、`Docs/M0-M7最终验收报告.md`；不把未在 Linux 实机验证的项目写成已通过。

## 5. 目标架构与约束

- **运行时形态**：第一阶段 Rust `std` + `tokio` 异步运行时，跨平台单二进制（Windows/Linux amd64）；后续探索 `#![no_std]`/裁剪/`ghost` feature，但不为 `no_std` 牺牲协议与功能 parity。Release 配置 `lto = true`、`panic = "abort"`、`strip = true`、`codegen-units = 1`，预留 `mutation`/`ghost` 编译期扩展接口。
- **协议零变更**：完全沿用 `proto/cyberstrike/v1/*.proto`、`internal/wire` 帧格式、Noise_IK（X25519 + ChaCha20-Poly1305 + BLAKE2s，nonce 由 monotonic sequence 派生）、配置 JSON schema（`listener_id/server_url/implant_uuid/key_id/private_key/server_public_key/server_key_epoch/cold_root_public_key/sleep_sec/jitter_pct/kill_date_unix/max_concurrent_tasks/rekey_after_sec/rekey_after_bytes/tls_fingerprint/proxy_url/endpoints/edge/beacon_shaping`）、密钥轮换/服务端公钥更新签名验证和加密载荷（`embeddedConfigB64`）。Teamserver、边缘、Workhorse Go、`c2ctl`、SDK 不改 wire 语义。
- **能力契约一致**：能力 ID/别名/参数 schema/输出 Protobuf 或 `google.protobuf.Struct`/错误码（`INVALID_PARAMS`/`NOT_FOUND`/`ACCESS_DENIED`/`TIMEOUT`/`CANCELLED`/`INTERNAL`）与 Go 版逐一对齐；任务取消、探测、幂等去重、重复结果不重发、Big result Blob/OOB、ratelimit、heartbeat policy 与 work window 语义一致。
- **治理不弱化**：沿用服务端策略/RoE/HITL/租约/审批/EDR/AI 矩阵；Rust 侧只执行已下发任务；高危能力保持 `AIAllowed=false`、EDRMatrix、cleanup recipe/footprint 与人工审批默认要求。
- **构建与供应链**：Rust crates 必须在 `Cargo.lock` 锁定版本；BuildFactory 离线构建使用 `cargo --offline`，可在气隙环境通过 vendor/本地 registry 提供依赖；更新 `scripts/supply-chain-check.sh`、`deps.lock`（Cargo.lock 哈希）并在 `CLAUDE.md` 记录；禁止 git/path 依赖。
- **配置注入**：Rust `build.rs` 读取 `CYBERSTRIKE_EMBEDDED_CONFIG_B64` / `CYBERSTRIKE_MUTATION_SALT` / `CYBERSTRIKE_MUTATION_LEVEL` 环境变量，生成 `embedded_config.rs` 到 `OUT_DIR` 并 `cargo:rerun-if-env-changed`；`c2ctl build`、BuildFactory、Web build/preflight 对 Rust 传入同等配置，不把配置写死到源码或仓库。

## 6. 目录与模块规划

```
implant/workhorse-rs/
  Cargo.toml, Cargo.lock, build.rs
  src/
    main.rs                CLI 参数(-config/-self-test)、退出/kill-date、日志
    config.rs              provision ImplantConfig/TLS/Endpoint/Edge/Beacon/Proxy JSON 解析
    generated/             由 proto 生成并提交的 Rust 模块（不手改）
    wire.rs                Frame/FrameBundle/SealedEnvelope 与结构校验
    noise.rs               Noise_IK initiator、key_epoch/rekey、transport key/sequence
    crypto.rs              X25519/Ed25519/ChaCha20Poly1305/BLAKE2s/SHA-256/Base64
    serverkey.rs           ServerKeyUpdate 签名验证与 peer key 持久化
    heartbeat.rs           work window/jitter/long-tail/next start（对齐 internal/hbpolicy）
    carrier/
      http.rs, ws.rs, tcp.rs, doh.rs, dns.rs, edge.rs, beacon.rs, pipe.rs
      proxy.rs             HTTP CONNECT / SOCKS5 dialer
      shaping.rs           shaping Profile JSON/transforms/templates/canary probe
      tls.rs               outer TLS config（rustls，尽可能对齐 TLSFingerprint）
    client.rs              handshake/poll/action frames/transport failover/rekey
    runtime.rs             并发任务 runtime/queue/cancel/probe/ratelimit/telemetry
    capability/
      mod.rs, params.rs    参数解析/校验/结果编解码与错误码映射
      fs.rs, sys.rs, net.rs, proc.rs, exec.rs, cred.rs, user.rs, ...
      bytecode.rs           CSVM v1 解释器（移植 internal/bytecode）
      bof.rs / bof_pe.rs    COFF/PE 加载（阶段 4 迁移）
      pty.rs                Linux openpty / Windows ConPTY
    blob/                   BlobChunk/BlobInit/BlobFinalize + SACK 流控 + OOB 上传
    pivot.rs / relay.rs      L3 Pivot/RELAY/credit window/SOCKS（阶段 4）
    sleepmask.rs / ghost    睡眠密封/Windows VirtualLock/Ghost feature（阶段 4）
  tools/proto-gen/          开发期 proto -> Rust 生成器（protox + prost-build）
  tests/
    fixtures/               协议/Noise/帧/配置 golden vectors
```

- **Proto 生成**：`make proto-rust` 运行 `tools/proto-gen` 生成 `src/generated/cyberstrike.v1.rs` 并提交入库，避免目标构建需要 `protoc`/网络；生成物不手改，与 Go/TS 生成物一起受契约变更规则约束。
- **候选 crates（初版，Phase 0 逐项核对版本与许可证/供应链）**：`prost`/`prost-types`（protobuf）、`x25519-dalek`/`ed25519-dalek`（密钥/验签）、`chacha20poly1305`（含 XChaCha20）、`blake2`/`sha2`、`base64`、`serde`/`serde_json`、`tokio`（runtime/time/net/process/sync）、`reqwest`+`rustls-tls`（HTTP/HTTPS/DoH 与代理；后续可换轻量 `hyper`+`rustls`）、`tokio-tungstenite`（WS）、`url`、`rand`、`regex`（grep）、`flate2`/`miniz_oxide`（gzip shaping）、`chrono`/`chrono-tz`（工作时段/时区）、`libc`（Linux）、`windows-sys`（Win32 API，Windows GNU target）、`protox`/`prost-build`（仅生成工具）。所有版本以 `Cargo.lock` 锁定；禁止未经核对的 git 依赖。
- **工具链**：目标机安装 Rust stable，Windows 优先 `x86_64-pc-windows-gnu`（复用已安装 MinGW-w64 gcc 链接器），Linux 使用 `x86_64-unknown-linux-gnu`/`musl`；本机验证 Windows 实机编译/运行，Linux 交叉编译与环境允许时实跑。

## 7. 构建集成

1. **`cmd/c2ctl/build.go`**：新增 `--implant-lang go|rust`（先默认 `go`，可由 `CYBERSTRIKE_IMPLANT_LANG` 覆盖）、`--rust-cargo`、`--rust-target`；Rust 分支调用 `internal/rustbuild` 构建 `implant/workhorse-rs`，通过环境变量注入配置；`build_spec_json` 增加 `implant_lang`/`rust_target`。Phase 1 对 `--ghost`/`--ghost-native`/`--edge-url`/`--beacon-shaping` 返回明确错误，仍走 Go 实现。
2. **`internal/rustbuild`**：统一封装 cargo 查找（`--rust-cargo` > `CYBERSTRIKE_CARGO` > `CARGO` > `cargo`）、`cargo build --release --locked`、目标 triple、离线构建、输出定位、配置/变异环境变量注入与目标能力校验。
3. **`internal/buildfactory/{spec.go,builder.go}`**：`TargetSpec` 增加 `implant_lang`、`rust_target`；默认 `go`；Rust 分支用 `rustbuild` 离线构建、写 scorecard（`build.compile`/`build.implant_lang`）、跳过 Go overlay/ldflags；Phase 1 拒绝 `ghost`/原生模板/`edge_urls`。`Builder` 增加 `CargoBinary`。
4. **`internal/server/webbuild.go`、`webpreflight.go`**：请求增加 `implant_lang`；Rust PC 分支通过 `rustbuild` 构建到临时文件再走原有静态预检/构建记录/载荷血缘流程；Web 构建响应与 `build_spec` 增加语言字段；Phase 1 对 Ghost/非主机目标返回明确错误。
5. **Makefile**：新增 `proto-rust`、`rust-build`、`rust-test` 目标；`CLAUDE.md`/README 记录工具链与验证命令。
6. **e2e/测试**：`tests/e2e` 构建 helper 后续支持 `CYBERSTRIKE_IMPLANT_LANG=rust`（或新测试）并补 README；Windows 主机继续如实记录 Linux-only e2e 限制。

## 8. 分批迁移路线

### Phase 0：工具链、脚手架与构建开关（第一步）

- 安装 Rust stable + 目标（`x86_64-pc-windows-gnu` 等）并验证 `cargo --version`；创建 `implant/workhorse-rs/`；配置 `Cargo.lock`、离线构建方案/供应链校验；生成并提交 protobuf Rust 代码；`build.rs` 配置注入；实现配置解析（embedded base64、endpoints/edge/beacon/proxy/TLS fingerprint 字段兼容）与 CLI `-config`/`-self-test`；实现最小 Noise/wire 与 `c2ctl build --implant-lang rust|go`、BuildFactory/Web build/preflight Rust 分支。
- 验收：`cargo test`；`cargo build --release`（Windows GNU）；与真实 Go Teamserver 的 Noise_IK/握手/密封帧兼容；`go build ./...` 与 Go 默认路线不受影响。

### Phase 1：核心会话 + HTTP 载体 + 基础能力

- `client.rs`：HTTP(S) `/v1/handshake`、`/v1/poll`，Noise_IK 握手、key epoch/rekey、409 epoch 冲突恢复、transportID、`X-CS-Transport`、外层 TLS（rustls：ALPN/versions/SNI/insecure-verify；rustls 不支持的指纹项显式记录边界）、`ServerKeyUpdate` 验签与 peer key 持久化、kill-date、`-self-test`。
- `runtime.rs`：并发任务池（默认 4、上限 32）、队列/取消/`ProbeTaskState`/`TaskCancelled`/重复任务去重、结果 ring 缓存与重发、任务超时/取消、telemetry 初始与周期快照（`FRAME_TYPE_TELEMETRY`）、`TrafficPolicy`/task pacing 基础语义。
- **核心能力（第一批，输出与 Go 版同型）**：`linux.whoami`、`linux.hostname`、`linux.ps`、`linux.ls`、`linux.cat`、`linux.stat`、`linux.hash`、`linux.env`、`linux.sysinfo`、`linux.netstat`、`linux.users`、`linux.port_check`、`linux.rm`、`linux.upload`、`linux.upload_chunk`、`linux.exec`（显式 argv、无 shell、上下文超时）、`linux.cred_enum`、`linux.cron`、`linux.reg`。
- 验收：真实临时 Teamserver（HTTP listener + Windows 本机）→ `c2ctl build --implant-lang rust` → Rust Workhorse 上线 → `linux.whoami`/`hostname`/`ps`/`ls`/`env`/`sysinfo`/`netstat`/`users`/`cred_enum`/`cron`/`reg`/`exec` 返回 `TASK_STATE_COMMITTED` 结构化结果；与 Go Workhorse 同 Teamserver 双跑对比；配置不回显明文（b64 注入）；`go test` 非 e2e 回归、`cargo test`、Windows GNU release 构建；Linux 目标编译检查（无运行环境则记录）。
- 边界：Phase 1 不迁移 WS/TCP/DoH/DNS/edge/beacon、Pivot/P2P/PTY/BOF/Blob 大结果/OOB、sleepmask/ghost；Go 仍默认并承接未迁移能力。

### Phase 2：传输/隐身/配置全量补齐

- 迁移 WS `/v1/ws`（action frame 0x01/0x02、Noise 同语义）、TCP length-prefixed carrier、DoH `/dns-query`/`/v1/doh`（移植 `internal/dohwire`）、DNS TXT 隧道（`internal/dnstunnel`）、HTTP/SOCKS5 代理链、边缘 L1（`EdgeEnvelope`/gate HTTP 动作/WS）、beacon shaping（`internal/shaping` 的 JSON/form/template/raw、gzip/xor/xchacha20、模板/canary probe）、服务端塑形金丝雀 `ShapingProbeResult`、transport failover/rekey age/bytes、TLS 指纹可用项与限制说明、rate limiter/telemetry 完整语义；向量测试 + 每个 carrier 的真实 Teamserver 联调；`tests/e2e` 支持选择 Rust 植入体并文档化。

### Phase 3：完整执行面与数据面

- 迁移 Blob 大结果传输（`BlobInit/Chunk/Finalize`、SACK、OOB 307 直传/密钥、`blobxfer` 兼容）、rate limit（Blob/OOB KiB/s、tasks_per_min、interactive boost）。
- 迁移 P2P/RELAY/Pivot/SOCKS/port-forward 数据面（credit window、L3 streams、reverse pivot）、SMB pipe（Windows）、PTY（Linux openpty/Windows ConPTY、Asciicast 兼容/流控）、命名管道。
- 迁移剩余能力：`linux.process_control`、`linux.service_enum`、`linux.registry_write/delete`、`linux.port_scan`、`linux.screenshot`、`linux.clipboard`、`linux.token_enum/cred_collect/persist_install/remove/inject/token_impersonate`、`linux.bof`/`linux.bof_pe`（COFF/PE 加载）、`linux.bytecode`（CSVM v1）；同时优先用 Rust 实现控制台基础命令包（`pwd/find/grep/tail/strings/procinfo/netconfig/resolve/groups/mkdir/cp`）。
- 迁移 sleepmask/stealth/Windows `VirtualLock`/`ghost` feature；`ghost-native` 仍可包装 Rust PE 核心。

### Phase 4：切换默认、兼容收口与文档

- Rust/Go parity matrix（传输/能力/错误码/取消/大结果/分片/重连/密钥轮换/PTY/BOF/塑形）验收；真实 Teamserver + Windows/Linux 环境跑通既有 e2e 场景（Windows 主机无法运行 Linux-only `tests/e2e` 时在 Linux CI/环境运行并如实记录）。
- `c2ctl build`/BuildFactory/Web build/preflight 默认切到 Rust（保留 `--implant-lang go` 回退）；`deps.lock`/`supply-chain-check.sh`、README、CLAUDE.md、验收报告新增 Rust Workhorse 章节（架构/工具链/迁移范围/已知边界）。
- parity 与稳定性验证完成前不删除 Go Workhorse；最终移除 Go 源码单独提交决定。

## 9. 关键改动文件/复用点

- Rust 新目录：`implant/workhorse-rs/`（全部新实现，参照 Go 源文件逐模块移植，不直接复制 Go 生成物）。
- 构建入口：`cmd/c2ctl/build.go`、`internal/buildfactory/{spec.go,builder.go}`、`internal/server/{webbuild.go,webpreflight.go}`、新增 `internal/rustbuild/rustbuild.go`、`tests/e2e` build helper。
- 协议参考实现（只读/对照，不改契约）：`internal/wire`、`internal/noisechan`、`internal/provision`、`internal/hbpolicy`、`internal/serverkey`、`internal/shaping`、`internal/dohwire`、`internal/dnstunnel`、`implant/workhorse/*.go`（作为 Go 参考/回归 oracle）。
- 生成物/规则：`proto/cyberstrike/v1/*.proto` → `implant/workhorse-rs/src/generated/` 与 `make proto-rust`；`scripts/supply-chain-check.sh`、`deps.lock`；`CLAUDE.md` 更新 Rust 构建/验证规则。
- 既有实机验证工具：复用临时 Teamserver + `c2ctl build`/`c2ctl login`/`c2ctl run --wait` 流程。

## 10. 验证计划

- 每个阶段：`cargo test --locked`、`cargo build --release --locked`（Windows GNU）+ `go test ./internal/... ./pkg/... ./cmd/... -count=1`（Go 服务端/构建回归）+ `go vet` 相关包 + `buf lint`/`buf breaking`（仅当 proto 变化时）；依赖/供应链变化时运行 `./scripts/supply-chain-check.sh` 并记录 Rust 锁文件校验。
- Phase 1 真实闭环：临时 Teamserver（HTTP listener）→ `c2ctl build --implant-lang rust` → Rust Workhorse 上线 → `c2ctl run <session> linux.whoami --wait` 等基础能力返回 `TASK_STATE_COMMITTED`；取消/超时/并发与 Go 版同场景对比；Windows 本机实跑；Linux 仅交叉编译/环境允许时实跑并明确标注。
- 构建集成验证：`c2ctl build --implant-lang rust` 注入配置且二进制不含明文敏感配置（与 Go 一样由 base64 配置注入）；kill-date/`-self-test`；默认 `--implant-lang go` 保持既有行为。
- 前端若有控制台命令目录改动，按项目规则 `npm run typecheck && npm run build` 更新 `web/dist`；与植入体重构分开展示。
- 每个阶段形成中文文档记录：README/CLAUDE/`Docs/M0-M7最终验收报告.md` 新章节，如实记录未在 Linux 实机运行/未完成的 parity 项。

## 11. 风险与边界

- **迁移周期长**：17.7k 行 Go 功能密度高；必须按阶段分批，不能宣称一次完成全量 parity。Phase 1 仅覆盖 HTTP(S) 会话与核心只读/基础能力；WS/TCP/DoH/DNS/edge/beacon、PTY、BOF/BOF-PE、Bytecode VM、Pivot/P2P/Blob/OOB、sleepmask/ghost 仍在 Go 或后续阶段。
- **Rust 依赖供应链**：新增 crates 需版本锁定、许可证/来源核对、离线 vendor/registry 与校验；禁止 git/path 依赖；构建环境需 cargo 工具链（缺失时应给出明确错误并回退 Go 构建）。
- **协议字节级兼容**：Noise_IK、protobuf 字段顺序、帧校验、配置注入、密钥轮换签名必须与 Go/Teamserver 完全一致；以真实 Teamserver 双跑与 golden vectors 验证。
- **工具链/平台差异**：Windows GNU target 依赖 MinGW 链接器；Linux 交叉编译/运行依赖环境；TLS 指纹（rustls 能力边界，uTLS/ECH/扩展顺序不可用）需如实记录；不伪造 Linux 实机验证。
- **安全治理**：不因重写弱化策略/RoE/审批/租约/EDR/AI 边界；新增能力（尤其凭据/AD/云/横向）继续走 capability manifest、linter、清理 recipe、脱敏与审计。
- **双线维护漂移**：迁移期间 Go/Rust 两套实现必须共用配置与协议测试；最终切换前保留 Go 回退并记录 parity 结果。

## 12. 实施进展

### Phase 1（原型验证，2026-12-31 复核）

- 既有 `implant/workhorse-rs` 原型通过 `cargo test --locked`，并补齐 Rust 工具链验证（Rust 1.101.0 stable `x86_64-pc-windows-gnu` + WinLibs MinGW-w64 16.2；注意 TDM-GCC 缺 `libgcc_eh`）。
- 真实临时 Go Teamserver 联调通过：`c2ctl build --implant-lang rust` 生成约 4.7 MB 单文件载荷，HTTP 载体上线；`linux.whoami/hostname/sysinfo/env/users/netstat/ps/cron/reg/cred_enum/ls/port_check` 均 `TASK_STATE_COMMITTED`；`linux.exec` 经人工审批后返回结构化 stdout。

### Phase 2（2026-12-31 完成）

已完成：
- WS（自实现 RFC6455）、TCP length-prefixed、DoH（RFC 8484/EDNS0 codec）、DNS TXT 隧道（base32 QNAME + ACK/分片回复 + UDP→TCP 回退）；
- 端点 transport 推导/优先级排序与 `UpdateEndpoints` 过滤（仅接受 Rust 已实现载体）；
- 出站单跳 HTTP CONNECT / SOCKS5 代理（raw 载体使用自实现 dialer，HTTP/DoH 使用 reqwest 代理；`proxy_url` 校验、支持 userinfo 且不记录明文日志）；
- TLS 指纹 rustls 子集（ALPN、TLS 1.2/1.3 边界、cipher suite、X25519/P-256/P-384、SNI、session tickets；不支持项明确拒绝）；
- `HeartbeatPolicy` 工作时段（IANA 时区）与 `TrafficPolicy` `tasks_per_min` 任务启动限速、首次+15 分钟遥测帧（JSON 快照）；
- 塑形：`src/shaping.rs` 移植 profile 解析/规范化、gate token（HMAC-SHA256）、gzip/xor/xchacha20 变换管线、base64url/base64std/hex 编码、JSON/form/template/raw 放置与请求/响应编解码；
- edge L1 / beacon shaping：typed `EdgeClientConfig`/`BeaconShapingConfig` 配置，shaped HTTP 与 shaped WS carrier（支持 Host/路径/令牌 header 或 query、X-CS-Transport 透传、edge WS 裸 protobuf 回复兼容）；
- 塑形金丝雀：`ShapingProfileDirective` STAGE/COMMIT/ROLLBACK 状态机、`ShapingProbeResult` 成功/失败上报、重试/回滚/直接采纳、主循环 25ms/250ms 探测调度；`c2ctl build`/BuildFactory 对 Rust 开放 `--edge-url`/`--beacon-shaping`；
- 顺带修复 Go Workhorse `postEdgeWS` 对 edge 回程裸成功回复的兼容（`decodeShapedWSGatewayReply`）。

未完成（后续阶段）：
- PTY/Pivot/BOF/字节码 VM、sleepmask/Ghost、`linux.bof_pe`（Blob 大结果/OOB 已在 Phase 3 第一批完成）；
- 自动化真实 Teamserver Rust e2e（当前为手工实跑 + 假服务端单测），Linux 目标仅完成 `cargo check`（未实跑）；
- TLS 指纹仍为 rustls 子集（无 GREASE/扩展顺序）。

验证：`cargo test --locked` 27 项通过；`./scripts/supply-chain-check.sh` 通过；真实 Teamserver 下 HTTP/WS/TCP/DoH/DNS、直连塑形 HTTP/WS、edge HTTP/WS 均上线并可执行任务；塑形金丝雀 v2（hex+xor）由 Rust 探测成功并自动提交，提交后任务继续 COMMITTED；Linux 目标 `cargo check --target x86_64-unknown-linux-gnu` 通过（构建脚本借用 MinGW 交叉编译器，仅元数据检查）。

### Phase 3 第一批（2027-01-01 完成）：Blob/OOB 数据面、字节限速与遥测

已完成：
- `src/blobout.rs` 移植 Go `blobout.go`：256 KiB 阈值、64 KiB chunk、每 poll 8 chunk、10 分钟超时、最多 64 个 held transfer；`BlobInit` / `FRAME_TYPE_BLOB`（`FRAME_PRIORITY_BLOB`，IEEE CRC-32）/ `BlobFinalize` 状态机，SACK 位图重传、去重命中直传 finalize、`OnTransportLost` 后以 `BLOB_INIT` 重同步权威位图、超时/ABORTED/mismatch/task_not_active 失败终止与瞬时错误重同步；
- OOB 自动交接：`BlobInitAck` 携带报价时生成 32 字节随机密钥，按 64 KiB 以 XChaCha20-Poly1305 封装分片（24 字节 nonce || 密文，AAD `cyberstrike-oob-v1|<transferID>|<index>`），Bearer PUT `/oob/<id>/<index>`；独立 `oob_http`（无自动重定向）手动跟随最多 4 次重定向（共 5 次请求），每次重定向移除 Authorization/Cookie，拒绝非 http(s) scheme，307/308 保留 PUT+密文体、301/302/303 转 GET；上传成功后 `BlobFinalize` 携带 `oob_key`，失败则禁用 OOB 并以同一 transfer_id 回退带内分片；
- `ByteLimiter` 令牌桶（`blob_kbps*1024 B/s`，burst 夹在 `[chunk, chunk*chunksPerPoll]`）由 `TrafficPolicy.blob_kbps` 设置/清零，同时约束带内 chunk 与 OOB PUT；预算不足时本次 `collect` 返回已凑出的帧，剩余分片延后到后续 poll；
- 主循环集成：`runtime.rs` `on_completed` 返回结果，`main.rs` `enqueue_result` 按阈值路由到 BlobOutbox 或内联 `TaskResult`；控制帧先交给 `BlobOutbox::handle_control`；poll 前执行 `upload_oob` 并合并 blob 控制/帧与遥测；`telemetry.blob_pending` 使用真实 `pending()`；transport lost/epoch conflict 保留 pending 结果/控制并在重连后重同步；存在待传 Blob 时保持 50ms 快轮询；新增 OOB offer/上传完成/回退日志（不含令牌与密钥）。

验证：`cargo test --locked` 35 项通过（新增 8 项 Blob/OOB/限速单测）；真实 Teamserver 下 600 KiB `linux.cat` 结果：带内 10 分片 COMMITTED（位图 0xFF03，artifact 与原文件逐字节一致）、重复任务 dedup 命中（位图全零）、`--prefer-oob` 下 `blob oob handoff offered`/`blob oob upload complete chunks=10` 且 OOB 提交成功（位图全零，offer 已销毁）。

未完成（后续批次）：
- BOF/BOF-PE/Bytecode VM、剩余后渗透能力、sleepmask/Ghost（Pivot/P2P/RELAY/PTY 已在 Phase 3 第二批完成）；
- `blob_kbps` 限速与 OOB 回退仅有单测覆盖（未做真实 TrafficPolicy 速率实测/故障注入）；OOB 307 仅假服务端单测；
- 自动化 Rust e2e、Linux 实机运行仍未完成。

### Phase 3 第二批（2027-01-01 完成）：Pivot/PTY/P2P/RELAY 与命名管道

已完成：
- `src/pivot.rs`：移植 Go `pivot.go` —— TCP 转发/反向监听/PTY 统一走 credit-window 流控（初始 64 KiB 信用、32 KiB 读块、64 流上限、4 MiB 出站队列、读信用不足时暂停读取、目标写入成功后回送 `PivotCredit`）；反向监听使用偶数 implant 发起流 id，`PivotOpenResult{peer, parent_stream_id}` 携带对端地址与监听控制流；半关闭先 flush 再 `shutdown(Write)`、reset 立即回收、`close_all` 清空队列并中止任务；PTY 读错误按半关闭处理；帧为 `FRAME_TYPE_PIVOT`/`FRAME_PRIORITY_PIVOT`。
- `src/pty.rs`：Windows ConPTY（`CreatePseudoConsole`/`ResizePseudoConsole`/`ClosePseudoConsole`、`PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`、`CreateProcessW`、显式清空继承 std 句柄、空/`/bin/sh` 默认 cmd.exe、`ComSpec` 兜底、句柄原子交换防重复关闭）；Linux `/dev/ptmx` + slave（`TIOCSPTLCK`/`TIOCGPTN`/`TIOCSWINSZ`、`setsid`+`TIOCSCTTY` `pre_exec`、进程组 SIGHUP/SIGTERM）；其他平台返回不支持。
- `src/pipe.rs`：Windows 命名管道传输 —— `normalize_pipe_path`、阻塞式 HTTP/1.1 POST 管道客户端（`Connection: close`、Content-Length/EOF 读响应、10s 重试连接）供 `pipe://`/`\.\pipe\` 子植入体载体使用；`PipeAcceptor`/`PipeStream`（`CreateNamedPipeW`/`ConnectNamedPipe`/`CancelIoEx`/`CloseHandle`，`PIPE_REJECT_REMOTE_CLIENTS` 放入 pipe mode）；非 Windows 返回仅 Windows 可用错误。
- `src/relay.rs`：移植 Go `relay.go`/`p2p.go` —— `RelayManager` 维护 `RelayMessage` Request/Response 帧队列与 30s 等待表、最小 HTTP/1.x 请求解析器（保留 header 合并、拒绝 chunked、2 MiB body 上限返回 413、`Connection: close` 语义）、TCP L3 RELAY 监听、Windows 命名管道 RELAY 监听（阻塞线程 + `Handle::block_on`）、`linux.p2p_listen` 原始 TCP 转发器（双向 copy，半关闭后排空 120s）；`close_all` 关闭监听并向等待请求回 503；全局单例 `global()` 供能力与主循环共享。
- 传输与配置：`config.rs` 支持 `pipe://`/`\.\pipe\` 推导 `pipe` 传输且 `target_host` 返回 `pipe.local`；`carrier.rs` 新增 `post_pipe`（`spawn_blocking` 调用管道 HTTP）；`client.rs` `UpdateEndpoints` 接受 `pipe`。
- 能力：`linux.p2p_listen`（别名 `p2p_listen`/`p2p-listen`；transport `tcp` 需 target，`relay`/`l3` 返回 `l3-relay`，`smb`/`pipe` 返回 `smb-named-pipe`；缺参/未知 transport 映射 `INVALID_PARAMS`，绑定/重复监听映射 `INTERNAL`；输出 `cyberstrike.v1.P2PListenResult`）。
- 主循环：`FRAME_TYPE_PIVOT` → `pivots.handle_frame`，`FRAME_TYPE_RELAY` → `relays.handle_frame`；poll 前先 drain pivot/relay 出站帧再追加 blob 帧；telemetry `pivots_active` 为真实值、`interactive_boost` 计入打开的 PTY；transport lost 关闭全部 pivot/relay 流；存在活跃 pivot/待发帧/relay 忙碌时保持 50ms 轮询。
- 依赖：仅新增 windows-sys 特性开关（`Win32_System_Console`/`Win32_System_Pipes`/`Win32_System_IO`/`Win32_Storage_FileSystem`），`Cargo.lock`/`deps.lock` 未变。

验证：`cargo test --locked` 42 项通过（新增 7 项：TCP pivot 信用/回显/关闭/失败、反向监听偶数流、管道配置推导、ConPTY shell 往返与 resize、relay TCP 往返/413/503/close_all、`linux.p2p_listen` tcp 转发与校验、Windows 命名管道 RELAY 往返）；Linux 目标 `cargo check` 通过；真实 Teamserver + Rust Workhorse：`c2ctl portfwd` 本地转发 200,000 字节精确回显（跨 64 KiB 信用窗口）、反向转发 100,000 字节经 implant 侧监听、`c2ctl pty --force --shell cmd.exe` 管道输入执行 `echo pty-e2e-%RANDOM%` 输出展开标记、`linux.p2p_listen` 任务 `TASK_STATE_COMMITTED` 且结果 JSON 含 listen_addr/target 并经其转发字节成功。

未完成（后续批次）：
- BOF/BOF-PE/Bytecode VM、剩余后渗透能力、sleepmask/Ghost、VirtualLock、TLS GREASE 与自动化 Rust e2e；
- Linux PTY 仅交叉编译（未实机）；P2P RELAY/SMB 命名管道由单测假服务端覆盖（未用第二个 Rust 子植入体经真实 Teamserver 走完整 RELAY 链路）；反向转发目标需在流打开期间回包（与 Go 相同：读到 EOF 后植入体立即回收该流，不保留半关闭后的反向回程）。


### Phase 3 第三批（2027-01-01 完成）：Bytecode VM、BOF/BOF-PE 与剩余后渗透能力

已完成：
- `src/bytecode.rs`：CSVM v1 解码/校验/编码与纯数据解释器（f64 数字语义、Unicode rune 字符串长度/索引、结构相等、对象键顺序无关、步数/栈/数组/对象/输出上限），`linux.bytecode` 能力（`path`/`bytecode_base64` 二选一、对象 `params`、`max_steps`、Struct 结果字段与 Go 对齐；编译/DSL 仍在服务端 `internal/bytecode`）。
- `src/coff.rs` / `src/beacon.rs` / `src/bof.rs`：Windows COFF 加载器（VirtualAlloc、段对齐 ≥4KiB、W^X/RWX 段保护、`__imp_` 8 字节槽、`DLL$Proc[@N]` 解析缓存、ADDR64/ADDR32/REL32..+5 重定位）与 Linux mmap 加载器（ADDR32NB、无解析器）；28 个 Beacon API 回调经运行时 trampoline 跳转到 `global_asm` 编写的 x64 分发器（`cs_bof_dispatch` 手工整理栈参数 → `cs_bof_dispatch_rust`），含 Data/Format/Output/Value/Spawn/Token/`toWideChar` 语义与 printf 子集格式化；`linux.bof` 通过当前可执行文件子进程隔离执行（`CS_WORKHORSE_BOF_HELPER=1` 在 main 入口优先处理 stdin/stdout JSON 协议），父进程限制输出大小、超时 kill（`timeout_ms` 1..600000）、崩溃/畸形响应转为 `INTERNAL`/`TIMEOUT`。
- `src/pe.rs`：BOF-PE 内存加载器（PE32+ 头/导出/导入校验、DIR64 重定位、导入按序号/名称经 LoadLibraryA/GetProcAddress 缓存解析、按页设置只读/读写/执行保护并拒绝 RWX 页、拒绝转发导出、调用导出入口 `int go(const char*, int)`、关闭时清零并释放）与 `linux.bof_pe`（`path`/`pe_base64`、`args`/`args_base64`、入口字符校验；非 Windows 返回 supported:false）。
- `src/capability/extras.rs`：剩余后渗透能力 —— `linux.token_enum`、`linux.cred_collect`、`linux.persist_install`/`persist_remove`（file/cron 文件 0600，Windows run_key 注册表）、`linux.inject`（远程线程注入并释放缓冲区）、`linux.process_control`（Linux 信号；Windows TerminateProcess + ntdll NtSuspend/NtResumeProcess）、`linux.service_enum`（Windows EnumServicesStatusExW、Linux systemd/init.d 扫描）、`linux.registry_write`/`registry_delete`（HKLM/HKCU、string/expand_string/dword/qword、写入后读回校验、Go base-0 无符号解析）、`linux.port_scan`（端口 ≤64、IPv4 /16+ 与 IPv6 /112+ 前缀限制、主机 ≤64、并发 1..32、单目标超时 50..3000ms、排序结果）、`linux.screenshot`（GDI 截屏 + 最近邻缩放 + 内置 stored-zlib PNG 编码）、`linux.clipboard`（CF_UNICODETEXT 64 KiB 上限读写）、`linux.token_impersonate`（独立 OS 线程一次性模拟并在返回前恢复：SID 字符串/账户/提权/特权列表）。

验证：`cargo test --locked` 57 项通过（新增 15 项，包含真实 Windows 注册表/令牌/注入/截屏/进程控制/服务枚举，与使用仓库 BOF fixture 的 Beacon API 回调测试、实时编译 DLL 的 BOF-PE 内存调用测试）；Linux 目标 `cargo check` 通过；`./scripts/supply-chain-check.sh` 通过（无新依赖）；真实 Teamserver + Rust Workhorse 下 `linux.bytecode`、`linux.bof`（正常/Beacon API/崩溃隔离/超时隔离且后续 BOF 继续成功）、`linux.bof_pe`（DLL 实际写文件并返回 4000+长度）、`token_enum`/`cred_collect`/`persist_install`+`persist_remove`/`port_scan`/`registry_write`+`registry_delete`/`screenshot`/`clipboard`/`token_impersonate`/`service_enum`/`process_control` 全部 `COMMITTED`（高噪声能力使用人工 `--force` OPSEC 降级，策略判决为 ALLOW_WITH_WARNING，RoE/审计/审批链路未变）。

未完成（后续批次）：
- sleepmask/VirtualLock 睡眠保护与 `ghost` feature / `ghost-native` 包装 Rust 核心；
- Phase 4：切换 `c2ctl build`/BuildFactory/Web 构建默认语言到 Rust（保留 `--implant-lang go` 回退）、parity 矩阵与自动化 Rust e2e、Linux 实机验证；
- `linux.bof` 在 Linux 上无 Beacon API 解析器（与 Go linux 一致）；BOF-PE 仅 Windows/amd64；Linux 端新能力仅交叉编译未实跑。

### Phase 3 第四批与 Phase 4（2027-01-01 完成）：睡眠掩码、Ghost、默认切换与自动化 Rust e2e

已完成（Phase 3 最后一批）：
- `src/stealth.rs`：`zeroize` 内存清零、Windows `VirtualProtect` + `VirtualLock` 锁定临时密钥的 `ProtectedKey`（Drop 时先解锁/清零再释放）；非 Windows 平台退化为零化缓冲区。
- `src/sleepmask.rs`：移植 Go 睡眠掩码语义 —— 空闲睡眠前把客户端瞬态密钥状态（send/recv CipherState 密钥、static/private/public、peer/previous peer、edge gate key、cold-root key、send_seq/last_recv_seq）序列化后与任务结果 ring 缓存 payload 一起以 XChaCha20-Poly1305 加密封装（AAD 域分离 `cyberstrike/workhorse/sleepmask/v1` 与 `.../ring/v1`，ring nonce 为 task_id 的 SHA-256 前 24 字节），原始明文全部清零/替换；`SleepGuard::rotate` 在保持 masked 状态的前提下用新临时密钥重新加密状态 blob 与 ring payload（旧 `ProtectedKey` 在新数据全部写入后才释放）；`restore` 先完整校验/解密再写回客户端状态，错误时保持 masked 且 guard 可重试；`Drop` 清零 sealed blob。
- `src/ghost.rs` / `src/ghost_stub.rs`：`cargo --features ghost` 裁剪档 —— `ghost.rs` 在 ghost+windows 下睡眠前执行调试器预检（`IsDebuggerPresent`/`CheckRemoteDebuggerPresent`，命中则静默退出 0），`sleep_with_guard` 以 4 切片睡眠并在每切片清理，睡眠 ≥5s 时在切片边界调用 `guard.rotate`；非 ghost 构建仅普通睡眠。`ghost_stub.rs` 提供无操作 `PivotManager`/`RelayManager`（主循环按 cfg 选择），`pipe.rs` 隐藏命名管道服务端接受器，`main.rs` 在 ghost 下不编译/不路由 PIVOT/RELAY 帧，`capability/mod.rs` 的 `linux.p2p_listen` 在 ghost 档返回 `INTERNAL: p2p_listen is not available in the Ghost build profile`。
- `src/noise.rs`：`CipherState::key_bytes`/`wipe_key`；`src/runtime.rs`：`ring_ids_with_payload`/`map_ring_payloads_for`（先全部计算再原子替换，失败清零已备数据）；`src/client.rs`：`serialize_sleep_state`/`wipe_sleep_state`/`restore_sleep_state`（含 cfg 中私钥/冷端公钥清零；cipher 槽格式为 flag+32B key + 尾部独立 u64 序列计数）。真实联调捕获并修复 sleep state 序列化/反序列化 cipher 槽长度不一致（32B vs 32+8B）导致唤醒后状态错乱的缺陷，单测补充带 send/recv 密钥与序列的往返覆盖。
- 依赖：仅 `Cargo.toml` 增加 `[features] default = []` / `ghost = []`，`Cargo.lock`/`deps.lock` 未变。

已完成（Phase 4）：
- 构建集成：`internal/rustbuild` 增加 `Options.Ghost`（追加 `--features ghost`），`ValidateTarget` 放行 `--ghost` 且 `--ghost-native` 要求 windows/amd64；`cmd/c2ctl/build.go` Rust 分支支持 `--ghost` 与 `--ghost-native`（先构建 Rust Ghost 核心到临时文件，再由 `internal/ghostbuild` 包装 Stage-0/Stage-1 为单 PE，`build_spec_json` 记录 `ghost`/`ghost_native`）；`internal/buildfactory` 允许 Rust `target.ghost` 并透传 `Ghost`（原生 C/ASM 模板仍要求 `implant_lang=go`）；`internal/server/webbuild.go` 与 `webpreflight.go` 放行 Rust Ghost 并透传 `Ghost`。
- 默认切换：`cmd/c2ctl build` 默认语言改为 `rust`（解析顺序：flag → `CYBERSTRIKE_IMPLANT_LANG` → `rust`，flag 默认空串使环境变量生效；`--implant-lang go` 回退保留）；`internal/buildfactory/spec.go` 默认 `rust`；Web `POST /api/web/build` 与 `/api/web/preflight` 未传 `implant_lang` 时默认 `rust`（请求仍可选 `go`）。Go Workhorse 源码保留，不删除。
- e2e 收口：既有 Go 预期用例（`tests/e2e/*.go` 13 处 `c2ctl build` 与 `webui_test.go` Web 构建请求）显式指定 `--implant-lang go`/`implant_lang:"go"`；仅 Unix 可编译的 e2e 文件补 `//go:build !windows`（`m4_lifecycle_test.go`、`m7_test.go`，另两文件已有标签），`e2eEnv` 在停止 Teamserver 时关闭日志句柄；新增 opt-in 自动化 `tests/e2e/rust_workhorse_test.go` `TestRustWorkhorseDefaultBuildSmoke`（`CYBERSTRIKE_RUST_E2E=1`，Windows/Linux amd64 主机，需 cargo 与主机链接器）：构建默认 Rust 与 `--ghost` 载荷，校验 `payloads show` 中 `implant_lang=rust`/`ghost=true`，启动真实 Teamserver 上线并执行 `linux.whoami`，断言 Ghost 档 `linux.p2p_listen` 失败于 Ghost profile 提示。

Parity 验收矩阵（相对 Go Workhorse，Windows amd64 实测 + 单测；Linux 仅交叉编译）：

| 领域 | Rust 覆盖 | 验收证据 |
|---|---|---|
| 传输/载体 | HTTP(S)/WS/TCP/DoH/DNS/pipe/edge L1/beacon shaping、代理、TLS 指纹子集、密钥轮换/冷端签名、工作时段、限速 | Rust 单测 + 各批次真实 Teamserver 联调（HTTP/WS/TCP/DoH/DNS/shaped/edge/canary） |
| 执行面 | 全部内置 `linux.*` 能力（文件/进程/网络/凭据/持久化/注入/注册表/扫描/截屏/剪贴板/令牌/字节码/COFF BOF/BOF-PE） | Rust 57+1 项单测（含真实 Windows 注册表/注入/BOF/BOF-PE）+ 真实 Teamserver 任务 COMMITTED |
| 数据面 | Blob 分片/SACK/重传/重同步、OOB XChaCha20 封装+307 去 Bearer、`blob_kbps` 限速 | Rust 8 项单测 + 真实 600 KiB 带内/OOB/dedup 任务 |
| 交互/P2P | Pivot 本地/反向、PTY Windows ConPTY、`linux.p2p_listen` tcp/relay/smb pipe、命名管道子植入体载体 | Rust 单测 + 真实 portfwd/PTY/p2p_listen 任务 |
| 睡眠/Ghost | 睡眠状态密封/恢复/轮换、Ghost 裁剪档、`--ghost-native` 包装 Rust 核心 | Rust 单测 + 真实 payload 睡眠/恢复任务、Ghost 任务与 p2p 拒绝、ghost-native 上线任务 |
| 构建链 | 默认 Rust、`--ghost`、`--ghost-native`、BuildFactory/Web build/preflight、Go 回退 | Go 单测 + 真实 c2ctl/Web 构建 + 自动化 opt-in e2e |

验证记录（Windows amd64 主机）：
- `cargo test --locked` 58 passed；`cargo test --locked --features ghost` 52 passed；`cargo build --release --locked` 与 `--features ghost` 通过；`cargo check --locked [--features ghost]` 主机与 `--target x86_64-unknown-linux-gnu` 均通过（Linux 未实跑）。
- `go build ./...`、`go test -short -count=1 ./internal/... ./cmd/...`、`./scripts/supply-chain-check.sh` 通过；`GOOS=linux go test -c ./tests/e2e` 通过。
- 真实临时 Teamserver（隔离端口/目录，已清理）：默认 `c2ctl build`（不带 `--implant-lang`）产出 5.69 MB Rust 载荷，`payloads show` 记录 `implant_lang:"rust"`；上线后在 1s 睡眠周期中反复密封/恢复状态，`linux.whoami` `TASK_STATE_COMMITTED`；`--ghost` 产出 5.44 MB（无 Pivot/RELAY），`linux.whoami` COMMITTED，`linux.p2p_listen` 返回 `TASK_STATE_FAILED`/`not available in the Ghost build profile`；`--ghost-native` 产出 5.50 MB 单 PE，Stage-0 解密并启动 `%TEMP%\csg*.tmp` Ghost 核心上线且 `linux.whoami` COMMITTED；Web `/api/web/preflight` 与 `/api/web/build` 未传 `implant_lang` 时 `implantLang=rust`、接受 `ghost:true`（preflight 通过，构建记录 5.44 MB/`ghost:true`）；`CYBERSTRIKE_IMPLANT_LANG=go --ghost` 回退构建 23.29 MB Go 载荷。
- `CYBERSTRIKE_RUST_E2E=1 go test ./tests/e2e -run TestRustWorkhorseDefaultBuildSmoke -count=1 -v` 在 Windows 主机通过（默认 Rust + Ghost 构建、payload spec、whoami 与 Ghost p2p 拒绝断言）。

仍保留的边界：
- Linux 端所有新/既有 Rust 代码仅通过交叉 `cargo check`（含 `--features ghost`），未在 Linux 实机运行；自动化 Rust e2e 只在 Windows 主机实跑。
- 睡眠掩码与 Go 一样是在进程内密封密钥状态与 ring 缓存 payload（XChaCha20-Poly1305 + Windows `VirtualLock`），不是 Go `.text`/栈代码页加密（Ekko/Foliage 式代码页保护仍未实现）；Ghost 档的 4 切片睡眠与掩码轮换为定时器驱动，非 APC/定时器回调执行加密。
- Ghost 原生链仍将解密后的核心写入 `%TEMP%` 隐藏临时可执行文件启动（Stage-1 尽力删除/延迟删除），不是完全无文件反射加载；`ghost-native` 仅支持 Windows amd64，需要 mingw-w64。
- Rust release 构建仍有编译警告（未逐项清理）；Web 构建 UI 未新增语言/幽灵选择控件（服务端默认 Rust 并接受 `implant_lang` 字段，Ghost 画面复选框已可用）。
- Phase 2 已移除 Go 构建路径（`--implant-lang go` 被拒绝）；Phase 3 已删除 `implant/workhorse/` 与 `internal/beacon/`、`internal/coffload/`，Rust 为仓库唯一植入体实现。Phase 3 计划中提到的“控制台基础命令包”（pwd/find/grep 等）在 Go 内置能力中亦不存在，未新增为 capability（Rust 内置能力集合与 Go 对齐）。

### Linux/WSL2 实机验证与修复（2027-01-01）

环境：VMware 虚拟机内启用 WSL2（WSL 3.0.1.0，Ubuntu 26.04.1 LTS，内核 6.18.40.1-microsoft-standard-WSL2，用户 qax，仓库 clone 到 `/home/qax/CyberStrike`）；安装 `golang-go 1.26.8`（apt）、`build-essential`（gcc 15.2.0）、`gcc-mingw-w64-x86-64`（13-win32）、Rust 1.101.0（rustup stable，cargo 1.101.0）。

验证结果：
- Rust：`cargo test --locked` 52 passed（Linux cfg，跳过 Windows-only 测试）；`--features ghost` 47 passed；`cargo build --release --locked`（normal 与 ghost）通过；新增 `mutation_fingerprint_matches_buildfactory_contract` 等测试覆盖 BuildFactory 指纹契约。
- Go：`go build ./...`、`go test -short -count=1 ./internal/... ./cmd/... ./pkg/... ./implant/... ./edge/...` 全部通过；`go test ./tests/e2e -count=1`（`-timeout 9m` 分两段执行）：39 个用例中 M5 `TestM5BuildFactoryAnalyzerAndCleanup` 单独通过（约 308s），其余 34 通过、4 跳过（2 个本地 Wine 缺失、`TestWindowsGhostBOF`、默认跳过的 opt-in `TestRustWorkhorseDefaultBuildSmoke`）；设置 `CYBERSTRIKE_RUST_E2E=1` 后 `TestRustWorkhorseDefaultBuildSmoke` 在 Linux 原生通过（119s）。
- 说明：Go Workhorse 基线在 2 vCPU WSL 上完整 e2e 串行约 11–12 分钟；Phase 1 切到 Rust Workhorse 后约 20 分 20 秒（1220.16s），超过 `go test` 默认 10 分钟包超时，需使用 `-timeout 30m`/`40m` 或分段运行（文档/CLAUDE 已记录）。

Linux 实机暴露并修复的问题：
1. **Rust 主机目标误判**：`internal/rustbuild.ValidateTarget` 原先拒绝所有非 Windows 目标且无 `--rust-target` 的构建，导致 Linux 主机上默认 Rust `c2ctl build` 直接失败；改为允许与 `runtime.GOOS/GOARCH` 匹配的主机目标，跨目标仍需显式 `--rust-target`；新增 `internal/rustbuild/rustbuild_test.go`。
2. **BuildFactory Rust 变异与自检契约**：Rust `main.rs` 增加 `mutation_fingerprint_for`/`mutation_summary`（`L<level>/<sha256(salt NUL level NUL "rust")[:8]>`），`agent_version` 携带指纹，`--self-test` 输出 `self-test ok version=... mutation=... listener=...`；`build.rs` 嵌入 `CYBERSTRIKE_MUTATION_SALT/LEVEL` 与 `CYBERSTRIKE_LAB_FAULT`；`lab_fault=crash` 在 Rust 自检触发 `simulated over-mutation crash in self-test`。`buildfactory.rustMutationSummary` 与 Rust 算法一致并按 seed 变化；`rustbuild.Options` 增加 `LabFault`；`buildfactory.ParseSpecWithLabFault` + `cmd/builder --allow-lab-fault` 允许测试 harness 显式启用 lab_fault（生产 `ParseSpec` 仍默认拒绝）；M5 e2e 传递该 flag，且静态泄露检查曾包含 `index.crates.io`（当时 Rust 默认二进制会嵌入 Cargo registry 源路径；该路径已在后续清理，M5 现改用 `cyberstrike.v1` + `github.com` 触发域名扫描）。修复后 M5 的默认 Rust 两次 seed 构建（sha256/指纹不同）、崩溃诊断 2 次尝试、静态预检拦截全部通过。
3. **`linux.inject` 参数校验**：Go 与 Rust 均改为拒绝 `timeout_ms` 超出 `[100,60000]`（此前 clamp，与 capability schema 及单测不符），补 Rust 侧断言。
4. **`c2ctl task get` 输出不稳定**：`formatResult` 原用 `protojson` 多行模式（protobuf-go 会随机化冒号后空格，导致测试断言时而过/不过）且省略零值字段；改为 `protojson` 紧凑输出（`UseProtoNames:true, EmitUnpopulated:true`）后经 `json.Indent` 排版，输出确定且包含 `exit_code: 0` 等默认字段。
5. **Linux e2e 测试基线漂移修复**：`m4`/`m6` RoE 硬边界用例改为先以实验室完整 scope 上线 worker、check-in 后 `listener update --scope 10.0.0.0/8` 再断言任务 `HARD_DENY`（此前握手 CIDR 强制会直接拒绝窄 scope worker）；M9 canary 用例读取 canary 载荷自身日志（`canary-http.log`/`canary-ws.log`）并在 `waitForNewSession` 排除 `m9StartEnv` 的基础 worker 会话；M9 server-key 断言使用空白正则（兼容 `tabwriter` 空格列）；M3 dead-man token 改为 ≥16 字符（新增最小长度校验）；M9 heartbeat 工作窗起点取未来整分钟边界（窗口语法为分钟粒度）；M4 Web 用例接受 proto3 JSON 省略 `active:false` 默认值；反向 pivot 单测改用 20000–30000 非临时端口段避免并行测试抢端口。

Windows 侧回归同步：Rust 单测 59（normal）/53（ghost）；Go 全包短测与 vet、`CYBERSTRIKE_RUST_E2E=1` Windows 原生 Rust e2e、`supply-chain-check.sh` 均通过。

仍保留边界：WSL 未安装 Wine（2 个 Wine 用例跳过）；`TestWindowsGhostBOF` 在 Linux 跳过；Linux 下 `linux.bof` 仍无 Beacon API 解析器、BOF-PE 仅 Windows/amd64（与 Go 一致）；Rust 默认二进制的 Cargo registry 源路径已通过 `rustbuild` 的 `--remap-path-prefix` 清理（见下节）；完整 e2e 在 2 vCPU WSL 上 Go 基线约 11–12 分钟、迁移 Rust Workhorse 后约 20 分 20 秒，需要 `-timeout 30m`/`40m`。

### Cargo registry 源路径清理（2027-01-01）

- `internal/rustbuild` 新增 `cargoHomeDir`、`cargoRegistryRemapFlagsForHome`、`withRustflagsRemap`：优先 `CARGO_HOME`，否则 `~/.cargo`；枚举 `registry/src/*` 与 `registry/git/checkouts/*`（排序保证稳定），生成 `--remap-path-prefix=<abs>=cargo-registry` / `=cargo-git`（Windows 增加 `filepath.ToSlash` 变体）；通过 `CARGO_ENCODED_RUSTFLAGS`（`\x1f` 分隔）合并已有 `CARGO_ENCODED_RUSTFLAGS`/`RUSTFLAGS` 后传入 cargo，所有 `rustbuild.Build` 调用方（c2ctl build、BuildFactory、Web build/preflight）统一生效。
- 单测：`TestCargoRegistryRemapFlags`（registry src、git checkouts、Windows 斜杠变体、空 home）、`TestWithRustflagsRemap`（保留已有 encoded flags / RUSTFLAGS）。集成断言：`tests/e2e/rust_workhorse_test.go` 读取构建产物并断言不含 `.cargo/registry`、`.cargo\registry`、`index.crates.io` 及主机 Cargo home 绝对路径；M5 静态预检示例的 `forbidden_domains` 由 `index.crates.io` 改为 Rust 始终内嵌的 proto 命名空间 `cyberstrike.v1`（并保留 `github.com` 覆盖 Go）。
- 验证：Windows 与 Linux release 载荷 `strings` 中绝对 Cargo registry/用户路径与 `index.crates.io` 计数为 0，仅保留虚拟 `cargo-registry/<crate>-<ver>/...` 路径；Linux M5 `TestM5BuildFactoryAnalyzerAndCleanup` 通过（226s）；Linux/Windows `TestRustWorkhorseDefaultBuildSmoke` 通过（77s/128s）。

### 后渗透能力双实现：`linux.cloud_metadata`（2027-01-01）

- Rust `src/capability/cloud_meta.rs` 与 Go `internal/cloudmeta` 对齐实现云实例元数据探测（AWS IMDSv2/v1、GCP、Azure、auto），使用 `reqwest::ClientBuilder::no_proxy().redirect(Policy::none()).timeout()`，流式 `chunk()` 限制单响应 64 KiB，外层 `tokio::time::timeout` 施加整体预算；endpoint 校验采用 `url::Url` + 回环/链路本地/已知元数据主机允许列表（含 AWS IPv6 `fd00:ec2::254`）；`Params::reject_unknown` 同步拒绝未知参数。
- 测试：Rust 新增 `cloud_metadata_capability_aws_gcp_azure_and_guards`，用 tokio 假 HTTP 服务覆盖 AWS（校验 IMDSv2 token 头）、auto 探测落到 GCP、Azure、拒绝重定向（302 不跟随）、空 endpoint auto 失败与 7 类非法参数；Windows 60/54、Linux 53/48 项 Rust 单测全部通过；Linux e2e `TestM10CloudMetadataCapability` 使用 Go Workhorse + fake AWS 元数据服务验证审批、COMMITTED 与事件不泄露凭据。

### 后渗透能力双实现：`linux.software_enum`（2027-01-01）

- Rust `src/capability/software.rs` 与 Go `implant/workhorse/caps_software*.go` 对齐：Linux 解析 `/var/lib/dpkg/status`（install ok installed）与 `/var/lib/apk/db/installed`（P/V/A/m，单文件 ≤16 MiB）；Windows 用 advapi32 `RegOpenKeyExW`/`RegEnumKeyExW`/`RegQueryValueExW` 枚举 HKLM（64 位 + WOW6432Node）与 HKCU Uninstall 子键，过滤空 DisplayName、SystemComponent=1、ParentKeyName 非空；统一去重、排序、`max_items`（1..512，默认 64）截断与字段裁剪。
- 测试：Rust `software_enum_parsers_and_capability` 覆盖解析/终态化/参数校验/Windows 至少 1 项注册表结果；Go `caps_software_test.go` 同步；Linux e2e `TestM10SoftwareEnumCapability` 验证低噪声无审批 COMMITTED 与真实 dpkg 来源。

### 后渗透能力双实现：`linux.firewall_enum`（2027-01-01）

- Rust `src/capability/firewall.rs` 与 Go `implant/workhorse/caps_firewall*.go` 对齐：Linux 通过 `software::read_text_limited`（单文件 ≤16 MiB）只读解析 `/etc/iptables/rules.v4|v6`、`/etc/sysconfig/iptables|ip6tables`、`/etc/ufw/user.rules|user6.rules`、`/etc/nftables.conf`；Windows 直接用 advapi32 `RegOpenKeyExW`/`RegEnumValueW`/`RegCloseKey` 枚举 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`（`lpReserved` 传 `null_mut()`）；动作/协议/端口/远端/方向归一化、字段裁剪、排序去重与 `max_items`（1..512，默认 64）截断一致，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `firewall_enum_parsers_and_capability` 覆盖 ufw/iptables/nftables/Windows 规则字符串解析、终态化排序截断、非法参数与能力调用（Windows 实机断言真实注册表规则 ≥1 且 `sources` 含 `windows_firewall`）；Windows 62/56、Linux（WSL2）55/50 项 Rust 单测全部通过；Linux e2e `TestM10FirewallEnumCapability` 验证低噪声无审批 COMMITTED 与主机防火墙文件来源（WSL2 临时写入 `/etc/nftables.conf` 复跑通过后已删除）。

### 后渗透能力双实现：`linux.share_enum`（2027-01-01）

- Rust `src/capability/share.rs` 与 Go `implant/workhorse/caps_share*.go` 对齐：Linux 复用 `software::read_text_limited`（单文件 ≤16 MiB）只读解析 `/etc/samba/smb.conf`（忽略 `[global]`，节内 `path/comment/read only/writable/writeable/printable/printer/available`）、`/etc/exports` 与 `/etc/exports.d/*.exports`（最多 64 个文件，每个客户端规格生成一条记录并保留 `clients`/`options`）；Windows 通过 netapi32 `NetShareEnum` level 1（`#[link(name = "netapi32")] extern "system"`，`SHARE_INFO_1` 24 字节布局，`NetApiBufferFree` 释放）枚举本机 SMB 共享，类型映射 disk/print/device/ipc/unknown；去重排序与 `max_items`（1..512，默认 64）截断一致，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `share_enum_parsers_and_capability` 覆盖 Samba/NFS 解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言本机共享 ≥1 且 `sources` 含 `windows_smb`）；Windows 63/57、Linux（WSL2）56/51 项 Rust 单测全部通过；Linux e2e `TestM10ShareEnumCapability` 验证低噪声无审批 COMMITTED、空主机结果与临时写入 Samba/NFS 配置后的来源回显（验证后已清理）。

### Phase 1：e2e 全量迁移到 Rust Workhorse（2027-01-01）

- 新增 `tests/e2e/rust_workhorse_helper_test.go`：`TestMain` 管理共享缓存目录，`buildRustWorkhorse` 通过 `internal/rustbuild.Build` 每进程只做一次 release 构建，并复制到各测试 `binDir` 以 `-config` 启动；13 处直接 `buildBinary("./implant/workhorse")` 改为该 helper。
- 删除 11 个 e2e 文件中的 `--implant-lang go` 固定参数（改为默认 Rust），`webui_test.go` 的 Web 构建请求移除 `implant_lang:"go"`；Wine 用例（`windows_test.go`、`m2_pipe_test.go`）在非 Windows 主机追加 `--rust-target x86_64-pc-windows-gnu`（需安装该 target 与 mingw 链接器）。
- Go Workhorse 源码、`--implant-lang go` 回退与构建工厂/服务端 Go 分支保持不动；`tests/e2e/README.md` 同步说明 e2e 已默认使用 Rust Workhorse。
- 验证：WSL2 Ubuntu 26.04.1（2 vCPU）`go test ./tests/e2e -count=1 -v -timeout 40m` 全量运行 **39 PASS / 0 FAIL / 4 SKIP**，耗时 1220.16s（约 20 分 20 秒）；4 个跳过为 `TestM2WindowsNamedPipeP2P`/`TestWindowsGhostBOF`（Wine 未安装）、`TestM2GhostStage0NativeLoader`（缺 mingw stage0 环境）与 opt-in `TestRustWorkhorseDefaultBuildSmoke`（未设 `CYBERSTRIKE_RUST_E2E=1`）。M5 232.67s、M1 118.58s、M3Edge 106.00s、M9Canary 96.70s、M9Beacon 94.62s、M9Heartbeat 69.83s。共享 helper 仅首次编译 release（~45s），其余用例复用；每次 `c2ctl build` 因配置/变异环境变量变化触发增量重建（约 20s/次）。为避免超时，文档记录使用 `-timeout 30m`/`40m`。

### Phase 2：移除 Go 植入体构建路径（2027-01-01）

- `cmd/c2ctl/build.go`：删除 `go build -ldflags -X main.embeddedConfigB64` 分支与 `os/exec` 依赖；`--implant-lang` 仅接受 `rust` 或留空，`--implant-lang go` 与 `CYBERSTRIKE_IMPLANT_LANG=go` 返回明确错误“Go 构建路径已删除”，其他值报错 `only rust is supported`；`--ghost-native` 继续使用 `rustbuild` 构建核心并由 `internal/ghostbuild` 包装；新增 `cmd/c2ctl/build_lang_test.go`。
- `internal/server`：`webbuild.go`/`webpreflight.go` 删除 Go 分支、`runGoBuild` 与 `exec` 依赖；新增 `normalizeWebImplantLang`（仅 `rust`/空，`go` 返回 400 已移除提示，其他 400 仅支持 rust）；`webBuildEnvironment` 改为检查 `implant/workhorse-rs/Cargo.toml` 与 `rustbuild.Available`（cargo 可用）；`Config.WebBuildGoBinary` 与 `cmd/teamserver --web-build-go` 删除；`webbuild_test.go`/`webpreflight_test.go` 使用 fake cargo/新源检查并测试 `go` 拒绝。
- `internal/buildfactory`：删除 `Builder.GoBinary`、Go overlay 变异 `mutationSetup`/`mutation_generated.go` 引用、`buildTags` 与 Go 编译分支；`Target.implant_lang` 仅支持 `rust`（`go`/其他在 `Normalize` 报错）；`Spec.SourceRoot()` 检查 `implant/workhorse-rs/Cargo.toml`；原生模板 `c-stage0`/`asm-stub` 与 Go 解耦，可在默认 `implant_lang=rust` 下继续编译 C/ASM 自检载荷；`cmd/builder -go` 标志删除；更新 `factory_test.go`/`m10_factory_test.go`。
- Web UI：`web/src/views/PayloadsView.tsx` 构建启用提示改为 Rust/cargo 工具链，`web/dist` 重新构建。
- 保留：Phase 2 仅移除构建路径；`implant/workhorse/` Go 源码、Go 单测、`--implant-lang` 兼容字段名（值为 rust）暂留，Phase 3 决策删除。
- 验证：Windows/WSL `go build ./...`、`go vet`、`go test ./cmd/c2ctl ./cmd/teamserver ./cmd/builder ./internal/server ./internal/buildfactory` 通过；`npm run typecheck` 与 Vite 构建通过并更新 `web/dist`；WSL2 定向 e2e（Rust Workhorse）`TestM1ManualLifecycle` 198.00s、`TestM3EdgeEnvelopeLifecycle` 141.35s、`TestM5BuildFactoryAnalyzerAndCleanup` 278.59s、`TestM9BeaconShapingDirect` 102.98s、`TestM4WebGovernanceConsole` 62.66s 全部 PASS（783.60s）。`TestM5` 覆盖 Rust BuildFactory 变异/self-test/预检/清理与模板路径；`TestM4Web` 覆盖 Web 构建/预检/下载与 Rust 默认构建；`TestM3Edge`/`TestM9Beacon` 覆盖 c2ctl 默认 Rust 的 edge/beacon 塑形构建。

### Phase 3：删除 Go Workhorse 源码并全量回归（2027-01-01）

- 删除 `implant/workhorse/`（Go Workhorse 全部源码与 40 个 Go 测试文件/113 个单测）、`internal/beacon/`、`internal/coffload/`；`internal/coffload/testdata/bof_demo.o` 迁移到 `tests/e2e/testdata/bof_demo.o` 并更新 Rust 单测引用。
- `go build ./...`、`go vet ./...`、`go test -short ./...` 不再包含 Go 植入体；`go mod tidy -diff` 无变化；`Makefile` 只需现有 `rust-build`/`rust-test`；文档当前命令与路径清理（历史里程碑段落保留并标注）。
- 环境：WSL2 Ubuntu 26.04.1 安装 `wine64`（Wine 10.0）并配置 `~/.local/share/cyberstrike/wine-root/usr/lib/x86_64-linux-gnu/wine/wine` 指向系统 wine、初始化 `wineprefix2`；`rustup target add x86_64-pc-windows-gnu`；验证 Windows PE 交叉构建与 Wine 运行。
- Wine BOF 修复：`implant/workhorse-rs/src/coff.rs` Windows 加载器把 `__imp_*` 槽位从独立 `VirtualAlloc` 改为镜像分配尾部 64 KiB slot arena（保证与镜像距离在 ±2 GiB 内，避免 REL32 截断导致 Wine/其他地址布局下 BOF 崩溃）。
- 验证：Go `go build ./...`、`go vet ./...`、`go test -short ./...` 通过；Windows Rust 63/57、Linux Rust 56/51；Wine 定向用例 `TestM2WindowsNamedPipeP2P` 120.17s、`TestM2GhostStage0NativeLoader` 9.64s、`TestWindowsGhostBOF` 修复后 48.03s 均 PASS；全量 `CYBERSTRIKE_RUST_E2E=1 go test ./tests/e2e -count=1 -v -timeout 45m` 首轮 42 PASS / 1 FAIL / 0 SKIP（2291.27s），唯一失败是 `TestM1ManualLifecycle` 仍引用旧 fixture 路径；修正为 `tests/e2e/testdata/bof_demo.o` 并提交后二次完整复跑 **43 PASS / 0 FAIL / 0 SKIP**（2495.71s，约 41 分 36 秒，退出码 0）。

### 后渗透能力：`linux.driver_enum`（2027-01-01）

- Go Workhorse 已在 Phase 3 删除，本能力仅实现 Rust `src/capability/driver.rs`（`capability/mod.rs` 注册别名 `driver_enum`/`driver-enum` 并分发）：Linux 通过 `software::read_text_limited` 只读解析 `/proc/modules`（name/size/refcount/deps/state，`-` 归一化为空，type `module`，source `proc_modules`）；Windows 通过 advapi32 `RegOpenKeyExW`/`RegEnumKeyExW`/`RegQueryValueExW` 枚举 `HKLM\SYSTEM\CurrentControlSet\Services`，以 `Type & 0x0B` 过滤 kernel/filesystem/recognizer 驱动服务并读取 `DisplayName`/`ImagePath`（source `windows_drivers`）；字段截断、去重排序与 `max_items`（1..512，默认 64）截断一致，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `driver_enum_parsers_and_capability` 覆盖 `/proc/modules` 解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言驱动 ≥1 且 sources 含 `windows_drivers`）；Windows 64/58、Linux（WSL2）57/52 项 Rust 单测通过；Linux e2e `TestM10DriverEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_modules` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.disk_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/disk.rs`（`capability/mod.rs` 注册别名 `disk_enum`/`disk-enum` 并分发）：Linux 复用 `software::read_text_limited` 读取 `/proc/mounts`（八进制转义解码、只读/远端标记）与 `/proc/partitions`（分区名）；Windows 调用 kernel32 `GetLogicalDriveStringsW`/`GetDriveTypeW`/`GetVolumeInformationW` 枚举逻辑盘并读取卷文件系统/只读标志/网络盘标记；统一字段裁剪、去重、排序与 `max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `disk_enum_parsers_and_capability` 覆盖 `/proc/mounts`、`/proc/partitions` 解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言逻辑盘 ≥1 且 sources 含 `windows_drives`）；Windows 65/59、Linux（WSL2）58/53 项 Rust 单测通过；Linux e2e `TestM10DiskEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_mounts`/`proc_partitions` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.arp_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/arp.rs`（`capability/mod.rs` 注册别名 `arp_enum`/`arp-enum`/`arp` 并分发）：Linux 复用 `software::read_text_limited` 解析 `/proc/net/arp`（flags 0x2→reachable/incomplete、MAC 小写）；Windows 调用 iphlpapi `GetIpNetTable` 并解析 24 字节 `MIB_IPNETROW`（网络序 IPv4、type 映射、ifindex 标识）；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `arp_enum_parsers_and_capability` 覆盖 `/proc/net/arp` 解析、合成 Windows MIB_IPNETROW 缓冲解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言 sources 含 `windows_arp`）；Windows 66/60、Linux（WSL2）59/54 项 Rust 单测通过；Linux e2e `TestM10ArpEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_arp` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.route_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/route.rs`（`capability/mod.rs` 注册别名 `route_enum`/`route-enum`/`route` 并分发）：Linux 复用 `software::read_text_limited` 解析 `/proc/net/route`（小端十六进制 IPv4 转点分十进制、metric、default/gateway/direct 类型）；Windows 调用 iphlpapi `GetIpForwardTable` 并解析 56 字节 `MIB_IPFORWARDROW`（网络序 IPv4、ifIndex、Metric1）；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `route_enum_parsers_and_capability` 覆盖 `/proc/net/route` 解析、合成 Windows MIB_IPFORWARDROW 缓冲解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言 sources 含 `windows_routes`）；Windows 67/61、Linux（WSL2）60/55 项 Rust 单测通过；Linux e2e `TestM10RouteEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_route` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.module_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/modules.rs`（`capability/mod.rs` 注册别名 `module_enum`/`module-enum`/`modules` 并分发）：Linux 读取并聚合 `/proc/<pid>/maps`（仅绝对路径、16 MiB 上限、`base_address`/映射跨度 `size_bytes`、source `proc_maps`）；Windows 使用 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)` + `Module32FirstW`/`Module32NextW` 解析 `MODULEENTRY32W`（source `windows_modules`）；`pid=0` 表示当前进程；统一字段裁剪、去重排序、`pid`/`max_items` 参数校验与截断。
- 测试：Rust `module_enum_parsers_and_capability` 覆盖 maps 聚合解析、排序截断去重、非法参数与能力调用（Windows 实机断言模块 ≥1 且 sources 含 `windows_modules`）；Windows 68/62、Linux（WSL2）61/56 项 Rust 单测通过；Linux e2e `TestM10ModuleEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_maps` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.interface_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/interface.rs`（`capability/mod.rs` 注册别名 `interface_enum`/`interface-enum`/`ifconfig` 并分发）：Linux 通过 libc `getifaddrs` 聚合接口（IPv4/IPv6 地址与 netmask 前缀长度、AF_PACKET MAC、IFF_UP/IFF_LOOPBACK），读取 `/sys/class/net/<if>/mtu`；非 Linux 返回 `supported:false`；统一字段裁剪、地址去重排序、接口排序与 `max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `interface_enum_parsers_and_capability` 覆盖前缀长度计算、终态化排序截断/地址去重、非法参数与能力调用（Linux 断言接口≥1 且 sources 含 `getifaddrs`，非 Linux 断言 supported=false）；Windows 69/63、Linux（WSL2）62/57 项 Rust 单测通过；Linux e2e `TestM10InterfaceEnumCapability` 验证低噪声无审批 COMMITTED 与 `getifaddrs`/`lo`；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.dns_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/dns.rs`（`capability/mod.rs` 注册别名 `dns_enum`/`dns-enum`/`dns` 并分发）：Linux 解析 `/etc/resolv.conf`（nameserver/search/domain/options）与 `/etc/hosts`；Windows 读取系统 hosts 文件并通过 advapi32 枚举 `Tcpip\Parameters\Interfaces` 注册表中的 NameServer/DhcpNameServer/Domain/DhcpDomain/SearchList；统一排序/去重/截断、`max_items`（1..512，默认 64）同时作用于各列表，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `dns_enum_parsers_and_capability` 覆盖 resolv.conf/hosts/nameserver 列表解析、终态化排序截断去重、非法参数与能力调用（Windows 实机断言 hosts_file 来源并读取注册表 DNS 配置）；Windows 70/64、Linux（WSL2）63/58 项 Rust 单测通过；Linux e2e `TestM10DNSEnumCapability` 验证低噪声无审批 COMMITTED 与 hosts_file/resolv_conf 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.unix_socket_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/unix_socket.rs`（`capability/mod.rs` 注册别名 `unix_socket_enum`/`unix-socket-enum`/`unix_sockets` 并分发）：Linux 解析 `/proc/net/unix` 的命名套接字（跳过匿名/表头，支持 `@` 抽象套接字，Type 映射与 RefCount/Flags/St/Inode 规范化），source `proc_net_unix`；非 Linux 返回 supported=false；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `unix_socket_enum_parsers_and_capability` 覆盖解析、匿名跳过、抽象套接字、排序截断去重、非法参数与能力调用（Linux 断言 sources 含 `proc_net_unix`，非 Linux 断言 supported=false）；Windows 71/65、Linux（WSL2）64/59 项 Rust 单测通过；Linux e2e `TestM10UnixSocketEnumCapability` 验证低噪声无审批 COMMITTED 与 `proc_net_unix` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.systemd_unit_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/systemd.rs`（`capability/mod.rs` 注册别名 `systemd_unit_enum`/`systemd-unit-enum`/`systemd_units` 并分发）：Linux 只读扫描 `/etc/systemd/system`、`/run/systemd/system`、`/usr/lib/systemd/system`、`/lib/systemd/system`（source `etc`/`run`/`usr_lib`/`lib`，按此优先级按单元名去重，每目录最多 4096 项，普通文件 ≤256 KiB），仅收录 `service`/`timer`/`socket`/`mount`/`path`/`automount`；解析 `[Unit] Description`、`[Service] ExecStart`（多条以 ` ; ` 连接）/`User`、`[Install] WantedBy`/`RequiredBy`（去重空格连接），支持反斜杠续行与 `#`/`;` 注释；非 Linux 返回 `{supported:false, os, note}`；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `systemd_unit_enum_parsers_and_capability` 覆盖单元文件解析/续行/多 ExecStart、终态化排序截断去重、非法参数与能力调用；Windows 72/66、Linux（WSL2）65/60 项 Rust 单测通过；Linux e2e `TestM10SystemdUnitEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与单元来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.suid_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/suid.rs`（`capability/mod.rs` 注册别名 `suid_enum`/`suid-enum`/`suid` 并分发）：Linux 只读扫描 `/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`、`/usr/local/bin`、`/usr/local/sbin`（source `usr_bin`/`usr_sbin`/`bin`/`sbin`/`usr_local_bin`/`usr_local_sbin`，目录 canonicalize 去重避免合并符号链接重复，每目录最多 4096 项），仅 `lstat` 普通文件并按 mode `04000`/`02000` 识别 setuid/setgid，解析 `/etc/passwd`、`/etc/group` 映射 owner/group（缺失回退数字），mode 为 4 位八进制字符串，`sources` 仅记录实际命中目录；非 Linux 返回 `{supported:false, os, note}`；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `suid_enum_parsers_and_capability` 覆盖 passwd/group 映射解析、终态化排序截断去重、非法参数与能力调用；Windows 73/67、Linux（WSL2）66/61 项 Rust 单测通过；Linux e2e `TestM10SuidEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与 `usr_bin` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.sysctl_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/sysctl.rs`（`capability/mod.rs` 注册别名 `sysctl_enum`/`sysctl-enum`/`sysctl` 并分发）：Linux 只读递归扫描 `/proc/sys`（目录深度 ≤6、每目录 4096 项、文件 ≤4 KiB、全局 8192 项，路径 `/`→`.` 键名小写，source `proc_sys`），解析 `/etc/sysctl.conf`（source `sysctl_conf`）与 `/etc/sysctl.d/*.conf`（最多 64 文件，source `sysctl_d`；单行 `key = value`/`key=value`、忽略空行与 `#`/`;` 注释、剥离 `-` 前缀、键 `/`→`.` 小写化），`sources` 仅记录实际产生条目的来源；非 Linux 返回 `{supported:false, os, note}`；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `sysctl_enum_parsers_and_capability` 覆盖 sysctl.conf 解析、临时 proc_sys 目录递归扫描、终态化排序截断去重、非法参数与能力调用；Windows 74/68、Linux（WSL2）67/62 项 Rust 单测通过；Linux e2e `TestM10SysctlEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与 `proc_sys` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.pam_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/pam.rs`（`capability/mod.rs` 注册别名 `pam_enum`/`pam-enum`/`pam` 并分发）：Linux 只读解析 `/etc/pam.d/*`（最多 128 文件、单文件 ≤256 KiB、跳过隐藏文件，source `pam_d`，service 取文件名）与 `/etc/pam.conf`（旧式 `service type control module [args]`，source `pam_conf`）；支持 `auth`/`account`/`password`/`session` 类型（剥离旧式 `-` 前缀小写化）、方括号复合 control 与参数，忽略空行/`#` 注释、跳过 `@include` 等非标准行，`sources` 仅记录实际产生规则的来源；非 Linux 返回 `{supported:false, os, note}`；统一字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `pam_enum_parsers_and_capability` 覆盖 pam.d/pam.conf 解析、复合 control、终态化排序截断去重、非法参数与能力调用；Windows 75/69、Linux（WSL2）68/63 项 Rust 单测通过；Linux e2e `TestM10PamEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与 `pam_d` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.kernel_config_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/kernel_config.rs`（`capability/mod.rs` 注册别名 `kernel_config_enum`/`kernel-config-enum`/`kconfig` 并分发）：Linux 只读优先读取并解压 `/proc/config.gz`（压缩 ≤1 MiB、解压 ≤4 MiB，source `proc_config_gz`），不可用时回退 `/boot/config-<uname release>` 与按名排序的 `/boot/config*`（普通文件 ≤4 MiB，source `boot_config`，取首个解析出条目的文件）；解析 `CONFIG_*` 行（`# CONFIG_X is not set` 归一化为 `"n"`），字段裁剪、去重排序、`max_items`（1..512，默认 64）截断，未知参数由 `Params::reject_unknown` 拒绝；非 Linux 返回 `{supported:false, os, note}`。
- 测试：Rust `kernel_config_enum_parsers_and_capability` 覆盖配置行解析、gzip 解压解析、非法 gzip 返回空、终态化排序截断去重、非法参数与能力调用；Windows 76/70、Linux（WSL2）69/64 项 Rust 单测通过；Linux e2e `TestM10KernelConfigEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与 `proc_config_gz` 来源；Go 契约/治理/报告单测通过。

### 后渗透能力：`linux.container_enum`（2027-01-01）

- 仅 Rust 实现 `src/capability/container.rs`（`capability/mod.rs` 注册别名 `container_enum`/`container-enum`/`container` 并分发）：Linux 只读检查 `/proc/self/cgroup` 运行时标记（docker/kubepods/kubernetes/containerd/libpod/podman/crio，source `proc_cgroup`）、标记文件 `/.dockerenv`（`dockerenv`）与 `/run/.containerenv`（`containerenv`）、`/run/systemd/container` 规范化（`systemd_container`）；探测 containerd/crio/docker/podman Unix 套接字存在性（仅 `symlink_metadata`，不连接）；`containerized` 由 indicators 非空推导，`sources` 仅记录产生指示的来源；非 Linux 返回 `{supported:false, os, note}`；指示按 `(source,path,detail)` 去重排序并按 `max_items`（1..512，默认 64）截断，套接字按 `(runtime,path,exists)` 去重排序，未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `container_enum_parsers_and_capability` 覆盖 cgroup 标记解析、运行时名称规范化、终态化排序截断去重、空指示 containerized=false、非法参数与能力调用；Windows 77/71、Linux（WSL2）70/65 项 Rust 单测通过；Linux e2e `TestM10ContainerEnumCapability` 验证非法参数拒绝、低噪声无审批 COMMITTED 与字段/标记文件来源；Go 契约/治理/报告单测通过。

### 隐蔽基线：首次回连延迟 `checkin_delay`（2027-01-01）

- `provision.ImplantConfig.CheckinDelaySec`（JSON `checkin_delay_sec`，`MaxCheckinDelaySec=3600`）与 Rust `ImplantConfig.checkin_delay_sec`/`checkin_delay()`：校验 0..3600；`main()` 在 kill-date 检查后、首次 `Client::new`/握手前 `tokio::time::sleep`，`--self-test` 提前返回不等待，仅启动等待一次，不改变重连退避/睡眠/心跳。
- 入口：`c2ctl build`/`implant enroll --checkin-delay-sec`、BuildFactory `Spec.CheckinDelaySec`（YAML/JSON `checkin_delay_sec`）、Web `/api/web/build`/`/api/web/preflight` 与 `PayloadsView` 输入；写入嵌入配置与 payload lineage。
- 测试：Go `provision`/`buildfactory`/`server` 单测、Rust `config_checkin_delay_default_and_bounds`（Windows 78/72、Linux 71/66）、Linux e2e `TestM10CheckinDelayConfig`（700ms 无 ONLINE、2s 延迟上线、whoami COMMITTED）。

### 隐蔽基线：Drip Loading 与细粒度内存账本（2027-01-02）

- 配置 `drip_delay_ms`（0..1000 ms，默认 0）：Go `provision.ImplantConfig`/`MaxDripDelayMs`、BuildFactory `Spec.DripDelayMs`、`c2ctl build`/`implant enroll --drip-delay-ms`、Web build/preflight 与 `PayloadsView`；Rust `ImplantConfig` 校验、`main()` 配置全局 `drip` 延迟、BOF 隔离子进程通过 `HelperRequest.drip_delay_ms` 继承。
- Rust `drip.rs`：`copy_with_drip`/`copy_with_global_drip`（64 KiB 分片拷贝，片间 sleep，0 时单次拷贝）、`maybe_pause`；BOF-PE/COFF（Windows VirtualAlloc 与 Unix mmap）的头部/节拷贝与保护翻转使用 drip。
- Rust `memledger.rs`：线程安全区段账本（`id/base/size/tier/policy/tag`），`register_region`/`unregister_region`/`snapshot`/`find_containing`/`stats`；BOF-PE（`bof_pe`）与 COFF（`coff_bof`）以 `CodeModule/DeepEncrypt` 登记，错误路径/`Module::close`（清零释放后）/`Drop` 注销。
- 原生 Ghost：`ghost_abi.h` 的 `ghost_stage1_api_t` 新增 `Sleep`；Stage-0 填充 `api.Sleep`；`ghostbuild.Options.DripDelayMs` 校验 ≤1000 并注入 `-DCS_GHOST_DRIP_DELAY_MS`/`-DCS_GHOST_DRIP_CHUNK_BYTES=65536u`；Stage-1 `cs_write_all` 以 64 KiB 分片写核心并在片间调用 `api->Sleep(delay)`（0 不调用）。
- 测试：Go `provision`/`buildfactory`/`ghostbuild`（`TestDripDelayValidationAndStage1Flags`、原生链 `DripDelayMs=1`）/`server`；Rust `config_drip_delay_default_and_bounds`、`drip_chunked_copy_and_memory_ledger`；Windows Rust 80/74、Linux（WSL2）73/68；Linux e2e `TestM10CheckinDelayConfig` 增补 `--drip-delay-ms 25`。

### 隐蔽基线：SleepMask 代码页/堆保护与安全点门控（2027-01-02）

- `safepoint.rs`：`SleepTier::{Active,Light,Deep}`、`classify`、`WorkerGuard`（`TaskRuntime::spawn` 每个任务持有）、`begin_sleep`/`begin_sleep_with` 50ms 静默等待与超时/并发降级、`SleepPermit` RAII 维护 `DEEP_ACTIVE`；主循环 idle sleep 仅 Deep 许可执行深层保护，L1/L2 不做页翻转。
- `memcloak.rs`：`SecretPage` 页对齐隔离堆页（mmap/VirtualAlloc、mlock/VirtualLock、Linux MADV_DONTDUMP，`memledger` Secret/DeepEncrypt/ReadWrite 注册，`PROT_NONE`/`PAGE_NOACCESS` 遮蔽与恢复，Drop 零化+释放+注销）；`CodeCloak` 对 parked CodeModule/DeepEncrypt 统一保护区段执行 XChaCha20-Poly1305 原地加密/恢复（临时密钥 ProtectedKey、tag 区段外、AAD `cyberstrike/workhorse/sleepmask/code/v1`、失败回滚、Drop 兜底）。
- `sleepmask.rs`：`SleepGuard` sealed state 迁入 `SecretPage`，`cloak_for_deep_sleep`/`uncloak_deep` 协同 secret page 与 CodeCloak，`rotate` 在遮蔽中临时恢复 secret page 后重新遮蔽，`restore`/Drop 先解除遮蔽。
- `memledger.rs`：新增 `RegionProtect` 与 `parked`；BOF/BOF-PE/COFF 仍为 Mixed/parked=false，活跃代码不被遮蔽。
- 测试：Rust 新增 `sleepmask_deep_cloak_safepoint_and_memcloak`；Windows 81/75、Linux（WSL2）74/69；Linux e2e `TestM10CheckinDelayConfig` + `TestM8ConcurrentTasksKeepBeaconResponsive` 通过。边界：主二进制 `.text` 自加密未启用（多线程 tokio 运行时）；CodeCloak 目前仅对显式 parked 统一保护区段生效。

### 隐蔽基线：纯内存反射 Ghost/ELF 加载（2027-01-02）

- **Windows**：`implant/ghost/stage1/stage1.c` 改为进程内反射 PE64 加载器：解密核心后 Drip 分片拷贝头/节、DIR64/HIGHLOW 重定位、解析导入（LoadLibraryA/GetProcAddress）、`CreateThread` IAT hook + 每线程扩展 TEB TLS 数组/`_tls_index=1024`/线程退出恢复原 TEB TLS 指针 + TLS 回调、`RtlAddFunctionTable`、W^X 节与只读头、`FlushInstructionCache`、直接调用核心入口；不再写临时 EXE。`ghost_abi.h`/Stage-0 增加 `VirtualProtect`/`FlushInstructionCache`/`LoadLibraryA`/`GetProcAddress`/`CreateThread`/`GetCurrentProcess`/`VirtualQuery` 函数指针。
- **Linux memfd ELF**：新增 `implant/ghost/loader-linux/` Go loader 与 `internal/ghostbuild.BuildLinux`：读取 `/proc/self/exe` 附加的 `[CSGHOST1 flags=1 header][sealed core ELF][CSGHOSTF footer]`，按 env binding 或嵌入 lab 主密钥派生 K2，AES-256-GCM 解密校验 ELF x86-64，Drip 分片写入 `memfd_create` 匿名 fd，通过 `/proc/self/fd/N` exec；不落磁盘临时文件，失败静默退出。`c2ctl build --ghost-native --goos linux --goarch amd64` 选择 `BuildLinux`；`rustbuild.ValidateTarget` 允许 windows/linux amd64。
- **修复**：`capability/dns.rs` `parse_hosts_file` 改为所有平台编译（修复 Windows release 构建失败）。
- **测试**：`internal/ghostbuild` Windows 测试核心带 `__thread`+`CreateThread` 并断言 `tls=77 thread=77`、无临时文件；`TestGhostLinuxMemfdBuildAndRun`（WSL）覆盖构建/环境绑定/无临时文件/篡改；opt-in Rust e2e 在 Windows（210.75s）与 Linux（141.28s）均含真实 `--ghost-native` 核心上线并执行 `linux.whoami`；Rust Windows 81/75、Linux 74/69。
- **边界**：Windows 加载器非完整 OS loader（无 delay import/CFG/CET/非 hook 线程 TLS，映像常驻）；Linux 当时为 memfd+`/proc/self/fd/N` exec（后续第二十二批已升级为 sealed memfd + dlopen 同进程 ELF 反射、可选核心 `.text` 深睡自加密；`current_exe()` 保持包装器路径）；依赖 mingw/Go 工具链。

### 隐蔽基线：模块仓库加密存取与受治理派发（2027-01-02）

- **契约**：`proto/cyberstrike/v1/plugin.proto` 增量 `DispatchModulePackageRequest`（`package_id`/`session_id`/`idempotency_key`/`trace_id`/`envelope_id`/`fencing_token`/`force`/`args` bytes ≤1 MiB/`timeout_ms` 仅 coff_bof 1..600000/`params_json` 仅 bytecode ≤256 KiB/`max_steps` 仅 bytecode 1..1000000）与 `DispatchModulePackageResponse`（`Task`/`ModulePackage`）；`control.proto` 新增 `DispatchModulePackage` RPC 并映射 Connect-JSON；`gen/go`、`web/src/gen` 与 Rust `generated/cyberstrike.v1.rs` 同步再生成。`internal/module.RuntimeCapability` 将 `coff_bof`→`linux.bof`、`bof_pe`→`linux.bof_pe`、`bytecode`→`linux.bytecode`，`reflective_pe`/`native` 明确拒绝。
- **服务端派发**：`internal/server/control_module_dispatch.go` 实现 `DispatchModulePackage`：会话 `metadata_json` 新增 `os_family`（会话平台校验 os/arch；旧会话回退解析 Host 节点 props）；校验包 ACTIVE、项目可见性与同 VRF 绑定；重新加载 Blob 制品（信封模式加密落盘）并核对 SHA-256/大小、重新解析严格 manifest 与已存元数据一致性、`capability_ids` 覆盖目标能力、`extra_dll_imports` 被能力声明覆盖；配置 `capabilityPubKey` 时重新验签（无公钥时有签名包 fail-closed，unsigned lab 包可派发）；将制品作为 `coff_base64`/`pe_base64`/`bytecode_base64` 注入对应能力参数并经 `CreateTask` 走策略/RoE/HITL/租约/速率锁/审计。响应剥离 `Task.params`，服务端明文缓冲用后清零；审计 `module.package.dispatch` 与 outbox `module.package.dispatched`（aggregate type task）只记元数据且幂等回放不重复。
- **操作面与验证**：`c2ctl module run <package_id> --session ...`（`--arg`/`--args`/`--args-file`/`--args-base64` 互斥，`--timeout-ms`/`--params`/`--max-steps`/`--envelope`/`--force`/`--wait`）；Web `GovernanceView` 新增「模块仓库」tab（列表/筛选/派发/删除，`#/governance/modules`）并重建 `web/dist`。单测 `internal/server/control_module_dispatch_test.go`、`cmd/c2ctl/module_test.go`、`internal/module` 映射；Linux e2e `TestM10ModuleRepositoryDispatch` 在真实 Teamserver + Rust Workhorse 上发布 bytecode 模块并派发执行返回 VM 42（57.02s）。边界：制品以内联 base64 任务参数存储/下发（与现有 BOF 契约一致，任务参数仍可通过 `GetTask`/`ListTasks` 读取，信封模式由 SQLite 加密保护）；无仓库下载/离线安装/`module pack`/依赖解析/版本升级回滚/`reflective_pe` 与 `native` 运行时/异步模块任务；Web 不提供在线签名/上传发布。

### 隐蔽基线：BOF 进程内崩溃隔离与异步 Sensor Job（2027-01-02）

- **Windows VEH 崩溃隔离**（`src/crashguard.rs`）：`AddVectoredExceptionHandler` 捕获致命异常（访问违例/页内错误/非法指令/特权指令/数组越界/整数除零与溢出/浮点致命异常/未对齐/堆损坏）；线程局部 `GuardSlot` 以 `#[repr(C, align(16))]` 保证 `CONTEXT` 16 字节对齐（未对齐在优化构建中 `RtlCaptureContext` 会崩溃），在 `run_guarded` 活动帧内调用 `RtlCaptureContext`（不得在提前返回的闭包帧中捕获），VEH 中 `RtlRestoreContext` 恢复后返回 `CrashReport`。`linux.bof` 新增 `in_process`（默认 false；Windows/amd64 支持；tokio 互斥串行；加载在守卫外，`module.close` 清零释放、输入 data/args 清零；崩溃 `PLUGIN_CRASHED`；非 Windows INVALID_PARAMS）；子进程 helper 崩溃/畸形响应也映射 `PLUGIN_CRASHED`；`linux.bof_pe` 导出调用包入守卫；`c2ctl bof --in-process`。
- **异步 BOF 作业**（`src/bof_job.rs` + `beacon.rs` sink + `bof.rs` 流式 helper）：新能力 `linux.bof_async`（总数 61；action=start/poll/stop/list；高噪声 AI 禁用，人工默认 `PENDING_APPROVAL`）；helper 以 `CS_WORKHORSE_BOF_STREAM=1` 输出 JSONL `output`（≤16 KiB 分片）/`done`；`BeaconContext::new_with_sink` 在 `BeaconPrintf`/`BeaconOutput` 时调用 sink；父进程最多 8 活动/32 历史作业、1 MiB 输出截断、deadline/stop kill child、状态 RUNNING/COMPLETED/FAILED/STOPPED、Struct 结果和 list 摘要；未知 job NOT_FOUND。
- **测试**：Rust `bof_in_process_veh_crash_containment_and_bof_pe_crash`（正常/崩溃/恢复/streaming sink/BOF-PE 崩溃与恢复）在 debug、opt-level=3 与 release LTO 下通过；Windows 82/76、Linux 74/69；Go capability/task/report 测试；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` PASS 17.07s（真实 release Workhorse 流式 Beacon 输出、spin stop、in_process 崩溃返回 PLUGIN_CRASHED 后会话存活）；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 69.71s（start/poll/stop/超时/list/缺失 job）。
- **边界**：Linux 仍为子进程隔离；in_process 不处理栈溢出/未列异常/已损坏状态且加载清理在守卫外、串行执行；异步作业状态仅进程内（重启丢失）、输出 1 MiB 截断、流式 Beacon 仅 Windows、stop/超时只杀直接 helper 子进程、未接服务端 Job 注册表与传感器自动重启、无自动 footprint cleanup。

### 后渗透能力：`linux.file_cap_enum`（2027-01-02）

- 仅 Rust 实现 `src/capability/file_cap.rs`（`capability/mod.rs` 注册别名 `file_cap_enum`/`file-cap-enum`/`filecaps`/`getcap` 并分发）：Linux 只读扫描六个标准可执行目录（canonicalize 去重、每目录最多 4096 项、仅普通文件），`libc::getxattr` 读取 `security.capability` 并按 `vfs_cap_data` rev1/2/3 解析（effective 标志、32/64 位 permitted/inheritable、rev3 rootid），映射 0..40 capability 名称（未知位 `cap_<n>`），输出 `{path, source, capabilities, inheritable, effective, root_id, raw}` 与 `sources/count/truncated`；字段截断、去重排序、`max_items`（1..512，默认 64）截断；非 Linux 返回 `supported:false`；未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `file_cap_enum_parsers_and_capability` 覆盖 rev1/2/3 xattr、64 位位图、未知高位、畸形/未知 flag 拒绝、终态排序截断去重与能力调用；Windows 83/77、Linux（WSL2）75/70 项 Rust 单测通过；Linux e2e `TestM10FileCapEnumCapability` PASS 66.61s；Go 契约/治理/报告单测通过。边界：仅固定六目录顶层、不跟随符号链接；仅 `security.capability` xattr；只读无 footprint；超出 16 KiB 内联阈值转存 Artifact。

### 后渗透能力：`linux.sudoers_enum`（2027-01-02）

- 仅 Rust 实现 `src/capability/sudoers.rs`（`capability/mod.rs` 注册别名 `sudoers_enum`/`sudoers-enum`/`sudoers` 并分发）：Linux 只读解析 `/etc/sudoers`（source `sudoers`）与 `/etc/sudoers.d/*`（source `sudoers_d`；跳过隐藏/含 `.`/`~` 文件，最多 64 个，普通文件 ≤256 KiB），逻辑行续行（最多 16）、`#include`/`#includedir`/`@include`/`@includedir`（kind include）、引号外注释剥离并保留 `#<uid>` 规则；解析 Defaults（kind default）、四类 Alias（kind alias）与规则 `subject host=(runas) [tags] command`（kind rule，识别常见 sudo 标签与相邻组合）；字段截断、去重排序、`max_items`（1..512，默认 64）截断；非 Linux 返回 `supported:false`；未知参数由 `Params::reject_unknown` 拒绝。
- 测试：Rust `sudoers_enum_parsers_and_capability` 覆盖 Defaults/别名/规则/标签/续行/include/注释/`#uid`/排序截断去重/非法参数与能力调用；Windows 84/78、Linux（WSL2）76/71 项 Rust 单测通过；Linux e2e `TestM10SudoersEnumCapability` PASS 67.80s；Go 契约/治理/报告单测通过。边界：只读配置解析，不展开 include/别名，不执行 sudo/visudo；不可读文件跳过；只读无 footprint；超出 16 KiB 内联阈值转存 Artifact。

### 隐蔽基线：运行期环境守卫 `env_guard`（2027-01-02）

- 默认关闭（`off`）；配置字段 `env_guard` 取 `off|debugger|sandbox|strict`，构建/血缘/Web 全链路（`c2ctl build`/`implant enroll --env-guard`、BuildFactory `Spec.EnvGuard`、`/api/web/build`/`/api/web/preflight`、`PayloadsView` 下拉）。
- `src/envguard.rs` 在 `--self-test` 后、`checkin_delay` 与网络连接前运行一次；命中即静默退出（状态 0、无输出）。`debugger` 检测调试器/跟踪器（Windows `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`；Linux `TracerPid` 含各线程）；`sandbox` 叠加分析工具进程（Toolhelp/`/proc/*/comm` 有限名单）；`strict` 再叠加 CPUID/DMI 虚拟化与 Linux 容器标记。`evaluate` 为纯函数，阈值与解析 helper 单测覆盖。
- 测试：Rust `config_env_guard_modes_and_detection`；Windows 85/79、Linux（WSL2）77/72 项 Rust 单测通过；Linux e2e `TestM10CheckinDelayConfig` 增补 `--env-guard sandbox`/非法值拒绝（PASS 65.53s）；WSL2 以 `strict` 配置实机验证静默退出 rc=0 且无输出。边界：仅启动时尽力而为，非主动反调试/反虚拟机，不提供 AMSI/ETW/indirect syscall/栈欺骗；自检跳过守卫；Windows 无容器标记；命中不写审计/网络事件；启用与模式记录于 payload build spec/lineage。

### 隐蔽基线：Linux 进程内 BOF 崩溃隔离（2027-01-02）

- `src/crashguard.rs`：Linux amd64 使用 `sigaction`（`SA_SIGINFO | SA_NODEFER`）注册 SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT 处理器；线程局部 16 字节对齐 `GuardSlot` 保存 `libc::ucontext_t`、active/recovered、信号号与故障 RIP。`run_guarded` 在活动帧内 `getcontext` 捕获成功后置 active；处理器记录信号与 `ucontext.uc_mcontext.gregs[REG_RIP]` 后 `setcontext` 恢复；非守卫线程/已恢复状态的崩溃走 `signal(SIG_DFL)`+`raise`+`_exit`；Linux `CrashReport` 输出 `signal N at 0x...`，映射 `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED`。
- `src/bof.rs`：`run_in_process_guarded` 新增 Linux 分支（无 resolver、空输出、`module.close()` 清零释放仍在守卫外）；`linux.bof in_process` 支持 Windows/Linux amd64，其他平台 `INVALID_PARAMS`；tokio 互斥串行与 data/args 清零保持不变；`c2ctl bof --in-process` 帮助更新。
- 测试：Rust `bof_in_process_linux_signal_guard`；Linux e2e `TestM10BofAsyncJobLifecycle` 增补 release Workhorse 下 `bof_crash.o in_process:true` → `PLUGIN_CRASHED`+`signal 11`、`linux.whoami` COMMITTED、`bof_demo.o in_process:true` COMMITTED 15（PASS 142.76s）。Windows 85/79、Linux（WSL2）78/73 项 Rust 单测通过；Go `cmd/c2ctl`、`go vet`/`go build`、`go test -short ./...` 通过。边界：仅捕获守卫期间的同步致命信号，不处理栈溢出（无独立信号栈）或已损坏进程状态；非守卫线程崩溃仍终止；`linux.bof_pe` 仍仅 Windows；Linux 进程内 BOF 空输出、全局串行；`linux.bof_async` 未接服务端 Job 注册表。

### 隐蔽基线：异步 BOF 作业接入服务端 Job 注册表（2027-01-02）

- `internal/task/engine.go`：`ResultEvent`/`ResultObserver`/`SetResultObserver`；`HandleResults` 提交后事务外回调观察者（唯一写者互斥下安全），重复/回放结果不重复事件。
- `internal/server/jobs_bof.go`：`observeTaskResult` 从 `linux.bof_async` 的 Struct 结果同步 `bofjob-*` 作业：start 注册服务端 Job（kind `bof_async`、VRF/操作者/trace 元数据）；poll/stop 映射 COMPLETED/STOPPED→CANCELLED/FAILED 并结束 Job；非法 job_id 忽略；重复终态不重复 `job.closed`。`stopBofAsyncJob` 为 `CancelJob` 回调，创建受治理 `linux.bof_async action=stop` 任务（HUMAN、priority 1、Force=true 人工 OPSEC 语义；RoE/归档项目仍拒绝），Job 先 CANCELLING 后随 stop 结果转 CANCELLED。Web `JobsTab` 标签「异步 BOF」；`c2ctl jobs list --kind bof_async`/`jobs kill`。
- 测试：Go `TestHandleResultsObserverRunsAfterCommit`、`TestBofAsyncTaskResultsRegisterAndUpdateServerJobs`；Linux e2e `TestM10BofAsyncJobLifecycle` 增补注册表状态同步与 `jobs kill` 取消（PASS 23.01s）。边界：服务端 Job 仍内存态且仅靠 start/poll/stop 任务结果更新（无周期对账，未再 poll 的超时/完成作业可能暂显 RUNNING）；不跟踪输出字节/流式输出；取消依赖人工 Force 且不能绕过 RoE/归档项目限制；Teamserver/Workhorse 重启后状态丢失；无传感器自动重启。

### 隐蔽基线：Ghost 反射加载器 delay-import 解析（2027-01-02）

- `implant/ghost/stage1/stage1.c`：`cs_resolve_delay_imports` 在普通导入解析后、TLS/节保护前调用；遍历目录 13 的 32 字节 `ImgDelayDescr`（按目录大小、全零停止），要求 `dlattrRva`，校验 DLL 名/表边界，`LoadLibraryA` 后写入 `rvaHmod`，遍历 INT 条目 `GetProcAddress` 填充 delay IAT（含 `CreateThread` hook 登记）；不调用 `__delayLoadHelper2`，畸形/越界 fail-closed。
- 测试：`internal/ghostbuild/build_test.go` `TestGhostNativeDelayImportResolution` 用 `dlltool -y` 生成 delay import 库并校验 PE 数据目录 13，经 Ghost 原生包装真实运行断言 `delay-import-ok:42`；WinLibs MinGW（GCC 16/binutils 2.47）PASS 3.97s，完整 `internal/ghostbuild` Windows 14.36s、WSL 3.30s，`go vet`/`go build` 通过；Rust 未改。边界：仅 RVA 描述符急切解析；无 VA 描述符、`__delayLoadHelper2`、`rvaBoundIAT`/`rvaUnloadIAT`、运行时卸载；helper DLL 需可按标准搜索路径加载；解析失败 fail-closed；CFG/CET 注册、非 hook 线程 TLS、loader 通知与常驻映像仍未实现。

### 隐蔽基线：Windows 间接系统调用层 `indirect_syscall`（2027-01-02）

- 配置 `indirect_syscall`（默认 false）全链路贯通（provision/buildfactory/c2ctl/Web PayloadsView/构建 spec/血缘）。
- `src/syscalls.rs`（Windows）：`configure` 在 amd64 解析 ntdll `NtAllocateVirtualMemory`/`NtProtectVirtualMemory`/`NtFreeVirtualMemory` 的 SSN（`4C 8B D1 B8` 存根或 `mov eax,imm32`+附近 `syscall` 回退）与 `.text` 中 `0F 05 C3` gadget；在私有 RW 页生成 `mov r10,rcx; mov eax,ssn; jmp [rip+0]; dq gadget` 存根并翻 RX，缓存 OnceLock；`alloc_rw`/`protect_mem`/`free_mem` 启用时走 Nt 存根，否则/失败回退原生 Virtual* API；`indirect_self_test()` 覆盖 Nt 分配/保护/释放往返。`coff.rs`/`pe.rs` Windows 加载器改走这些封装。
- 测试：Rust `config_indirect_syscall_default_and_parse`、`windows_indirect_syscall_memory_and_loader`；Windows 87/81、Linux 79/74；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` 以 `--indirect-syscall` 运行真实 release Workhorse PASS 125.89s；Go/Web 测试通过。边界：仅 Windows/amd64 的 BOF/BOF-PE 加载器内存操作；默认关闭；SSN 依赖标准 ntdll 存根（hook/异常时回退原生 API，无 unhook/新映射）；不做调用栈欺骗、参数伪造或直接 syscall 指令；其他能力仍用常规 Win32 API；无额外交互日志，启用状态记录在构建 spec/血缘。

### 隐蔽基线：Windows 用户态遥测规避 `telemetry_evasion`（2027-01-02）

- 配置 `telemetry_evasion`（默认 false）全链路贯通（provision/buildfactory/c2ctl/Web PayloadsView/构建 spec/血缘）。
- `src/telemetry_evasion.rs`（Windows/amd64）：`apply()` 修补 ntdll 的 `EtwEventWrite`/`EtwEventWriteEx`/`EtwEventWriteFull`/`EtwEventWriteString`/`EtwEventWriteTransfer` 首字节为 `33 C0 C3`（`xor eax,eax; ret`）；仅当 `amsi.dll` 已加载时修补 `AmsiScanBuffer`/`AmsiScanString`/`AmsiOpenSession` 为 `B8 57 00 07 80 C3`（`E_INVALIDARG`）；`VirtualProtect` 临时开放写权限、恢复原保护并 `FlushInstructionCache`；返回 `Applied { etw, amsi }` 计数且幂等。`main()` 在 `--self-test`/env_guard/kill-date 后、`checkin_delay` 与网络前调用。
- 测试：Rust `config_telemetry_evasion_default_and_parse`、`windows_telemetry_evasion_patches_etw`；Windows 89/83、Linux 80/75；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` 以 `--indirect-syscall --telemetry-evasion` 运行真实 release Workhorse PASS 83.46s；Go/Web 测试通过。边界：仅 Windows/amd64、默认关闭；仅进程内用户态 ETW 写出与已加载 AMSI 的首字节修补，不涉及内核/provider/ETW 会话，不强制加载 amsi.dll；可能被完整性校验/EDR 监控 VirtualProtect 发现；无新映射 ntdll/unhook/调用栈欺骗；自检跳过；无日志/审计，启用记录在构建 spec/血缘。

### 隐蔽基线：Windows ntdll 导出入口去钩子 `api_unhook`（2027-01-02）

- 配置 `api_unhook`（默认 false）全链路贯通（provision/buildfactory/c2ctl/Web PayloadsView/构建 spec/血缘）。
- `src/api_unhook.rs`（Windows/amd64）：读取 System32\ntdll.dll 干净副本并解析 PE32+；比较加载 ntdll `TimeDateStamp`（不一致 no-op）；解析导出目录（上限 65536、边界检查、跳过 forwarded export），对唯一函数 RVA 在干净可执行节映射文件偏移并比较入口 32 字节，差异时 `VirtualProtect` 写回、恢复保护、`FlushInstructionCache`；返回 `Applied{exports_checked,restored}`。`main()` 在 `--self-test`/env_guard/kill-date 后、`telemetry_evasion` 前、`checkin_delay`/网络前调用；`self_test()` 临时 NOP 标记罕见导出再验证恢复。
- 测试：Rust `config_api_unhook_default_and_parse`、`windows_api_unhook_restores_ntdll_export`；Windows 91/85、Linux 81/76；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` 同时启用 `--indirect-syscall --telemetry-evasion --api-unhook` PASS 84.56s；Go/Web 测试通过。边界：仅 ntdll 导出前 32 字节；不处理非导出函数、超过 32 字节的补丁、IAT/EAT/其他 DLL；时间戳不匹配 no-op；磁盘读取与 VirtualProtect 可能被 EDR 发现；自检跳过；无日志/审计。

### 隐蔽基线：异步 BOF 服务端截止时间对账与输出字节统计（2027-01-02）

- `internal/server/jobs.go`：`jobSpec`/`jobRecord.DeadlineAt`；`setBytesOut(jobID,total)` 累计最大值；`expiredBofAsync(now,grace)`；`finishJob` 返回是否首次完成。
- `internal/server/jobs_bof.go`：start 结果 `deadline_at_ms` 写入 Job 截止时间；poll/stop 结果 `output_bytes` 更新 `bytes_out`（不保存输出）；`reapExpiredBofAsyncJobs` 将 deadline+5s 仍活动的 `bof_async` Job 置 FAILED（`async BOF deadline exceeded (no terminal poll observed)`）并只写一次 `job.closed`；`runBofAsyncReaper` 1s ticker 由 App.Start 启动、Close 等待。
- 测试：`jobs_bof_test.go` bytes_out 12→25、`TestBofAsyncDeadlineReaper`；Linux e2e `TestM10BofAsyncJobLifecycle` 增补未 poll 超时作业由 reaper 转 FAILED，PASS 108.75s；Go short/vet/build 通过；Rust 未改（91/85、81/76）。边界：仅记录 bytes_out 数值不存输出内容；仅按 start deadline 对账（提前完成未 poll 的 Job 暂显 RUNNING 至 deadline+5s 被清理或 poll/stop 更新）；不主动轮询、不跨重启恢复；grace 5s。

### 隐蔽基线：异步 BOF 作业遥测自动对账（2027-01-02）

- Rust `telemetry.rs`：`TelemetrySnapshot.bof_jobs` 可选列表（空则省略）；`bof_job.rs` `telemetry_snapshot()` 返回保留作业 summary（`job_id`/`state`/`output_bytes`/`deadline_at_ms`/`error` 等，无输出内容）。`main.rs` 通过 `bof_jobs_sent`/`pending_bof_jobs_sig` 在作业摘要非空且变化时于下次 poll 附带 telemetry 帧，poll 成功后才记为已发送。
- Gateway `SetTelemetryHandler` 收集 16 KiB 截断 telemetry payload，在 `HandleResults` 提交后同步调用 handler；服务端 `observeBofAsyncTelemetry` 解析 `bof_jobs`，过滤非法/未知/跨 session 条目，更新 `bytes_out`，终态幂等 `finishJob`。App.Start 完成接线。
- 测试：Rust `task_start_limiter_and_telemetry_frame`；Go `TestBofAsyncTelemetryReconcilesServerJob`；Linux e2e `TestM10BofAsyncJobLifecycle` 增补未 poll 作业遥测自动 COMPLETED 与超时 spin 作业遥测 FAILED，PASS 41.23s；Rust 91/85、81/76，gateway/server/Go short/vet/build 通过。边界：仅在下次 poll 时携带（非实时），保留作业摘要最多 32 条且无输出内容；忽略未注册 Job，Teamserver/Workhorse 重启后依赖 reaper 兜底；telemetry 16 KiB 截断解析失败忽略；不主动唤醒、不流式转发。

### 隐蔽基线：异步 BOF 终态事件驱动唤醒（2027-01-02）

- `src/bof_job.rs`：全局 `WAKE` 注册主循环 `Arc<Notify>`；`read_output_lines` 收到 `done` JSONL 与 monitor 任务把 `RUNNING` 改为终态（COMPLETED/FAILED/STOPPED）后，释放 JobState 锁并调用 `wake_main()`；`main.rs` 在 `TaskRuntime::new` 后注册 `notify.clone()`，令 idle sleep 提前结束，下一轮循环通过既有 `bof_jobs_sent` 签名比较在 poll 中发送遥测。
- 测试：Rust `bof_job::wake_tests::done_output_wakes_registered_notify`；Windows 92/86、Linux 82/77；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 106.59s；Go 未改。边界：仅异步 BOF 终态唤醒，不因输出增量/中间状态或其它事件唤醒，不是通用事件调度器/长周期定时器；仍需下一次 poll 送达遥测；主循环忙时通知可能无等待者，由下一轮签名比较补发；不改连接/心跳/睡眠策略。

### 隐蔽基线：异步 BOF 作业遥测恢复与重连快照补发（2027-01-02）

- `internal/server/jobs_bof.go`：telemetry `entry` 解析；未知 `bofjob-*` 非终态条目经 `registerRecoveredBofAsyncJob`（查会话 VRF、SN `async BOF <entry>`、deadline、operator `operator`、新 trace、recovered=true、Cancel 复用 stop）重建服务端 Job，并继续更新 bytes_out/终态；终态未知条目与无会话条目忽略。
- `main.rs`：初始/重密钥握手成功重置 `bof_jobs_sent = None`，重连后下一轮 poll 重新携带 `bof_jobs` telemetry。
- 测试：新增 `TestBofAsyncTelemetryRecoversUnknownRunningJob`；Windows 92/86、Linux 82/77；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 89.59s；Go 短测/vet/build 通过。边界：注册表不落盘、仅恢复 RUNNING 作业、历史不恢复、恢复 operator/trace 为通用/新生成、Workhorse 重启仍丢失、不转发输出内容。

### 隐蔽基线：异步 BOF 作业历史持久化（2027-01-02）

- 迁移 `0028_async_bof_jobs.sql` 新增 `async_bof_jobs` 表与索引；`registerJob`/`finishJob` 与 outbox/审计同事务写库；`setBofAsyncBytes` 更新内存与 SQLite 累计输出字节；`App.Start` 调 `loadPersistedBofAsyncJobs`：残留 RUNNING/CANCELLING 标 FAILED（`server restarted before terminal update`），加载最近 128 条终态历史到内存 registry；telemetry 对非活动历史占位且状态非终态时 `removeFinished` 后恢复注册并 upsert 覆盖。
- 测试：`TestBofAsyncJobsPersistedAcrossRestart`；`internal/store` 迁移测试；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 85.93s；Go short/vet/build 通过；Rust 未改。边界：仅 bof_async；不存输出内容；表不自动裁剪/启动加载最多 128 条；遗留 RUNNING 先标 FAILED 再由遥测覆盖；历史无 Cancel；Workhorse 重启不恢复。

### 隐蔽基线：间接系统调用返回地址链混淆 `call_stack_spoof`（2027-01-02）

- 配置 `call_stack_spoof`（默认 false，仅 Windows/amd64 且 indirect_syscall 生效）全链路贯通（provision/buildfactory/c2ctl/Web PayloadsView/构建 spec/血缘）。
- `src/syscalls.rs`：plain/spoof 两套存根；`find_gadgets` 取两个 ntdll `syscall;ret` leaf 存根的 `ret` 字节作伪返回站点；spoof 存根复制 5/6 栈参数到偏移后两次 push fake 返回地址，再 `mov eax,ssn; jmp gadget`；返回时伪帧依次 `ret` 弹出回到真实调用者；`indirect_self_test` 覆盖两套存根。
- 测试：Rust `config_call_stack_spoof_default_and_parse`、扩展 `windows_indirect_syscall_memory_and_loader`（spoof=false/true 包装分配/保护/释放 + BOF demo 15）；Windows 93/87、Linux 83/78；Windows e2e 四标志（indirect/telemetry-evasion/api-unhook/call-stack-spoof）PASS 102.05s；Go/Web 测试通过。边界：有限返回地址链（两个 ntdll leaf ret 帧），非完整 unwind-valid/kernel32 帧调用链，仅三个 Nt 内存系统调用、依赖 indirect_syscall、最多 6 参数；syscall 仍位于 ntdll gadget；可能被 EDR 行为检测；默认关闭无日志/审计，启用状态记录在构建 spec/血缘。

### 隐蔽基线：异步 BOF 轮询输出流式转发 `job.output`（2027-01-02）

- `jobRecord.outputCursor`；`emitBofAsyncOutput` 在成功 poll 结果上按游标去重转发 `output` 后缀，4 KiB/事件、64 KiB/次观察，base64 outbox `job.output`（aggregate job/job_id/trace），payload offsets/remaining/truncated，不写审计；游标按已发字节推进，余量下次 poll 继续。
- 测试：`TestBofAsyncPollOutputStreamsOutboxEvents`（去重/后缀/9000 字节 3 块连续偏移）；server 全量/short/vet/build、Linux e2e `TestM10BofAsyncJobLifecycle` PASS 89.14s；Rust 未改（93/87、83/78）。边界：仅 poll 结果触发（遥测不含输出、无主动推送），内容不写入 async_bof_jobs 表，4 KiB/event、64 KiB/观察上限，无 Web 查看器，重启 cursor 归零，仅 outbox 无 audit。

### 隐蔽基线：Ghost 反射加载器 CFG 注册（2027-01-02）

- `stage1.c` 新增 `cs_va_to_rva`/`cs_register_cfg`：解析 Load Config 目录 10（GuardFlags 0x500、GuardCFFunctionTable/Count），VA 转 RVA，步长 `4+((flags>>28)&0xF)`，经 `SetProcessValidCallTargets` 标记 `CFG_CALL_TARGET_VALID`；失败 best-effort 忽略；在异常表注册后、节保护前调用；CET 依赖既有 `RtlAddFunctionTable`+W^X+END BR，映像常驻。
- 测试：`internal/ghostbuild` 新增合成 `.lcfg` 注入与 `TestGhostNativeLoadConfigCFGRegistration`；Windows ghostbuild 全量 13.63s、WSL 2.71s；Rust 未改。边界：仅 GuardCFFunctionTable best-effort；测试核心未 CFG 插桩；无 address-taken IAT/longjump 表；无 CET 额外注册；non-hook 线程 TLS、DllMain/loader 通知、运行时卸载未实现。

### 隐蔽基线：Linux 同进程 ELF 反射、核心 `.text` 深睡自加密与全局事件唤醒（2027-01-02）

- **crate 结构**：`implant/workhorse-rs/src/lib.rs` 承载全部模块、`run_embedded()` 与导出 `#[no_mangle] pub extern "C" fn ghost_entry()`；`src/main.rs` 仅调用 `workhorse_rs::run_embedded()`；`Cargo.toml` 新增 `[lib] name="workhorse_rs" crate-type=["cdylib","rlib"]`。`rustbuild.Options.Library` 使用 `cargo build --lib` 并定位 `libworkhorse_rs.so`/`.dylib`/`workhorse_rs.dll`。
- **Linux Ghost 同进程加载**：`c2ctl build --ghost-native --goos linux` 构建 cdylib 核心并交给 `ghostbuild.BuildLinux`；Linux 包改为 XChaCha20-Poly1305 密封（`nonce24||ciphertext||tag16`），header `reserved0` 存 loader 配置长度、`core_off=56+config_len`，配置 `[mode][payload]`（0=32 字节 lab 主密钥；1=env 绑定变量名）。Go loader 用 `CGO_ENABLED=1` 构建（`-linkmode=external -extldflags=-Wl,--export-dynamic`），解密核心到 `memfd_create` 并加 `F_SEAL_SEAL|SHRINK|GROW|WRITE` 密封，ET_DYN 共享核心经 `/proc/self/fd/N` `dlopen(RTLD_NOW|RTLD_LOCAL)` + `dlsym("ghost_entry")` 同进程调用；ET_EXEC 仍回退 `/proc/self/fd/N` exec；`BuildLinux` 要求 linux/amd64 主机与 cgo/gcc。`internal/ghostbuild/linux_test.go` 改为编译带 `ghost_entry` 的共享核心并断言 marker 中 `/proc/self/exe` 仍为包装器路径（同进程）；`loader-linux/protect_test.go` 验证深睡页加密/恢复；Windows opt-in smoke 与 WSL opt-in smoke 均覆盖 ghost-native。
- **核心 `.text` 深睡自加密**：`provision.ImplantConfig.TextSelfEncrypt`（`text_self_encrypt,omitempty`）、BuildFactory `Spec.TextSelfEncrypt`、`c2ctl build`/`implant enroll --text-self-encrypt`、build spec 记录（默认 false）。`textprotect.rs` 在 `ghost_entry` library mode 下将 Tokio 运行时切为 `current_thread`，L3 深睡且 `dl_iterate_phdr` 找到本 DSO 可执行 PT_LOAD 页对齐范围且 `dlsym("csGhostLoaderTextSleep")` 可解析时，调用 Go loader 回调：loader 生成随机 32 字节 key 与每范围 24 字节 nonce，XChaCha20-Poly1305 原地加密→`mprotect(PROT_READ)`→`time.Sleep`（24h 上限）→`mprotect(RW)` 解密认证→恢复 `PROT_READ|PROT_EXEC`；失败回滚已加密范围，唤醒认证失败 `unix.Exit` 防执行损坏代码；输出诊断 `text self-encrypt sleep_ms=... ranges=... bytes=...`。
- **全局事件唤醒**：`wake.rs` 提供进程级 `Notify` hub（`set_notify`/`notify_one` 存 permit），`bof_job` 终态委托之，`pivot::enqueue`/`relay::round_trip`/relay P2P accept 触发 `wake::notify()`；主循环空闲等待可被任务/异步 BOF/出站队列/入站 P2P 事件提前唤醒；单测覆盖 permit 与等待者唤醒。
- **Stage-1 卸载清理**：核心入口返回路径调用 `cs_cleanup_image` 清空并释放映像、重置全局 base/size；正常 implant 运行至 `ExitProcess`。
- **验证**：Windows Rust 94 正常/88 ghost、Linux 84/79；Go short/vet/build、tidy/supply-chain 通过；Windows ghostbuild 全量 18.37s；WSL ghostbuild 6.38s、loader 单测；WSL opt-in smoke 219.33s（`--ghost-native --text-self-encrypt --sleep 6` 真实核心同进程上线 + 自加密/恢复日志 + whoami COMMITTED）；Windows opt-in smoke 354.01s；WSL `TestM10BofAsyncJobLifecycle` 106.46s。
- **边界**：依赖 glibc `dlopen` + Go cgo；仅 linux/amd64 主机构建；Go/Rust 同进程（Go 运行时线程不执行核心 `.text`，但 Go signal/handler 存在）；自加密仅 Linux Ghost shared-core library mode，普通独立二进制/Windows 主 `.text` 仍未加密；深睡期间无事件唤醒且仅 ≥5s；核心页为只读密文而非 `PROT_NONE`，Go heap 暂存 key/tag；`current_thread` 单线程调度（blocking pool 仍可用）；Stage-1 卸载仅入口返回路径；非 CreateThread hook 系统线程无扩展 TEB TLS、EXE 无 DllMain/loader 通知；唤醒 hub 不改变协议心跳/长尾。

### 传输隐蔽：塑形 DSL v2 Header/Cookie/Query 载体、随机路由与响应头解析（2027-01-03）

- **Schema/校验**：`Profile.RouteMode`（`route_mode`，`first`/空或 `random`）；上游 placement 新增 `header`/`cookie`/`query`，下游新增 `header`/`cookie`（拒绝 `query`）。默认字段头部/ Cookie / query 命名与 Go 对齐；`payload/chaff/timestamp/extra_fields` 进入载体；header 名称规范化且值禁止 CR/LF/NUL；cookie/query 使用 token 名称；冲突检查覆盖 Content-Type、gate token header/param、下游静态 header 与 Set-Cookie；`LintProfile` 提示载体可见性与大小限制。
- **编码/解码**：Go `DecodeRequest`/`DecodeResponse`（完整 Header/Query/Body）并保留 body-only 旧 API；`EncodeRequest`/`EncodeResponse`/`DryRunProfile` 全放置支持；下游 cookie 单 `Set-Cookie: payload=...; Path=/; HttpOnly`；gateway/edge 直接塑形 HTTP 使用完整请求上下文解码，WebSocket 帧仅 body 放置。Rust `shaping.rs` 对等实现；`carrier.rs` 塑形 HTTP 捕获响应头（Header/Set-Cookie）后 `decode_response`，塑形 WS 明确拒绝非 body 放置。
- **测试与验证**：Go `TestHeaderCookieQueryPlacementsAndRandomRoutes`、Rust `shaping_header_cookie_query_placements_and_random_routes`、Linux e2e `TestM9BeaconShapingHeaderAndCookie`（真实 Teamserver + Rust `--beacon-shaping`，header 上游 + cookie 下游 + random 路由，whoami COMMITTED PASS 175.11s）；回归 `TestM9BeaconShapingDirect` PASS 263.95s、`TestM9EdgeWebSocketCarrier` PASS 97.94s；Rust Windows 95/89、Linux 85/80；Go short/vet/build/tidy 通过。
- **边界**：Header/Cookie/URL 载体大小受协议/代理限制且更易被日志记录；下游 cookie 仅承载 payload 且单 Set-Cookie；塑形 WS 仅 body；随机路由无状态；无按载荷/会话 override、响应状态/头模板解析、速率/gate 抖动；无新增依赖。
