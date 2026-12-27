世界模型（World Model）的本质，不是传统安全平台里那张扁平的“资产 CMDB 表”，也不是把 BloodHound 的静态 JSON 塞进图数据库就完事了。在人机协同 C2 中，它必须被设计为一套“事件溯源、双时态、多命名空间隔离的对抗事实账本”。

它同时服务两类胃口截然不同的消费者：**服务端确定性引擎**（透明路由、OPSEC/RoE 策略熔断、带权提权路径计算）要求它绝对严谨、零歧义、支持毫秒级图查询；**人类与 AI 编排运行时**要求它支持无损溯源、按子图确定性切片（保 KV Cache 命中率）、严格隔离目标端不可信文本（防间接 Prompt 注入），且在发生误合并时能够安全拆回而不引发系统雪崩。

| 对比维度 | 传统 C2 资产表 / 静态图谱（如旧式笔记、静态 BloodHound） | 下一代世界模型本体与消歧引擎 |
| --- | --- | --- |
| **写入范式** | 直接 `UPSERT` 覆盖旧值，丢弃来源与历史过程 | **不可变观测层 + 可重算解析视图**，所有事实可溯源、合并可逆 |
| **网络标识假设** | 默认私网 IP 或主机名全局唯一，跨隔离网段极易撞车 | **VRF 网络命名空间是一等公民**，天然隔离重叠 RFC1918 与容器网段 |
| **节点与边的语义** | 只存客观 IT 资产，缺乏时效、不确定性与风险维度 | 融合 **IT/云身份/业务价值/EDR/诱捕分/RoE 围栏**，区分实测、推断与过期 |
| **执行与认知耦合** | 任务与路由直接绑死在资产表主键上，改名或拆分即报错 | **执行锚点（`session_id`/`vrf+ip`）与认知实体（`entity_id`）解耦**，杜绝拆分雪崩 |
| **AI 消费友好度** | 输出无序、混杂大段脏文本，极易破坏前缀缓存与遭注入 | **确定性字典序子图投影 + 污点边界物理隔离 + 凭据句柄化** |

---

## 一、三层真相架构：用“不可变观测”根治误合并噩梦

传统图数据库最大的工程陷阱是**破坏性就地合并（Destructive In-Place Merge）**——把两条记录合并成一个节点后，原始观测边界就被抹掉了，事后一旦发现合并错了（比如把两个不同隔离区的 `10.0.0.5` 揉在了一起），根本拆不回去。

世界模型在物理存储层必须严格拆分为三层，遵循**单向数据流**：

1. **L1 不可变原始观测层（Raw Observations，Append-Only）**
* 植入体回执、离线解析结果、外网测绘数据、人工录入备注，全部以**只追加、不修改**的原子事实声明（Claim）落盘。
* 每条观测记录强绑定：`obs_id`、`source_task_id`、`source_session_id`、`vrf_id`（观测视角命名空间）、`observed_at`、`artifact_id`（原始 Blob 证据句柄）以及 `taint_level`（可信枚举 vs 不可信目标文本）。


2. **L2 实体归并映射层（Resolution Ledger）**
* 专门记录“哪些原始观测目前被归类为同一个规范实体”的等价类映射表（`obs_anchor → canonical_entity_id`），附带合并原因（规则命中 / 人工强锁）、置信度与合并版本号（`epoch`）。
* 消歧引擎只操作这一层映射，**永远不删改 L1 的原始观测**。


3. **L3 规范实体物化视图与内存只读图投影（Canonical Projection）**
* 由 L1 与 L2 单向折叠计算出的当前规范节点表与关系边表；Teamserver 在 Go 进程内存中同步维护一份**纯只读邻接图投影**（供 Dijkstra / OPSEC 带权最短路径与前端画布毫秒级查询）。内存图绝不接受外部直接写操作，彻底消灭前文警示的“内存与磁盘脑裂”。



---

## 二、世界模型本体 Schema 设计（Ontology Spec）

本体设计的克制铁律是：**宁可用少量正交的核心节点 + 丰富的类型化边来表达复杂关系，绝不把 Schema 膨胀成上百张碎表。** 整个本体收敛为四个正交域、共 12 类核心节点：

### 1. 四大核心节点域

| 本体域 | 核心节点类型 | 核心结构化属性（仅列关键字段） | 设计要点 |
| --- | --- | --- | --- |
| **拓扑与执行域** | `NetworkNamespace (VRF)` | `vrf_id`, `scope_type`（公网/企业内网/云VPC/容器网）, `parent_vrf_id` | 隔离私网 IP 重叠的最高边界，每台新上线主机必归属明确 VRF |
|  | `Host` | `entity_id`, `epoch`, `os_family`, `os_build`, `arch`, `domain_sid`, `state_dirty` | 物理机、虚拟机、容器 Pod 或无服务器节点的统一抽象 |
|  | `Endpoint` | `vrf_id`, `ip`, `port`, `proto`, `service_fingerprint`, `banner_tainted` | 独立于 `Host` 建模，天然兼容 NAT 网关、负载均衡 VIP 与多网卡主机 |
|  | `Session` | `session_id`, `kind`（二进制植入体 / 云身份虚拟会话）, `implant_profile`, `integrity`, `sleep_sec`, `lease_holder` | 执行态句柄，直接关联存活心跳与并发租约锁 |
| **身份与凭据域** | `Identity` | `identity_id`, `principal_type`（AD User/Local/IAM Role/K8s SA）, `sid_or_arn`, `is_privileged` | 统一建模操作系统账号、域账号与云原生身份 |
|  | `Secret` | `secret_id`, `kind`（Password/NTLM/Kerberos/SSHKey/STS/Cookie）, `vault_ref`, `expires_at` | **图谱只存句柄与元数据，绝不把明文密文直接暴露给图谱查询和 LLM** |
|  | `Group` | `group_id`, `directory_scope`, `name`, `sid_or_arn` | AD 安全组、Linux 用户组、云 IAM 组/策略集合 |
| **对抗与风控域** | `SecurityControl` | `control_id`, `vendor`, `product`, `version`, `telemetry_mode`（Hook/ETW-Ti/eBPF/HVCI/AMSI） | 直接喂给服务端 OPSEC 策略引擎做动态熔断判定 |
|  | `Footprint` | `footprint_id`, `host_id`, `kind`（File/Service/RegKey/Account）, `cleanup_recipe_id`, `status` | 驱动收尾阶段按拓扑倒序自动清理并核销 |
|  | `DeceptionSignal` | `signal_id`, `target_entity_id`, `score`（0–100）, `indicators`（Canary/空登录高权号/异常Banner） | 高分实体自动在图谱标黄并对 AI 上锁 |
| **证据与业务域** | `Artifact` | `artifact_id`（SHA-256）, `mime_type`, `size_bytes`, `summary`, `parse_status` | 对应 Blob 存储网关，严防大体积原始数据撑爆图谱和上下文 |
|  | `BusinessAsset` | `asset_id`, `tier`（核心交易/源码发布/普通办公）, `owner_org`, `crown_jewel` | 承接组织架构与业务价值映射，让规划器直指高价值目标 |

### 2. 强语义关系边（Typed Edges）

边不仅描述“连接”，还直接承载**图算法权重与探索前沿状态**，分为两大类：

* **结构事实边（Structural）**：`EXPOSES`（Host → Endpoint）、`CONTROLS`（Session → Host / Identity）、`RUNS_ON`（SecurityControl → Host）、`MEMBER_OF`（Identity → Group）、`HOSTS_APP`（Host → BusinessAsset）、`P2P_CHILD_OF`（Session → Session）、`EVIDENCED_BY`（任意节点 → Artifact）。
* **可达与能力边（Actionable，直接参与路径规划）**：
* `CAN_REACH`（Source Host/VRF → Target Endpoint，记录实测连通端口与协议）；
* `VALID_ACCESS`（Secret / Identity → Host / BusinessAsset，记录认证协议如 SMB/WinRM/SSH/IAM 与权限级别）；
* `PRIV_ESCALATION_EDGE`（Identity/Group → Identity/Group/Host，承接 BloodHound ADCS/ACL/委派与云 IAM 提权边）。



### 3. 全量通用元属性（Universal Meta-Envelope）

每一个节点属性声明和每一条边，都强制携带五个工程元字段：

1. **验证等级（`verification`）**：`VERIFIED`（已实测证实）、`INFERRED`（离线图谱或规律推导）、`HYPOTHESIS`（待验证假设，配合先验概率）、`REFUTED`（已实测证伪，防止 AI 重复撞墙）。
2. **双时态与衰减（Bi-Temporal）**：`first_seen_at`、`last_verified_at`、`expires_at`（支持动态计算衰减权重）。
3. **对抗成本与范围（`opsec_cost` & `roe_scope`）**：标明利用该边的预期噪音成本，以及实体的硬性授权状态（`IN_SCOPE` / `OUT_OF_SCOPE` / `DO_NOT_TOUCH`）。
4. **污点等级（`taint_level`）**：严格区分 `TRUSTED_ENUM`（如 IP、端口数字、系统枚举状态码）与 `UNTRUSTED_TARGET_TEXT`（如主机名、文件名、HTTP Banner、AD 账号描述、源码片段），为下游防间接 Prompt 注入提供元信息依据。
5. **版本序列号（`version_seq`）**：全局单调递增整数，用于 HITL 审批单的 TOCTOU 前置断言校验。

---

## 三、实体消歧与归并引擎（Entity Resolution Engine）

在真实企业内网中，“把同一台主机或同一个账号认出来，同时绝不把两台长得像的机器错误揉成一台”，是世界模型成败的生死线。消歧引擎采用“标识符分级 + 硬否决门禁 + 克隆冲突检测 + 三态裁决”四步管道。

### 1. 标识符分层锚定体系（Identifier Stratification）

绝不把所有标识符一视同仁，而是按跨环境稳定性划分为四档：

* **Tier 0：密码学与全局目录硬锚点（跨网段唯一）**
* 域控全局标识 `DomainSID + AD ObjectGUID`（或计算机账号 SID）；
* 云平台资源唯一标识 `AWS ARN` / `Azure ResourceID` / `K8s ClusterUID + PodUID`；
* 控制面自签发的 `Implant UUID`（针对已控会话直接 100% 绑定）。


* **Tier 1：宿主强指纹锚点（需叠加“克隆机防撞护栏”）**
* Windows `MachineGuid`（注册表）+ `SMBIOS/DMI Product UUID`；
* Linux `/etc/machine-id` + `SSH Host Key` 公钥指纹；
* 主机特定服务的自签名 TLS 证书指纹。
* **克隆机防撞护栏（Clone Collision Guard）**：企业内网大量存在未做 `sysprep` 直接克隆出来的虚拟机，导致多台机器拥有完全相同的 `MachineGuid` 或虚拟 MAC。引擎维护实时碰撞检测——一旦在同一个 `VRF` 内，观测到两个不同的活跃会话（或同时在线的不同主机名 + 不同 IP）上报了相同的 `MachineGuid`，系统**立刻将该 `MachineGuid` 降级打标为 `POISONED_CLONE_ID`**，彻底剥夺其自动合并资格，并回溯告警。


* **Tier 2：VRF 作用域内软锚点（严禁跨 VRF 自动合并）**
* `(vrf_id, FQDN)`、`(vrf_id, MAC 地址)`（自动过滤已知虚拟化/VIP 共享 MAC 段如 VRRP/Keepalived）、`(vrf_id, 私有 IP)`。
* 注意：IP 挂载在 `Endpoint` 上，通过 `EXPOSES` 边指向 `Host`。当 DHCP 租约变动时，只是把 `Endpoint` 的指向边从旧 `Host` 切换至新 `Host` 并保留历史时间窗，而不是粗暴覆盖主机本体。


* **Tier 3：弱辅助特征（永不单独触发合并，仅作佐证）**
* 裸主机名（如 `web-01`、`db-master` 在大企业里极易重名）、操作系统版本、开放端口组合。



### 2. 硬否决规则（Hard Veto Rules）——宁可暂不合并，绝不盲目错并

在计算相似度之前，引擎先跑五条不可逾越的硬否决检查，命中任意一条即**强制禁止自动合并**：

1. **命名空间硬隔离**：两个观测属于不同 `VRF`，且当前图谱中不存在经过验证的路由/NAT 映射关系（杜绝隔离区同名 `10.0.0.5` 撞车）。
2. **硬锚点互斥**：两个观测分别持有明确且不同的 `AD SID`、`Cloud ARN` 或非克隆的 `SSH Host Key`。
3. **操作系统大类冲突**：一方已确认为 Windows 内核，另一方确认为 Linux/网络设备（除非明确观测到存在容器/WSL 嵌套宿主关系）。
4. **双活会话物理互斥**：两个分别持有独立活跃植入体会话的主机，若其上报的物理网卡 MAC 集合完全无交集且内网 IP 集合完全无交集，严禁仅凭相同克隆 GUID 或相同主机名合并。
5. **人工硬拆分锁定（Manual Split Lock）**：人类操作员曾显式标记过“实体 A 与实体 B 绝非同一主机”，写入永久负约束边 `NOT_SAME_AS`。

### 3. 三态裁决与属性冲突消解

通过硬否决后，引擎按锚点置信度执行三态输出：

* **高置信度自动归并**：命中 Tier 0 硬锚点，或在同一 `VRF` 下同时命中两个以上独立 Tier 1/Tier 2 锚点（且无克隆冲突），自动合并进同一个规范实体。
* **灰区挂起待审（Ambiguous Candidate）**：例如仅在同一 `VRF` 下 IP 相同但服务指纹大变（疑似 DHCP 漂移或负载均衡后端切换），或仅主机名一致但缺乏硬锚点。此时**保持两个独立节点不强行合并**，仅在它们之间建一条低权重 `MAY_BE_SAME_AS` 候选边，并在前端画布弹出轻量合并建议，交由人类一键拍板。
* **低于阈值保持独立**：直接创建新规范实体。

当多条归并到同一主体的观测给出不同属性值（例如：外网 Nmap 扫出来猜是 `Windows Server 2016/2019`，内网 SMB 探测出 `Build 17763`，本地植入体原生 API 读出 `Windows Server 2019 Datacenter 17763.5576`），采用**确定性信源优先级裁决**：
`本地植入体原生 API 遥测` 高于 `已认证协议查询（AD LDAP / WMI / SSH / Cloud API）` 高于 `未认证主动指纹探测` 高于 `离线文档/配置解析推断`；同级信源下，较新实测覆盖较旧实测，同时所有历史值仍在 L1 观测层完整保留。

---

## 四、化解“可逆拆分雪崩”：执行锚点与认知实体彻底解耦

前文剖析过一个极其凶险的二阶架构副作用：**如果事后发现某次合并错了，把 `HOST_014` 拆回 `HOST_014_A` 和 `HOST_014_B`，所有引用了 `HOST_014` 的在途任务、透明路由、HITL 审批单和 AI 记忆怎么办？**

根治该隐患不需要复杂的分布式补偿事务，只需要在架构第一天立下一条铁律：**“执行面永远只认不可变物理锚点，认知面才认可变规范实体。”**

1. **下层执行绝对免疫（Tasks / Sessions / Virtual Routing）**
* 在途任务永远绑定在不可变的 `session_id` 上；透明虚拟路由表永远索引 `(vrf_id, concrete_ip, port) → session_id`。
* 哪怕认知层的 `HOST_014` 被反复合并又拆开十次，底层活跃会话、在途 BOF 指令、正在跑的 SOCKS5 流量**一行代码都不会受影响、零中断、零悬空**。


2. **墓碑与代际版本号（Tombstone & Split-Epoch）**
* 拆分 `HOST_014` 时，**绝对不做 `DELETE FROM canonical_nodes`**。而是将 `HOST_014` 标记为状态 `SUPERSEDED_BY_SPLIT`，记录其分裂出的子代列表 `[HOST_014_A, HOST_014_B]`，并将全局图谱版本号递增。旧的因果审计日志和历史报告依然可以通过墓碑记录准确回放当时发生的一切。


3. **上层认知与审批的干净级联（HITL Approvals & AI Runtime）**
* 所有挂起中的 HITL 审批单与战术包络授权，在签发时都绑定了目标实体的 `(entity_id, epoch)` 前置断言。一旦触发拆分，控制面直接将引用了旧 `HOST_014` 的待审批单置为 `INVALIDATED_BY_ENTITY_SPLIT`，并向事件总线发射 `EntitySplitEvent`。
* AI 编排运行时收到该事件后，自动清空引用过旧实体的未验证假设边（`HYPOTHESIS`），重新拉取分裂后的两个干净子图继续推演。



---

## 五、双时态衰减、人工漂移与诱捕联动

真实内网是活的，昨天拿到的票据今天会过期，一小时前没装 EDR 的主机重启后可能拉起了探针，人类钻进 PTY 手操改完的环境不会自动通知图谱。世界模型通过三套轻量机制保持“活性”：

* **分类型时效衰减曲线（Differentiated Decay）**：
* **极短效（分钟至小时级）**：进程 PID、临时端口监听、Kerberos TGS/TGT、Cloud STS 临时令牌、活跃登录会话。超过有效期后自动降权为 `STALE`（前端虚线显示，AI 查询默认附带过期预警）。
* **中效（天级）**：DHCP 动态分配的私网 IP、普通本地密码、安全软件运行态。
* **长效（周至行动周期级）**：AD SID、域信任架构、主机硬件特征、固定网段划分。


* **人工手操漂移标记（`StateDirty` Reconciliation）**：
* 一旦人类操作员对某台主机开启了兜底真 PTY、使用了 `--force` 自由参数或执行了未注册清洗器的原始插件，服务端自动将该主机节点的 `state_dirty` 置为 `true`。
* 人工继续手操不受任何影响；但在 AI 重新申请该主机的租约锁时，控制面强制要求先跑一次极低噪的增量基线核对（或由人类填写一句变更备注）清除 `state_dirty`，确保黑板与真实主机重新对齐。


* **一等公民诱捕防线**：离线解析器和主动观测一旦发现高诱捕特征（如低权桌面明文存放高权文档、文档含外部 UNC/Canary 回调链接、域内 `lastLogon` 为空的高权账号），直接向该实体附加 `DeceptionSignal` 节点并抬高综合诱捕分；超过阈值时自动触发 OPSEC 策略引擎对该实体的 AI 交互锁死。

---

## 六、面向 AI 的规范化子图切片协议（Canonical Projection & KV Cache）

世界模型再完善，如果喂给大模型的方式不对，依然会引发 Token 爆炸、前缀缓存失效和间接 Prompt 注入。服务端向 MCP / AI 编排运行时提供的不是裸 SQL 查询，而是**四类确定性视图原语**：

1. **按任务目标裁剪的 K-Hop 邻域投影**：仅返回与当前子目标相关的 1–2 跳子图，大载荷一律压缩为 `Artifact ID + 统计摘要`，明文凭据一律压缩为 `Secret ID + 有效范围`。
2. **Go 内存预计算的带权路径视图**：AI 调用 `query_attack_paths(src, dst, max_opsec_cost)` 时，由 Teamserver 在 Go 内存只读图上毫秒级跑完带权 Dijkstra / Yen's K-Shortest Paths，直接返回按 OPSEC 风险排好序的 Top-5 候选攻击链，一分钱推理 Token 都不用浪费在图遍历上。
3. **双模探索前沿视图（`∃` 与 `∀` 前沿显式化）**：提供 `query_unexplored_frontier(vrf_id, mode)`，精准列出“已发现但尚未指纹识别的端点”“已持有可用凭据但尚未验证连通性的主机”“存在待验证假设边的高价值节点”，直接驱动全称覆盖（`∀`）与定向突破（`∃`）两种探索模式。
4. **字节级确定性序列化 + 污点物理隔离**：
* 同一份子图视图严格按 `entity_id` 字典序、固定属性顺序序列化，且通过双向语义脱敏网关保持映射单调稳定——只要局部事实未变更，生成的上下文块字节级完全一致，最大化锁死大模型的 **KV Cache 前缀命中率**。
* 所有带 `UNTRUSTED_TARGET_TEXT` 污点标记的字段（如未知主机名、HTTP Banner、异常报错、文件摘录）在序列化输出时，**物理剥离出核心结构化区块**，单独包裹在带随机边界标签的只读数据块中，并在协议层声明其零指令优先级，从输入源头掐断蓝队间接 Prompt 注入。



---

## 七、SQLite + Go 单写聚合的务实落地 Schema 骨架

吸取前文“警惕早期多 SQLite 跨库事务撕裂”的教训，V1–V2 阶段最稳健的工程落地形态是：**单核心世界模型 SQLite（WAL 模式）+ Go 进程内单协程微批写入通道（彻底消除 `SQLITE_BUSY` 写锁竞争）+ 同库事务内写入本地 Outbox 事件表驱动内存只读图投影**（仅把高频易弃的心跳流和 Blob 分片进度剥离至独立临时库或内存环）。

核心关系表骨架如下：

```sql
-- 1. 不可变原始观测层（只追加，永不覆盖，支撑全量溯源与无损重算）
CREATE TABLE observations (
    obs_id          TEXT PRIMARY KEY,          -- ULID，天然按时间递增排序
    vrf_id          TEXT NOT NULL,             -- 观测所在网络命名空间
    entity_type     TEXT NOT NULL,             -- Host | Endpoint | Identity | Secret | SecurityControl ...
    anchor_type     TEXT NOT NULL,             -- ad_sid | machine_guid | vrf_ip | ssh_hostkey ...
    anchor_value    TEXT NOT NULL,
    claim_key       TEXT NOT NULL,             -- 属性名或边类型
    claim_value     BLOB NOT NULL,             -- 紧凑 JSON/Protobuf 载荷
    taint_level     INTEGER NOT NULL,          -- 0: TRUSTED_ENUM, 1: UNTRUSTED_TARGET_TEXT
    verification    INTEGER NOT NULL,          -- 0: VERIFIED, 1: INFERRED, 2: HYPOTHESIS, 3: REFUTED
    source_kind     INTEGER NOT NULL,          -- 100: LocalAPI, 80: AuthProto, 50: ActiveScan, 30: OfflineParse
    source_task_id  TEXT,
    artifact_id     TEXT,                      -- 关联 Blob 存储网关句柄
    observed_at     INTEGER NOT NULL,
    expires_at      INTEGER                    -- 0 或 NULL 表示长效不自动过期
);
CREATE INDEX idx_obs_anchor ON observations(vrf_id, anchor_type, anchor_value);

-- 2. 实体归并映射与防撞账本（消歧引擎唯一写目标，支持可逆拆分与克隆标记）
CREATE TABLE entity_anchors (
    vrf_id          TEXT NOT NULL,
    anchor_type     TEXT NOT NULL,
    anchor_value    TEXT NOT NULL,
    entity_id       TEXT NOT NULL,             -- 指向规范实体 ID
    is_poisoned     INTEGER NOT NULL DEFAULT 0,-- 1 表示检测到克隆 VM 碰撞，禁止自动归并
    manual_locked   INTEGER NOT NULL DEFAULT 0,-- 1 表示人工显式确认，禁止算法改写
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (vrf_id, anchor_type, anchor_value)
);

-- 3. 规范实体物化表（带代际 epoch、墓碑与人工漂移标记）
CREATE TABLE canonical_nodes (
    entity_id       TEXT PRIMARY KEY,
    entity_type     TEXT NOT NULL,
    vrf_id          TEXT NOT NULL,
    epoch           INTEGER NOT NULL DEFAULT 1,-- 每次合并/拆分递增，供 HITL 断言校验
    status          TEXT NOT NULL DEFAULT 'ACTIVE', -- ACTIVE | SUPERSEDED_BY_MERGE | SUPERSEDED_BY_SPLIT
    superseded_by   TEXT,                      -- 合并或拆分后的子代 ID 列表（JSON）
    roe_scope       TEXT NOT NULL DEFAULT 'IN_SCOPE',
    deception_score INTEGER NOT NULL DEFAULT 0,
    state_dirty     INTEGER NOT NULL DEFAULT 0,-- 人类 PTY/非标操作后置 1
    props_json      TEXT NOT NULL,             -- 按固定键序序列化的最新裁决属性
    version_seq     INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

-- 4. 规范关系边表（带方向、OPSEC 代价与验证态，单向投影进 Go 内存只读图）
CREATE TABLE canonical_edges (
    edge_id         TEXT PRIMARY KEY,
    src_entity_id   TEXT NOT NULL,
    dst_entity_id   TEXT NOT NULL,
    edge_type       TEXT NOT NULL,             -- EXPOSES | CONTROLS | CAN_REACH | VALID_ACCESS | NOT_SAME_AS ...
    verification    INTEGER NOT NULL,
    opsec_cost      INTEGER NOT NULL DEFAULT 10,
    props_json      TEXT NOT NULL,
    last_verified   INTEGER NOT NULL,
    expires_at      INTEGER,
    version_seq     INTEGER NOT NULL
);
CREATE INDEX idx_edges_src ON canonical_edges(src_entity_id, edge_type);
CREATE INDEX idx_edges_dst ON canonical_edges(dst_entity_id, edge_type);

```

---

## 八、工程落地的三条底线原则

1. **V1 就焊死 `vrf_id` 与“观测层/解析层分离”**：哪怕第一版只有最基础的 `Host`、`Endpoint`、`Session`、`Identity`、`Secret` 五张核心逻辑模型，也绝不要省掉 `vrf_id` 和 `observations` 追加表。后期哪怕内网环境再混乱，只要原始观测还在、命名空间没串台，消歧算法可以随时升级并一键全量重放纠错。
2. **克制本体膨胀，未知线索走“逃生舱”**：千万不要为了穷举所有冷门内网协议而把 Schema 搞得无比庞杂。所有超出当前 Schema 预设的非标结构化/半结构化发现，统一通过 `Artifact` 句柄 + `unparsed_excerpt`（带污点标记）挂在目标实体下——既保住核心图谱和路径算法的洁净度，又不丢掉长尾突破口。
3. **让人类永远握有消歧的最终裁决权**：再聪明的自动化消歧引擎在面对双层 NAT、奇葩容器网络和克隆模板机时也总有灰区。引擎的职责不是“假装 100% 算对”，而是**把确定性高的 90% 自动归并干净、把克隆碰撞和灰区 10% 坦诚暴露在前端图谱上**，让操作员用一次鼠标拖拽完成合并或拆分，并记住这条人工约束永不再犯。
