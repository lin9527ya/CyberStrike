**能力契约 DSL 与 OPSEC/RoE 规则引擎（Capability Contract DSL & Policy Engine）**，是连接武器库、控制面、前端/CLI、AI 编排运行时以及收尾清理器的**核心粘合剂与确定性安全中枢**。

传统 C2 框架在这一层普遍处于“原始石器时代”：一个 BOF 或后渗透模块丢进仓库时只带一份给人看的 README，参数校验全靠脚本硬编码，某个工具在特定 EDR 下会不会被杀全靠老手口口相传；而把 AI 接进来后，很多项目更是把授权范围（RoE）和免杀红线直接写进大模型的 System Prompt 里——一旦上下文变长、模型产生幻觉或遭遇蓝队间接 Prompt 注入，这条“口头安全线”瞬间就会被击穿。

下一代设计的核心范式是：**能力即强类型契约（一处注册、全端自动派生）+ 策略与代码解耦（基于 CEL 表达式的热插拔确定性规则引擎）+ RoE 与 OPSEC 双轨硬隔离**。

| 对比维度 | 传统 C2 插件与风控机制 | 下一代能力契约 DSL 与 OPSEC/RoE 规则引擎 |
| --- | --- | --- |
| **武器接入成本** | 新增一个插件需分别改解析脚本、前端表单、文档与 AI 提示词 | **单份声明式契约清单**自动驱动 CLI 补全、Web 表单、清洗路由、清理绑定与 MCP 暴露 |
| **安全边界执行层** | 靠操作员自觉，或靠脆弱的大模型 Prompt 软约束 | **控制面代码级硬门禁（CEL 引擎）**，独立于 AI 推理，在入队与派发双节点强制拦截 |
| **合规律与隐蔽性** | 将法律越界（RoE）与防检测（OPSEC）混为一谈 | **RoE 硬围栏（绝不可越）与 OPSEC 弹性风控（可审批/可降级）物理分轨** |
| **拦截后的体验** | 粗暴报错 `Denied`，人机都不知道为何被拦、该换什么 | 返回**结构化诊断单 + 同意图低噪替代能力推荐**，形成自动纠偏负反馈闭环 |
| **多步审批与防疲劳** | 要么全自动失控，要么每条命令都弹窗把人点崩溃 | 引入**战术包络授权（Envelope）+ 前置断言防 TOCTOU + 涌现速率熔断器** |

---

## 一、能力契约 DSL（Capability Manifest Spec）

无论是植入体内置的原生 API、零 `RX` 字节码脚本、标准 COFF BOF、重型 BOF-PE、云原生虚拟会话原语，还是私有 0-day/N-day 漏洞利用模块，只要进入系统，都必须附带一份强类型 YAML 契约清单。这份清单直接作为武器库与 Teamserver 能力注册中心的**单一真相源**。

一份标准能力契约覆盖六个正交维度（以一个内网横向移动服务执行 BOF 为例）：

```yaml
capability:
  id: "win.lateral.scm_exec"
  version: "1.4.0"
  intent_tags: ["lateral_movement", "remote_exec"] # 用于拦截后检索同意图低噪替代品
  summary: "通过远端 SCM API 创建一次性服务执行载荷（支持无文件命令行）"

# 1. 运行平台与植入体形态约束
execution:
  os: ["windows"]
  arch: ["x64"]
  exec_unit: "coff_bof"                            # native | bytecode_vm | coff_bof | bof_pe | cloud_api
  implant_classes: ["ghost", "workhorse"]          # 明确标注刺客型/工兵型兼容性
  min_integrity: "high"                            # low | medium | high | system
  required_privileges: []
  artifact_sha256: "9a3f...c812"
  # 针对 bof_pe 尤为关键：显式声明会额外 LoadLibrary 的 DLL，防污染干净宿主进程
  extra_dll_imports: ["advapi32.dll", "rpcrt4.dll"]

# 2. 强类型输入输出契约（自动生成 Web 表单、CLI 补全、MCP Schema）
io_contract:
  params_schema:
    type: "object"
    required: ["target_host", "service_name", "bin_path"]
    properties:
      target_host:  { type: "string", format: "entity_or_ip", description: "目标主机" }
      service_name: { type: "string", pattern: "^[A-Za-z0-9_-]{3,32}$" }
      bin_path:     { type: "string", maxLength: 512 }
      cred_ref:     { type: "string", format: "secret_handle", description: "可选凭据句柄" }
  output_normalizer: "norm.win.scm_exec.v1"        # 绑定服务端确定性清洗器
  taint_output: false                              # 输出是否包含不可信目标自由文本

# 3. 分布式执行与并发语义（直连任务状态机与租约锁）
runtime_semantics:
  delivery: "AT_MOST_ONCE"                         # AT_LEAST_ONCE | AT_MOST_ONCE
  lease_mode: "EXCLUSIVE_MUTATE"                   # SHARED_READ | EXCLUSIVE_MUTATE
  target_locks: ["target_host", "cred_ref"]        # 跨会话并发噪音/防锁号互斥键
  default_timeout_sec: 120

# 4. OPSEC 行为画像与实测 EDR 兼容矩阵
opsec_profile:
  noise_tier: 3                                    # L0(本地只读) ~ L4(高噪/高危变更)
  risk_points: 25                                  # 扣减战术包络与行动风险预算
  behaviors:
    spawns_child_process: true
    drops_file_to_disk: false
    touches_lsass: false
    modifies_remote_registry_or_scm: true
    requires_interactive_boost: false
  # 团队实战/构建工厂沙箱实测沉淀的对抗矩阵（支持热更新）
  edr_matrix:
    crowdstrike_falcon: "HIGH_DETECTION"
    defender_for_endpoint: "MEDIUM_ALERT"
    sentinelone: "HIGH_DETECTION"
    windows_defender_basic: "EVADED_VERIFIED"

# 5. 强制痕迹登记与逆向清理契约（防遗漏）
footprint:
  mutates_state: true
  footprint_kind: "WINDOWS_SERVICE"
  cleanup_recipe_id: "win.cleanup.delete_remote_service"
  cleanup_param_map:
    target_host: "{{params.target_host}}"
    service_name: "{{params.service_name}}"

# 6. AI 协同与安全边界属性
ai_governance:
  ai_allowed: true                                 # 如真 PTY 插件此处硬性写死 false
  max_deception_score: 40                          # 目标诱捕分超限则禁止 AI 触碰
  requires_clean_state: true                       # 目标处于 StateDirty 时拒绝 AI 执行

```

### 契约加载期的三条硬门禁（Compiler Linter）

能力契约注册入库时，服务端先跑静态合规校验，不达标直接拒收：

* **有状态必有清理**：凡是 `mutates_state: true` 的武器，若未绑定已存在的 `cleanup_recipe_id` 及完整参数映射，编译期直接报错（彻底根治行动收尾时清理账本缺口）。
* **高副作用必防重**：凡是 `mutates_state: true` 或 `noise_tier` 大于等于 3 的能力，强制要求 `delivery: AT_MOST_ONCE`，杜绝误配为 `AT_LEAST_ONCE` 导致断网重发酿成事故。
* **输出清洗器存在性校验**：必须绑定有效清洗器 ID 或显式声明路由至离线 Blob 管道，确保不存在“把原始大段杂乱文本直接倒进世界模型和 LLM 上下文”的漏网之鱼。

---

## 二、RoE 与 OPSEC 物理分轨：五阶段确定性裁决管线

前文特别强调过，**绝对不能把 RoE（法律与生产安全底线）和 OPSEC（防检测隐蔽策略）混在同一个规则池里**。两者在业务含义、审批权限和绕过机制上截然不同：

* **RoE 硬围栏（Hard Legal & Production Guardrails）**：管的是“能不能打”。涵盖授权 CIDR/域名白名单、禁区资产黑名单（如客户核心交易清算库、医疗生产系统）、允许作业时间窗、禁止破坏性能力大类。**AI 绝对不可越过；普通人类操作员的 `--force` 同样绝对不可越过**（修改 RoE 必须经由高权管理员 + FIDO2 硬件密钥二次签名并留痕）。
* **OPSEC 弹性风控（Adaptive Stealth Policy）**：管的是“怎么打才不露馅”。结合目标主机当前的世界模型画像（EDR 类型、内核防护、进程宿主、诱捕分、历史告警速率）动态判定放行、警告、挂起审批还是拦截换招。**支持战术包络授权与人类显式 `--force` 覆写**（覆写动作全量记录审计账本）。

每一条任务从提交到真正发出，必须依次穿透五级串联裁决管线（任何前序阶段命中 `HARD_DENY` 立即短路退出）：

```text
[Task Intent]
    │
    ▼ 阶段 1: 静态契约与能力兼容校验 (参数 Schema / OS & 植入体形态匹配 / 权限前置)
    │
    ▼ 阶段 2: RoE 硬围栏裁决 (VRF+CIDR 白名单 / 禁区黑名单 / 作业时间窗 / 破坏性红线) ──► 命中直接 HARD_DENY
    │
    ▼ 阶段 3: 目标活性与反诱捕门禁 (DeceptionScore 诱捕锁 / StateDirty 人工漂移锁 / ai_allowed)
    │
    ▼ 阶段 4: 跨会话涌现速率熔断器 (防多跳板同时打爆同一域账号锁号 / 单位时间高噪动作封顶)
    │
    ▼ 阶段 5: 动态 OPSEC CEL 规则与包络核销 ──► 输出五态裁决:
              ALLOW | ALLOW_WITH_WARNING | REQUIRE_HITL | DENY_WITH_ALTERNATIVE | HARD_DENY

```

---

## 三、规则引擎选型：为什么用 CEL 而不是自研脚本语言？

前文剖析隐藏隐患时明确警示过“多自研 DSL 带来的实战变更税”。如果自己手写一套规则脚本解析器，不仅维护成本极高，还极易写出死循环卡死控制面主循环。

工程上的最优解是直接内嵌 **Google CEL（Common Expression Language，`cel-go`）**：

* **非图灵完备、必停机**：天然不支持无界循环和任意系统调用，单条策略求值稳定在 **10–50 微秒级**，绝对不会阻塞 Go Teamserver 的任务调度协程。
* **原生强类型绑定 Protobuf**：我们的世界模型节点、能力契约、会话画像本来就是 Protobuf 结构体，CEL 可以直接零反射/低开销地对其做编译期静态类型检查（字段名拼错在热加载配置阶段就会直接报错，绝不会拖到实战运行时才崩）。
* **纯配置热加载与版本锚定**：安全员在实战中发现某款 EDR 新增了检测规则，只需修改规则 YAML 并执行热重载，无需重启 Teamserver 或重编代码；每次重载生成不可变 `policy_version_hash`，写入每条任务的审计记录与前置断言中。

### 典型 CEL 策略规则示例

```yaml
policy_bundle:
  version: "2026.12.27-r3"
  rules:
    # 规则 1 [RoE 硬红线]：目标越界或命中生产禁区，人机一律硬拦截
    - id: "roe.scope.strict_boundary"
      track: "ROE"
      priority: 10
      action: "HARD_DENY"
      when: >
        target.roe_scope in ["OUT_OF_SCOPE", "DO_NOT_TOUCH"] ||
        (cap.opsec.noise_tier >= 4 && !roe.allow_disruptive_actions)
      reason: "目标资产超出本次项目授权范围或命中核心生产禁区"

    # 规则 2 [反诱捕防线]：高诱捕评分实体禁止 AI 自主触碰
    - id: "opsec.deception.block_ai_canary"
      track: "OPSEC"
      priority: 20
      action: "REQUIRE_HITL"
      when: >
        actor.is_ai && target.deception_score > cap.ai.max_deception_score
      reason: "目标节点存在高置信度蓝队诱捕/蜜罐信号，禁止 AI 自动交互"

    # 规则 3 [EDR 感知动态熔断]：目标存在已知高检出 EDR 时拦截并推荐低噪替代
    - id: "opsec.edr.matrix_high_detection"
      track: "OPSEC"
      priority: 30
      action: "DENY_WITH_ALTERNATIVE"
      when: >
        target.security_controls.exists(c,
          c.product in cap.opsec.edr_matrix &&
          cap.opsec.edr_matrix[c.product] == "HIGH_DETECTION"
        )
      reason: "能力契约标明该武器在目标当前 EDR 下处于高检出状态"

    # 规则 4 [BOF-PE 宿主进程防污染]：拦截会向干净系统进程注入异常 DLL 的重型模块
    - id: "opsec.bof_pe.host_process_pollution"
      track: "OPSEC"
      priority: 35
      action: "REQUIRE_HITL"
      when: >
        cap.execution.exec_unit == "bof_pe" &&
        session.host_process_tier == "CLEAN_SYSTEM_HOST" &&
        cap.execution.extra_dll_imports.exists(d, !(d in session.loaded_modules))
      reason: "内联 PE 将向低噪宿主进程额外加载非基线 DLL，易触发 ImageLoad 异常告警"

    # 规则 5 [高噪能力人工审批]：L3/L4 级动作若未覆盖在有效战术包络内，挂起转 HITL
    - id: "opsec.tier.high_noise_hitl"
      track: "OPSEC"
      priority: 40
      action: "REQUIRE_HITL"
      when: >
        actor.is_ai && cap.opsec.noise_tier >= 3 && !envelope.covers(task)
      reason: "AI 申请执行高噪动作且未命中当前已授权的战术包络"

```

---

## 四、战术包络授权与涌现风险熔断（化解 HITL 疲劳与组合事故）

前文剖析二阶隐患时指出过两个极其棘手的问题：**纯逐条审批会把人类逼出审批疲劳；而放开阶段性包络授权后，AI 又可能通过一系列“单步合法”的动作拼出锁死域账号或打崩老旧服务的涌现事故。**

策略引擎通过将 **战术包络（Tactical Envelope）** 与 **滑动窗口涌现熔断器（Velocity Circuit Breaker）** 绑定在一起，同时化解这两端风险：

### 1. 战术包络的数据契约

当操作员认可某个阶段性推进方向时，不必逐条放行十几张零散审批单，而是签发一份带明确硬边界的包络授权：

* **空间与能力边界**：限定 `vrf_id`、目标 CIDR 或实体标签集合、允许的 `capability_id` / `intent_tags` 列表、最高允许 `noise_tier`。
* **预算与时间边界**：限定总风险积分上限（如 `risk_budget: 80`，每过一条任务实时原子扣减）与硬性过期时间（如 `ttl: 90m`）。
* **前置环境断言（防 TOCTOU）**：锁定签发时的 `roe_version`、`policy_version`、网段 EDR 态势摘要；**一旦演练中途出现新的高危 EDR 检出、诱捕告警或全局风险事件，该包络瞬间自动冻结失效**。

### 2. 跨会话涌现风险熔断器（Emergent Velocity Guard）

哪怕单条任务命中了有效包络、各项静态规则全绿，只要触碰滑动时间窗的全局聚合阈值，阶段 4 熔断器依然强行拉闸并冻结对应包络：

* **防域账号锁定熔断**：在 `15 分钟` 滑动窗内，跨所有会话针对同一域账号的失败认证次数达到 `2 次`（远低于常见 AD 的 5 次锁号阈值），立刻全局锁定该身份凭据，禁止一切自动密码验证。
* **防横向爆破尖峰熔断**：在 `10 分钟` 滑动窗内，单个 VRF 网段内涉及新主机的横向移动或端口探测实体数超过上限（如 `5 台`），强制拉起限速或退回人工复核。
* **连续异常自保熔断**：如果 AI 在同一网段连续收到 `2 次` `E_EDR_BLOCKED` 或植入体意外失联事件，策略引擎直接判定“当前区域已惊动防守方”，自动将整个网段的包络置为暂停态并向前端拉响高危提示。

---

## 五、结构化拒绝与替代推荐：驱动人机自愈的负反馈闭环

策略引擎绝不能只当一个冷冰冰的“拦路虎”。当规则命中 `DENY_WITH_ALTERNATIVE` 或 `REQUIRE_HITL` 时，服务端返回的不是一行报错字符串，而是一份强类型 **`PolicyVerdict` 诊断对象**：

```json
{
  "verdict": "DENY_WITH_ALTERNATIVE",
  "matched_rule_id": "opsec.edr.matrix_high_detection",
  "track": "OPSEC",
  "policy_version": "2026.12.27-r3",
  "evidence": {
    "target_entity_id": "HOST_014",
    "target_epoch": 7,
    "detected_controls": ["crowdstrike_falcon"],
    "requested_capability": "win.lateral.scm_exec",
    "edr_rating": "HIGH_DETECTION"
  },
  "suggested_alternatives": [
    {
      "capability_id": "win.lateral.wmi_com_dcom_exec",
      "noise_tier": 2,
      "edr_rating": "EVADED_VERIFIED",
      "why": "同属 lateral_movement 意图，不触碰远端 SCM 且在当前 EDR 下已验证通过"
    },
    {
      "capability_id": "win.lateral.winrm_wsman_native",
      "noise_tier": 2,
      "edr_rating": "MEDIUM_ALERT",
      "why": "目标已开放 5985 端口且不派生远端服务进程"
    }
  ],
  "override_options": {
    "human_force_allowed": true,
    "can_escalate_to_hitl": true
  }
}

```

这套结构化反馈在双模式下都能瞬间发挥威力：

* **纯人工模式**：CLI 或 Web 表单在操作员敲下高危命令的 10 毫秒内，立刻用醒目提示告知“该主机跑着 CrowdStrike，SCM 极易被抓”，并在下方直接列出两个同意图低噪替代命令，一键切换即可执行；若老手胸有成竹，直接追加 `--force` 亦可立即放行。
* **AI 协同模式**：`Planner / Executor Agent` 收到这份结构化拒绝后，不需要瞎猜为什么失败，也不必陷入反复重试同一招的死循环，直接读取 `suggested_alternatives` 里的验证级替代能力重新规划路线——把安全护栏真正变成了“教 AI 怎么更隐蔽地打穿目标”的确定性导师。

---

## 六、一处注册、全端同步与策略“演习模拟器”

把能力契约与 CEL 规则引擎焊死在控制面后，整个平台的扩展体验会彻底质变：

1. **五端自动派生扇出**：每当你往离线武器库里新加一份 BOF 及其 `.yaml` 契约并推送到当前项目控制面：
* **Web 前端**：直接消费 `params_schema` 自动渲染带正则校验的动态操作表单、风险徽章与 EDR 警示标；
* **本地 CLI**：启动或重连时拉取能力描述符，零代码修改获得最新命令、参数 Flag 与动态 Tab 补全；
* **MCP 适配器**：自动过滤掉 `ai_allowed: false` 的能力，将其余能力按当前 Agent 角色权限动态暴露为强类型 MCP Tool，并在 Tool 描述中自动注入精简噪音提示；
* **OPSEC 引擎**：即时读取其 `opsec_profile` 与 `edr_matrix` 纳入实时裁决；
* **收尾清理编排器**：自动解析 `footprint` 映射，确保执行后一键可核销。


2. **离线策略演习模拟器（`c2ctl policy simulate`）**：
* 修改高危规则最怕写反一个布尔符号，导致要么把所有正常命令全拦死、要么不小心放穿了 RoE 围栏。
* 规则引擎内置全量单元测试与 Dry-Run 模拟器：每次热更新规则包前，强制用历史真实任务样本集 + 必测红线用例（例如“模拟 AI 攻击 `OUT_OF_SCOPE` 主机必须 100% 返回 `HARD_DENY`”）在内存中跑一遍回归校验，全部通过才允许原子替换生效。



---

## 七、工程落地的四条克制底线

1. **绝不把规则引擎做成第二套编程语言**：死守 **CEL 纯表达式**底线。复杂的数据统计（如判断过去 10 分钟内某网段扫了多少主机、计算两点间最短路径）全部在 Go 宿主层算好作为只读只算上下文变量喂进 CEL，让每条策略规则保持在 3–5 行以内，任何人半夜两点一眼就能看懂它为什么拦了这条命令。
2. **人机采用“默认拒绝”与“直通逃生舱”非对称设计**：对 AI 坚持**白名单默认拒绝**（凡未注册完整契约、缺少 `edr_matrix` 或标为 `ai_allowed: false` 的能力一律不可见）；对人类操作员则保留**自由载入临时未知 BOF 与 OPSEC `--force` 的逃生舱**，系统仅将其自动登记审计并给目标主机打上 `StateDirty` 标记，绝不因为规则死板在关键时刻卡死人类专家的手脚。
3. **强制实施“入队 + 派发”双节点复核**：策略求值绝不能只在提交任务那一刻跑一次。在长休眠环境下，指令可能在队列里躺了 1 小时才等来 Beacon 上线；因此在 `QUEUED → DISPATCHED` 真正把载荷装帧发往植入体的前一微秒，Teamserver 必须用最新的世界模型快照和策略版本**再跑一遍轻量微秒级复核**，彻底封死一切时间差漏洞。
4. **把每次规则命中都当成武器库进化的燃料**：记录每一条被人类 `--force` 绕过且最终实测未告警的记录，以及每一条虽然放行却触发 `E_EDR_BLOCKED` 的失败记录。复盘时一键生成 `edr_matrix` 修订建议，让你的能力契约库随着实战积累越来越精准，真正做到越打越懂对手。
