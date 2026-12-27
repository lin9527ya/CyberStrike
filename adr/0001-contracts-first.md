# ADR 0001: 先冻结五份契约，再做零 AI 人工闭环

- 状态：已接受（M0）
- 依据：`Docs/15-十项功能分析.md`、`Docs/22-架构不足分析.md`、`Docs/23-隐患分析.md`

## 决策

1. 在写任何运行时代码前先冻结五份契约：上线协议（`wire.proto`）、世界模型
   （`worldmodel.proto`）、任务状态机与租约锁（`task.proto`）、能力契约
   （`capability.proto` + JSON Schema）、插件 ABI（`plugin.proto`）。
2. 世界模型与任务账本 M1–M4 全部落一个核心 SQLite；单写协程 + Outbox，
   压测证明写锁瓶颈后再物理拆库。
3. 除 CEL 策略外不自研 DSL；流量塑形先用结构化配置。
4. AI 运行时、构建工厂、离线解析器均为独立进程，摘除后必须仍能通过
   零 AI 人工闭环验收（`Docs/架构分析.md` P0）。

## 后果

- 契约使用 Protobuf 作为跨语言单一来源；Go 与 TypeScript 代码由 Buf 生成。
- `proto/cyberstrike/v1/*.proto` 的字段变更必须走 `buf breaking`。
- v1 契约不追求覆盖全部远期功能；通过新增字段/新文件演进，不修改语义。
