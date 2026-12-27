# M7 失陷应急处置 Runbook（授权演练专用）

> 仅用于获得明确授权的红队演练与渗透测试。默认策略始终是**可逆锁死优先于不可逆焚毁**。
> `c2ctl incident` 与 `c2ctl key shred` 永远不会出现在 MCP/AI 工具集中。

## 0. 预置：离线硬件签名密钥（Ed25519）

不可逆动作需要 `--confirm`（第一次显式确认）+ `--confirm-phrase SHRED-ENVELOPE`
（第二次显式确认）+ 离线 Ed25519 硬件密钥断言。生产环境应把私钥置于 FIDO2/HSM；
实验场可用离线 PEM 等价验证同一协议：

```bash
./bin/c2ctl pki cold-root --out operator-signing-key.pem --pub-out operator-signing-pub.pem
# 仅把公钥交给 Teamserver；私钥离线保存
./bin/teamserver --data-dir ./var/teamserver --passphrase-file ./passphrase.sec \
  --operator-token "$OPERATOR_TOKEN" --shred-pubkey ./operator-signing-pub.pem
```

`--shred-pubkey` 未配置、确认短语错误或 Ed25519 断言无效时，服务端一律拒绝焚毁。

## 五级处置场景

| 级别 | 场景 | 默认动作 | 可逆 | 硬件密钥 |
| --- | --- | --- | --- | --- |
| L1 | 单个植入体样本落网/进沙箱 | 吊销 implant + 取消未终结任务 | 否（仅该身份） | 否 |
| L2 | 公网边缘节点被查扣/封禁 | 吊销边缘短效证书并断开回源 | 否（仅该节点） | 否 |
| L3 | AI 编排运行时异常/注入/API 凭证泄露 | 吊销 AI 证书 + 人类抢占租约递增 fencing + 取消任务 | 否（仅该证书/租约） | 否 |
| L4 | 操作员终端遗失/会话泄露 | 吊销操作员 mTLS 证书 | 否（该证书） | 否 |
| L5 | Teamserver 被反打/面临查扣 | **默认 freeze 可逆冷锁**；仅明确选择 shred 才不可逆焚毁 | 默认是 | 仅 shred 需要 |

### L1：植入体落网

```bash
./bin/c2ctl incident run implant --implant <implant_uuid>
./bin/c2ctl diagnose --session <session_id>
```

1. `RevokeImplant` 将 implant 置为 `REVOKED`，立即丢弃其活动 transport。
2. 对该 implant 关联 session 的非终态任务执行 `CancelTask`。
3. 一机一密钥 + Noise_IK 前向安全保证其它主机与会话历史流量不受影响。

### L2：边缘节点失陷

```bash
./bin/c2ctl incident run edge --edge <edge_id>
./bin/c2ctl listener endpoints <listener_id> --url https://<backup-edge>
```

1. `RevokeEdgeNode` 吊销边缘回源短效证书并立即断开 `EdgeBackhaulService`。
2. 确认存量 session 通过备用边缘继续工作；必要时下发端点迁移。
3. 销毁旧边缘实例、配置与域名/证书。

### L3：AI 运行时 / API 凭证泄露

```bash
./bin/c2ctl incident run ai --serial <ai_cert_serial> --agent <agent_actor_id>
./bin/c2ctl diagnose --session <session_id>
```

1. `RevokeCertificate` 立即吊销 AI 角色证书；下一次 RPC/握手即被拒绝，活动流取消。
2. 对持有该 Agent 租约的会话以人类操作员身份 `AcquireLease` 抢占，
   `fencing_token` 单调递增，旧 Agent 的未派发任务被标记 `CANCELLED_PREEMPTED`。
3. 取消该 `actor_id` 名下其它非终态任务，并撤销其签发的活动包络。
4. 人类操作员无缝接管；移除 `agentd` 后 M0–M5 手工流程仍完整可用。

### L4：操作员终端遗失

```bash
./bin/c2ctl incident run operator --serial <operator_cert_serial>
./bin/c2ctl pki list --domain control
```

1. 从备用安全终端吊销操作员证书。
2. 轮换 bootstrap token；生产配置应关闭 legacy token 管理端口或限制在本机。
3. 用 `c2ctl diagnose` / 审计台账确认无异常任务。

### L5：Teamserver 被反打 / 面临查扣

默认可逆冷锁（保留 `key_envelope.sealed`，重启输入口令即可恢复）：

```bash
./bin/c2ctl incident run teamserver --mode freeze
# 重启恢复
./bin/teamserver --data-dir ./var/teamserver --passphrase-file ./passphrase.sec \
  --operator-token "$OPERATOR_TOKEN" --shred-pubkey ./operator-signing-pub.pem
```

仅当决定永久放弃行动时执行不可逆密码学焚毁（需硬件私钥离线签名）：

```bash
./bin/c2ctl incident run teamserver --mode shred \
  --confirm --confirm-phrase SHRED-ENVELOPE \
  --hardware-key ./operator-signing-key.pem
# 等价命令
./bin/c2ctl key shred --confirm --confirm-phrase SHRED-ENVELOPE \
  --hardware-key ./operator-signing-key.pem
```

服务端验证通过后先把 `key.shred` 写入审计台账，再覆写删除 `key_envelope.sealed`
并关闭进程；SQLite 与 Blob 在密码学上永久不可恢复。日常失联保护可使用
`--deadman-timeout`，它只触发可逆冷锁，不删除密钥头。

## 验证与演练

```bash
./scripts/supply-chain-check.sh
go test ./tests/e2e -run M7 -v
```
