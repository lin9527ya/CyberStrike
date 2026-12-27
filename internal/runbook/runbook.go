// Package runbook defines the five deterministic compromise-response
// playbooks from Docs/31. The CLI executes the corresponding Teamserver RPCs
// and prints the operator checklist; no AI/MCP tool is ever allowed to invoke
// these actions.
package runbook

import "strings"

type Scenario struct {
	ID               string   `json:"id"`
	Level            int      `json:"level"`
	Title            string   `json:"title"`
	DefaultMode      string   `json:"default_mode"`
	Reversible       bool     `json:"reversible"`
	RequiresHardware bool     `json:"requires_hardware"`
	Summary          string   `json:"summary"`
	Steps            []string `json:"steps"`
	Commands         []string `json:"commands"`
}

var scenarios = []Scenario{
	{
		ID: "implant", Level: 1, Title: "单植入体样本落网 / 被拖入沙箱",
		DefaultMode: "revoke-and-cancel", Reversible: false, RequiresHardware: false,
		Summary: "一机一密钥与 Noise_IK 前向安全限制爆炸半径；吊销该 implant 并取消其未终结任务，冻结关联会话。",
		Steps: []string{
			"RevokeImplant 立即将 implant 置为 REVOKED 并丢弃其活动 transport。",
			"列出该 implant 关联 session 的所有未终结任务并通过 CancelTask 收敛。",
			"确认其它 implant/session 不受影响，保留取证审计与脚印清理计划。",
		},
		Commands: []string{
			"c2ctl incident run implant --implant <implant_uuid>",
			"c2ctl diagnose --session <session_id>",
		},
	},
	{
		ID: "edge", Level: 2, Title: "公网边缘重定向节点被查扣 / 封禁",
		DefaultMode: "revoke-edge", Reversible: false, RequiresHardware: false,
		Summary: "边缘无状态且不持 L2 私钥；吊销该边缘的短效回源证书并断开回源隧道，必要时通过备用端点迁移。",
		Steps: []string{
			"RevokeEdgeNode 吊销边缘证书并立即断开 EdgeBackhaulService 连接。",
			"确认存量 session 经备用边缘继续工作；必要时发布新的 endpoints。",
			"销毁旧边缘实例与其本地配置，不复用其域名/证书。",
		},
		Commands: []string{
			"c2ctl incident run edge --edge <edge_id>",
			"c2ctl listener endpoints <listener_id> --url https://<backup-edge>",
		},
	},
	{
		ID: "ai", Level: 3, Title: "AI 编排运行时异常 / Prompt 注入 / API 凭证泄露",
		DefaultMode: "revoke-and-preempt", Reversible: false, RequiresHardware: false,
		Summary: "吊销 AI 角色证书，人类优先抢占其租约递增 fencing_token，取消其未终结任务并冻结其相关包络。",
		Steps: []string{
			"RevokeCertificate 立即吊销该 Agent 的 mTLS 证书，现有 MCP/gRPC 流下一次调用即被拒。",
			"对 holder_id == agent 的会话以人类操作员身份 AcquireLease 抢占，递增 fencing_token。",
			"取消该 Agent actor_id 名下所有非终态任务，并撤销其签发的活动包络。",
			"所有受控会话由人类操作员无缝接管；agentd 可随时移除而不影响 M0–M5 手工能力。",
		},
		Commands: []string{
			"c2ctl incident run ai --serial <cert_serial> --agent <agent_actor_id>",
			"c2ctl diagnose --session <session_id>",
		},
	},
	{
		ID: "operator", Level: 4, Title: "操作员终端遗失 / 浏览器会话疑似泄露",
		DefaultMode: "revoke-cert", Reversible: false, RequiresHardware: false,
		Summary: "从备用终端吊销操作员证书；旧 token 管理端口仅用于 bootstrap，生产演练应关闭或轮换。",
		Steps: []string{
			"RevokeCertificate 吊销泄露操作员的控制面 mTLS 证书。",
			"轮换 operator bootstrap token 并重启/隔离受影响的本地凭据缓存。",
			"审查 audit_ledger 与 diagnose 视图确认无异常任务提交。",
		},
		Commands: []string{
			"c2ctl incident run operator --serial <cert_serial>",
			"c2ctl pki list --domain control",
		},
	},
	{
		ID: "teamserver", Level: 5, Title: "线上 Teamserver 被反打 / 面临查扣",
		DefaultMode: "freeze", Reversible: true, RequiresHardware: true,
		Summary: "默认先执行可逆冷锁（驱逐内存 KEK/DEK 并退出，保留 key_envelope.sealed 供口令恢复）；只有不可逆密码学焚毁才需要两次显式确认 + 离线硬件密钥 Ed25519 断言。",
		Steps: []string{
			"默认 mode=freeze：FreezeServer 写入审计、关闭服务并销毁内存密钥；磁盘只剩密文，重启输入口令可无损恢复。",
			"仅当决定永久放弃该行动时才使用 mode=shred：需 --confirm、--confirm-phrase SHRED-ENVELOPE 与 --hardware-key 私钥断言。",
			"Teamserver 启动时用 --shred-pubkey 固定离线 Ed25519 公钥；缺失或验签失败时服务端拒绝焚毁。",
			"焚毁后 key_envelope.sealed 被覆写删除，SQLite 与 Blob 在密码学上不可恢复。",
		},
		Commands: []string{
			"c2ctl incident run teamserver --mode freeze",
			"c2ctl incident run teamserver --mode shred --confirm --confirm-phrase SHRED-ENVELOPE --hardware-key operator-signing-key.pem",
		},
	},
}

func All() []Scenario {
	out := make([]Scenario, len(scenarios))
	copy(out, scenarios)
	return out
}

func Get(id string) (Scenario, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, s := range scenarios {
		if s.ID == id {
			return s, true
		}
	}
	return Scenario{}, false
}
