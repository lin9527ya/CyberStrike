package server

import (
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/pki"
)

func TestControlRoleAllowed(t *testing.T) {
	op := func(name string) string { return controlServicePrefix + name }
	cases := []struct {
		role   string
		method string
		want   bool
	}{
		{pki.RoleOperator, op("CreateListener"), true},
		{pki.RoleOperator, op("ShredEnvelope"), true},
		{"OPERATOR", op("ListSessions"), true},
		{pki.RoleOperator, "/other.Service/Method", false},

		{pki.RoleAI, op("GetServerInfo"), true},
		{pki.RoleAI, op("Keepalive"), true},
		{pki.RoleAI, op("SimulatePolicy"), true},
		// Raw data-plane RPCs are reserved for the MCP adapter role; bare AI
		// certificates must not bypass MCP redaction/projection.
		{pki.RoleAI, op("ListPolicyRules"), false},
		{pki.RoleAI, op("AcquireLease"), false},
		{pki.RoleAI, op("RenewLease"), false},
		{pki.RoleAI, op("ReleaseLease"), false},
		{pki.RoleAI, op("ListLeases"), false},
		{pki.RoleAI, op("CancelTask"), false},
		{pki.RoleAI, op("GetWorldGraph"), false},
		{pki.RoleAI, op("ListApprovals"), false},
		{pki.RoleAI, op("DecideApproval"), false},
		{pki.RoleAI, op("CreateEnvelope"), false},
		{pki.RoleAI, op("RevokeEnvelope"), false},
		{pki.RoleAI, op("ReloadPolicy"), false},
		{pki.RoleAI, op("PublishCapability"), false},
		{pki.RoleAI, op("ListSessions"), false},
		{pki.RoleAI, op("ListTasks"), false},
		{pki.RoleAI, op("GetTask"), false},
		{pki.RoleAI, op("GetArtifact"), false},
		{pki.RoleAI, op("ListEvents"), false},
		{pki.RoleAI, op("WatchEvents"), false},
		{pki.RoleAI, op("GetTrace"), false},
		{pki.RoleAI, op("ListCapabilities"), false},
		{pki.RoleAI, op("ListPayloads"), false},
		{pki.RoleAI, op("ListFootprints"), false},
		{pki.RoleAI, op("ListEnvelopes"), false},
		{pki.RoleAI, op("CreateTask"), false},
		{pki.RoleAI, op("Tunnel"), false},
		{pki.RoleAI, op("CreateListener"), false},
		{pki.RoleAI, op("UpdateListener"), false},
		{pki.RoleAI, op("DeleteListener"), false},
		{pki.RoleAI, op("UpdateEdgeNode"), false},
		{pki.RoleAI, op("DeleteShapingProfile"), false},
		{pki.RoleAI, op("GetServerKeyStatus"), false},
		{pki.RoleAI, op("PrepareServerKeyRotation"), false},
		{pki.RoleAI, op("ActivateServerKeyRotation"), false},
		{pki.RoleAI, op("RetireServerKey"), false},
		{pki.RoleAI, op("SetSessionHeartbeatPolicy"), false},
		{pki.RoleAI, op("IssueRoleCertificate"), false},
		{pki.RoleAI, op("ShredEnvelope"), false},
		{pki.RoleAI, op("RevokeCertificate"), false},
		{pki.RoleAI, op("Login"), false},
		{pki.RoleAI, op("GetDiagnostics"), false},
		{pki.RoleAI, op("FreezeServer"), false},

		// RoleMCP is the trusted MCP adapter: it reads redacted projections and
		// submits governed tasks, but has no infrastructure/policy-write RPCs.
		{pki.RoleMCP, op("GetServerInfo"), true},
		{pki.RoleMCP, op("GetWorldGraph"), true},
		{pki.RoleMCP, op("ListSessions"), true},
		{pki.RoleMCP, op("ListCapabilities"), true},
		{pki.RoleMCP, op("ListListeners"), true},
		{pki.RoleMCP, op("CreateTask"), true},
		{pki.RoleMCP, op("GetTask"), true},
		{pki.RoleMCP, op("ListTasks"), true},
		{pki.RoleMCP, op("ListEvents"), true},
		{pki.RoleMCP, op("WatchEvents"), true},
		{pki.RoleMCP, op("GetTrace"), true},
		{pki.RoleMCP, op("GetArtifact"), true},
		{pki.RoleMCP, op("ListPayloads"), true},
		{pki.RoleMCP, op("ListFootprints"), true},
		{pki.RoleMCP, op("ListPolicyRules"), true},
		{pki.RoleMCP, op("ListEnvelopes"), true},
		{pki.RoleMCP, op("AcquireLease"), true},
		{pki.RoleMCP, op("RenewLease"), true},
		{pki.RoleMCP, op("ReleaseLease"), true},
		{pki.RoleMCP, op("ListLeases"), true},
		{pki.RoleMCP, op("CancelTask"), true},
		{pki.RoleMCP, op("SimulatePolicy"), true},
		{pki.RoleMCP, op("Keepalive"), true},
		{pki.RoleMCP, op("ReloadPolicy"), false},
		{pki.RoleMCP, op("CreateListener"), false},
		{pki.RoleMCP, op("DeleteListener"), false},
		{pki.RoleMCP, op("ShredEnvelope"), false},
		{pki.RoleMCP, op("FreezeServer"), false},
		{pki.RoleMCP, op("IssueRoleCertificate"), false},

		{pki.RoleBuilder, op("GetServerInfo"), true},
		{pki.RoleBuilder, op("ListListeners"), true},
		{pki.RoleBuilder, op("EnrollImplant"), true},
		{pki.RoleBuilder, op("GetEdgeBundle"), true},
		{pki.RoleBuilder, op("RecordPayload"), true},
		{pki.RoleBuilder, op("ListPayloads"), true},
		{pki.RoleBuilder, op("UpdateListener"), false},
		{pki.RoleBuilder, op("DeleteListener"), false},
		{pki.RoleBuilder, op("DeleteShapingProfile"), false},
		{pki.RoleBuilder, op("PrepareServerKeyRotation"), false},
		{pki.RoleBuilder, op("SetSessionHeartbeatPolicy"), false},
		{pki.RoleBuilder, op("GetServerInfo"), true},
		{pki.RoleBuilder, op("Keepalive"), true},
		{pki.RoleBuilder, op("ListSessions"), false},
		{pki.RoleBuilder, op("GetArtifact"), false},
		{pki.RoleBuilder, op("CreateTask"), false},
		{pki.RoleBuilder, op("ApplyGraphDiff"), false},

		{pki.RoleAnalyzer, op("GetServerInfo"), true},
		{pki.RoleAnalyzer, op("GetArtifact"), true},
		{pki.RoleAnalyzer, op("ListEvents"), true},
		{pki.RoleAnalyzer, op("WatchEvents"), true},
		{pki.RoleAnalyzer, op("ApplyGraphDiff"), true},
		{pki.RoleAnalyzer, op("Keepalive"), true},
		{pki.RoleAnalyzer, op("ListSessions"), false},
		{pki.RoleAnalyzer, op("RecordPayload"), false},
		{pki.RoleAnalyzer, op("CreateTask"), false},
		{pki.RoleAnalyzer, op("ListListeners"), false},
		{pki.RoleAnalyzer, op("UpdateEdgeNode"), false},
		{pki.RoleAnalyzer, op("DeleteShapingProfile"), false},
		{pki.RoleAnalyzer, op("RetireServerKey"), false},
		{pki.RoleAnalyzer, op("SetSessionHeartbeatPolicy"), false},
		{pki.RoleOperator, op("UpdateListener"), true},
		{pki.RoleOperator, op("DeleteListener"), true},
		{pki.RoleOperator, op("UpdateEdgeNode"), true},
		{pki.RoleOperator, op("DeleteShapingProfile"), true},

		{pki.RoleEdge, op("GetServerInfo"), false},
		{pki.RoleControlServer, op("GetServerInfo"), false},
		{"unknown", op("GetServerInfo"), false},
	}
	for _, tc := range cases {
		if got := controlRoleAllowed(tc.role, tc.method); got != tc.want {
			t.Errorf("controlRoleAllowed(%q, %q) = %v, want %v", tc.role, tc.method, got, tc.want)
		}
	}
}
