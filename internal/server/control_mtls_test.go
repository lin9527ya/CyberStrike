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
		{pki.RoleAI, op("SimulatePolicy"), true},
		{pki.RoleAI, op("ListPolicyRules"), true},
		{pki.RoleAI, op("AcquireLease"), true},
		{pki.RoleAI, op("RenewLease"), true},
		{pki.RoleAI, op("ReleaseLease"), true},
		{pki.RoleAI, op("ListLeases"), true},
		{pki.RoleAI, op("CancelTask"), true},
		{pki.RoleAI, op("GetWorldGraph"), true},
		{pki.RoleAI, op("ListApprovals"), false},
		{pki.RoleAI, op("DecideApproval"), false},
		{pki.RoleAI, op("CreateEnvelope"), false},
		{pki.RoleAI, op("RevokeEnvelope"), false},
		{pki.RoleAI, op("ReloadPolicy"), false},
		{pki.RoleAI, op("PublishCapability"), false},
		{pki.RoleAI, op("ListSessions"), true},
		{pki.RoleAI, op("CreateTask"), true},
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
