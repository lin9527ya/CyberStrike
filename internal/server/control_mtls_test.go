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
		{pki.RoleAI, op("IssueRoleCertificate"), false},
		{pki.RoleAI, op("ShredEnvelope"), false},
		{pki.RoleAI, op("RevokeCertificate"), false},
		{pki.RoleAI, op("Login"), false},

		{pki.RoleBuilder, op("GetServerInfo"), true},
		{pki.RoleBuilder, op("RecordPayload"), true},
		{pki.RoleBuilder, op("ListSessions"), false},
		{pki.RoleBuilder, op("GetArtifact"), false},
		{pki.RoleBuilder, op("CreateTask"), false},

		{pki.RoleAnalyzer, op("GetServerInfo"), true},
		{pki.RoleAnalyzer, op("GetArtifact"), true},
		{pki.RoleAnalyzer, op("ListSessions"), false},
		{pki.RoleAnalyzer, op("RecordPayload"), false},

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
