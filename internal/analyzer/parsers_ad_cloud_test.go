package analyzer

import (
	"context"
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

func TestParseADJSONEntitiesGroupEdgesAndRedactedCredentials(t *testing.T) {
	raw := []byte(`{
  "users": [
    {"sAMAccountName":"jdoe","distinguishedName":"CN=John Doe,CN=Users,DC=corp,DC=local",
     "memberOf":["CN=Domain Admins,CN=Users,DC=corp,DC=local"],"password":"AdSecret!42","adminCount":1},
    {"sAMAccountName":"svc-sql","memberOf":["CN=SQL Admins,CN=Users,DC=corp,DC=local"],"ntlm_hash":"NtlmSecretHash!99"}
  ],
  "groups": [
    {"name":"Domain Admins","distinguishedName":"CN=Domain Admins,CN=Users,DC=corp,DC=local","members":["CN=John Doe,CN=Users,DC=corp,DC=local"]},
    {"name":"SQL Admins","distinguishedName":"CN=SQL Admins,CN=Users,DC=corp,DC=local","members":["CN=svc-sql,CN=Users,DC=corp,DC=local"]}
  ],
  "computers": [{"dNSHostName":"db01.corp.local","operatingSystem":"Windows Server 2022"}]
}`)
	artifact := strings.Repeat("d1", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse AD JSON: %v", err)
	}
	if diff.GetDetector() != "ad-json" {
		t.Fatalf("detector = %q, want ad-json", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatalf("graph diff invalid: %v", err)
	}
	var sawJdoeAdmin, sawGroupAdmin, sawSvc, sawComputer, sawSecret int
	for _, f := range diff.GetFacts() {
		switch f.GetEntityType() {
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			if f.GetAnchorType() == "ad_user" && f.GetAnchorValue() == "jdoe" {
				if strings.Contains(f.GetClaimValueJson(), `"privileged":true`) {
					sawJdoeAdmin++
				}
			}
			if f.GetAnchorValue() == "svc-sql" {
				sawSvc++
			}
		case pb.EntityType_ENTITY_TYPE_GROUP:
			if f.GetAnchorType() == "ad_group" && f.GetAnchorValue() == "domain admins" && strings.Contains(f.GetClaimValueJson(), `"privileged":true`) {
				sawGroupAdmin++
			}
		case pb.EntityType_ENTITY_TYPE_HOST:
			if f.GetAnchorType() == "hostname" && f.GetAnchorValue() == "db01.corp.local" {
				sawComputer++
			}
		case pb.EntityType_ENTITY_TYPE_SECRET:
			sawSecret++
		}
	}
	if sawJdoeAdmin != 1 || sawGroupAdmin != 1 || sawSvc != 1 || sawComputer != 1 || sawSecret < 2 {
		t.Fatalf("AD facts jdoeAdmin=%d groupAdmin=%d svc=%d computer=%d secrets=%d", sawJdoeAdmin, sawGroupAdmin, sawSvc, sawComputer, sawSecret)
	}
	var memberEdges, secretEdges int
	for _, e := range diff.GetEdges() {
		if e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_MEMBER_OF {
			memberEdges++
		}
		if e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
			secretEdges++
		}
	}
	if memberEdges < 2 || secretEdges < 2 {
		t.Fatalf("AD edges member_of=%d valid_access=%d", memberEdges, secretEdges)
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{"AdSecret!42", "NtlmSecretHash!99"} {
		if strings.Contains(string(serialized), leak) {
			t.Fatalf("AD plaintext secret %q leaked in GraphDiff: %s", leak, serialized)
		}
	}
}

func TestParseCloudIAMJSONEntitiesBindingsAndRedactedCreds(t *testing.T) {
	raw := []byte(`{
  "provider": "aws",
  "iam_users": [
    {"name":"alice","arn":"arn:aws:iam::123456789012:user/alice","groups":["admins"],"roles":["AdminRole"],
     "policies":["AdministratorAccess"],"secret_access_key":"CloudSecretKey!42","password":"CloudPass!77"}
  ],
  "iam_roles": [
    {"name":"AdminRole","arn":"arn:aws:iam::123456789012:role/AdminRole","policies":["AdministratorAccess"]}
  ],
  "role_bindings": [{"principal":"bob","role":"ViewerRole","policy":"ReadOnly"}],
  "policies": [{"name":"AdministratorAccess"}]
}`)
	artifact := strings.Repeat("e2", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse cloud JSON: %v", err)
	}
	if diff.GetDetector() != "cloud-iam" {
		t.Fatalf("detector = %q, want cloud-iam", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatalf("graph diff invalid: %v", err)
	}
	var sawAlice, sawAlicePriv, sawAdminRole, sawBob, sawViewerRole, sawPolicy, sawSecret int
	for _, f := range diff.GetFacts() {
		anchor := f.GetAnchorType() + ":" + f.GetAnchorValue()
		switch f.GetEntityType() {
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			switch anchor {
			case "cloud_principal:arn:aws:iam::123456789012:user/alice":
				sawAlice++
				if strings.Contains(f.GetClaimValueJson(), `"privileged":true`) {
					sawAlicePriv++
				}
			case "cloud_role:adminrole":
				sawAdminRole++
			case "cloud_principal:bob":
				sawBob++
			case "cloud_role:viewerrole":
				sawViewerRole++
			}
		case pb.EntityType_ENTITY_TYPE_BUSINESS_ASSET:
			if anchor == "cloud_policy:administratoraccess" {
				sawPolicy++
			}
		case pb.EntityType_ENTITY_TYPE_SECRET:
			sawSecret++
		}
	}
	if sawAlice != 1 || sawAlicePriv != 1 || sawAdminRole == 0 || sawBob != 1 || sawViewerRole == 0 || sawPolicy != 1 || sawSecret < 2 {
		t.Fatalf("cloud facts alice=%d priv=%d adminRole=%d bob=%d viewer=%d policy=%d secrets=%d",
			sawAlice, sawAlicePriv, sawAdminRole, sawBob, sawViewerRole, sawPolicy, sawSecret)
	}
	var roleEdge, policyEdge int
	for _, e := range diff.GetEdges() {
		if e.GetSrcAnchorValue() == "arn:aws:iam::123456789012:user/alice" && e.GetDstAnchorValue() == "adminrole" && e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
			roleEdge++
		}
		if e.GetDstAnchorType() == "cloud_policy" && e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
			policyEdge++
		}
	}
	if roleEdge == 0 || policyEdge == 0 {
		t.Fatalf("cloud edges role=%d policy=%d", roleEdge, policyEdge)
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{"CloudSecretKey!42", "CloudPass!77"} {
		if strings.Contains(string(serialized), leak) {
			t.Fatalf("cloud plaintext secret %q leaked in GraphDiff", leak)
		}
	}
}

func TestParseCloudCredentialCSV(t *testing.T) {
	raw := []byte("User name,Access key ID,Secret access key,Session token\nalice,AKIA1234567890,SecretCsv!42,SessionTok!99\n")
	artifact := strings.Repeat("f3", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse cloud CSV: %v", err)
	}
	if diff.GetDetector() != "cloud-credentials-csv" {
		t.Fatalf("detector = %q", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	var identity, secrets int
	for _, f := range diff.GetFacts() {
		if f.GetEntityType() == pb.EntityType_ENTITY_TYPE_IDENTITY && f.GetAnchorValue() == "alice" {
			identity++
		}
		if f.GetEntityType() == pb.EntityType_ENTITY_TYPE_SECRET {
			secrets++
		}
	}
	if identity != 1 || secrets != 2 {
		t.Fatalf("CSV identity=%d secrets=%d", identity, secrets)
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{"SecretCsv!42", "SessionTok!99", "AKIA1234567890"} {
		if strings.Contains(string(serialized), leak) {
			t.Fatalf("CSV secret/identifier %q leaked", leak)
		}
	}
}

func TestParseADLDIFEntitiesMembershipAndSecrets(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte("LdapSecret!42"))
	raw := []byte("dn: CN=John Doe,CN=Users,DC=corp,DC=local\n" +
		"objectClass: user\nsAMAccountName: jdoe\nuserPrincipalName: jdoe@corp.local\n" +
		"memberOf: CN=Domain Admins,CN=Users,DC=corp,DC=local\n" +
		"userPassword:: " + enc + "\n\n" +
		"dn: CN=Domain Admins,CN=Users,DC=corp,DC=local\n" +
		"objectClass: group\ncn: Domain Admins\nsAMAccountName: Domain Admins\n" +
		"member: CN=John Doe,CN=Users,DC=corp,DC=local\n")
	artifact := strings.Repeat("a4", 32)
	diff, err := Parse(artifact, raw, "m5.v3")
	if err != nil {
		t.Fatalf("Parse LDIF: %v", err)
	}
	if diff.GetDetector() != "ad-ldif" {
		t.Fatalf("detector = %q, want ad-ldif", diff.GetDetector())
	}
	if err := validateDiff(diff, artifact, "m5.v3"); err != nil {
		t.Fatal(err)
	}
	var user, group, secret, memberEdge, accessEdge int
	for _, f := range diff.GetFacts() {
		switch f.GetEntityType() {
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			if f.GetAnchorType() == "ad_user" && f.GetAnchorValue() == "jdoe" {
				user++
				if !strings.Contains(f.GetClaimValueJson(), `"privileged":true`) {
					t.Errorf("jdoe should inherit privileged from Domain Admins: %s", f.GetClaimValueJson())
				}
			}
		case pb.EntityType_ENTITY_TYPE_GROUP:
			if f.GetAnchorType() == "ad_group" && f.GetAnchorValue() == "domain admins" {
				group++
				if !strings.Contains(f.GetClaimValueJson(), `"dn":`) || !strings.Contains(f.GetClaimValueJson(), `"privileged":true`) {
					t.Errorf("group fact missing full claim: %s", f.GetClaimValueJson())
				}
			}
		case pb.EntityType_ENTITY_TYPE_SECRET:
			secret++
		}
	}
	for _, e := range diff.GetEdges() {
		if e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_MEMBER_OF {
			memberEdge++
		}
		if e.GetEdgeType() == pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
			accessEdge++
		}
	}
	if user != 1 || group != 1 || secret != 1 || memberEdge != 1 || accessEdge != 1 {
		t.Fatalf("LDIF user=%d group=%d secret=%d memberEdge=%d accessEdge=%d", user, group, secret, memberEdge, accessEdge)
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{"LdapSecret!42", enc} {
		if strings.Contains(string(serialized), leak) {
			t.Fatalf("LDIF secret %q leaked", leak)
		}
	}
}

func TestParseGenericConfigStillRoutesJSONConfig(t *testing.T) {
	diff, err := Parse(strings.Repeat("c5", 32), []byte(`{"host":"app01.corp.local","username":"svc-app"}`), "m5.v3")
	if err != nil {
		t.Fatal(err)
	}
	if diff.GetDetector() != "json-config" {
		t.Fatalf("detector = %q, want json-config", diff.GetDetector())
	}
}

func TestADCloudGraphDiffAppliesThroughWorldModel(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "analyzer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := store.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	t.Cleanup(func() { _ = st.Close() })
	world := worldmodel.New(st)
	adRaw := []byte(`{"users":[{"sAMAccountName":"jdoe","memberOf":["CN=Domain Admins,CN=Users,DC=corp,DC=local"],"password":"AdSecret!42"}],"groups":[{"name":"Domain Admins"}]}`)
	cloudRaw := []byte(`{"provider":"aws","iam_users":[{"name":"alice","roles":["AdminRole"],"secret_access_key":"CloudSecretKey!42"}]}`)
	for i, raw := range [][]byte{adRaw, cloudRaw} {
		artifact := strings.Repeat("9"+string(rune('a'+i)), 32)
		diff, err := Parse(artifact, raw, "m5.v3")
		if err != nil {
			t.Fatalf("parse %d: %v", i, err)
		}
		if err := st.Write(ctx, func(tx *sql.Tx) error {
			_, _, err := world.ApplyGraphDiffTx(ctx, tx, "vrf-1", artifact, "task-ad-cloud", "trace-ad-cloud", diff, time.Now().UTC())
			return err
		}); err != nil {
			t.Fatalf("ApplyGraphDiffTx %d: %v", i, err)
		}
	}
	var anchors int
	if err := db.QueryRowContext(ctx, `
SELECT COUNT(1) FROM entity_anchors WHERE anchor_type IN ('ad_user','ad_group','cloud_principal','cloud_role')`).Scan(&anchors); err != nil {
		t.Fatal(err)
	}
	if anchors < 4 {
		t.Fatalf("AD/cloud anchors materialized = %d, want >= 4", anchors)
	}
	var nodes, edges int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM canonical_nodes WHERE vrf_id = 'vrf-1'`).Scan(&nodes); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM canonical_edges`).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if nodes < 4 || edges < 2 {
		t.Fatalf("graph nodes=%d edges=%d, want AD/cloud entities+edges", nodes, edges)
	}
	var leaked int
	for _, leak := range []string{"AdSecret!42", "CloudSecretKey!42"} {
		if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM canonical_nodes WHERE props_json LIKE ?`, "%"+leak+"%").Scan(&leaked); err != nil {
			t.Fatal(err)
		}
		if leaked != 0 {
			t.Fatalf("plaintext secret %q leaked in canonical nodes", leak)
		}
	}
}
