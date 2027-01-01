package worldmodel

import (
	"database/sql"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestNormalizeResultProjectsProcessesNetstatAndControls(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-reg", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// 1) ProcessListResult -> PROCESS nodes + RUNS_ON / HOSTS_APP + workhorse SecurityControl
	procRaw, err := proto.Marshal(&pb.ProcessListResult{
		Processes: []*pb.ProcessInfo{
			{Pid: 1234, Ppid: 1, Name: "sshd", Cmdline: "/usr/sbin/sshd -D"},
			{Pid: 5678, Ppid: 1, Name: "workhorse", Cmdline: "/tmp/workhorse"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-proc", CapabilityID: "linux.ps",
			Payload: procRaw, PayloadType: "cyberstrike.v1.ProcessListResult",
			TraceID: "tr-reg", Now: now.Add(time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize ps: %v", err)
	}

	// 2) NetstatResult -> LISTEN Endpoint + EXPOSES + CAN_REACH
	netRaw, err := proto.Marshal(&pb.NetstatResult{
		Connections: []*pb.ConnectionInfo{
			{Protocol: "tcp", LocalAddress: "0.0.0.0", LocalPort: 22, State: "LISTEN", ProcessName: "sshd"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-net", CapabilityID: "linux.netstat",
			Payload: netRaw, PayloadType: "cyberstrike.v1.NetstatResult",
			TraceID: "tr-reg", Now: now.Add(2 * time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize netstat: %v", err)
	}

	// 3) LocalUsersResult -> Identity + CONTROLS + Group + MEMBER_OF
	usersRaw, err := proto.Marshal(&pb.LocalUsersResult{
		Users: []*pb.LocalUser{
			{Username: "ops-admin", Uid: 0, Admin: true, Groups: []string{"sudo", "wheel"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-users", CapabilityID: "linux.users",
			Payload: usersRaw, PayloadType: "cyberstrike.v1.LocalUsersResult",
			TraceID: "tr-reg", Now: now.Add(3 * time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize users: %v", err)
	}

	// 4) SysInfoResult with AD domain -> GROUP node + MEMBER_OF
	sysRaw, err := proto.Marshal(&pb.SysInfoResult{
		Hostname: "lab-host", OsFamily: "windows", Domain: "CORP.LOCAL",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-sys", CapabilityID: "linux.sysinfo",
			Payload: sysRaw, PayloadType: "cyberstrike.v1.SysInfoResult",
			TraceID: "tr-reg", Now: now.Add(4 * time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize sysinfo: %v", err)
	}

	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 7`); n != 2 {
		t.Fatalf("PROCESS nodes = %d, want 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_RUNS_ON'`); n < 3 {
		// 2 processes + 1 workhorse security control
		t.Fatalf("RUNS_ON edges = %d, want >= 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_HOSTS_APP'`); n < 2 {
		t.Fatalf("HOSTS_APP edges = %d, want >= 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 8`); n != 1 {
		t.Fatalf("SECURITY_CONTROL nodes = %d, want 1 (workhorse)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_EXPOSES'`); n < 2 {
		// 1 preexisting IP endpoint + 1 listen endpoint 0.0.0.0:22
		t.Fatalf("EXPOSES edges = %d, want >= 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CAN_REACH'`); n < 1 {
		t.Fatalf("CAN_REACH edges = %d, want >= 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CONTROLS'`); n < 2 {
		// Session->Host from checkin + Session->Identity from local users
		t.Fatalf("CONTROLS edges = %d, want >= 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 11`); n != 3 {
		// 2 groups from local users (sudo, wheel) + 1 AD domain group
		t.Fatalf("GROUP nodes = %d, want 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_MEMBER_OF'`); n < 3 {
		t.Fatalf("MEMBER_OF edges = %d, want >= 3", n)
	}

	// 5) VRF isolation: registering same processes on another VRF creates distinct PROCESS nodes.
	other := sampleReport()
	other.ImplantUuid = "imp-2"
	other.MachineId = "machine-2"
	sid2, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-reg2", ListenerID: "l-2", VRFID: "vrf-2",
		ImplantUUID: "imp-2", Report: other, Now: now.Add(5 * time.Second),
	})
	if err != nil {
		t.Fatalf("register vrf-2: %v", err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid2, TaskID: "t-proc2", CapabilityID: "linux.ps",
			Payload: procRaw, PayloadType: "cyberstrike.v1.ProcessListResult",
			TraceID: "tr-reg2", Now: now.Add(6 * time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize vrf-2 ps: %v", err)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 7 AND vrf_id = 'vrf-2'`); n != 2 {
		t.Fatalf("VRF-2 PROCESS nodes = %d, want 2", n)
	}
}

func TestNormalizeResultProjectsFootprintsArtifactsAndStructCapabilities(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 29, 13, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-r2", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	// FileUploadResult -> Footprint node (PENDING_CLEANUP)
	upRaw, _ := proto.Marshal(&pb.FileUploadResult{Path: "/tmp/stage.bin", SizeBytes: 1024, Sha256: "aaaa"})
	// FileDeleteResult -> Footprint node (VERIFIED_CLEANED) for separate path
	delRaw, _ := proto.Marshal(&pb.FileDeleteResult{Path: "/tmp/stage.bin", Existed: true})
	// FileHashResult -> Artifact node + EVIDENCED_BY
	hashVal := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hashRaw, _ := proto.Marshal(&pb.FileHashResult{Path: "/usr/bin/sshd", SizeBytes: 2048, Sha256: hashVal})

	// Struct: linux.port_check reachable
	pcStruct, _ := structpb.NewStruct(map[string]any{
		"target": "10.0.0.20:443", "reachable": true, "latency_ms": 12,
	})
	pcRaw, _ := proto.Marshal(pcStruct)

	// Struct: linux.cred_enum shadow readable + .ssh/id_rsa clue
	credStruct, _ := structpb.NewStruct(map[string]any{
		"shadow_check":      map[string]any{"path": "/etc/shadow", "readable": true},
		"user_secret_files": []any{"/root/.ssh/id_rsa (size=1675)"},
	})
	credRaw, _ := proto.Marshal(credStruct)

	if err := st.Write(ctx, func(tx *sql.Tx) error {
		steps := []ResultNormalization{
			{SessionID: sid, TaskID: "t-up", CapabilityID: "linux.upload", Payload: upRaw, PayloadType: "cyberstrike.v1.FileUploadResult", TraceID: "tr-r2", Now: now.Add(time.Second)},
			{SessionID: sid, TaskID: "t-del", CapabilityID: "linux.rm", Payload: delRaw, PayloadType: "cyberstrike.v1.FileDeleteResult", TraceID: "tr-r2", Now: now.Add(2 * time.Second)},
			{SessionID: sid, TaskID: "t-h", CapabilityID: "linux.hash", Payload: hashRaw, PayloadType: "cyberstrike.v1.FileHashResult", TraceID: "tr-r2", Now: now.Add(3 * time.Second)},
			{SessionID: sid, TaskID: "t-pc", CapabilityID: "linux.port_check", Payload: pcRaw, PayloadType: "google.protobuf.Struct", TraceID: "tr-r2", Now: now.Add(4 * time.Second)},
			{SessionID: sid, TaskID: "t-cred", CapabilityID: "linux.cred_enum", Payload: credRaw, PayloadType: "google.protobuf.Struct", TraceID: "tr-r2", Now: now.Add(5 * time.Second)},
		}
		for _, s := range steps {
			if _, err := svc.NormalizeResultTx(ctx, tx, s); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("normalize batch: %v", err)
	}

	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 9`); n != 1 {
		t.Fatalf("FOOTPRINT nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 10`); n != 1 {
		t.Fatalf("ARTIFACT nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_EVIDENCED_BY'`); n != 2 {
		// FileHashResult -> Artifact + cred_enum .ssh/id_rsa Secret clue
		t.Fatalf("EVIDENCED_BY edges = %d, want 2", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_RUNS_ON'`); n != 1 {
		// readable_shadow SecurityControl -> Host
		t.Fatalf("RUNS_ON edges = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 6`); n != 1 {
		t.Fatalf("Secret clue nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_CAN_REACH'`); n < 1 {
		t.Fatalf("port_check CAN_REACH edges = %d, want >= 1", n)
	}
	// Projection reload must match all newly created ontology nodes/edges.
	proj := NewProjection()
	if err := proj.Load(ctx, db); err != nil {
		t.Fatalf("projection load: %v", err)
	}
	nodes, edges := proj.Counts()
	wantNodes := count(t, db, `SELECT COUNT(1) FROM canonical_nodes`)
	wantEdges := count(t, db, `SELECT COUNT(1) FROM canonical_edges`)
	if nodes != wantNodes || edges != wantEdges {
		t.Fatalf("projection counts (%d,%d) != db (%d,%d)", nodes, edges, wantNodes, wantEdges)
	}
}

func TestNormalizeResultProjectsCronRegistryAndCredShapes(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-r3", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	raw := func(m map[string]any) []byte {
		t.Helper()
		s, err := structpb.NewStruct(m)
		if err != nil {
			t.Fatal(err)
		}
		b, err := proto.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	steps := []ResultNormalization{
		{SessionID: sid, TaskID: "t-cron", CapabilityID: "linux.cron", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(time.Second),
			Payload: raw(map[string]any{"os": "linux", "entries": []any{"/etc/crontab", "/etc/systemd/system/foo.service"}, "count": 2})},
		{SessionID: sid, TaskID: "t-cron-map", CapabilityID: "linux.cron", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(2 * time.Second),
			Payload: raw(map[string]any{"entries": []any{map[string]any{"name": "backup", "source": "/etc/cron.d/backup"}}})},
		{SessionID: sid, TaskID: "t-reg-val", CapabilityID: "linux.reg", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(3 * time.Second),
			Payload: raw(map[string]any{"hive": "HKLM", "path": `SOFTWARE\Contoso`, "name": "ApiToken", "type": 1, "value": "super-secret-token"})},
		{SessionID: sid, TaskID: "t-reg-sub", CapabilityID: "linux.reg", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(4 * time.Second),
			Payload: raw(map[string]any{"hive": "HKLM", "path": `SOFTWARE\CrowdStrike`, "subkeys": []any{"FalconSensor"}, "subkey_count": 1})},
		{SessionID: sid, TaskID: "t-reg-match", CapabilityID: "linux.reg", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(5 * time.Second),
			Payload: raw(map[string]any{"matches": []any{map[string]any{"kind": "credential", "source": `HKLM\SOFTWARE\Legacy\Password`}}})},
		{SessionID: sid, TaskID: "t-cred-win", CapabilityID: "linux.cred_enum", PayloadType: "google.protobuf.Struct", TraceID: "tr-r3", Now: now.Add(6 * time.Second),
			Payload: raw(map[string]any{"os": "windows", "home": `C:\Users\x`, "ssh_files": []any{`C:\Users\x\.ssh\id_rsa`}})},
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		for _, s := range steps {
			if _, err := svc.NormalizeResultTx(ctx, tx, s); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("normalize batch: %v", err)
	}

	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'persistence_item'`); n != 3 {
		t.Fatalf("persistence_item anchors = %d, want 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 10`); n != 3 {
		t.Fatalf("ARTIFACT nodes = %d, want 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 6`); n != 3 {
		t.Fatalf("SECRET nodes = %d, want 3", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'secret_ref' AND anchor_value = 'credential:reg:HKLM\SOFTWARE\Contoso\ApiToken'`); n != 1 {
		t.Fatalf("registry value secret anchor = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 8`); n != 1 {
		t.Fatalf("SECURITY_CONTROL nodes = %d, want 1 (crowdstrike_falcon)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_EVIDENCED_BY'`); n != 6 {
		t.Fatalf("EVIDENCED_BY edges = %d, want 6", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_RUNS_ON'`); n != 1 {
		t.Fatalf("RUNS_ON edges = %d, want 1", n)
	}
	proj := NewProjection()
	if err := proj.Load(ctx, db); err != nil {
		t.Fatalf("projection load: %v", err)
	}
	nodes, edges := proj.Counts()
	wantNodes := count(t, db, `SELECT COUNT(1) FROM canonical_nodes`)
	wantEdges := count(t, db, `SELECT COUNT(1) FROM canonical_edges`)
	if nodes != wantNodes || edges != wantEdges {
		t.Fatalf("projection counts (%d,%d) != db (%d,%d)", nodes, edges, wantNodes, wantEdges)
	}
}

func TestNormalizeResultProjectsM8HighNoiseShapes(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2026, 12, 29, 16, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-m8", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-1", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	raw := func(m map[string]any) []byte {
		t.Helper()
		st, err := structpb.NewStruct(m)
		if err != nil {
			t.Fatal(err)
		}
		b, err := proto.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	credRaw := raw(map[string]any{"supported": true, "path": "/home/op/.ssh/id_ed25519", "kind": "ssh_key"})
	persistRaw := raw(map[string]any{"supported": true, "mechanism": "file", "name": "sync", "path": "/tmp/cs-sync", "installed": true})
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		for i, step := range []ResultNormalization{
			{SessionID: sid, TaskID: "t-cred", CapabilityID: "linux.cred_collect", Payload: credRaw, PayloadType: "google.protobuf.Struct", TraceID: "tr-m8", Now: now.Add(time.Second)},
			{SessionID: sid, TaskID: "t-persist", CapabilityID: "linux.persist_install", Payload: persistRaw, PayloadType: "google.protobuf.Struct", TraceID: "tr-m8", Now: now.Add(2 * time.Second)},
		} {
			_ = i
			if _, err := svc.NormalizeResultTx(ctx, tx, step); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 6`); n != 1 {
		t.Fatalf("SECRET nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 10`); n != 1 {
		t.Fatalf("ARTIFACT nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'persistence_item' AND anchor_value = 'persist:file|/tmp/cs-sync|sync'`); n != 1 {
		t.Fatalf("persistence artifact anchor missing (%d)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_EVIDENCED_BY'`); n != 2 {
		t.Fatalf("EVIDENCED_BY edges = %d, want 2", n)
	}
}

func TestNormalizeResultProjectsCloudMetadataAsSecretClue(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-cloud", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-cloud", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	payload, err := structpb.NewStruct(map[string]any{
		"supported": true, "provider": "aws", "role": "lab-role", "instance_id": "i-123",
		"credentials_present": true,
		"credentials":         map[string]any{"access_key_id": "ASIA-TEST", "secret_access_key": "raw-secret-value"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-cloud", CapabilityID: "linux.cloud_metadata",
			Payload: raw, PayloadType: "google.protobuf.Struct", TraceID: "tr-cloud", Now: now.Add(time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 6`); n != 1 {
		t.Fatalf("SECRET nodes = %d, want 1", n)
	}
	wantAnchor := "cloud_metadata:aws:lab-role:i-123"
	if n := count(t, db, `SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'secret_ref' AND anchor_value = ?`, wantAnchor); n != 1 {
		t.Fatalf("cloud metadata secret anchor %q missing (%d)", wantAnchor, n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_EVIDENCED_BY'`); n != 1 {
		t.Fatalf("EVIDENCED_BY edges = %d, want 1", n)
	}
	// Raw credential values must never be projected into observations/claims.
	for _, needle := range []string{"raw-secret-value", "ASIA-TEST"} {
		if n := count(t, db, `SELECT COUNT(1) FROM observations WHERE CAST(claim_value AS TEXT) LIKE ?`, "%"+needle+"%"); n != 0 {
			t.Fatalf("raw credential %q leaked into observations (%d)", needle, n)
		}
	}
}

func TestNormalizeResultProjectsSoftwareEnumEDR(t *testing.T) {
	svc, st, ctx := newTestService(t)
	now := time.Date(2027, 1, 1, 13, 0, 0, 0, time.UTC)
	sid, err := svc.RegisterCheckin(ctx, CheckinInput{
		TraceID: "tr-sw", ListenerID: "l-1", VRFID: "vrf-1",
		ImplantUUID: "imp-sw", Report: sampleReport(), Now: now,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	payload, err := structpb.NewStruct(map[string]any{
		"supported": true, "os": "windows", "sources": []any{"registry"}, "count": 2, "truncated": false,
		"packages": []any{
			map[string]any{"name": "CrowdStrike Falcon Sensor", "version": "7.10", "publisher": "CrowdStrike, Inc.", "arch": "amd64", "source": "registry"},
			map[string]any{"name": "Notepad++", "version": "8.6", "publisher": "Notepad++ Team", "arch": "amd64", "source": "registry"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Write(ctx, func(tx *sql.Tx) error {
		_, err := svc.NormalizeResultTx(ctx, tx, ResultNormalization{
			SessionID: sid, TaskID: "t-sw", CapabilityID: "linux.software_enum",
			Payload: raw, PayloadType: "google.protobuf.Struct", TraceID: "tr-sw", Now: now.Add(time.Second),
		})
		return err
	}); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	db := st.DB()
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_nodes WHERE entity_type = 8`); n != 1 {
		t.Fatalf("SECURITY_CONTROL nodes = %d, want 1", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM entity_anchors WHERE anchor_type = 'security_control' AND anchor_value = 'HOST:crowdstrike_falcon'`); n != 1 {
		t.Fatalf("crowdstrike security control anchor missing (%d)", n)
	}
	if n := count(t, db, `SELECT COUNT(1) FROM canonical_edges WHERE edge_type = 'EDGE_TYPE_RUNS_ON'`); n != 1 {
		t.Fatalf("RUNS_ON edges = %d, want 1", n)
	}
}
