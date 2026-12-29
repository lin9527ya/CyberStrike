package analyzer

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestParseLinuxShadowRedactedAndEdges(t *testing.T) {
	const hash = "$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789"
	raw := []byte("root:" + hash + ":19000:0:99999:7:::\nsvc-deploy:!!:19000:0:99999:7:::\nemptyuser::19000:0:99999:7:::\n")
	diff, err := Parse(strings.Repeat("9", 64), raw, "m5.v2")
	if err != nil {
		t.Fatalf("Parse shadow: %v", err)
	}
	if diff.GetDetector() != "linux-shadow" {
		t.Fatalf("detector = %q, want linux-shadow", diff.GetDetector())
	}
	var ids, secrets int
	var algoSeen, lockedSeen, emptySeen bool
	for _, f := range diff.GetFacts() {
		switch f.GetEntityType() {
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			ids++
			var claim map[string]any
			_ = json.Unmarshal([]byte(f.GetClaimValueJson()), &claim)
			if claim["algorithm"] == "sha512crypt" {
				algoSeen = true
			}
			if claim["locked"] == true {
				lockedSeen = true
			}
			if claim["empty_password"] == true {
				emptySeen = true
			}
		case pb.EntityType_ENTITY_TYPE_SECRET:
			secrets++
		}
	}
	if ids != 3 {
		t.Fatalf("identity facts = %d, want 3 (facts=%v)", ids, diff.GetFacts())
	}
	if !algoSeen || !lockedSeen || !emptySeen {
		t.Fatalf("shadow claim flags algo=%v locked=%v empty=%v", algoSeen, lockedSeen, emptySeen)
	}
	if secrets < 2 {
		t.Fatalf("secret facts = %d, want >= 2 (hash + empty marker)", secrets)
	}
	if len(diff.GetEdges()) != 1 || diff.GetEdges()[0].GetEdgeType() != pb.EdgeType_EDGE_TYPE_VALID_ACCESS {
		t.Fatalf("shadow edges = %v, want 1 VALID_ACCESS edge", diff.GetEdges())
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{"saltsalt", "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if bytes.Contains(serialized, []byte(leak)) {
			t.Fatalf("shadow hash material %q leaked in diff: %s", leak, serialized)
		}
	}
}

func TestParseLinuxPasswdEntitiesAndGroups(t *testing.T) {
	raw := []byte("root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n")
	diff, err := Parse(strings.Repeat("a1", 32), raw, "m5.v2")
	if err != nil {
		t.Fatalf("Parse passwd: %v", err)
	}
	if diff.GetDetector() != "linux-passwd" {
		t.Fatalf("detector = %q, want linux-passwd", diff.GetDetector())
	}
	var sawPrivRoot, sawGroup bool
	for _, f := range diff.GetFacts() {
		if f.GetEntityType() == pb.EntityType_ENTITY_TYPE_IDENTITY && f.GetAnchorValue() == "root" {
			var claim map[string]any
			_ = json.Unmarshal([]byte(f.GetClaimValueJson()), &claim)
			if claim["privileged"] == true {
				sawPrivRoot = true
			}
		}
		if f.GetEntityType() == pb.EntityType_ENTITY_TYPE_GROUP && f.GetAnchorValue() == "gid:0" {
			sawGroup = true
		}
	}
	if !sawPrivRoot || !sawGroup {
		t.Fatalf("privRoot=%v sawGroup=%v facts=%v", sawPrivRoot, sawGroup, diff.GetFacts())
	}
	if len(diff.GetEdges()) != 2 || diff.GetEdges()[0].GetEdgeType() != pb.EdgeType_EDGE_TYPE_MEMBER_OF {
		t.Fatalf("passwd edges = %v, want 2 MEMBER_OF", diff.GetEdges())
	}
}

func buildSyntheticSQLite(t *testing.T, schemaSQL string, rowStrings []string) []byte {
	t.Helper()
	const pageSize = 4096
	buf := make([]byte, pageSize*2)
	copy(buf[0:16], []byte("SQLite format 3\x00"))
	binary.BigEndian.PutUint16(buf[16:18], pageSize)
	// Page 1: leaf table page with 1 cell containing schema string.
	writeSQLiteLeafPage(buf[0:pageSize], 100, [][]byte{[]byte(schemaSQL)})
	// Page 2: leaf table page with N cells containing row strings.
	cells := make([][]byte, 0, len(rowStrings))
	for _, s := range rowStrings {
		cells = append(cells, []byte(s))
	}
	writeSQLiteLeafPage(buf[pageSize:2*pageSize], 0, cells)
	return buf
}

func writeSQLiteLeafPage(page []byte, hdrOff int, blobs [][]byte) {
	page[hdrOff] = 0x0D // table leaf
	num := len(blobs)
	binary.BigEndian.PutUint16(page[hdrOff+3:hdrOff+5], uint16(num))
	ptrStart := hdrOff + 8
	cursor := len(page)
	for i, blob := range blobs {
		// Build simple cell: payloadLen varint + rowid varint + payload.
		var cell []byte
		cell = append(cell, encodeSQLiteVarint(int64(len(blob)))...)
		cell = append(cell, encodeSQLiteVarint(int64(i+1))...)
		cell = append(cell, blob...)
		cursor -= len(cell)
		copy(page[cursor:], cell)
		binary.BigEndian.PutUint16(page[ptrStart+i*2:ptrStart+i*2+2], uint16(cursor))
	}
}

func encodeSQLiteVarint(v int64) []byte {
	if v <= 0x7f {
		return []byte{byte(v)}
	}
	var tmp [9]byte
	n := 9
	tmp[8] = byte(v & 0xff)
	v >>= 8
	for i := 7; i >= 0; i-- {
		if v == 0 {
			n = i + 1
			break
		}
		tmp[i] = byte(v&0x7f) | 0x80
		v >>= 7
	}
	return tmp[n-1:]
}

func TestParseSQLiteBoundedScanRedactsSecrets(t *testing.T) {
	const secret = "SqliteSuperSecret99!"
	data := buildSyntheticSQLite(t,
		"CREATE TABLE creds (host TEXT, username TEXT, password TEXT)",
		[]string{
			"host=db01.internal username=svc-app password=" + secret,
			"api_key=AKIAIOSFODNN7EXAMPLE",
		},
	)
	diff, err := Parse(strings.Repeat("b2", 32), data, "m5.v2")
	if err != nil {
		t.Fatalf("Parse sqlite: %v", err)
	}
	if diff.GetDetector() != "sqlite-db" {
		t.Fatalf("detector = %q, want sqlite-db", diff.GetDetector())
	}
	kinds := factKinds(diff)
	if kinds["sqlite_tables"] != 1 {
		t.Fatalf("sqlite_tables claim = %d, facts=%v", kinds["sqlite_tables"], diff.GetFacts())
	}
	if kinds["secret_finding"] < 2 {
		t.Fatalf("secret_finding = %d, want >= 2 (AKIA + password)", kinds["secret_finding"])
	}
	if kinds["sqlite_identity"] < 1 || kinds["sqlite_host"] < 1 {
		t.Fatalf("clue facts missing: %v", kinds)
	}
	serialized, _ := protojson.Marshal(diff)
	for _, leak := range []string{secret, "AKIAIOSFODNN7EXAMPLE"} {
		if bytes.Contains(serialized, []byte(leak)) {
			t.Fatalf("sqlite plaintext secret %q leaked", leak)
		}
	}
}

func writeUTF16(zero []byte, off int, s string) {
	for i, r := range s {
		zero[off+i*2] = byte(r)
		zero[off+i*2+1] = 0
	}
}

func buildSyntheticRegistryHive(t *testing.T) []byte {
	t.Helper()
	buf := make([]byte, 8192)
	copy(buf[0:4], []byte("regf"))
	// Cell at 4096: nk node for CrowdStrike Falcon key.
	off := 4096
	copy(buf[off:off+2], []byte("nk"))
	keyName := "CrowdStrike Falcon Sensor"
	binary.LittleEndian.PutUint16(buf[off+72:off+74], uint16(len(keyName)*2))
	writeUTF16(buf, off+76, keyName)

	// Cell at 4608 (aligned): nk node for SAM user name.
	off2 := 4608
	copy(buf[off2:off2+2], []byte("nk"))
	userKey := `SAM\Domains\Account\Users\Names\svc-sql`
	binary.LittleEndian.PutUint16(buf[off2+72:off2+74], uint16(len(userKey)*2))
	writeUTF16(buf, off2+76, userKey)

	// Cell at 5120: vk value "DefaultPassword" pointing to data at 6144.
	off3 := 5120
	copy(buf[off3:off3+2], []byte("vk"))
	valName := "DefaultPassword"
	binary.LittleEndian.PutUint16(buf[off3+2:off3+4], uint16(len(valName)*2))
	secretVal := "RegHunterSecret99!"
	dataLen := len(secretVal) * 2
	binary.LittleEndian.PutUint32(buf[off3+4:off3+8], uint32(dataLen))
	binary.LittleEndian.PutUint32(buf[off3+8:off3+12], uint32(6144-4096))
	binary.LittleEndian.PutUint16(buf[off3+20:off3+22], uint16(len(valName)*2))
	writeUTF16(buf, off3+20, valName)
	writeUTF16(buf, 6144, secretVal)
	return buf
}

func TestParseRegistryHiveControlsUsersAndSecrets(t *testing.T) {
	data := buildSyntheticRegistryHive(t)
	diff, err := Parse(strings.Repeat("c3", 32), data, "m5.v2")
	if err != nil {
		t.Fatalf("Parse registry hive: %v", err)
	}
	if diff.GetDetector() != "registry-hive" {
		t.Fatalf("detector = %q, want registry-hive", diff.GetDetector())
	}
	var sawControl, sawIdentity, sawSecret bool
	for _, f := range diff.GetFacts() {
		switch f.GetEntityType() {
		case pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL:
			sawControl = true
		case pb.EntityType_ENTITY_TYPE_IDENTITY:
			if f.GetAnchorValue() == "svc-sql" {
				sawIdentity = true
			}
		case pb.EntityType_ENTITY_TYPE_SECRET:
			sawSecret = true
		}
	}
	if !sawControl || !sawIdentity || !sawSecret {
		t.Fatalf("registry facts control=%v identity=%v secret=%v facts=%v", sawControl, sawIdentity, sawSecret, diff.GetFacts())
	}
	serialized, _ := protojson.Marshal(diff)
	if bytes.Contains(serialized, []byte("RegHunterSecret99!")) {
		t.Fatal("registry plaintext secret leaked into diff")
	}
}
