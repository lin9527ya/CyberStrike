//go:build linux

package e2e

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var m8ArtifactLine = regexp.MustCompile(`Artifact:\s+([0-9a-f]{64})`)

func m8ParseArtifactID(t *testing.T, detail string) string {
	t.Helper()
	m := m8ArtifactLine.FindStringSubmatch(detail)
	if len(m) != 2 {
		t.Fatalf("task detail has no artifact id:\n%s", detail)
	}
	return m[1]
}

// TestM8LargeResultBlobStreaming verifies the M8-3 in-band blob path end to
// end: a 600 KiB capability result exceeds the inline threshold, is uploaded
// as multiple FRAME_TYPE_BLOB chunks with SACK acks, commits as a
// content-addressed artifact, and the identical result on a second task hits
// the deduplication path without sending chunks again. No capability is
// modified; linux.cat on a large file produces the oversized result.
func TestM8LargeResultBlobStreaming(t *testing.T) {
	if testing.Short() {
		t.Skip("M8 blob streaming e2e skipped in -short")
	}
	e, sessionID := m8StartEnv(t, "m8-blob")

	data := make([]byte, 600*1024)
	for i := range data {
		data[i] = byte((i*13 + i/31) % 251)
	}
	bigPath := filepath.Join(e.dir, "large.bin")
	if err := os.WriteFile(bigPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(map[string]any{"path": bigPath, "max_bytes": 800000})
	if err != nil {
		t.Fatal(err)
	}

	runBig := func() (string, string) {
		out := e.mustCtl("run", sessionID, "linux.cat", "--params-json", string(params))
		taskID := m4ParseTaskID(t, out)
		detail := m4WaitTaskContains(t, e, taskID, "COMMITTED", 30*time.Second)
		return taskID, detail
	}

	task1, detail1 := runBig()
	artifact1 := m8ParseArtifactID(t, detail1)
	if len(artifact1) != 64 {
		t.Fatalf("artifact id = %q", artifact1)
	}
	artPath := filepath.Join(e.dir, "large.art")
	e.mustCtl("artifact", "get", artifact1, "--out", artPath)
	raw, err := os.ReadFile(artPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	var fcr pb.FileContentResult
	if err := proto.Unmarshal(raw, &fcr); err != nil {
		t.Fatalf("decode artifact as FileContentResult: %v", err)
	}
	if fcr.GetPath() != bigPath || !bytes.Equal(fcr.GetData(), data) {
		t.Fatalf("artifact content mismatch: path=%q size=%d want=%d", fcr.GetPath(), len(fcr.GetData()), len(data))
	}

	// Same file, same capability: identical payload => dedup hit, no chunks.
	task2, detail2 := runBig()
	artifact2 := m8ParseArtifactID(t, detail2)
	if artifact2 != artifact1 {
		t.Fatalf("dedup task artifact = %s, want %s", artifact2, artifact1)
	}

	dsn := "file:" + filepath.Join(e.dataDir, "teamserver.db") + "?mode=ro"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	type row struct {
		state      string
		chunks     int
		total      int64
		received   int64
		bitmap     []byte
		artifactID string
	}
	load := func(taskID string) row {
		var r row
		if err := db.QueryRow(`SELECT state, total_chunks, total_bytes, received_bytes, ack_bitmap, artifact_id
FROM blob_transfers WHERE task_id = ?`, taskID).Scan(&r.state, &r.chunks, &r.total, &r.received, &r.bitmap, &r.artifactID); err != nil {
			t.Fatalf("blob_transfers row for %s: %v", taskID, err)
		}
		return r
	}
	r1 := load(task1)
	if r1.state != "COMMITTED" || r1.artifactID != artifact1 || r1.received != r1.total || r1.chunks < 5 {
		t.Fatalf("first transfer row = %+v", r1)
	}
	if r1.total <= 256*1024 {
		t.Fatalf("payload %d bytes did not exceed the blob streaming threshold", r1.total)
	}
	r2 := load(task2)
	if r2.state != "COMMITTED" || r2.artifactID != artifact1 || r2.total != r1.total {
		t.Fatalf("dedup transfer row = %+v", r2)
	}
	// The dedup transfer never received chunks, so its bitmap has no bits set.
	for _, b := range r2.bitmap {
		if b != 0 {
			t.Fatalf("dedup transfer bitmap = %x, want all zero", r2.bitmap)
		}
	}
	// Staging files are removed after commit.
	stagingDir := filepath.Join(e.dataDir, "blobs-staging")
	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		t.Fatalf("read staging dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".part") {
			t.Fatalf("staging file left behind: %s", entry.Name())
		}
	}
}
