//go:build linux

package analyzer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type fakeControlClient struct {
	pb.ControlServiceClient
	mu        sync.Mutex
	events    []*pb.Event
	artifacts map[string][]byte
	applied   []*pb.GraphDiff
	duplicate bool
}

func (f *fakeControlClient) ListEvents(_ context.Context, req *pb.ListEventsRequest, _ ...grpc.CallOption) (*pb.ListEventsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	resp := &pb.ListEventsResponse{}
	for _, ev := range f.events {
		if ev.GetSeq() > req.GetSinceSeq() {
			resp.Events = append(resp.Events, ev)
		}
		if uint32(len(resp.Events)) >= req.GetLimit() && req.GetLimit() > 0 {
			break
		}
	}
	return resp, nil
}

func (f *fakeControlClient) GetArtifact(_ context.Context, req *pb.GetArtifactRequest, _ ...grpc.CallOption) (*pb.GetArtifactResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data := f.artifacts[req.GetArtifactId()]
	return &pb.GetArtifactResponse{ArtifactId: req.GetArtifactId(), SizeBytes: uint64(len(data)), Data: data}, nil
}

func (f *fakeControlClient) ApplyGraphDiff(_ context.Context, req *pb.ApplyGraphDiffRequest, _ ...grpc.CallOption) (*pb.ApplyGraphDiffResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.duplicate {
		return &pb.ApplyGraphDiffResponse{Duplicate: true}, nil
	}
	f.applied = append(f.applied, req.GetDiff())
	return &pb.ApplyGraphDiffResponse{FactsApplied: uint32(len(req.GetDiff().GetFacts())), EntitiesUpserted: 1, EdgesUpserted: 2}, nil
}

func TestCoordinatorSandboxedWorkerAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	worker := filepath.Join(dir, "worker.sh")
	script := `#!/bin/sh
id=""; pv=""
while [ $# -gt 0 ]; do
  case "$1" in
    --artifact-id) id="$2"; shift 2 ;;
    --parser-version) pv="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '{"artifactId":"%s","sha256":"%s","parserVersion":"%s","detector":"test-worker","facts":[],"edges":[],"summary":"ok"}\n' "$id" "$id" "$pv"
`
	if err := os.WriteFile(worker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("hello artifact bytes")
	sum := sha256.Sum256(data)
	aid := hex.EncodeToString(sum[:])
	payload, _ := json.Marshal(map[string]any{"artifact_id": aid, "session_id": "s1", "task_id": "t1"})
	fake := &fakeControlClient{
		events: []*pb.Event{{Seq: 1, Topic: "task.state_changed", PayloadJson: []byte(`{}`)},
			{Seq: 2, Topic: "artifact.created", AggregateId: aid, PayloadJson: payload}},
		artifacts: map[string][]byte{aid: data},
	}
	coord := &Coordinator{
		Client: fake, DataDir: filepath.Join(dir, "state"), WorkerPath: worker,
		ParserVersion: "m5.test", WorkerTimeout: 5 * time.Second,
	}
	ctx := context.Background()
	n, err := coord.ProcessPending(ctx)
	if err != nil {
		t.Fatalf("ProcessPending: %v", err)
	}
	if n != 1 || len(fake.applied) != 1 {
		t.Fatalf("processed=%d applied=%d", n, len(fake.applied))
	}
	if fake.applied[0].GetParserVersion() != "m5.test" {
		t.Fatalf("diff = %+v", fake.applied[0])
	}
	st, err := coord.loadState()
	if err != nil {
		t.Fatal(err)
	}
	if st.LastSeq != 2 {
		t.Fatalf("last_seq = %d", st.LastSeq)
	}
	rec := st.Records[aid+":m5.test"]
	if rec.Status != "applied" || rec.Entities != 1 || rec.Edges != 2 || rec.Detector != "test-worker" {
		t.Fatalf("record = %+v", rec)
	}
	// Rerun must not call the worker or ApplyGraphDiff again.
	n, err = coord.ProcessPending(ctx)
	if err != nil || n != 0 || len(fake.applied) != 1 {
		t.Fatalf("rerun n=%d err=%v applied=%d", n, err, len(fake.applied))
	}
	// A second event for the same artifact with a fresh state dir still calls
	// ApplyGraphDiff and records the server's duplicate response.
	coord2 := &Coordinator{
		Client: fake, DataDir: filepath.Join(dir, "state2"), WorkerPath: worker,
		ParserVersion: "m5.test", WorkerTimeout: 5 * time.Second,
	}
	fake.duplicate = true
	n, err = coord2.ProcessPending(ctx)
	if err != nil || n != 1 {
		t.Fatalf("second coordinator n=%d err=%v", n, err)
	}
	st2, _ := coord2.loadState()
	rec2 := st2.Records[aid+":m5.test"]
	if !rec2.Duplicate || rec2.Status != "applied" {
		t.Fatalf("duplicate record = %+v", rec2)
	}
}

func TestCoordinatorRecordsWorkerCrashDiagnostic(t *testing.T) {
	dir := t.TempDir()
	worker := filepath.Join(dir, "crash.sh")
	script := "#!/bin/sh\necho 'worker exploded' >&2\nexit 7\n"
	if err := os.WriteFile(worker, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte("artifact")
	sum := sha256.Sum256(data)
	aid := hex.EncodeToString(sum[:])
	fake := &fakeControlClient{
		events:    []*pb.Event{{Seq: 1, Topic: "artifact.created", AggregateId: aid}},
		artifacts: map[string][]byte{aid: data},
	}
	coord := &Coordinator{Client: fake, DataDir: filepath.Join(dir, "state"), WorkerPath: worker,
		ParserVersion: "m5.test", WorkerTimeout: 5 * time.Second}
	n, err := coord.ProcessPending(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if len(fake.applied) != 0 {
		t.Fatalf("failed worker must not apply a diff: %v", fake.applied)
	}
	st, _ := coord.loadState()
	rec := st.Records[aid+":m5.test"]
	if rec.Status != "failed" || rec.Error == "" || !strings.Contains(rec.Error, "exited 7") || !strings.Contains(rec.Error, "worker exploded") {
		t.Fatalf("failure record = %+v", rec)
	}
}
