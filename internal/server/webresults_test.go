package server

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestDecodeTaskResultStructuredTypes(t *testing.T) {
	raw, err := proto.Marshal(&pb.DirectoryListingResult{
		Path: "/tmp", Entries: []*pb.FileEntry{{Name: "demo.txt", Size: 3}}, Truncated: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := decodeTaskResult("cyberstrike.v1.DirectoryListingResult", raw)
	if err != nil {
		t.Fatalf("decode directory listing: %v", err)
	}
	encoded, err := protojson.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"path":"/tmp"`, `"name":"demo.txt"`, `"truncated":true`} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("decoded result %s missing %s", encoded, want)
		}
	}

	content, err := proto.Marshal(&pb.FileContentResult{Path: "/tmp/demo.txt", Size: 3, Data: []byte("abc")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTaskResult("cyberstrike.v1.FileContentResult", content); err != nil {
		t.Fatalf("decode file content: %v", err)
	}
}

func TestDecodeTaskResultM8Types(t *testing.T) {
	cases := []struct {
		name string
		msg  proto.Message
	}{
		{"cyberstrike.v1.NetstatResult", &pb.NetstatResult{Connections: []*pb.ConnectionInfo{{Protocol: "tcp", LocalPort: 8080, State: "LISTEN"}}}},
		{"cyberstrike.v1.LocalUsersResult", &pb.LocalUsersResult{Users: []*pb.LocalUser{{Username: "root", Admin: true}}}},
		{"cyberstrike.v1.EnvResult", &pb.EnvResult{Vars: []*pb.EnvVar{{Name: "PATH", Value: "/usr/bin"}}}},
		{"cyberstrike.v1.SysInfoResult", &pb.SysInfoResult{Hostname: "host", OsFamily: "linux"}},
		{"cyberstrike.v1.FileHashResult", &pb.FileHashResult{Path: "/tmp/a", SizeBytes: 3, Sha256: "abc"}},
		{"cyberstrike.v1.ExecResult", &pb.ExecResult{Argv: []string{"/bin/echo", "hi"}, ExitCode: 0, Stdout: "hi\n"}},
	}
	for _, tc := range cases {
		raw, err := proto.Marshal(tc.msg)
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.name, err)
		}
		if _, err := decodeTaskResult(tc.name, raw); err != nil {
			t.Fatalf("decode %s: %v", tc.name, err)
		}
	}
}

func TestDecodeTaskResultStruct(t *testing.T) {
	st, err := structpb.NewStruct(map[string]any{
		"target":    "10.0.0.5:22",
		"reachable": true,
		"latencyMs": 12.0,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := decodeTaskResult("google.protobuf.Struct", raw)
	if err != nil {
		t.Fatalf("decode protobuf Struct: %v", err)
	}
	encoded, err := (protojson.MarshalOptions{UseProtoNames: false}).Marshal(msg)
	if err != nil {
		t.Fatalf("marshal decoded Struct: %v", err)
	}
	for _, want := range []string{`"target":"10.0.0.5:22"`, `"reachable":true`, `"latencyMs":12`} {
		if !strings.Contains(string(encoded), want) {
			t.Fatalf("encoded Struct %s missing %s", encoded, want)
		}
	}
	if _, err := decodeTaskResult("google.protobuf.Value", []byte{}); err != nil {
		t.Fatalf("decode protobuf Value: %v", err)
	}
}

func TestDecodeTaskResultRejectsUnknownOrMalformed(t *testing.T) {
	if _, err := decodeTaskResult("cyberstrike.v1.UnknownResult", []byte{1}); err == nil {
		t.Fatal("unknown result type accepted")
	}
	if _, err := decodeTaskResult("cyberstrike.v1.BofResult", []byte{0xff, 0xff}); err == nil {
		t.Fatal("malformed protobuf accepted")
	}
}
