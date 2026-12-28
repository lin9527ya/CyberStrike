package server

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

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

func TestDecodeTaskResultRejectsUnknownOrMalformed(t *testing.T) {
	if _, err := decodeTaskResult("cyberstrike.v1.UnknownResult", []byte{1}); err == nil {
		t.Fatal("unknown result type accepted")
	}
	if _, err := decodeTaskResult("cyberstrike.v1.BofResult", []byte{0xff, 0xff}); err == nil {
		t.Fatal("malformed protobuf accepted")
	}
}
