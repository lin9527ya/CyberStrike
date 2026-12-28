package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// runFileHash streams a file through SHA-256 in 4 MiB chunks. The read loop is
// wrapped in a watchdog goroutine so a blocking special file (FIFO, device)
// cannot wedge a worker after cancellation.
func runFileHash(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	path, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(path) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	return runWithWatchdog(ctx, func() (capabilityResult, error) {
		return hashFile(ctx, path)
	})
}

func hashFile(ctx context.Context, path string) (capabilityResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return capabilityResult{}, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return capabilityResult{}, err
	}
	if stat.IsDir() {
		return capabilityResult{}, fmt.Errorf("path is a directory")
	}
	h := sha256.New()
	buf := make([]byte, 4<<20)
	var total uint64
	for {
		if err := ctx.Err(); err != nil {
			return capabilityResult{}, err
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += uint64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return capabilityResult{}, rerr
		}
	}
	return capabilityResult{
		msg: &pb.FileHashResult{
			Path: path, SizeBytes: total, Sha256: hex.EncodeToString(h.Sum(nil)),
		},
		typeName: "cyberstrike.v1.FileHashResult",
	}, nil
}
