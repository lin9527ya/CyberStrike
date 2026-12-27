package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

var errInvalidParams = errors.New("invalid params")

type capabilityResult struct {
	msg      proto.Message
	typeName string
}

func executeTask(taskID, capabilityID string, params []byte) *pb.TaskResult {
	res, err := runCapability(capabilityID, params)
	if err != nil {
		return &pb.TaskResult{
			TaskId: taskID, ErrorCode: semanticError(err), Detail: err.Error(),
			CompletedAt: timestamppb.Now(),
		}
	}
	payload, err := wire.MarshalDeterministic(res.msg)
	if err != nil {
		return &pb.TaskResult{
			TaskId: taskID, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL,
			Detail: err.Error(), CompletedAt: timestamppb.Now(),
		}
	}
	return &pb.TaskResult{
		TaskId: taskID, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: payload, PayloadType: res.typeName, CompletedAt: timestamppb.Now(),
	}
}

func semanticError(err error) pb.SemanticErrorCode {
	switch {
	case errors.Is(err, errInvalidParams):
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INVALID_PARAMS
	case errors.Is(err, os.ErrNotExist):
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_NOT_FOUND
	case errors.Is(err, os.ErrPermission):
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_ACCESS_DENIED
	default:
		return pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL
	}
}

func runCapability(capabilityID string, raw []byte) (capabilityResult, error) {
	desc, ok := capability.Lookup(capabilityID)
	if !ok {
		return capabilityResult{}, fmt.Errorf("unknown capability %q", capabilityID)
	}
	params, err := decodeParams(raw)
	if err != nil {
		return capabilityResult{}, err
	}
	switch desc.ID {
	case "linux.whoami":
		return platformWhoami()
	case "linux.hostname":
		return runHostname()
	case "linux.ps":
		return platformProcessList()
	case "linux.ls":
		return runDirectoryListing(params)
	case "linux.cat":
		return runFileContent(params)
	case "linux.stat":
		return runStat(params)
	case "linux.upload":
		return runUpload(params)
	case "linux.upload_chunk":
		return runUploadChunk(params)
	case "linux.rm":
		return runRemove(params)
	case "linux.bof":
		return runBOF(params)
	case "linux.p2p_listen":
		return runP2PListen(params)
	default:
		return capabilityResult{}, fmt.Errorf("capability %q not implemented", capabilityID)
	}
}

func decodeParams(raw []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalidParams, err)
	}
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	return m, nil
}

func stringParam(params map[string]json.RawMessage, key, def string) (string, error) {
	raw, ok := params[key]
	if !ok || string(raw) == "null" {
		return def, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%w: %s must be a string", errInvalidParams, key)
	}
	return s, nil
}

func int64Param(params map[string]json.RawMessage, key string, def int64) (int64, error) {
	raw, ok := params[key]
	if !ok || string(raw) == "null" {
		return def, nil
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, fmt.Errorf("%w: %s must be an integer", errInvalidParams, key)
	}
	return n, nil
}

func boolParam(params map[string]json.RawMessage, key string, def bool) (bool, error) {
	raw, ok := params[key]
	if !ok || string(raw) == "null" {
		return def, nil
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return false, fmt.Errorf("%w: %s must be a boolean", errInvalidParams, key)
	}
	return b, nil
}

func runHostname() (capabilityResult, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return capabilityResult{}, err
	}
	return capabilityResult{msg: &pb.HostnameResult{Hostname: hostname}, typeName: "cyberstrike.v1.HostnameResult"}, nil
}

func runDirectoryListing(params map[string]json.RawMessage) (capabilityResult, error) {
	path, err := stringParam(params, "path", ".")
	if err != nil {
		return capabilityResult{}, err
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return capabilityResult{}, err
	}
	const maxEntries = 4096
	files := make([]*pb.FileEntry, 0, len(entries))
	truncated := false
	for i, entry := range entries {
		if i >= maxEntries {
			truncated = true
			break
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		var size uint64
		if info.Size() > 0 {
			size = uint64(info.Size())
		}
		files = append(files, &pb.FileEntry{
			Name: entry.Name(), IsDir: entry.IsDir(), Size: size, Mode: info.Mode().String(),
			ModifiedAt: timestamppb.New(info.ModTime().UTC()),
		})
	}
	return capabilityResult{
		msg:      &pb.DirectoryListingResult{Path: path, Entries: files, Truncated: truncated},
		typeName: "cyberstrike.v1.DirectoryListingResult",
	}, nil
}

func runFileContent(params map[string]json.RawMessage) (capabilityResult, error) {
	path, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(path) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	maxBytes, err := int64Param(params, "max_bytes", 65536)
	if err != nil {
		return capabilityResult{}, err
	}
	offset, err := int64Param(params, "offset", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if offset < 0 {
		return capabilityResult{}, fmt.Errorf("%w: offset must be non-negative", errInvalidParams)
	}
	if maxBytes < 1 {
		maxBytes = 1
	}
	if maxBytes > 1<<20 {
		maxBytes = 1 << 20
	}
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
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return capabilityResult{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return capabilityResult{}, err
	}
	truncated := int64(len(data)) > maxBytes
	if truncated {
		data = data[:maxBytes]
	}
	return capabilityResult{
		msg:      &pb.FileContentResult{Path: path, Size: uint64(stat.Size()), Data: data, Truncated: truncated},
		typeName: "cyberstrike.v1.FileContentResult",
	}, nil
}

func runStat(params map[string]json.RawMessage) (capabilityResult, error) {
	target, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return capabilityResult{
			msg: &pb.FileStatResult{Path: target, Exists: false}, typeName: "cyberstrike.v1.FileStatResult",
		}, nil
	}
	if err != nil {
		return capabilityResult{}, err
	}
	return capabilityResult{
		msg:      &pb.FileStatResult{Path: target, Exists: true, SizeBytes: uint64(info.Size()), Mode: info.Mode().String()},
		typeName: "cyberstrike.v1.FileStatResult",
	}, nil
}

func runUpload(params map[string]json.RawMessage) (capabilityResult, error) {
	target, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	encoded, err := stringParam(params, "data_base64", "")
	if err != nil {
		return capabilityResult{}, err
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: bad base64: %v", errInvalidParams, err)
	}
	mode := os.FileMode(0o600)
	if raw, ok := params["mode"]; ok && string(raw) != "null" {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return capabilityResult{}, fmt.Errorf("%w: mode must be a string", errInvalidParams)
		}
		if s != "" {
			n, err := strconv.ParseUint(s, 8, 32)
			if err != nil {
				return capabilityResult{}, fmt.Errorf("%w: bad mode %q", errInvalidParams, s)
			}
			mode = os.FileMode(n)
		}
	}
	if err := os.WriteFile(target, data, mode); err != nil {
		return capabilityResult{}, err
	}
	sum := sha256.Sum256(data)
	return capabilityResult{
		msg: &pb.FileUploadResult{
			Path: target, SizeBytes: uint64(len(data)), Sha256: hex.EncodeToString(sum[:]),
		},
		typeName: "cyberstrike.v1.FileUploadResult",
	}, nil
}

func runRemove(params map[string]json.RawMessage) (capabilityResult, error) {
	target, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	if isRootPath(target) {
		return capabilityResult{}, fmt.Errorf("%w: refusing to remove %q", errInvalidParams, target)
	}
	existed := true
	if err := os.Remove(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			existed = false
		} else {
			return capabilityResult{}, err
		}
	}
	return capabilityResult{
		msg: &pb.FileDeleteResult{Path: target, Existed: existed}, typeName: "cyberstrike.v1.FileDeleteResult",
	}, nil
}

func runUploadChunk(params map[string]json.RawMessage) (capabilityResult, error) {
	target, err := stringParam(params, "path", "")
	if err != nil {
		return capabilityResult{}, err
	}
	if strings.TrimSpace(target) == "" {
		return capabilityResult{}, fmt.Errorf("%w: path required", errInvalidParams)
	}
	if _, ok := params["offset"]; !ok {
		return capabilityResult{}, fmt.Errorf("%w: offset required", errInvalidParams)
	}
	offset, err := int64Param(params, "offset", 0)
	if err != nil {
		return capabilityResult{}, err
	}
	if offset < 0 {
		return capabilityResult{}, fmt.Errorf("%w: offset must be non-negative", errInvalidParams)
	}
	encoded, err := stringParam(params, "data_base64", "")
	if err != nil {
		return capabilityResult{}, err
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: bad base64: %v", errInvalidParams, err)
	}
	truncate, err := boolParam(params, "truncate", false)
	if err != nil {
		return capabilityResult{}, err
	}
	mode := os.FileMode(0o600)
	if raw, ok := params["mode"]; ok && string(raw) != "null" {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return capabilityResult{}, fmt.Errorf("%w: mode must be a string", errInvalidParams)
		}
		if s != "" {
			n, err := strconv.ParseUint(s, 8, 32)
			if err != nil {
				return capabilityResult{}, fmt.Errorf("%w: bad mode %q", errInvalidParams, s)
			}
			mode = os.FileMode(n)
		}
	}
	flags := os.O_CREATE | os.O_WRONLY
	if truncate {
		flags |= os.O_TRUNC
	}
	f, err := os.OpenFile(target, flags, mode)
	if err != nil {
		return capabilityResult{}, err
	}
	if _, err := f.WriteAt(data, offset); err != nil {
		_ = f.Close()
		return capabilityResult{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return capabilityResult{}, err
	}
	if err := f.Close(); err != nil {
		return capabilityResult{}, err
	}
	sum := sha256.Sum256(data)
	return capabilityResult{
		msg: &pb.FileUploadResult{
			Path: target, SizeBytes: uint64(len(data)), Sha256: hex.EncodeToString(sum[:]),
		},
		typeName: "cyberstrike.v1.FileUploadResult",
	}, nil
}

func isRootPath(target string) bool {
	clean := filepath.Clean(target)
	if clean == "." || clean == string(filepath.Separator) {
		return true
	}
	vol := filepath.VolumeName(clean)
	if vol != "" {
		rest := strings.TrimPrefix(clean, vol)
		if rest == "" || rest == string(filepath.Separator) || rest == "/" {
			return true
		}
	}
	return false
}
