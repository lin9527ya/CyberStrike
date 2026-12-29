package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

var taskResultFactories = map[string]func() proto.Message{
	"cyberstrike.v1.WhoamiResult":           func() proto.Message { return &pb.WhoamiResult{} },
	"cyberstrike.v1.HostnameResult":         func() proto.Message { return &pb.HostnameResult{} },
	"cyberstrike.v1.ProcessListResult":      func() proto.Message { return &pb.ProcessListResult{} },
	"cyberstrike.v1.DirectoryListingResult": func() proto.Message { return &pb.DirectoryListingResult{} },
	"cyberstrike.v1.FileContentResult":      func() proto.Message { return &pb.FileContentResult{} },
	"cyberstrike.v1.FileUploadResult":       func() proto.Message { return &pb.FileUploadResult{} },
	"cyberstrike.v1.FileDeleteResult":       func() proto.Message { return &pb.FileDeleteResult{} },
	"cyberstrike.v1.FileStatResult":         func() proto.Message { return &pb.FileStatResult{} },
	"cyberstrike.v1.BofResult":              func() proto.Message { return &pb.BofResult{} },
	"cyberstrike.v1.P2PListenResult":        func() proto.Message { return &pb.P2PListenResult{} },
	"cyberstrike.v1.NetstatResult":          func() proto.Message { return &pb.NetstatResult{} },
	"cyberstrike.v1.LocalUsersResult":       func() proto.Message { return &pb.LocalUsersResult{} },
	"cyberstrike.v1.EnvResult":              func() proto.Message { return &pb.EnvResult{} },
	"cyberstrike.v1.SysInfoResult":          func() proto.Message { return &pb.SysInfoResult{} },
	"cyberstrike.v1.FileHashResult":         func() proto.Message { return &pb.FileHashResult{} },
	"cyberstrike.v1.ExecResult":             func() proto.Message { return &pb.ExecResult{} },
	"google.protobuf.Struct":                func() proto.Message { return &structpb.Struct{} },
	"google.protobuf.Value":                 func() proto.Message { return &structpb.Value{} },
}

func decodeTaskResult(resultType string, raw []byte) (proto.Message, error) {
	resultType = strings.TrimSpace(resultType)
	factory, ok := taskResultFactories[resultType]
	if !ok {
		return nil, fmt.Errorf("unsupported task result type %q", resultType)
	}
	msg := factory()
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, fmt.Errorf("decode %s: %w", resultType, err)
	}
	return msg, nil
}

// handleWebTaskResult decodes a task's protobuf result into JSON for the
// zero-build Web console. Large results that were offloaded to the blob store
// are read back through the same blob.DEK path before decoding.
func (w *connectWeb) handleWebTaskResult(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/web/tasks/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "result" {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "任务结果接口不存在"})
		return
	}
	resp, err := w.control.GetTask(ctx, &pb.GetTaskRequest{TaskId: parts[0]})
	if err != nil {
		writeWebJSON(rw, statusToWebCode(err), map[string]any{"error": err.Error()})
		return
	}
	task := resp.GetTask()
	payload := task.GetResultPayload()
	if len(payload) == 0 && task.GetResultArtifactId() != "" {
		payload, err = w.app.blobs.Get(task.GetResultArtifactId())
		if err != nil {
			writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "读取结果产物失败：" + err.Error()})
			return
		}
	}
	if len(payload) == 0 {
		writeWebJSON(rw, http.StatusNotFound, map[string]any{
			"error": "任务尚未产生结构化结果", "state": task.GetState().String(),
			"errorCode": task.GetErrorCode().String(), "detail": task.GetErrorDetail(),
		})
		return
	}
	msg, err := decodeTaskResult(task.GetResultPayloadType(), payload)
	if err != nil {
		writeWebJSON(rw, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	raw, err := (protojson.MarshalOptions{UseProtoNames: false}).Marshal(msg)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "结果编码失败：" + err.Error()})
		return
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"taskId": task.GetTaskId(), "type": task.GetResultPayloadType(), "result": json.RawMessage(raw),
	})
}
