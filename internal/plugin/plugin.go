// Package plugin implements the plugin invocation/outcome contract helpers
// shared by BOF, BOF-PE, bytecode and native module runners. It validates the
// ABI version, bounds parameters/timeouts and normalizes structured emits into
// PluginOutcome records; it never executes module code itself.
package plugin

import (
	"errors"
	"fmt"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

const (
	DefaultTimeoutMs = 30_000
	MaxTimeoutMs     = 10 * 60 * 1000
	MaxParamsBytes   = 8 << 20
	MaxEmits         = 256
	MaxEmitBytes     = 8 << 20
	MaxExcerptBytes  = 64 << 10
)

// NewInvocation builds a validated V1 PluginInvocation with cancellable=true
// and zeroize-on-exit memory hygiene defaults.
func NewInvocation(taskID, moduleArtifactID string, kind pb.PluginUnitKind, params []byte, timeoutMs uint32) (*pb.PluginInvocation, error) {
	if timeoutMs == 0 {
		timeoutMs = DefaultTimeoutMs
	}
	inv := &pb.PluginInvocation{
		AbiVersion:       pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1,
		TaskId:           strings.TrimSpace(taskID),
		UnitKind:         kind,
		ModuleArtifactId: strings.TrimSpace(moduleArtifactID),
		Params:           append([]byte(nil), params...),
		ParamsType:       "application/json",
		TimeoutMs:        timeoutMs,
		Cancellable:      true,
		ZeroizeOnExit:    true,
	}
	if err := ValidateInvocation(inv); err != nil {
		return nil, err
	}
	return inv, nil
}

// ValidateInvocation enforces the V1 ABI and resource bounds.
func ValidateInvocation(inv *pb.PluginInvocation) error {
	if inv == nil {
		return errors.New("plugin: nil invocation")
	}
	if inv.GetAbiVersion() != pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1 {
		return fmt.Errorf("plugin: unsupported abi_version %v", inv.GetAbiVersion())
	}
	if strings.TrimSpace(inv.GetTaskId()) == "" {
		return errors.New("plugin: task_id is required")
	}
	if strings.TrimSpace(inv.GetModuleArtifactId()) == "" {
		return errors.New("plugin: module_artifact_id is required")
	}
	switch inv.GetUnitKind() {
	case pb.PluginUnitKind_PLUGIN_UNIT_KIND_COFF_BOF,
		pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE,
		pb.PluginUnitKind_PLUGIN_UNIT_KIND_REFLECTIVE_PE,
		pb.PluginUnitKind_PLUGIN_UNIT_KIND_BYTECODE,
		pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE:
	default:
		return fmt.Errorf("plugin: unsupported unit_kind %v", inv.GetUnitKind())
	}
	if len(inv.GetParams()) > MaxParamsBytes {
		return fmt.Errorf("plugin: params exceed %d bytes", MaxParamsBytes)
	}
	if inv.GetTimeoutMs() == 0 || inv.GetTimeoutMs() > MaxTimeoutMs {
		return fmt.Errorf("plugin: timeout_ms must be 1..%d", MaxTimeoutMs)
	}
	return nil
}

// NewOutcome starts an empty outcome for a task.
func NewOutcome(taskID string) *pb.PluginOutcome {
	return &pb.PluginOutcome{TaskId: strings.TrimSpace(taskID)}
}

// AddEmit appends a bounded structured emit to the outcome.
func AddEmit(out *pb.PluginOutcome, schemaID string, payload []byte, taint pb.TaintLevel) error {
	if out == nil {
		return errors.New("plugin: nil outcome")
	}
	schemaID = strings.TrimSpace(schemaID)
	if schemaID == "" {
		return errors.New("plugin: structured emit schema_id is required")
	}
	if len(out.GetEmits()) >= MaxEmits {
		return fmt.Errorf("plugin: too many emits (max %d)", MaxEmits)
	}
	if len(payload) > MaxEmitBytes {
		return fmt.Errorf("plugin: emit payload exceeds %d bytes", MaxEmitBytes)
	}
	out.Emits = append(out.Emits, &pb.StructuredEmit{
		SchemaId: schemaID, Payload: append([]byte(nil), payload...), TaintLevel: taint,
	})
	return nil
}

// FromTaskResult converts a wire TaskResult into a PluginOutcome. Unparseable
// payload bytes are preserved in unparsed_excerpt instead of silently dropped.
func FromTaskResult(taskID string, res *pb.TaskResult) *pb.PluginOutcome {
	out := NewOutcome(taskID)
	if res == nil {
		out.ErrorCode = pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL
		out.Detail = "plugin: missing task result"
		return out
	}
	if id := strings.TrimSpace(res.GetTaskId()); id != "" {
		out.TaskId = id
	}
	out.ErrorCode = res.GetErrorCode()
	out.Detail = res.GetDetail()
	if payload := res.GetPayload(); len(payload) > 0 {
		excerpt := payload
		if len(excerpt) > MaxExcerptBytes {
			excerpt = excerpt[:MaxExcerptBytes]
		}
		out.UnparsedExcerpt = append([]byte(nil), excerpt...)
	}
	return out
}
