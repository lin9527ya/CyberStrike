package plugin

import (
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestPluginInvocationValidationAndBounds(t *testing.T) {
	inv, err := NewInvocation("task-1", "sha256:abc", pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE, []byte(`{"args":"x"}`), 0)
	if err != nil {
		t.Fatal(err)
	}
	if inv.GetAbiVersion() != pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1 ||
		inv.GetTimeoutMs() != DefaultTimeoutMs || !inv.GetCancellable() || !inv.GetZeroizeOnExit() ||
		inv.GetUnitKind() != pb.PluginUnitKind_PLUGIN_UNIT_KIND_BOF_PE {
		t.Fatalf("invocation = %+v", inv)
	}
	if err := ValidateInvocation(inv); err != nil {
		t.Fatalf("ValidateInvocation: %v", err)
	}
	bad := []*pb.PluginInvocation{
		nil,
		{},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_UNSPECIFIED, TaskId: "t", ModuleArtifactId: "m", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, TimeoutMs: 1},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1, TaskId: "", ModuleArtifactId: "m", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, TimeoutMs: 1},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1, TaskId: "t", ModuleArtifactId: "", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, TimeoutMs: 1},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1, TaskId: "t", ModuleArtifactId: "m", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_UNSPECIFIED, TimeoutMs: 1},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1, TaskId: "t", ModuleArtifactId: "m", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, TimeoutMs: MaxTimeoutMs + 1},
		{AbiVersion: pb.PluginAbiVersion_PLUGIN_ABI_VERSION_V1, TaskId: "t", ModuleArtifactId: "m", UnitKind: pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, TimeoutMs: 1, Params: make([]byte, MaxParamsBytes+1)},
	}
	for i, in := range bad {
		if err := ValidateInvocation(in); err == nil {
			t.Fatalf("bad invocation %d accepted", i)
		}
	}
	if _, err := NewInvocation("", "m", pb.PluginUnitKind_PLUGIN_UNIT_KIND_NATIVE, nil, 10); err == nil {
		t.Fatal("empty task id accepted")
	}
}

func TestPluginOutcomeStructuredEmitsAndExcerpt(t *testing.T) {
	out := NewOutcome("task-2")
	if err := AddEmit(out, "port.observation.v1", []byte(`{"port":443}`), pb.TaintLevel_TAINT_LEVEL_UNTRUSTED_TARGET_TEXT); err != nil {
		t.Fatal(err)
	}
	if len(out.GetEmits()) != 1 || out.GetEmits()[0].GetSchemaId() != "port.observation.v1" {
		t.Fatalf("emits = %+v", out.GetEmits())
	}
	if err := AddEmit(out, "", nil, pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM); err == nil {
		t.Fatal("empty schema accepted")
	}
	if err := AddEmit(out, "x", make([]byte, MaxEmitBytes+1), pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM); err == nil {
		t.Fatal("oversized emit accepted")
	}
	for len(out.GetEmits()) < MaxEmits {
		if err := AddEmit(out, "s", nil, pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddEmit(out, "overflow", nil, pb.TaintLevel_TAINT_LEVEL_TRUSTED_ENUM); err == nil {
		t.Fatal("emit overflow accepted")
	}
	res := &pb.TaskResult{
		TaskId: "task-2", ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
		Payload: make([]byte, MaxExcerptBytes+100), Detail: "done",
	}
	converted := FromTaskResult("", res)
	if converted.GetTaskId() != "task-2" || len(converted.GetUnparsedExcerpt()) != MaxExcerptBytes ||
		converted.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK || converted.GetDetail() != "done" {
		t.Fatalf("converted outcome = %+v", converted)
	}
	if nilOut := FromTaskResult("task-3", nil); nilOut.GetTaskId() != "task-3" ||
		nilOut.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_INTERNAL {
		t.Fatalf("nil result outcome = %+v", nilOut)
	}
}
