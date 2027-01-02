package task

import (
	"encoding/json"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func TestM12CapabilityPackV3GovernanceAndRegistryCleanup(t *testing.T) {
	h := newHarness(t)
	sid := h.checkin(t, "implant-v3-gov", "machine-v3-gov", []string{"127.0.0.1"})
	cases := []struct {
		capability string
		params     string
	}{
		{"linux.process_control", `{"action":"suspend","pid":123}`},
		{"linux.registry_write", `{"hive":"HKCU","path":"Software\\CyberStrike","name":"TestValue","value":"hello"}`},
		{"linux.registry_delete", `{"hive":"HKCU","path":"Software\\CyberStrike","name":"TestValue"}`},
		{"linux.port_scan", `{"cidr":"127.0.0.1","ports":"80,443"}`},
		{"linux.screenshot", `{}`},
		{"linux.clipboard", `{"action":"get"}`},
		{"linux.token_impersonate", `{"pid":123}`},
		{"linux.cloud_metadata", `{"provider":"aws"}`},
		{"linux.bof_async", `{"action":"list"}`},
	}
	for i, tc := range cases {
		created, err := h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: tc.capability, ParamsJSON: []byte(tc.params),
			IdempotencyKey: "idem-v3-human-" + tc.capability, TraceID: "trace-v3-human-" + tc.capability, ActorID: "alice",
		})
		if err != nil {
			t.Fatalf("%s human create: %v", tc.capability, err)
		}
		if created.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL || created.GetApprovalId() == "" {
			t.Fatalf("%s state=%v approval=%q verdict=%+v", tc.capability, created.GetState(), created.GetApprovalId(), created.GetPolicyVerdict())
		}
		if got := created.GetPolicyVerdict().GetMatchedRuleId(); got != "opsec.noise.high_hitl" {
			t.Fatalf("%s matched rule=%q, want opsec.noise.high_hitl", tc.capability, got)
		}
		aiRejected, err := h.eng.Create(h.ctx, CreateInput{
			SessionID: sid, CapabilityID: tc.capability, ParamsJSON: []byte(tc.params),
			IdempotencyKey: "idem-v3-ai-" + tc.capability, TraceID: "trace-v3-ai-" + tc.capability,
			ActorID: "ai-agent", ActorKind: pb.ActorKind_ACTOR_KIND_AI_AGENT,
		})
		if err != nil {
			t.Fatalf("%s AI create: %v", tc.capability, err)
		}
		if aiRejected.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY ||
			aiRejected.GetPolicyVerdict().GetMatchedRuleId() != "opsec.ai.not_allowed" {
			t.Fatalf("%s AI state=%v rule=%q", tc.capability, aiRejected.GetState(), aiRejected.GetPolicyVerdict().GetMatchedRuleId())
		}
		if _, err := h.eng.DecideApproval(h.ctx, created.GetTaskId(), true, "alice", "v3 reviewed"); err != nil {
			t.Fatalf("%s approve: %v", tc.capability, err)
		}
		_ = i
	}

	// service_enum is low-noise read-only and allowed for a human without HITL.
	svcTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.service_enum", ParamsJSON: []byte(`{}`),
		IdempotencyKey: "idem-v3-service", TraceID: "trace-v3-service", ActorID: "alice",
	})
	if err != nil || svcTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("service_enum human state=%v err=%v verdict=%+v", svcTask.GetState(), err, svcTask.GetPolicyVerdict())
	}
	swTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.software_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-software", TraceID: "trace-v3-software", ActorID: "alice",
	})
	if err != nil || swTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("software_enum human state=%v err=%v verdict=%+v", swTask.GetState(), err, swTask.GetPolicyVerdict())
	}
	fwTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.firewall_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-firewall", TraceID: "trace-v3-firewall", ActorID: "alice",
	})
	if err != nil || fwTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("firewall_enum human state=%v err=%v verdict=%+v", fwTask.GetState(), err, fwTask.GetPolicyVerdict())
	}
	shareTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.share_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-share", TraceID: "trace-v3-share", ActorID: "alice",
	})
	if err != nil || shareTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("share_enum human state=%v err=%v verdict=%+v", shareTask.GetState(), err, shareTask.GetPolicyVerdict())
	}
	driverTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.driver_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-driver", TraceID: "trace-v3-driver", ActorID: "alice",
	})
	if err != nil || driverTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("driver_enum human state=%v err=%v verdict=%+v", driverTask.GetState(), err, driverTask.GetPolicyVerdict())
	}
	diskTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.disk_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-disk", TraceID: "trace-v3-disk", ActorID: "alice",
	})
	if err != nil || diskTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("disk_enum human state=%v err=%v verdict=%+v", diskTask.GetState(), err, diskTask.GetPolicyVerdict())
	}
	arpTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.arp_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-arp", TraceID: "trace-v3-arp", ActorID: "alice",
	})
	if err != nil || arpTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("arp_enum human state=%v err=%v verdict=%+v", arpTask.GetState(), err, arpTask.GetPolicyVerdict())
	}
	routeTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.route_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-route", TraceID: "trace-v3-route", ActorID: "alice",
	})
	if err != nil || routeTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("route_enum human state=%v err=%v verdict=%+v", routeTask.GetState(), err, routeTask.GetPolicyVerdict())
	}
	moduleTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.module_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-module", TraceID: "trace-v3-module", ActorID: "alice",
	})
	if err != nil || moduleTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("module_enum human state=%v err=%v verdict=%+v", moduleTask.GetState(), err, moduleTask.GetPolicyVerdict())
	}
	interfaceTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.interface_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-interface", TraceID: "trace-v3-interface", ActorID: "alice",
	})
	if err != nil || interfaceTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("interface_enum human state=%v err=%v verdict=%+v", interfaceTask.GetState(), err, interfaceTask.GetPolicyVerdict())
	}
	dnsTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.dns_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-dns", TraceID: "trace-v3-dns", ActorID: "alice",
	})
	if err != nil || dnsTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("dns_enum human state=%v err=%v verdict=%+v", dnsTask.GetState(), err, dnsTask.GetPolicyVerdict())
	}
	unixTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.unix_socket_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-unix-socket", TraceID: "trace-v3-unix-socket", ActorID: "alice",
	})
	if err != nil || unixTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("unix_socket_enum human state=%v err=%v verdict=%+v", unixTask.GetState(), err, unixTask.GetPolicyVerdict())
	}
	systemdTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.systemd_unit_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-systemd", TraceID: "trace-v3-systemd", ActorID: "alice",
	})
	if err != nil || systemdTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("systemd_unit_enum human state=%v err=%v verdict=%+v", systemdTask.GetState(), err, systemdTask.GetPolicyVerdict())
	}
	suidTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.suid_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-suid", TraceID: "trace-v3-suid", ActorID: "alice",
	})
	if err != nil || suidTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("suid_enum human state=%v err=%v verdict=%+v", suidTask.GetState(), err, suidTask.GetPolicyVerdict())
	}
	sysctlTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.sysctl_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-sysctl", TraceID: "trace-v3-sysctl", ActorID: "alice",
	})
	if err != nil || sysctlTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("sysctl_enum human state=%v err=%v verdict=%+v", sysctlTask.GetState(), err, sysctlTask.GetPolicyVerdict())
	}
	pamTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.pam_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-pam", TraceID: "trace-v3-pam", ActorID: "alice",
	})
	if err != nil || pamTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("pam_enum human state=%v err=%v verdict=%+v", pamTask.GetState(), err, pamTask.GetPolicyVerdict())
	}
	kconfigTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.kernel_config_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-kconfig", TraceID: "trace-v3-kconfig", ActorID: "alice",
	})
	if err != nil || kconfigTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("kernel_config_enum human state=%v err=%v verdict=%+v", kconfigTask.GetState(), err, kconfigTask.GetPolicyVerdict())
	}
	containerTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.container_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-container", TraceID: "trace-v3-container", ActorID: "alice",
	})
	if err != nil || containerTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("container_enum human state=%v err=%v verdict=%+v", containerTask.GetState(), err, containerTask.GetPolicyVerdict())
	}
	fileCapTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.file_cap_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-filecap", TraceID: "trace-v3-filecap", ActorID: "alice",
	})
	if err != nil || fileCapTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("file_cap_enum human state=%v err=%v verdict=%+v", fileCapTask.GetState(), err, fileCapTask.GetPolicyVerdict())
	}
	sudoersTask, err := h.eng.Create(h.ctx, CreateInput{
		SessionID: sid, CapabilityID: "linux.sudoers_enum", ParamsJSON: []byte(`{"max_items":16}`),
		IdempotencyKey: "idem-v3-sudoers", TraceID: "trace-v3-sudoers", ActorID: "alice",
	})
	if err != nil || sudoersTask.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("sudoers_enum human state=%v err=%v verdict=%+v", sudoersTask.GetState(), err, sudoersTask.GetPolicyVerdict())
	}

	// registry_write footprint is bound to the registry_delete cleanup recipe.
	hClean := newHarness(t)
	sidClean := hClean.checkin(t, "implant-v3-reg", "machine-v3-reg", []string{"127.0.0.1"})
	regParams := `{"hive":"HKCU","path":"Software\\CyberStrikeCleanup","name":"Run","value":"cmd.exe"}`
	writeTask, err := hClean.eng.Create(hClean.ctx, CreateInput{
		SessionID: sidClean, CapabilityID: "linux.registry_write", ParamsJSON: []byte(regParams),
		IdempotencyKey: "idem-v3-regw", TraceID: "trace-v3-regw", ActorID: "alice",
	})
	if err != nil || writeTask.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("registry_write create state=%v err=%v", writeTask.GetState(), err)
	}
	if _, err := hClean.eng.DecideApproval(hClean.ctx, writeTask.GetTaskId(), true, "alice", "approved"); err != nil {
		t.Fatal(err)
	}
	if _, err := hClean.eng.DispatchForSession(hClean.ctx, sidClean); err != nil {
		t.Fatal(err)
	}
	if err := hClean.eng.HandleResults(hClean.ctx, sidClean, []*pb.TaskResult{{
		TaskId: writeTask.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatal(err)
	}
	var fpID, cleanupCap, cleanupJSON, fpStatus string
	if err := hClean.store.DB().QueryRow(`SELECT footprint_id, cleanup_capability_id, cleanup_params_json, status
FROM footprints WHERE task_id = ?`, writeTask.GetTaskId()).Scan(&fpID, &cleanupCap, &cleanupJSON, &fpStatus); err != nil {
		t.Fatalf("load footprint: %v", err)
	}
	if cleanupCap != "linux.registry_delete" || fpStatus != "PENDING_CLEANUP" {
		t.Fatalf("footprint cleanup=%s status=%s", cleanupCap, fpStatus)
	}
	var cleanupMap map[string]string
	if err := json.Unmarshal([]byte(cleanupJSON), &cleanupMap); err != nil {
		t.Fatalf("cleanup params json %q: %v", cleanupJSON, err)
	}
	if cleanupMap["hive"] != "HKCU" || cleanupMap["path"] != `Software\CyberStrikeCleanup` || cleanupMap["name"] != "Run" {
		t.Fatalf("cleanup params = %v", cleanupMap)
	}
	delTask, err := hClean.eng.Create(hClean.ctx, CreateInput{
		SessionID: sidClean, CapabilityID: "linux.registry_delete",
		ParamsJSON:     []byte(`{"hive":"HKCU","path":"Software\\CyberStrikeCleanup","name":"Run"}`),
		IdempotencyKey: "idem-v3-regd", TraceID: "trace-v3-regd", ActorID: "alice",
	})
	if err != nil || delTask.GetState() != pb.TaskState_TASK_STATE_PENDING_APPROVAL {
		t.Fatalf("registry_delete create state=%v err=%v", delTask.GetState(), err)
	}
	if _, err := hClean.eng.DecideApproval(hClean.ctx, delTask.GetTaskId(), true, "alice", "cleanup"); err != nil {
		t.Fatal(err)
	}
	if _, err := hClean.eng.DispatchForSession(hClean.ctx, sidClean); err != nil {
		t.Fatal(err)
	}
	if err := hClean.eng.HandleResults(hClean.ctx, sidClean, []*pb.TaskResult{{
		TaskId: delTask.GetTaskId(), ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := hClean.store.DB().QueryRow(`SELECT status FROM footprints WHERE footprint_id = ?`, fpID).Scan(&fpStatus); err != nil {
		t.Fatal(err)
	}
	if fpStatus != "VERIFIED_CLEANED" {
		t.Fatalf("footprint status = %s, want VERIFIED_CLEANED", fpStatus)
	}
}
