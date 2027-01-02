// Package capability holds the M1 built-in capability registry. The full
// manifest registry lands in M4; this is the minimal strongly-typed subset
// that drives the walking skeleton.
package capability

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/bytecode"
	"github.com/cyberstrike/cyberstrike/internal/cloudmeta"
)

// Builtin describes one registered capability. The first group of fields is
// consumed by the M1/M2 task/gateway path; the remaining fields drive M4
// policy, lease, footprint and Web/MCP derivation.
type Builtin struct {
	ID               string
	Version          string
	Summary          string
	ParamsSchemaJSON string
	NoiseTier        uint32
	Delivery         pb.DeliverySemantics
	RequiredParams   []string
	TaintOutput      bool

	IntentTags         []string
	RiskPoints         uint32
	MutatesState       bool
	FootprintKind      string
	CleanupRecipeID    string
	CleanupParamMap    map[string]string
	OutputNormalizer   string
	BlobRoute          bool
	AIAllowed          bool
	MaxDeceptionScore  uint32
	RequiresCleanState bool
	EDRMatrix          map[string]string
	Behaviors          map[string]bool
	LeaseMode          pb.LeaseMode
	ExecUnit           pb.ExecUnit
	OS                 []string
	Arch               []string
	ImplantClasses     []pb.ImplantClass
	MinIntegrity       pb.IntegrityLevel
	RequiredPrivileges []string
	ArtifactSHA256     string
	ExtraDLLImports    []string
	RuntimeTargetLocks []string
	DefaultTimeoutSec  uint32
}

const defaultSchemaEmpty = `{"type":"object","properties":{},"additionalProperties":false}`

var builtins = []Builtin{
	{
		ID: "linux.whoami", Version: "0.1.0",
		Summary:          "Return the current uid/gid/username using native OS calls.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "identity"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.whoami.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.hostname", Version: "0.1.0",
		Summary:          "Return the hostname using the hostname syscall.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.hostname.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.ps", Version: "0.1.0",
		Summary:          "Enumerate processes from /proc without spawning a shell.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "process"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.ps.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.ls", Version: "0.1.0",
		Summary:          "List a directory using os.ReadDir without spawning a shell.",
		ParamsSchemaJSON: `{"type":"object","properties":{"path":{"type":"string","default":"."}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "filesystem"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.ls.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.cat", Version: "0.2.0",
		Summary:          "Read a bounded range of a file using native file I/O.",
		ParamsSchemaJSON: `{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"offset":{"type":"integer","minimum":0,"default":0},"max_bytes":{"type":"integer","minimum":1,"maximum":1048576,"default":65536}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"discovery", "filesystem", "collection"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.cat.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.stat", Version: "0.1.0",
		Summary:          "Stat a path without modifying it (read-only cleanup verification).",
		ParamsSchemaJSON: `{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"discovery", "filesystem", "cleanup_verify"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.stat.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.upload", Version: "0.2.0",
		Summary:          "Write a file from inline base64 data.",
		ParamsSchemaJSON: `{"type":"object","required":["path","data_base64"],"properties":{"path":{"type":"string"},"data_base64":{"type":"string"},"mode":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"path", "data_base64"},
		IntentTags:     []string{"file_transfer", "persistence"}, RiskPoints: 30,
		MutatesState: true, FootprintKind: "FILE", CleanupRecipeID: "linux.rm",
		CleanupParamMap:  map[string]string{"path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.upload.v1", AIAllowed: true, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:      map[string]bool{"drops_file_to_disk": true},
	},
	{
		ID: "linux.rm", Version: "0.2.0",
		Summary:          "Remove one file (cleanup primitive).",
		ParamsSchemaJSON: `{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"cleanup", "file_transfer"}, RiskPoints: 30,
		MutatesState: true, FootprintKind: "CLEANUP", CleanupRecipeID: "linux.rm",
		CleanupParamMap:  map[string]string{"path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.rm.v1", AIAllowed: true, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:      map[string]bool{"drops_file_to_disk": true},
	},
	{
		ID: "linux.bof", Version: "0.3.0",
		Summary:          "Load and execute an x86-64 COFF object (BOF) from a path or inline base64.",
		ParamsSchemaJSON: `{"type":"object","properties":{"path":{"type":"string"},"coff_base64":{"type":"string"},"args_base64":{"type":"string"},"entry":{"type":"string","default":"go"},"timeout_ms":{"type":"integer","minimum":1,"maximum":600000,"default":30000},"in_process":{"type":"boolean","default":false}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"execution", "code_execution"}, RiskPoints: 30,
		MutatesState: true, FootprintKind: "FILE", CleanupRecipeID: "linux.rm",
		CleanupParamMap:  map[string]string{"path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.bof.v1", TaintOutput: true,
		AIAllowed: true, MaxDeceptionScore: 40, RequiresCleanState: true,
		LeaseMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_COFF_BOF,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.bof_async", Version: "0.1.0",
		Summary:          "Start, poll, stop or list asynchronous isolated COFF BOF jobs with streamed Beacon output (human-only high-noise sensor runtime).",
		ParamsSchemaJSON: `{"type":"object","properties":{"action":{"type":"string","enum":["start","poll","stop","list"],"default":"start"},"path":{"type":"string"},"coff_base64":{"type":"string"},"args_base64":{"type":"string"},"entry":{"type":"string","default":"go"},"timeout_ms":{"type":"integer","minimum":1000,"maximum":1800000,"default":300000},"job_id":{"type":"string"},"offset":{"type":"integer","minimum":0,"maximum":1048576,"default":0}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"execution", "code_execution", "sensor"}, RiskPoints: 30,
		OutputNormalizer: "norm.linux.bof_async.v1", TaintOutput: true,
		AIAllowed: false, MaxDeceptionScore: 40, RequiresCleanState: true,
		EDRMatrix: map[string]string{
			"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION",
			"sentinelone": "HIGH_DETECTION",
		},
		LeaseMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_COFF_BOF,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 15,
	},
	{
		ID: "linux.bof_pe", Version: "0.1.0",
		Summary:          "Load and invoke an x86-64 Windows BOF-PE DLL in memory by named export (EXEC_UNIT_BOF_PE; human-only, extra DLL imports audited).",
		ParamsSchemaJSON: `{"type":"object","properties":{"path":{"type":"string"},"pe_base64":{"type":"string"},"args":{"type":"string"},"args_base64":{"type":"string"},"entry":{"type":"string","default":"go"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"execution", "code_execution"}, RiskPoints: 35,
		OutputNormalizer: "norm.linux.bof_pe.v1", TaintOutput: true,
		AIAllowed: false, MaxDeceptionScore: 40, RequiresCleanState: true,
		EDRMatrix: map[string]string{
			"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION",
			"sentinelone": "HIGH_DETECTION",
		},
		LeaseMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_BOF_PE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:  []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:    pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		ExtraDLLImports: []string{"kernel32.dll", "advapi32.dll"},
		Behaviors:       map[string]bool{"loads_executable_memory": true},
	},
	{
		ID: "linux.p2p_listen", Version: "0.3.0",
		Summary:          "Listen for child implants via direct TCP relay, isolated L3 RELAY frames, or a Windows SMB named pipe.",
		ParamsSchemaJSON: `{"type":"object","required":["listen"],"properties":{"listen":{"type":"string"},"target":{"type":"string"},"transport":{"type":"string","enum":["tcp","relay","smb"]}},"additionalProperties":false}`,
		NoiseTier:        2, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"listen"},
		IntentTags:     []string{"pivot", "network"}, RiskPoints: 20,
		OutputNormalizer: "norm.linux.p2p_listen.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.upload_chunk", Version: "0.2.0",
		Summary:          "Write one upload chunk at an offset (resumable upload).",
		ParamsSchemaJSON: `{"type":"object","required":["path","offset"],"properties":{"path":{"type":"string"},"offset":{"type":"integer","minimum":0},"data_base64":{"type":"string"},"mode":{"type":"string"},"truncate":{"type":"boolean"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"file_transfer", "persistence"}, RiskPoints: 30,
		MutatesState: true, FootprintKind: "FILE", CleanupRecipeID: "linux.rm",
		CleanupParamMap:  map[string]string{"path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.upload_chunk.v1", AIAllowed: true, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:      map[string]bool{"drops_file_to_disk": true},
	},
	{
		ID: "linux.netstat", Version: "0.1.0",
		Summary:          "List TCP/UDP connections and listeners with owning process details.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        2, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "network"}, RiskPoints: 20,
		OutputNormalizer: "norm.linux.netstat.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.users", Version: "0.1.0",
		Summary:          "Enumerate local accounts, groups and administrator membership.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "identity"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.users.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.env", Version: "0.1.0",
		Summary:          "Return the implant process environment variables.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.env.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.sysinfo", Version: "0.1.0",
		Summary:          "Return host OS, kernel, architecture, CPU, memory and uptime facts.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.sysinfo.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.hash", Version: "0.1.0",
		Summary:          "Compute the SHA-256 of a file using a streaming read.",
		ParamsSchemaJSON: `{"type":"object","required":["path"],"properties":{"path":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"discovery", "filesystem"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.hash.v1", AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.exec", Version: "0.1.0",
		Summary:          "Run a short-lived process from an explicit argv (never through a shell) and capture its output.",
		ParamsSchemaJSON: `{"type":"object","required":["argv"],"properties":{"argv":{"type":"array","items":{"type":"string"},"minItems":1},"cwd":{"type":"string"},"timeout_sec":{"type":"integer","minimum":1,"maximum":600}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"execution", "process"}, RiskPoints: 40,
		OutputNormalizer: "norm.linux.exec.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:      map[string]bool{"spawns_child_process": true},
	},
	{
		ID: "linux.reg", Version: "0.1.0",
		Summary:          "Read/enumerate Windows registry keys or values (read-only; native registry API, no shell).",
		ParamsSchemaJSON: `{"type":"object","properties":{"hive":{"type":"string","default":"HKLM"},"path":{"type":"string"},"name":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "registry", "persistence"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.reg.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows", "linux"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.cron", Version: "0.1.0",
		Summary:          "Enumerate scheduled tasks/cron entries and systemd service units (read-only).",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "persistence", "host"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.cron.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.cred_enum", Version: "0.1.0",
		Summary:          "Read-only credential clue check: shadow readability, SSH keys/config and shell history paths.",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        2, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"credential_access", "discovery", "identity"}, RiskPoints: 20,
		OutputNormalizer: "norm.linux.cred_enum.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.port_check", Version: "0.1.0",
		Summary:          "Check reachability of an internal host:port with a bounded TCP dial (pivot/lateral probe).",
		ParamsSchemaJSON: `{"type":"object","required":["target"],"properties":{"target":{"type":"string"},"timeout_ms":{"type":"integer","minimum":50,"maximum":10000}},"additionalProperties":false}`,
		NoiseTier:        2, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		RequiredParams: []string{"target"},
		IntentTags:     []string{"discovery", "network", "pivot"}, RiskPoints: 20,
		OutputNormalizer: "norm.linux.port_check.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:     []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:       pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		RuntimeTargetLocks: []string{"target"},
	},
	{
		ID: "linux.token_enum", Version: "0.1.0",
		Summary:          "Enumerate the implant process token: identity, elevation, privileges and capabilities (read-only, high-noise).",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"discovery", "credential_access", "privilege"}, RiskPoints: 35,
		OutputNormalizer: "norm.linux.token_enum.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.cred_collect", Version: "0.1.0",
		Summary:          "Collect a bounded credential/secret artifact with hashing and structured metadata (high-noise, AI-disallowed).",
		ParamsSchemaJSON: `{"type":"object","required":["path"],"properties":{"path":{"type":"string"},"max_bytes":{"type":"integer","minimum":1,"maximum":524288,"default":65536}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"path"},
		IntentTags:     []string{"credential_access", "collection", "filesystem"}, RiskPoints: 40,
		OutputNormalizer: "norm.linux.cred_collect.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.persist_install", Version: "0.1.0",
		Summary:          "Install a controlled persistence entry (file, cron line or Windows Run key) with a registered cleanup recipe.",
		ParamsSchemaJSON: `{"type":"object","required":["mechanism","name","path","command"],"properties":{"mechanism":{"type":"string","enum":["file","cron","run_key"]},"name":{"type":"string"},"path":{"type":"string"},"command":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"mechanism", "name", "path", "command"},
		IntentTags:     []string{"persistence", "execution"}, RiskPoints: 45,
		MutatesState: true, FootprintKind: "PERSISTENCE", CleanupRecipeID: "linux.persist_remove",
		CleanupParamMap:  map[string]string{"name": "{{params.name}}", "path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.persist_install.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:         map[string]bool{"drops_file_to_disk": true},
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.persist_remove", Version: "0.1.0",
		Summary:          "Remove a persistence entry installed by linux.persist_install and verify its absence (cleanup recipe).",
		ParamsSchemaJSON: `{"type":"object","required":["name","path"],"properties":{"name":{"type":"string"},"path":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"name", "path"},
		IntentTags:     []string{"cleanup", "persistence"}, RiskPoints: 35,
		MutatesState: true, FootprintKind: "CLEANUP", CleanupRecipeID: "linux.persist_remove",
		CleanupParamMap:  map[string]string{"name": "{{params.name}}", "path": "{{params.path}}"},
		OutputNormalizer: "norm.linux.persist_remove.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:         map[string]bool{"drops_file_to_disk": true},
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.inject", Version: "0.1.0",
		Summary:          "Inject a bounded shellcode buffer into an existing process (Windows remote thread; Linux reports unsupported).",
		ParamsSchemaJSON: `{"type":"object","required":["pid"],"properties":{"pid":{"type":"integer","minimum":1},"shellcode_base64":{"type":"string"},"path":{"type":"string"},"timeout_ms":{"type":"integer","minimum":100,"maximum":60000}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"execution", "injection", "defense_evasion"}, RiskPoints: 50,
		OutputNormalizer: "norm.linux.inject.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:     []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:       pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		Behaviors:          map[string]bool{"requires_interactive_boost": true},
		RuntimeTargetLocks: []string{"pid"},
		DefaultTimeoutSec:  30,
	},
	{
		ID: "linux.process_control", Version: "0.1.0",
		Summary:          "Terminate, suspend or resume a target process by pid using native OS APIs (high-noise, AI-disallowed).",
		ParamsSchemaJSON: `{"type":"object","required":["action","pid"],"properties":{"action":{"type":"string","enum":["kill","force_kill","suspend","resume"]},"pid":{"type":"integer","minimum":1,"maximum":2147483647}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"action"},
		IntentTags:     []string{"execution", "process", "defense_evasion"}, RiskPoints: 40,
		OutputNormalizer: "norm.linux.process_control.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION", "linux_auditd": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:     []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:       pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		RuntimeTargetLocks: []string{"pid"},
		DefaultTimeoutSec:  15,
	},
	{
		ID: "linux.service_enum", Version: "0.1.0",
		Summary:          "Enumerate Windows services or Linux systemd/init service units (read-only).",
		ParamsSchemaJSON: defaultSchemaEmpty,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "persistence"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.service_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	},
	{
		ID: "linux.registry_write", Version: "0.1.0",
		Summary:          "Create or update a Windows registry value with a registered cleanup recipe (high-noise, AI-disallowed).",
		ParamsSchemaJSON: `{"type":"object","required":["hive","path","name","value"],"properties":{"hive":{"type":"string","enum":["HKLM","HKCU"]},"path":{"type":"string"},"name":{"type":"string"},"value":{"type":"string"},"value_type":{"type":"string","enum":["string","expand_string","dword","qword"],"default":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"hive", "path", "name", "value"},
		IntentTags:     []string{"persistence", "defense_evasion", "registry"}, RiskPoints: 45,
		MutatesState: true, FootprintKind: "REGISTRY", CleanupRecipeID: "linux.registry_delete",
		CleanupParamMap:  map[string]string{"hive": "{{params.hive}}", "path": "{{params.path}}", "name": "{{params.name}}"},
		OutputNormalizer: "norm.linux.registry_write.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_MEDIUM,
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.registry_delete", Version: "0.1.0",
		Summary:          "Delete a Windows registry value and verify removal (cleanup recipe for linux.registry_write).",
		ParamsSchemaJSON: `{"type":"object","required":["hive","path","name"],"properties":{"hive":{"type":"string","enum":["HKLM","HKCU"]},"path":{"type":"string"},"name":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"hive", "path", "name"},
		IntentTags:     []string{"cleanup", "registry"}, RiskPoints: 35,
		MutatesState: true, FootprintKind: "CLEANUP", CleanupRecipeID: "linux.registry_delete",
		CleanupParamMap:  map[string]string{"hive": "{{params.hive}}", "path": "{{params.path}}", "name": "{{params.name}}"},
		OutputNormalizer: "norm.linux.registry_delete.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_MEDIUM,
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.port_scan", Version: "0.1.0",
		Summary:          "Bounded TCP connect scan across a CIDR/single host and explicit port list (AI-disallowed).",
		ParamsSchemaJSON: `{"type":"object","required":["cidr","ports"],"properties":{"cidr":{"type":"string"},"ports":{"type":"string"},"timeout_ms":{"type":"integer","minimum":50,"maximum":3000,"default":300},"concurrency":{"type":"integer","minimum":1,"maximum":32,"default":8},"max_hosts":{"type":"integer","minimum":1,"maximum":64,"default":16}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"cidr", "ports"},
		IntentTags:     []string{"discovery", "network", "lateral_movement"}, RiskPoints: 40,
		OutputNormalizer: "norm.linux.port_scan.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT", "linux_auditd": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:     []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:       pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		RuntimeTargetLocks: []string{"cidr"},
		DefaultTimeoutSec:  120,
	},
	{
		ID: "linux.screenshot", Version: "0.1.0",
		Summary:          "Capture a bounded desktop screenshot on Windows and return a downscaled PNG (high-noise, human-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_width":{"type":"integer","minimum":160,"maximum":1920,"default":1280},"max_height":{"type":"integer","minimum":120,"maximum":1080,"default":720}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"collection", "screen", "interactive"}, RiskPoints: 35,
		OutputNormalizer: "norm.linux.screenshot.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "MEDIUM_ALERT", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 30,
	},
	{
		ID: "linux.clipboard", Version: "0.1.0",
		Summary:          "Read or write the Windows clipboard text with bounded size (high-noise, human-only).",
		ParamsSchemaJSON: `{"type":"object","required":["action"],"properties":{"action":{"type":"string","enum":["get","set"]},"text":{"type":"string"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		RequiredParams: []string{"action"},
		IntentTags:     []string{"collection", "clipboard", "interactive"}, RiskPoints: 35,
		OutputNormalizer: "norm.linux.clipboard.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "MEDIUM_ALERT", "windows_defender": "MEDIUM_ALERT"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 15,
	},
	{
		ID: "linux.token_impersonate", Version: "0.1.0",
		Summary:          "One-shot Windows token steal/impersonation probe: duplicate a process token, impersonate on a locked thread, report identity/privileges and revert.",
		ParamsSchemaJSON: `{"type":"object","required":["pid"],"properties":{"pid":{"type":"integer","minimum":1,"maximum":2147483647},"action":{"type":"string","enum":["impersonate","revert"],"default":"impersonate"}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"credential_access", "privilege", "token"}, RiskPoints: 45,
		OutputNormalizer: "norm.linux.token_impersonate.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix:          map[string]string{"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "HIGH_DETECTION"},
		LeaseMode:          pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"windows"}, Arch: []string{"amd64"},
		ImplantClasses:     []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:       pb.IntegrityLevel_INTEGRITY_LEVEL_MEDIUM,
		RuntimeTargetLocks: []string{"pid"},
		DefaultTimeoutSec:  15,
	},
	{
		ID: "linux.bytecode", Version: "0.1.0",
		Summary:          "Run a precompiled pure-data bytecode module in an in-memory read-only VM (restricted DSL compiler, zero native code/syscalls).",
		ParamsSchemaJSON: `{"type":"object","properties":{"path":{"type":"string"},"bytecode_base64":{"type":"string"},"params":{"type":"object"},"max_steps":{"type":"integer","minimum":1,"maximum":1000000,"default":200000}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"execution", "compute", "vm"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.bytecode.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_BYTECODE_VM,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 15,
	},
	{
		ID:               "linux.cloud_metadata",
		Version:          "0.1.0",
		Summary:          "Query cloud instance metadata (AWS IMDSv2/v1, GCP, Azure) with bounded loopback/link-local HTTP requests and return structured metadata/credential evidence (high-noise, AI-disallowed).",
		ParamsSchemaJSON: `{"type":"object","properties":{"provider":{"type":"string","enum":["auto","aws","gcp","azure"],"default":"auto"},"endpoint":{"type":"string"},"timeout_ms":{"type":"integer","minimum":50,"maximum":10000,"default":2000}},"additionalProperties":false}`,
		NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
		IntentTags: []string{"credential_access", "cloud", "discovery"}, RiskPoints: 45,
		OutputNormalizer: "norm.linux.cloud_metadata.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
		RequiresCleanState: true,
		EDRMatrix: map[string]string{
			"aws_guardduty": "MEDIUM_ALERT", "azure_defender": "MEDIUM_ALERT",
			"crowdstrike_falcon": "HIGH_DETECTION",
		},
		LeaseMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.software_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate installed software/packages from Linux dpkg/apk databases or Windows Uninstall registry keys (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "inventory"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.software_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.firewall_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate firewall rules from Linux ufw/iptables/nftables configuration files or the Windows Firewall registry (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "firewall"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.firewall_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.share_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate local SMB/NFS shares from Linux Samba/NFS export configuration files or Windows SMB shares (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "share"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.share_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.driver_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate loaded kernel modules or system drivers from Linux /proc/modules or the Windows Services registry (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "driver", "kernel"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.driver_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.disk_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate mounted filesystems, block devices, or logical drives from Linux /proc/mounts and /proc/partitions or Windows logical drives (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "disk", "filesystem"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.disk_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.arp_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate IPv4 ARP/neighbor cache entries from Linux /proc/net/arp or the Windows IP helper API (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "arp"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.arp_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.route_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate IPv4 routes from Linux /proc/net/route or the Windows IP helper API (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "route"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.route_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.module_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate loaded shared libraries/modules for the current or specified process from Linux /proc/<pid>/maps or a Windows module snapshot (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"pid":{"type":"integer","minimum":0,"maximum":4294967295,"default":0},"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "process", "module"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.module_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.interface_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate network interfaces, MAC addresses, MTU and IPv4/IPv6 addresses via Linux getifaddrs (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "interface"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.interface_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.dns_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate DNS resolver settings and hosts-file entries from Linux resolv.conf/hosts or Windows TCP/IP registry and hosts (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "network", "dns"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.dns_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.unix_socket_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate named AF_UNIX domain sockets from Linux /proc/net/unix (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "ipc", "socket"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.unix_socket_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.systemd_unit_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate systemd unit files (service/timer/socket/mount/path/automount) and their key fields from Linux unit directories (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "persistence", "service", "systemd"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.systemd_unit_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.suid_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate setuid/setgid files in standard Linux executable directories (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "privilege", "file"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.suid_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.sysctl_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate kernel sysctl parameters from Linux /proc/sys and sysctl configuration files (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "kernel", "configuration"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.sysctl_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.pam_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate PAM authentication rules from Linux /etc/pam.d service files and /etc/pam.conf (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "authentication", "configuration"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.pam_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.kernel_config_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate Linux kernel build configuration options from /proc/config.gz or /boot/config-* (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "kernel", "configuration"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.kernel_config_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.container_enum",
		Version:          "0.1.0",
		Summary:          "Inspect Linux containerization indicators (Docker/Podman/Kubernetes/containerd/CRI-O/LXC) from marker files, cgroups and runtime sockets (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "container", "environment"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.container_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.sudoers_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate sudoers rules, defaults, aliases and include directives from /etc/sudoers and /etc/sudoers.d (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "privilege", "configuration"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.sudoers_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
	{
		ID:               "linux.file_cap_enum",
		Version:          "0.1.0",
		Summary:          "Enumerate Linux file capabilities (security.capability xattrs) on standard executable directories (read-only).",
		ParamsSchemaJSON: `{"type":"object","properties":{"max_items":{"type":"integer","minimum":1,"maximum":512,"default":64}},"additionalProperties":false}`,
		NoiseTier:        1, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_LEAST_ONCE,
		IntentTags: []string{"discovery", "host", "privilege", "file"}, RiskPoints: 10,
		OutputNormalizer: "norm.linux.file_cap_enum.v1", TaintOutput: true, AIAllowed: true, MaxDeceptionScore: 40,
		LeaseMode: pb.LeaseMode_LEASE_MODE_SHARED_READ, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
		OS: []string{"linux"}, Arch: []string{"amd64"},
		ImplantClasses:    []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
		MinIntegrity:      pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
		DefaultTimeoutSec: 20,
	},
}

// LinuxPTYPlugin is the human-only interactive PTY "glass cabinet" plugin
// contract. It is deliberately kept out of the dispatchable task registry so
// MCP/AI task flows cannot discover or dispatch it; the dedicated PTY stream
// RPC evaluates this descriptor through task.EvalRequest.CapabilityOverride so
// deterministic RoE, envelope, EDR and high-noise governance still apply.
var LinuxPTYPlugin = Builtin{
	ID: "linux.pty", Version: "0.1.0",
	Summary:          "Open an interactive PTY shell on the target (Linux openpty or Windows ConPTY glass-cabinet plugin; human-only, never AI).",
	ParamsSchemaJSON: defaultSchemaEmpty,
	NoiseTier:        3, Delivery: pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE,
	IntentTags: []string{"execution", "process", "interactive"}, RiskPoints: 45,
	OutputNormalizer: "norm.linux.pty.v1", TaintOutput: true, AIAllowed: false, MaxDeceptionScore: 40,
	RequiresCleanState: true,
	EDRMatrix: map[string]string{
		"crowdstrike_falcon": "HIGH_DETECTION", "windows_defender": "MEDIUM_ALERT",
		"linux_auditd": "HIGH_DETECTION",
	},
	LeaseMode: pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE, ExecUnit: pb.ExecUnit_EXEC_UNIT_NATIVE,
	OS: []string{"linux", "windows"}, Arch: []string{"amd64"},
	ImplantClasses: []pb.ImplantClass{pb.ImplantClass_IMPLANT_CLASS_WORKHORSE},
	MinIntegrity:   pb.IntegrityLevel_INTEGRITY_LEVEL_LOW,
	Behaviors: map[string]bool{
		"spawns_child_process": true, "requires_interactive_boost": true,
	},
}

var aliases = map[string]string{
	"whoami": "linux.whoami", "hostname": "linux.hostname", "ps": "linux.ps",
	"ls": "linux.ls", "cat": "linux.cat", "stat": "linux.stat", "upload": "linux.upload", "rm": "linux.rm", "bof": "linux.bof", "bof_pe": "linux.bof_pe",
	"bof_async": "linux.bof_async", "bof-async": "linux.bof_async",
	"p2p_listen": "linux.p2p_listen", "upload_chunk": "linux.upload_chunk",
	"netstat": "linux.netstat", "users": "linux.users", "env": "linux.env",
	"sysinfo": "linux.sysinfo", "hash": "linux.hash", "exec": "linux.exec",
	"reg": "linux.reg", "cron": "linux.cron", "cred_enum": "linux.cred_enum", "port_check": "linux.port_check",
	"token_enum": "linux.token_enum", "cred_collect": "linux.cred_collect",
	"persist_install": "linux.persist_install", "persist_remove": "linux.persist_remove", "inject": "linux.inject",
	"process_control": "linux.process_control", "service_enum": "linux.service_enum",
	"registry_write": "linux.registry_write", "registry_delete": "linux.registry_delete",
	"port_scan": "linux.port_scan", "screenshot": "linux.screenshot", "clipboard": "linux.clipboard",
	"token_impersonate": "linux.token_impersonate", "bytecode": "linux.bytecode",
	"cloud_metadata": "linux.cloud_metadata", "cloud-metadata": "linux.cloud_metadata",
	"software_enum": "linux.software_enum", "software-enum": "linux.software_enum",
	"firewall_enum": "linux.firewall_enum", "firewall-enum": "linux.firewall_enum",
	"share_enum": "linux.share_enum", "share-enum": "linux.share_enum",
	"driver_enum": "linux.driver_enum", "driver-enum": "linux.driver_enum",
	"disk_enum": "linux.disk_enum", "disk-enum": "linux.disk_enum",
	"arp_enum": "linux.arp_enum", "arp-enum": "linux.arp_enum", "arp": "linux.arp_enum",
	"route_enum": "linux.route_enum", "route-enum": "linux.route_enum", "route": "linux.route_enum",
	"module_enum": "linux.module_enum", "module-enum": "linux.module_enum", "modules": "linux.module_enum",
	"interface_enum": "linux.interface_enum", "interface-enum": "linux.interface_enum", "ifconfig": "linux.interface_enum",
	"dns_enum": "linux.dns_enum", "dns-enum": "linux.dns_enum", "dns": "linux.dns_enum",
	"unix_socket_enum": "linux.unix_socket_enum", "unix-socket-enum": "linux.unix_socket_enum", "unix_sockets": "linux.unix_socket_enum",
	"systemd_unit_enum": "linux.systemd_unit_enum", "systemd-unit-enum": "linux.systemd_unit_enum", "systemd_units": "linux.systemd_unit_enum",
	"suid_enum": "linux.suid_enum", "suid-enum": "linux.suid_enum", "suid": "linux.suid_enum",
	"sysctl_enum": "linux.sysctl_enum", "sysctl-enum": "linux.sysctl_enum", "sysctl": "linux.sysctl_enum",
	"pam_enum": "linux.pam_enum", "pam-enum": "linux.pam_enum", "pam": "linux.pam_enum",
	"kernel_config_enum": "linux.kernel_config_enum", "kernel-config-enum": "linux.kernel_config_enum", "kconfig": "linux.kernel_config_enum",
	"container_enum": "linux.container_enum", "container-enum": "linux.container_enum", "container": "linux.container_enum",
	"file_cap_enum": "linux.file_cap_enum", "file-cap-enum": "linux.file_cap_enum", "filecaps": "linux.file_cap_enum", "getcap": "linux.file_cap_enum",
	"sudoers_enum": "linux.sudoers_enum", "sudoers-enum": "linux.sudoers_enum", "sudoers": "linux.sudoers_enum",
}

// List returns a copy of all registered descriptors (built-ins + dynamically
// published manifests).
func List() []Builtin {
	regMu.RLock()
	out := make([]Builtin, 0, len(builtins))
	for _, b := range builtins {
		out = append(out, cloneBuiltin(b))
	}
	for _, b := range dynamic {
		out = append(out, cloneBuiltin(b))
	}
	regMu.RUnlock()
	return out
}

func cloneBuiltin(b Builtin) Builtin {
	b.IntentTags = append([]string(nil), b.IntentTags...)
	b.RequiredParams = append([]string(nil), b.RequiredParams...)
	b.OS = append([]string(nil), b.OS...)
	b.Arch = append([]string(nil), b.Arch...)
	b.ImplantClasses = append([]pb.ImplantClass(nil), b.ImplantClasses...)
	b.RequiredPrivileges = append([]string(nil), b.RequiredPrivileges...)
	b.ExtraDLLImports = append([]string(nil), b.ExtraDLLImports...)
	b.RuntimeTargetLocks = append([]string(nil), b.RuntimeTargetLocks...)
	if b.CleanupParamMap != nil {
		b.CleanupParamMap = copyStringMap(b.CleanupParamMap)
	}
	if b.EDRMatrix != nil {
		m := make(map[string]string, len(b.EDRMatrix))
		for k, v := range b.EDRMatrix {
			m[k] = v
		}
		b.EDRMatrix = m
	}
	if b.Behaviors != nil {
		m := make(map[string]bool, len(b.Behaviors))
		for k, v := range b.Behaviors {
			m[k] = v
		}
		b.Behaviors = m
	}
	return b
}

// Lookup resolves a capability id or a short alias.
func Lookup(id string) (Builtin, bool) {
	id = strings.TrimSpace(id)
	if canonical, ok := aliases[id]; ok {
		id = canonical
	}
	for _, b := range builtins {
		if b.ID == id {
			return cloneBuiltin(b), true
		}
	}
	regMu.RLock()
	b, ok := dynamic[id]
	regMu.RUnlock()
	if ok {
		return cloneBuiltin(b), true
	}
	return Builtin{}, false
}

// ValidateParams performs the M1 parameter checks (JSON object + required
// string fields + known field types).
func ValidateParams(b Builtin, paramsJSON []byte) error {
	if len(strings.TrimSpace(string(paramsJSON))) == 0 {
		paramsJSON = []byte("{}")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(paramsJSON, &raw); err != nil {
		return fmt.Errorf("params must be a JSON object: %w", err)
	}
	for _, key := range b.RequiredParams {
		v, ok := raw[key]
		if !ok {
			return fmt.Errorf("missing required param %q", key)
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil || strings.TrimSpace(s) == "" {
			return fmt.Errorf("param %q must be a non-empty string", key)
		}
	}
	switch b.ID {
	case "linux.ls":
		if v, ok := raw["path"]; ok {
			var s string
			if err := json.Unmarshal(v, &s); err != nil || s == "" {
				return fmt.Errorf("param %q must be a non-empty string", "path")
			}
		}
	case "linux.cat":
		if v, ok := raw["max_bytes"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > 1<<20 {
				return fmt.Errorf("param %q must be an integer in [1,1048576]", "max_bytes")
			}
		}
		if v, ok := raw["offset"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 0 {
				return fmt.Errorf("param %q must be a non-negative integer", "offset")
			}
		}
	case "linux.stat":
		var target string
		if err := json.Unmarshal(raw["path"], &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("path must be a non-empty string")
		}
	case "linux.upload":
		var data string
		if err := json.Unmarshal(raw["data_base64"], &data); err != nil {
			return fmt.Errorf("data_base64 must be a string")
		}
		decoded, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return fmt.Errorf("data_base64 is not valid base64")
		}
		if len(decoded) > 1<<20 {
			return fmt.Errorf("inline upload exceeds 1 MiB")
		}
	case "linux.rm":
		var target string
		if err := json.Unmarshal(raw["path"], &target); err != nil {
			return fmt.Errorf("path must be a string")
		}
		if path.Clean(target) == "/" {
			return fmt.Errorf("refusing to remove /")
		}
	case "linux.bof":
		hasPath := false
		if v, ok := raw["path"]; ok {
			var p string
			if err := json.Unmarshal(v, &p); err != nil {
				return fmt.Errorf("path must be a string")
			}
			hasPath = p != ""
		}
		hasCoff := false
		if v, ok := raw["coff_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("coff_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("coff_base64 is not valid base64")
			}
			if len(decoded) > 8<<20 {
				return fmt.Errorf("coff_base64 exceeds 8 MiB")
			}
			hasCoff = len(decoded) > 0
		}
		if !hasPath && !hasCoff {
			return fmt.Errorf("linux.bof requires path or coff_base64")
		}
		if v, ok := raw["args_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("args_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("args_base64 is not valid base64")
			}
			if len(decoded) > 1<<20 {
				return fmt.Errorf("args_base64 exceeds 1 MiB")
			}
		}
		if v, ok := raw["entry"]; ok {
			var entry string
			if err := json.Unmarshal(v, &entry); err != nil {
				return fmt.Errorf("entry must be a string")
			}
		}
		if v, ok := raw["timeout_ms"]; ok {
			var timeout int64
			if err := json.Unmarshal(v, &timeout); err != nil || timeout < 1 || timeout > 600000 {
				return fmt.Errorf("timeout_ms must be an integer in 1..600000")
			}
		}
		if v, ok := raw["in_process"]; ok && string(v) != "null" {
			var inProc bool
			if err := json.Unmarshal(v, &inProc); err != nil {
				return fmt.Errorf("in_process must be a boolean")
			}
		}
	case "linux.bof_async":
		allowed := map[string]bool{
			"action": true, "path": true, "coff_base64": true, "args_base64": true,
			"entry": true, "timeout_ms": true, "job_id": true, "offset": true,
		}
		for k := range raw {
			if !allowed[k] {
				return fmt.Errorf("unknown param %q", k)
			}
		}
		action := "start"
		if v, ok := raw["action"]; ok && string(v) != "null" {
			if err := json.Unmarshal(v, &action); err != nil {
				return fmt.Errorf("action must be a string")
			}
			action = strings.ToLower(strings.TrimSpace(action))
			if action == "" {
				action = "start"
			}
		}
		hasKey := func(key string) bool {
			v, ok := raw[key]
			return ok && string(v) != "null"
		}
		checkOnly := func(keys ...string) error {
			for _, key := range keys {
				if hasKey(key) {
					return fmt.Errorf("param %q is not valid for action %s", key, action)
				}
			}
			return nil
		}
		if hasKey("offset") {
			var off int64
			if err := json.Unmarshal(raw["offset"], &off); err != nil || off < 0 || off > 1048576 {
				return fmt.Errorf("offset must be an integer in 0..1048576")
			}
		}
		checkJobID := func() error {
			if !hasKey("job_id") {
				return fmt.Errorf("job_id is required for action %s", action)
			}
			var jobID string
			if err := json.Unmarshal(raw["job_id"], &jobID); err != nil {
				return fmt.Errorf("job_id must be a string")
			}
			jobID = strings.TrimSpace(jobID)
			if jobID == "" || len(jobID) > 128 {
				return fmt.Errorf("job_id must be 1..128 bytes")
			}
			for _, r := range jobID {
				if !(r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
					return fmt.Errorf("job_id contains invalid characters")
				}
			}
			return nil
		}
		switch action {
		case "start":
			if err := checkOnly("job_id", "offset"); err != nil {
				return err
			}
			hasPath := false
			if v, ok := raw["path"]; ok && string(v) != "null" {
				var p string
				if err := json.Unmarshal(v, &p); err != nil {
					return fmt.Errorf("path must be a string")
				}
				hasPath = strings.TrimSpace(p) != ""
			}
			hasCoff := false
			if v, ok := raw["coff_base64"]; ok && string(v) != "null" {
				var data string
				if err := json.Unmarshal(v, &data); err != nil {
					return fmt.Errorf("coff_base64 must be a string")
				}
				decoded, err := base64.StdEncoding.DecodeString(data)
				if err != nil {
					return fmt.Errorf("coff_base64 is not valid base64")
				}
				if len(decoded) > 8<<20 {
					return fmt.Errorf("coff_base64 exceeds 8 MiB")
				}
				hasCoff = len(decoded) > 0
			}
			if !hasPath && !hasCoff {
				return fmt.Errorf("linux.bof_async start requires path or coff_base64")
			}
			if v, ok := raw["args_base64"]; ok && string(v) != "null" {
				var data string
				if err := json.Unmarshal(v, &data); err != nil {
					return fmt.Errorf("args_base64 must be a string")
				}
				decoded, err := base64.StdEncoding.DecodeString(data)
				if err != nil {
					return fmt.Errorf("args_base64 is not valid base64")
				}
				if len(decoded) > 1<<20 {
					return fmt.Errorf("args_base64 exceeds 1 MiB")
				}
			}
			if v, ok := raw["entry"]; ok && string(v) != "null" {
				var entry string
				if err := json.Unmarshal(v, &entry); err != nil {
					return fmt.Errorf("entry must be a string")
				}
				entry = strings.TrimSpace(entry)
				if len(entry) > 128 {
					return fmt.Errorf("entry exceeds 128 bytes")
				}
				for _, r := range entry {
					if !(r == '_' || r == '.' || r == '@' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
						return fmt.Errorf("entry contains invalid characters")
					}
				}
			}
			if v, ok := raw["timeout_ms"]; ok && string(v) != "null" {
				var timeout int64
				if err := json.Unmarshal(v, &timeout); err != nil || timeout < 1000 || timeout > 1800000 {
					return fmt.Errorf("timeout_ms must be an integer in 1000..1800000")
				}
			}
		case "poll":
			if err := checkOnly("path", "coff_base64", "args_base64", "entry", "timeout_ms"); err != nil {
				return err
			}
			if err := checkJobID(); err != nil {
				return err
			}
		case "stop":
			if err := checkOnly("path", "coff_base64", "args_base64", "entry", "timeout_ms", "offset"); err != nil {
				return err
			}
			if err := checkJobID(); err != nil {
				return err
			}
		case "list":
			if err := checkOnly("path", "coff_base64", "args_base64", "entry", "timeout_ms", "job_id", "offset"); err != nil {
				return err
			}
		default:
			return fmt.Errorf("action must be start, poll, stop or list")
		}
	case "linux.bof_pe":
		hasPath := false
		if v, ok := raw["path"]; ok {
			var p string
			if err := json.Unmarshal(v, &p); err != nil {
				return fmt.Errorf("path must be a string")
			}
			p = strings.TrimSpace(p)
			if len(p) > 1024 || strings.ContainsRune(p, 0) {
				return fmt.Errorf("invalid pe path")
			}
			hasPath = p != ""
		}
		hasPE := false
		if v, ok := raw["pe_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("pe_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("pe_base64 is not valid base64")
			}
			if len(decoded) > 16<<20 {
				return fmt.Errorf("pe_base64 exceeds 16 MiB")
			}
			hasPE = len(decoded) > 0
		}
		if hasPath == hasPE {
			return fmt.Errorf("linux.bof_pe requires exactly one of path or pe_base64")
		}
		if v, ok := raw["args_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("args_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("args_base64 is not valid base64")
			}
			if len(decoded) > 1<<20 {
				return fmt.Errorf("args_base64 exceeds 1 MiB")
			}
		}
		if v, ok := raw["args"]; ok {
			var args string
			if err := json.Unmarshal(v, &args); err != nil {
				return fmt.Errorf("args must be a string")
			}
			if len(args) > 1<<20 {
				return fmt.Errorf("args exceeds 1 MiB")
			}
		}
		if v, ok := raw["entry"]; ok {
			var entry string
			if err := json.Unmarshal(v, &entry); err != nil {
				return fmt.Errorf("entry must be a string")
			}
			entry = strings.TrimSpace(entry)
			if len(entry) > 128 {
				return fmt.Errorf("entry exceeds 128 bytes")
			}
			for _, r := range entry {
				if !(r == '_' || r == '.' || r == '@' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
					return fmt.Errorf("entry contains invalid characters")
				}
			}
		}
	case "linux.bytecode":
		hasPath := false
		if v, ok := raw["path"]; ok {
			var p string
			if err := json.Unmarshal(v, &p); err != nil {
				return fmt.Errorf("path must be a string")
			}
			p = strings.TrimSpace(p)
			if len(p) > 1024 || strings.ContainsRune(p, 0) {
				return fmt.Errorf("invalid bytecode path")
			}
			hasPath = p != ""
		}
		hasB64 := false
		if v, ok := raw["bytecode_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("bytecode_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("bytecode_base64 is not valid base64")
			}
			if len(decoded) > bytecode.MaxModuleBytes {
				return fmt.Errorf("bytecode_base64 exceeds %d bytes", bytecode.MaxModuleBytes)
			}
			hasB64 = len(decoded) > 0
		}
		if hasPath == hasB64 {
			return fmt.Errorf("linux.bytecode requires exactly one of path or bytecode_base64")
		}
		if v, ok := raw["params"]; ok && string(v) != "null" {
			var obj map[string]any
			if err := json.Unmarshal(v, &obj); err != nil {
				return fmt.Errorf("params must be a JSON object")
			}
			if len(v) > 256<<10 {
				return fmt.Errorf("params exceeds 256 KiB")
			}
		}
		if v, ok := raw["max_steps"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > bytecode.MaxStepsHard {
				return fmt.Errorf("max_steps must be an integer in 1..%d", bytecode.MaxStepsHard)
			}
		}
	case "linux.firewall_enum":
		allowed := map[string]bool{"max_items": true}
		for key := range raw {
			if !allowed[key] {
				return fmt.Errorf("unknown param %q", key)
			}
		}
		if v, ok := raw["max_items"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > 512 {
				return fmt.Errorf("max_items must be an integer in [1,512]")
			}
		}
	case "linux.module_enum":
		allowed := map[string]bool{"pid": true, "max_items": true}
		for key := range raw {
			if !allowed[key] {
				return fmt.Errorf("unknown param %q", key)
			}
		}
		if v, ok := raw["pid"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 0 || n > 4294967295 {
				return fmt.Errorf("pid must be an integer in [0,4294967295]")
			}
		}
		if v, ok := raw["max_items"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > 512 {
				return fmt.Errorf("max_items must be an integer in [1,512]")
			}
		}
	case "linux.software_enum", "linux.share_enum", "linux.driver_enum", "linux.disk_enum", "linux.arp_enum", "linux.route_enum", "linux.interface_enum", "linux.dns_enum", "linux.unix_socket_enum", "linux.systemd_unit_enum", "linux.suid_enum", "linux.sysctl_enum", "linux.pam_enum", "linux.kernel_config_enum", "linux.container_enum", "linux.file_cap_enum", "linux.sudoers_enum":
		allowed := map[string]bool{"max_items": true}
		for key := range raw {
			if !allowed[key] {
				return fmt.Errorf("unknown param %q", key)
			}
		}
		if v, ok := raw["max_items"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > 512 {
				return fmt.Errorf("max_items must be an integer in [1,512]")
			}
		}
	case "linux.cloud_metadata":
		allowed := map[string]bool{"provider": true, "endpoint": true, "timeout_ms": true}
		for key := range raw {
			if !allowed[key] {
				return fmt.Errorf("unknown param %q", key)
			}
		}
		if v, ok := raw["provider"]; ok {
			var provider string
			if err := json.Unmarshal(v, &provider); err != nil {
				return fmt.Errorf("provider must be a string")
			}
			if _, valid := cloudmeta.ValidProvider(provider); !valid {
				return fmt.Errorf("provider must be one of auto, aws, gcp, azure")
			}
		}
		if v, ok := raw["endpoint"]; ok {
			var endpoint string
			if err := json.Unmarshal(v, &endpoint); err != nil {
				return fmt.Errorf("endpoint must be a string")
			}
			if _, err := cloudmeta.ValidateEndpoint(endpoint); err != nil {
				return err
			}
		}
		if v, ok := raw["timeout_ms"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < cloudmeta.MinTimeoutMS || n > cloudmeta.MaxTimeoutMS {
				return fmt.Errorf("timeout_ms must be an integer in [%d,%d]", cloudmeta.MinTimeoutMS, cloudmeta.MaxTimeoutMS)
			}
		}
	case "linux.p2p_listen":
		var listenAddr, target string
		if err := json.Unmarshal(raw["listen"], &listenAddr); err != nil {
			return fmt.Errorf("listen must be a string")
		}
		if v, ok := raw["target"]; ok {
			if err := json.Unmarshal(v, &target); err != nil {
				return fmt.Errorf("target must be a string")
			}
		}
		transport := "tcp"
		if v, ok := raw["transport"]; ok {
			if err := json.Unmarshal(v, &transport); err != nil {
				return fmt.Errorf("transport must be a string")
			}
		}
		switch strings.ToLower(strings.TrimSpace(transport)) {
		case "", "tcp":
			if strings.TrimSpace(target) == "" {
				return fmt.Errorf("target is required for transport=tcp")
			}
			for _, addr := range []string{listenAddr, target} {
				if _, _, err := net.SplitHostPort(addr); err != nil {
					return fmt.Errorf("tcp listen/target must be host:port: %w", err)
				}
			}
		case "relay", "l3":
			if _, _, err := net.SplitHostPort(listenAddr); err != nil {
				return fmt.Errorf("relay listen must be host:port: %w", err)
			}
		case "smb", "pipe":
			if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(listenAddr)), `\\.\pipe\`) && strings.TrimSpace(listenAddr) == "" {
				return fmt.Errorf("smb listen must be a named pipe path or name")
			}
		default:
			return fmt.Errorf("unsupported p2p transport %q", transport)
		}
	case "linux.upload_chunk":
		rawOffset, ok := raw["offset"]
		if !ok {
			return fmt.Errorf("missing required param %q", "offset")
		}
		var offset int64
		if err := json.Unmarshal(rawOffset, &offset); err != nil || offset < 0 {
			return fmt.Errorf("offset must be a non-negative integer")
		}
		if v, ok := raw["data_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("data_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("data_base64 is not valid base64")
			}
			if len(decoded) > 1<<20 {
				return fmt.Errorf("upload chunk exceeds 1 MiB")
			}
		}
		if v, ok := raw["truncate"]; ok {
			var b bool
			if err := json.Unmarshal(v, &b); err != nil {
				return fmt.Errorf("truncate must be a boolean")
			}
		}
	case "linux.hash":
		var target string
		if err := json.Unmarshal(raw["path"], &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("path must be a non-empty string")
		}
	case "linux.exec":
		v, ok := raw["argv"]
		if !ok {
			return fmt.Errorf("linux.exec requires argv")
		}
		var argv []string
		if err := json.Unmarshal(v, &argv); err != nil {
			return fmt.Errorf("argv must be an array of strings")
		}
		if len(argv) == 0 || len(argv) > 64 {
			return fmt.Errorf("argv must contain 1..64 elements")
		}
		total := 0
		for i, arg := range argv {
			if i == 0 && strings.TrimSpace(arg) == "" {
				return fmt.Errorf("argv[0] must be a non-empty executable path")
			}
			total += len(arg)
		}
		if total > 8192 {
			return fmt.Errorf("argv exceeds 8192 bytes")
		}
		if cwdRaw, ok := raw["cwd"]; ok {
			var cwd string
			if err := json.Unmarshal(cwdRaw, &cwd); err != nil {
				return fmt.Errorf("cwd must be a string")
			}
		}
		if timeoutRaw, ok := raw["timeout_sec"]; ok {
			var timeout int64
			if err := json.Unmarshal(timeoutRaw, &timeout); err != nil || timeout < 1 || timeout > 600 {
				return fmt.Errorf("timeout_sec must be an integer in [1,600]")
			}
		}
	case "linux.cred_collect":
		var target string
		if err := json.Unmarshal(raw["path"], &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("path must be a non-empty string")
		}
		if v, ok := raw["max_bytes"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 1 || n > 524288 {
				return fmt.Errorf("max_bytes must be an integer in [1,524288]")
			}
		}
	case "linux.persist_install":
		var mechanism, name, target, command string
		if err := json.Unmarshal(raw["mechanism"], &mechanism); err != nil {
			return fmt.Errorf("mechanism must be a string")
		}
		mechanism = strings.ToLower(strings.TrimSpace(mechanism))
		switch mechanism {
		case "file", "cron", "run_key":
		default:
			return fmt.Errorf("unsupported persistence mechanism %q", mechanism)
		}
		if err := json.Unmarshal(raw["name"], &name); err != nil || validatePersistName(name) != nil {
			return fmt.Errorf("name must be 1..128 characters without path separators")
		}
		if err := json.Unmarshal(raw["path"], &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("path must be a non-empty string")
		}
		if len(target) > 512 {
			return fmt.Errorf("path exceeds 512 bytes")
		}
		if err := json.Unmarshal(raw["command"], &command); err != nil || strings.TrimSpace(command) == "" {
			return fmt.Errorf("command must be a non-empty string")
		}
		if len(command) > 4096 {
			return fmt.Errorf("command exceeds 4096 bytes")
		}
		if mechanism == "run_key" {
			if !looksLikeRegistryPath(target) {
				return fmt.Errorf("run_key path must start with HKLM\\ or HKCU\\")
			}
		} else if path.Clean(target) == "/" {
			return fmt.Errorf("refusing to persist at /")
		}
	case "linux.persist_remove":
		var name, target string
		if err := json.Unmarshal(raw["name"], &name); err != nil || validatePersistName(name) != nil {
			return fmt.Errorf("name must be 1..128 characters without path separators")
		}
		if err := json.Unmarshal(raw["path"], &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("path must be a non-empty string")
		}
		if len(target) > 512 {
			return fmt.Errorf("path exceeds 512 bytes")
		}
	case "linux.inject":
		rawPID, ok := raw["pid"]
		if !ok {
			return fmt.Errorf("missing required param %q", "pid")
		}
		var pid int64
		if err := json.Unmarshal(rawPID, &pid); err != nil || pid < 1 || pid > 0x7fffffff {
			return fmt.Errorf("pid must be a positive 32-bit integer")
		}
		hasShellcode := false
		if v, ok := raw["shellcode_base64"]; ok {
			var data string
			if err := json.Unmarshal(v, &data); err != nil {
				return fmt.Errorf("shellcode_base64 must be a string")
			}
			decoded, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				return fmt.Errorf("shellcode_base64 is not valid base64")
			}
			if len(decoded) == 0 || len(decoded) > 1<<20 {
				return fmt.Errorf("shellcode must be 1..1048576 bytes")
			}
			hasShellcode = true
		}
		hasPath := false
		if v, ok := raw["path"]; ok {
			var p string
			if err := json.Unmarshal(v, &p); err != nil {
				return fmt.Errorf("path must be a string")
			}
			if strings.TrimSpace(p) != "" {
				if len(p) > 512 {
					return fmt.Errorf("path exceeds 512 bytes")
				}
				hasPath = true
			}
		}
		if !hasShellcode && !hasPath {
			return fmt.Errorf("linux.inject requires shellcode_base64 or path")
		}
		if v, ok := raw["timeout_ms"]; ok {
			var ms int64
			if err := json.Unmarshal(v, &ms); err != nil || ms < 100 || ms > 60000 {
				return fmt.Errorf("timeout_ms must be an integer in [100,60000]")
			}
		}
	case "linux.port_check":
		rawTarget, ok := raw["target"]
		if !ok {
			return fmt.Errorf("missing required param %q", "target")
		}
		var target string
		if err := json.Unmarshal(rawTarget, &target); err != nil || strings.TrimSpace(target) == "" {
			return fmt.Errorf("target must be a non-empty host:port string")
		}
		if _, _, err := net.SplitHostPort(strings.TrimSpace(target)); err != nil {
			return fmt.Errorf("target must be host:port: %w", err)
		}
		if v, ok := raw["timeout_ms"]; ok {
			var ms int64
			if err := json.Unmarshal(v, &ms); err != nil || ms < 50 || ms > 10000 {
				return fmt.Errorf("timeout_ms must be an integer in [50,10000]")
			}
		}
	case "linux.process_control":
		var action string
		if err := json.Unmarshal(raw["action"], &action); err != nil {
			return fmt.Errorf("action must be a string")
		}
		action = strings.ToLower(strings.TrimSpace(action))
		switch action {
		case "kill", "force_kill", "suspend", "resume":
		default:
			return fmt.Errorf("unsupported process action %q", action)
		}
		var pid int64
		if err := json.Unmarshal(raw["pid"], &pid); err != nil || pid < 1 || pid > 0x7fffffff {
			return fmt.Errorf("pid must be a positive 32-bit integer")
		}
	case "linux.registry_write":
		var hive, regPath, name, value string
		var valueType string
		if err := json.Unmarshal(raw["hive"], &hive); err != nil {
			return fmt.Errorf("hive must be a string")
		}
		hive = strings.ToUpper(strings.TrimSpace(hive))
		if hive != "HKLM" && hive != "HKCU" {
			return fmt.Errorf("hive must be HKLM or HKCU")
		}
		if err := json.Unmarshal(raw["path"], &regPath); err != nil || strings.TrimSpace(regPath) == "" || len(regPath) > 512 || strings.ContainsAny(regPath, "\x00\r\n") {
			return fmt.Errorf("path must be a non-empty registry subkey path <= 512 bytes")
		}
		if err := json.Unmarshal(raw["name"], &name); err != nil || strings.TrimSpace(name) == "" || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n\\") {
			return fmt.Errorf("name must be 1..255 characters without backslashes or control characters")
		}
		if err := json.Unmarshal(raw["value"], &value); err != nil || len(value) > 65535 || strings.ContainsAny(value, "\x00") {
			return fmt.Errorf("value must be a string <= 65535 bytes without NUL")
		}
		if v, ok := raw["value_type"]; ok {
			if err := json.Unmarshal(v, &valueType); err != nil {
				return fmt.Errorf("value_type must be a string")
			}
		}
		valueType = strings.ToLower(strings.TrimSpace(valueType))
		if valueType == "" {
			valueType = "string"
		}
		switch valueType {
		case "string", "expand_string":
		case "dword":
			n, err := strconv.ParseUint(strings.TrimSpace(value), 0, 32)
			if err != nil || n > 0xffffffff {
				return fmt.Errorf("dword value must parse as uint32")
			}
		case "qword":
			if _, err := strconv.ParseUint(strings.TrimSpace(value), 0, 64); err != nil {
				return fmt.Errorf("qword value must parse as uint64")
			}
		default:
			return fmt.Errorf("unsupported value_type %q", valueType)
		}
	case "linux.registry_delete":
		var hive, regPath, name string
		if err := json.Unmarshal(raw["hive"], &hive); err != nil {
			return fmt.Errorf("hive must be a string")
		}
		hive = strings.ToUpper(strings.TrimSpace(hive))
		if hive != "HKLM" && hive != "HKCU" {
			return fmt.Errorf("hive must be HKLM or HKCU")
		}
		if err := json.Unmarshal(raw["path"], &regPath); err != nil || strings.TrimSpace(regPath) == "" || len(regPath) > 512 || strings.ContainsAny(regPath, "\x00\r\n") {
			return fmt.Errorf("path must be a non-empty registry subkey path <= 512 bytes")
		}
		if err := json.Unmarshal(raw["name"], &name); err != nil || strings.TrimSpace(name) == "" || len(name) > 255 || strings.ContainsAny(name, "\x00\r\n\\") {
			return fmt.Errorf("name must be 1..255 characters without backslashes or control characters")
		}
	case "linux.port_scan":
		var cidr, ports string
		if err := json.Unmarshal(raw["cidr"], &cidr); err != nil {
			return fmt.Errorf("cidr must be a string")
		}
		if err := json.Unmarshal(raw["ports"], &ports); err != nil {
			return fmt.Errorf("ports must be a string")
		}
		maxHosts := int64(16)
		if v, ok := raw["max_hosts"]; ok {
			if err := json.Unmarshal(v, &maxHosts); err != nil || maxHosts < 1 || maxHosts > MaxScanHosts {
				return fmt.Errorf("max_hosts must be an integer in [1,%d]", MaxScanHosts)
			}
		}
		if _, err := ExpandScanTargets(cidr, int(maxHosts)); err != nil {
			return err
		}
		if _, err := ParsePortSpec(ports); err != nil {
			return err
		}
		if v, ok := raw["timeout_ms"]; ok {
			var ms int64
			if err := json.Unmarshal(v, &ms); err != nil || ms < 50 || ms > 3000 {
				return fmt.Errorf("timeout_ms must be an integer in [50,3000]")
			}
		}
		if v, ok := raw["concurrency"]; ok {
			var c int64
			if err := json.Unmarshal(v, &c); err != nil || c < 1 || c > 32 {
				return fmt.Errorf("concurrency must be an integer in [1,32]")
			}
		}
	case "linux.screenshot":
		if v, ok := raw["max_width"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 160 || n > 1920 {
				return fmt.Errorf("max_width must be an integer in [160,1920]")
			}
		}
		if v, ok := raw["max_height"]; ok {
			var n int64
			if err := json.Unmarshal(v, &n); err != nil || n < 120 || n > 1080 {
				return fmt.Errorf("max_height must be an integer in [120,1080]")
			}
		}
	case "linux.clipboard":
		var action string
		if err := json.Unmarshal(raw["action"], &action); err != nil {
			return fmt.Errorf("action must be a string")
		}
		action = strings.ToLower(strings.TrimSpace(action))
		if action != "get" && action != "set" {
			return fmt.Errorf("action must be get or set")
		}
		if action == "set" {
			var text string
			if err := json.Unmarshal(raw["text"], &text); err != nil || text == "" {
				return fmt.Errorf("text must be a non-empty string for set")
			}
			if len(text) > 65536 || strings.ContainsRune(text, 0) {
				return fmt.Errorf("text must be <= 65536 bytes without NUL")
			}
		} else if v, ok := raw["text"]; ok && string(v) != "null" {
			var text string
			if err := json.Unmarshal(v, &text); err != nil || len(text) > 65536 {
				return fmt.Errorf("text must be <= 65536 bytes")
			}
		}
	case "linux.token_impersonate":
		var pid int64
		if err := json.Unmarshal(raw["pid"], &pid); err != nil || pid < 1 || pid > 0x7fffffff {
			return fmt.Errorf("pid must be a positive 32-bit integer")
		}
		if v, ok := raw["action"]; ok {
			var action string
			if err := json.Unmarshal(v, &action); err != nil {
				return fmt.Errorf("action must be a string")
			}
			action = strings.ToLower(strings.TrimSpace(action))
			if action != "" && action != "impersonate" && action != "revert" {
				return fmt.Errorf("action must be impersonate or revert")
			}
		}
	default:
		if len(b.RequiredParams) > 0 {
			for _, key := range b.RequiredParams {
				if _, ok := raw[key]; !ok {
					return fmt.Errorf("missing required param %q", key)
				}
			}
		}
	}
	return nil
}

func validatePersistName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 128 {
		return fmt.Errorf("invalid persistence name length")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return fmt.Errorf("invalid persistence name character")
		}
	}
	return nil
}

func looksLikeRegistryPath(p string) bool {
	u := strings.ToUpper(strings.TrimSpace(p))
	return strings.HasPrefix(u, `HKLM\`) || strings.HasPrefix(u, `HKCU\`) ||
		strings.HasPrefix(u, `HKEY_LOCAL_MACHINE\`) || strings.HasPrefix(u, `HKEY_CURRENT_USER\`)
}
