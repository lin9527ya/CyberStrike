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
	"strings"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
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
		ParamsSchemaJSON: `{"type":"object","properties":{"path":{"type":"string"},"coff_base64":{"type":"string"},"args_base64":{"type":"string"},"entry":{"type":"string","default":"go"}},"additionalProperties":false}`,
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
	"ls": "linux.ls", "cat": "linux.cat", "stat": "linux.stat", "upload": "linux.upload", "rm": "linux.rm", "bof": "linux.bof",
	"p2p_listen": "linux.p2p_listen", "upload_chunk": "linux.upload_chunk",
	"netstat": "linux.netstat", "users": "linux.users", "env": "linux.env",
	"sysinfo": "linux.sysinfo", "hash": "linux.hash", "exec": "linux.exec",
	"reg": "linux.reg", "cron": "linux.cron", "cred_enum": "linux.cred_enum", "port_check": "linux.port_check",
	"token_enum": "linux.token_enum", "cred_collect": "linux.cred_collect",
	"persist_install": "linux.persist_install", "persist_remove": "linux.persist_remove", "inject": "linux.inject",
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
