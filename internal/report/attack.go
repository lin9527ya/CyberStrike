package report

import (
	"sort"
	"strings"
)

// technique describes one MITRE ATT&CK technique reference used by the basic
// capability mapping. The mapping is advisory reporting metadata only; it is
// never used for policy or execution decisions.
type technique struct {
	ID     string
	Name   string
	Tactic string
}

var attackTechniques = map[string]technique{
	"T1003":     {ID: "T1003", Name: "OS Credential Dumping", Tactic: "Credential Access"},
	"T1005":     {ID: "T1005", Name: "Data from Local System", Tactic: "Collection"},
	"T1007":     {ID: "T1007", Name: "System Service Discovery", Tactic: "Discovery"},
	"T1012":     {ID: "T1012", Name: "Query Registry", Tactic: "Discovery"},
	"T1018":     {ID: "T1018", Name: "Remote System Discovery", Tactic: "Discovery"},
	"T1033":     {ID: "T1033", Name: "System Owner/User Discovery", Tactic: "Discovery"},
	"T1046":     {ID: "T1046", Name: "Network Service Discovery", Tactic: "Discovery"},
	"T1049":     {ID: "T1049", Name: "System Network Connections Discovery", Tactic: "Discovery"},
	"T1053":     {ID: "T1053", Name: "Scheduled Task/Job", Tactic: "Persistence"},
	"T1055":     {ID: "T1055", Name: "Process Injection", Tactic: "Defense Evasion"},
	"T1057":     {ID: "T1057", Name: "Process Discovery", Tactic: "Discovery"},
	"T1059":     {ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: "Execution"},
	"T1016":     {ID: "T1016", Name: "System Network Configuration Discovery", Tactic: "Discovery"},
	"T1518":     {ID: "T1518", Name: "Software Discovery", Tactic: "Discovery"},
	"T1518.001": {ID: "T1518.001", Name: "Security Software Discovery", Tactic: "Discovery"},
	"T1069":     {ID: "T1069", Name: "Permission Groups Discovery", Tactic: "Discovery"},
	"T1070":     {ID: "T1070", Name: "Indicator Removal", Tactic: "Defense Evasion"},
	"T1082":     {ID: "T1082", Name: "System Information Discovery", Tactic: "Discovery"},
	"T1083":     {ID: "T1083", Name: "File and Directory Discovery", Tactic: "Discovery"},
	"T1087":     {ID: "T1087", Name: "Account Discovery", Tactic: "Discovery"},
	"T1090":     {ID: "T1090", Name: "Proxy", Tactic: "Command and Control"},
	"T1105":     {ID: "T1105", Name: "Ingress Tool Transfer", Tactic: "Command and Control"},
	"T1112":     {ID: "T1112", Name: "Modify Registry", Tactic: "Defense Evasion"},
	"T1113":     {ID: "T1113", Name: "Screen Capture", Tactic: "Collection"},
	"T1115":     {ID: "T1115", Name: "Clipboard Data", Tactic: "Collection"},
	"T1134":     {ID: "T1134", Name: "Access Token Manipulation", Tactic: "Defense Evasion"},
	"T1135":     {ID: "T1135", Name: "Network Share Discovery", Tactic: "Discovery"},
	"T1136":     {ID: "T1136", Name: "Create Account", Tactic: "Persistence"},
	"T1489":     {ID: "T1489", Name: "Service Stop", Tactic: "Impact"},
	"T1547":     {ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: "Persistence"},
	"T1552":     {ID: "T1552", Name: "Unsecured Credentials", Tactic: "Credential Access"},
	"T1552.005": {ID: "T1552.005", Name: "Cloud Instance Metadata API", Tactic: "Credential Access"},
	"T1620":     {ID: "T1620", Name: "Reflective Code Loading", Tactic: "Defense Evasion"},
	"T1560":     {ID: "T1560", Name: "Archive Collected Data", Tactic: "Collection"},
}

// capabilityAttack maps CyberStrike built-in capability ids to a small,
// deterministic set of ATT&CK techniques. Unknown/custom capabilities are
// simply not mapped (the report never guesses).
var capabilityAttack = map[string][]string{
	"linux.ps":                 {"T1057"},
	"linux.netstat":            {"T1049"},
	"linux.whoami":             {"T1033"},
	"linux.users":              {"T1087"},
	"linux.env":                {"T1082"},
	"linux.sysinfo":            {"T1082"},
	"linux.hostname":           {"T1082"},
	"linux.port_check":         {"T1046"},
	"linux.port_scan":          {"T1046"},
	"linux.exec":               {"T1059"},
	"linux.pty":                {"T1059"},
	"linux.ls":                 {"T1083"},
	"linux.cat":                {"T1005"},
	"linux.stat":               {"T1083"},
	"linux.hash":               {"T1083"},
	"linux.upload":             {"T1105"},
	"linux.upload_chunk":       {"T1105"},
	"linux.download":           {"T1105"},
	"linux.rm":                 {"T1070"},
	"linux.screenshot":         {"T1113"},
	"linux.clipboard":          {"T1115"},
	"linux.cred_enum":          {"T1552"},
	"linux.cred_collect":       {"T1552", "T1003"},
	"linux.cloud_metadata":     {"T1552.005"},
	"linux.token_enum":         {"T1134", "T1033"},
	"linux.token_impersonate":  {"T1134"},
	"linux.inject":             {"T1055"},
	"linux.persist_install":    {"T1053", "T1547"},
	"linux.persist_remove":     {"T1070"},
	"linux.cron":               {"T1053"},
	"linux.service_enum":       {"T1007"},
	"linux.software_enum":      {"T1518"},
	"linux.firewall_enum":      {"T1016"},
	"linux.share_enum":         {"T1135"},
	"linux.driver_enum":        {"T1518.001"},
	"linux.disk_enum":          {"T1082"},
	"linux.arp_enum":           {"T1016"},
	"linux.route_enum":         {"T1016"},
	"linux.module_enum":        {"T1082"},
	"linux.interface_enum":     {"T1016"},
	"linux.dns_enum":           {"T1016"},
	"linux.unix_socket_enum":   {"T1049"},
	"linux.systemd_unit_enum":  {"T1007"},
	"linux.suid_enum":          {"T1083"},
	"linux.sysctl_enum":        {"T1082"},
	"linux.pam_enum":           {"T1082"},
	"linux.kernel_config_enum": {"T1082"},
	"linux.container_enum":     {"T1613"},
	"linux.file_cap_enum":      {"T1083"},
	"linux.sudoers_enum":       {"T1083"},
	"linux.reg":                {"T1012"},
	"linux.registry_write":     {"T1112"},
	"linux.registry_delete":    {"T1070"},
	"linux.process_control":    {"T1057", "T1489"},
	"linux.p2p_listen":         {"T1090"},
	"linux.bof":                {"T1055", "T1620"},
	"linux.bof_pe":             {"T1055", "T1620"},
	"linux.bof_async":          {"T1055", "T1620"},
	"linux.bytecode":           {"T1059"},
	"linux.upload_archive":     {"T1560"},
	"linux.archive":            {"T1560"},
}

// AttackSummary aggregates tasks under one ATT&CK technique.
type AttackSummary struct {
	TechniqueID  string   `json:"technique_id"`
	Name         string   `json:"name"`
	Tactic       string   `json:"tactic"`
	Tasks        int      `json:"tasks"`
	Capabilities []string `json:"capabilities,omitempty"`
	TaskIDs      []string `json:"task_ids,omitempty"`
}

// attackForCapability returns the mapped technique IDs for a capability.
func attackForCapability(capabilityID string) []string {
	return capabilityAttack[strings.ToLower(strings.TrimSpace(capabilityID))]
}

// buildAttack summarizes mapped ATT&CK techniques from a snapshot's tasks.
// Tasks are already in report order; task ids are capped per technique to
// keep reports bounded.
func buildAttack(tasks []Task) []AttackSummary {
	type acc struct {
		summary AttackSummary
		caps    map[string]bool
	}
	byID := map[string]*acc{}
	for _, task := range tasks {
		for _, techID := range attackForCapability(task.CapabilityID) {
			meta, ok := attackTechniques[techID]
			if !ok {
				continue
			}
			item := byID[techID]
			if item == nil {
				item = &acc{summary: AttackSummary{TechniqueID: meta.ID, Name: meta.Name, Tactic: meta.Tactic}, caps: map[string]bool{}}
				byID[techID] = item
			}
			item.summary.Tasks++
			item.caps[task.CapabilityID] = true
			if len(item.summary.TaskIDs) < 50 && task.TaskID != "" {
				item.summary.TaskIDs = append(item.summary.TaskIDs, task.TaskID)
			}
		}
	}
	out := make([]AttackSummary, 0, len(byID))
	for _, item := range byID {
		for c := range item.caps {
			item.summary.Capabilities = append(item.summary.Capabilities, c)
		}
		sort.Strings(item.summary.Capabilities)
		out = append(out, item.summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Tactic != out[j].Tactic {
			return out[i].Tactic < out[j].Tactic
		}
		return out[i].TechniqueID < out[j].TechniqueID
	})
	return out
}
