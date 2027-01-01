package worldmodel

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

type projectionContext struct {
	vrfID           string
	hostEntityID    string
	sessionID       string
	taskID          string
	traceID         string
	now             time.Time
	taint           pb.TaintLevel
	verification    pb.Verification
	artifactID      string
	sourceSessionID string
}

func (p *projectionContext) obsBase() observationInput {
	return observationInput{
		vrfID:           p.vrfID,
		taint:           p.taint,
		verification:    p.verification,
		source:          pb.SourceKind_SOURCE_KIND_LOCAL_API,
		sourceTaskID:    p.taskID,
		sourceSessionID: p.sourceSessionID,
		artifactID:      p.artifactID,
		now:             p.now,
	}
}

func (p *projectionContext) addEntityObservation(ctx context.Context, tx *sql.Tx, entityType pb.EntityType, anchorType, anchorValue, claimKey string, claim any) (string, error) {
	raw, err := json.Marshal(claim)
	if err != nil {
		return "", err
	}
	obs, err := insertObservation(ctx, tx, observationInput{
		vrfID: p.vrfID, entityType: entityType, anchorType: anchorType, anchorValue: anchorValue,
		claimKey: claimKey, claimValue: raw, taint: p.taint, verification: p.verification,
		source: pb.SourceKind_SOURCE_KIND_LOCAL_API, sourceTaskID: p.taskID,
		sourceSessionID: p.sourceSessionID, artifactID: p.artifactID, now: p.now,
	})
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]any{
		"obs_id": obs, "task_id": p.taskID, "session_id": p.sourceSessionID,
		"entity_type": entityType.String(), "claim_key": claimKey,
	})
	if _, err := store.AppendOutbox(ctx, tx, "world.observation.appended", "world.observation", obs, p.traceID, payload, p.now.UnixMilli()); err != nil {
		return "", err
	}
	return obs, nil
}

func truncateField(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

// projectStructuredResult projects typed capability result payloads into
// richer ontology nodes and edges (Process, Endpoint, SECURITY_CONTROL, Group,
// Identity, Artifact, Footprint) alongside the raw result observation.
func (p *projectionContext) projectStructuredResult(ctx context.Context, tx *sql.Tx, n ResultNormalization) error {
	if len(n.Payload) == 0 || strings.TrimSpace(p.hostEntityID) == "" {
		return nil
	}
	pt := strings.TrimSpace(n.PayloadType)
	switch {
	case strings.HasSuffix(pt, "ProcessListResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.ProcessListResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectProcesses(ctx, tx, res.GetProcesses()); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "NetstatResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.NetstatResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectNetstat(ctx, tx, res.GetConnections()); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "LocalUsersResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.LocalUsersResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectLocalUsers(ctx, tx, res.GetUsers()); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "SysInfoResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.SysInfoResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectSysInfo(ctx, tx, &res); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "FileUploadResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.FileUploadResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectFileFootprint(ctx, tx, "linux.upload", res.GetPath(), "PENDING_CLEANUP"); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "FileDeleteResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.FileDeleteResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectFileFootprint(ctx, tx, "linux.rm", res.GetPath(), "VERIFIED_CLEANED"); err != nil {
			return err
		}
	case strings.HasSuffix(pt, "FileHashResult") && !strings.HasPrefix(pt, "google.protobuf."):
		var res pb.FileHashResult
		if proto.Unmarshal(n.Payload, &res) != nil {
			return nil
		}
		if err := p.projectFileArtifact(ctx, tx, res.GetPath(), res.GetSha256(), res.GetSizeBytes()); err != nil {
			return err
		}
	}
	if pt == "google.protobuf.Struct" {
		var st structpb.Struct
		if proto.Unmarshal(n.Payload, &st) == nil {
			if res := st.AsMap(); len(res) > 0 {
				return p.projectStructResult(ctx, tx, n.CapabilityID, res)
			}
		}
		var raw map[string]any
		if json.Unmarshal(n.Payload, &raw) == nil {
			return p.projectStructResult(ctx, tx, n.CapabilityID, raw)
		}
	}
	return nil
}

func decodePBStruct(raw []byte) (map[string]any, error) {
	var st structpb.Struct
	if err := proto.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return st.AsMap(), nil
}

func (p *projectionContext) projectProcesses(ctx context.Context, tx *sql.Tx, procs []*pb.ProcessInfo) error {
	const maxProcs = 48
	for i, pi := range procs {
		if i >= maxProcs || pi == nil {
			continue
		}
		name := truncateField(pi.GetName(), 128)
		if name == "" {
			continue
		}
		anchor := fmt.Sprintf("%s:%d:%s", p.hostEntityID, pi.GetPid(), strings.ToLower(name))
		procID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "process", anchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: procID, EntityType: pb.EntityType_ENTITY_TYPE_PROCESS, VrfId: p.vrfID,
			Body: &pb.Entity_Process{Process: &pb.Process{
				Pid: pi.GetPid(), Ppid: pi.GetPpid(), Name: name,
				Path: truncateField(pi.GetCmdline(), 255), HostEntityId: p.hostEntityID, SessionId: p.sessionID,
			}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, procID, p.hostEntityID, pb.EdgeType_EDGE_TYPE_RUNS_ON, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, p.hostEntityID, procID, pb.EdgeType_EDGE_TYPE_HOSTS_APP, p.traceID, p.now); err != nil {
			return err
		}
		if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_PROCESS, "process", anchor, "process_info", map[string]any{
			"pid": pi.GetPid(), "ppid": pi.GetPpid(), "name": name, "uid": pi.GetUid(), "cmdline": truncateField(pi.GetCmdline(), 255),
		}); err != nil {
			return err
		}
		if strings.HasSuffix(strings.ToLower(name), "workhorse") {
			if err := p.projectSecurityControl(ctx, tx, "workhorse", "workhorse", "agent_runtime", "HOST"); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *projectionContext) projectSecurityControl(ctx context.Context, tx *sql.Tx, product, vendor, detection, anchorKey string) error {
	product = strings.ToLower(strings.TrimSpace(product))
	if product == "" {
		return nil
	}
	anchor := anchorKey + ":" + product
	ctrlID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "security_control", anchor, p.now)
	if err != nil {
		return err
	}
	entity := &pb.Entity{
		EntityId: ctrlID, EntityType: pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL, VrfId: p.vrfID,
		Body: &pb.Entity_SecurityControl{SecurityControl: &pb.SecurityControl{
			ControlId: ctrlID, Vendor: vendor, Product: product, Version: detection,
			TelemetryMode: pb.TelemetryMode_TELEMETRY_MODE_OTHER,
		}},
	}
	if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
		return err
	}
	if err := upsertEdge(ctx, tx, ctrlID, p.hostEntityID, pb.EdgeType_EDGE_TYPE_RUNS_ON, p.traceID, p.now); err != nil {
		return err
	}
	if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL, "security_control", anchor, "edr_product", map[string]any{
		"product": product, "vendor": vendor, "detection": detection, "host_entity_id": p.hostEntityID,
	}); err != nil {
		return err
	}
	return nil
}

func (p *projectionContext) projectNetstat(ctx context.Context, tx *sql.Tx, conns []*pb.ConnectionInfo) error {
	const maxConns = 64
	for i, ci := range conns {
		if i >= maxConns || ci == nil {
			continue
		}
		state := strings.ToUpper(strings.TrimSpace(ci.GetState()))
		if state != "LISTEN" && !strings.Contains(state, "LISTEN") {
			continue
		}
		ip := strings.TrimSpace(ci.GetLocalAddress())
		if ip == "" || ip == "0.0.0.0" || ip == "::" {
			ip = "0.0.0.0"
		}
		port := ci.GetLocalPort()
		// Keep endpoint identity readable and correlated with port_check while
		// avoiding collision with check-in host IP anchors (anchor_type endpoint_ip
		// + raw IP). Listening ports use a distinct endpoint_port anchor.
		anchor := fmt.Sprintf("%s:%d", ip, port)
		epID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "endpoint_port", anchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: epID, EntityType: pb.EntityType_ENTITY_TYPE_ENDPOINT, VrfId: p.vrfID,
			Body: &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{
				VrfId: p.vrfID, Ip: ip, Port: port, Proto: strings.ToLower(ci.GetProtocol()),
			}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, p.hostEntityID, epID, pb.EdgeType_EDGE_TYPE_EXPOSES, p.traceID, p.now); err != nil {
			return err
		}
		if p.sessionID != "" {
			if err := upsertEdge(ctx, tx, p.sessionID, epID, pb.EdgeType_EDGE_TYPE_CAN_REACH, p.traceID, p.now); err != nil {
				return err
			}
		}
		if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_ENDPOINT, "endpoint_port", anchor, "listen_endpoint", map[string]any{
			"ip": ip, "port": port, "protocol": ci.GetProtocol(), "state": ci.GetState(), "process": ci.GetProcessName(),
		}); err != nil {
			return err
		}
	}
	return nil
}

func (p *projectionContext) projectLocalUsers(ctx context.Context, tx *sql.Tx, users []*pb.LocalUser) error {
	const maxUsers = 48
	for i, u := range users {
		if i >= maxUsers || u == nil {
			continue
		}
		name := truncateField(u.GetUsername(), 128)
		if name == "" {
			continue
		}
		// Keep identities host-scoped to avoid conflating same local username
		// across different hosts, while converging check-in and users enum on
		// the same host (<hostEntityID>:<lowercased user>).
		idAnchor := strings.ToLower(strings.TrimSpace(p.hostEntityID)) + ":" + strings.ToLower(name)
		identityID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "username", idAnchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: identityID, EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, VrfId: p.vrfID,
			Body: &pb.Entity_Identity{Identity: &pb.Identity{
				PrincipalType: pb.PrincipalType_PRINCIPAL_TYPE_LOCAL_USER, Name: name, IsPrivileged: u.GetAdmin(),
			}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, p.sessionID, identityID, pb.EdgeType_EDGE_TYPE_CONTROLS, p.traceID, p.now); err != nil {
			return err
		}
		for _, group := range u.GetGroups() {
			group = truncateField(group, 128)
			if group == "" {
				continue
			}
			gAnchor := "group:" + group
			groupID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "group", gAnchor, p.now)
			if err != nil {
				return err
			}
			gEntity := &pb.Entity{
				EntityId: groupID, EntityType: pb.EntityType_ENTITY_TYPE_GROUP, VrfId: p.vrfID,
				Body: &pb.Entity_Group{Group: &pb.Group{GroupId: groupID, DirectoryScope: "local", Name: group}},
			}
			if err := upsertNode(ctx, tx, gEntity, p.traceID, p.now); err != nil {
				return err
			}
			if err := upsertEdge(ctx, tx, identityID, groupID, pb.EdgeType_EDGE_TYPE_MEMBER_OF, p.traceID, p.now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *projectionContext) projectSysInfo(ctx context.Context, tx *sql.Tx, info *pb.SysInfoResult) error {
	if info == nil {
		return nil
	}
	domain := strings.ToLower(truncateField(info.GetDomain(), 255))
	if domain != "" && domain != "local" && domain != "workgroup" {
		anchor := "domain:" + domain
		groupID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "group", anchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: groupID, EntityType: pb.EntityType_ENTITY_TYPE_GROUP, VrfId: p.vrfID,
			Body: &pb.Entity_Group{Group: &pb.Group{GroupId: groupID, DirectoryScope: "ad_domain", Name: domain}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, p.hostEntityID, groupID, pb.EdgeType_EDGE_TYPE_MEMBER_OF, p.traceID, p.now); err != nil {
			return err
		}
	}
	return nil
}

func (p *projectionContext) projectFileFootprint(ctx context.Context, tx *sql.Tx, capID, path, status string) error {
	path = truncateField(path, 512)
	if path == "" {
		return nil
	}
	anchor := p.hostEntityID + ":" + path
	fpID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "footprint", anchor, p.now)
	if err != nil {
		return err
	}
	fpStatus := pb.FootprintStatus_FOOTPRINT_STATUS_PENDING_CLEANUP
	if status == "VERIFIED_CLEANED" {
		fpStatus = pb.FootprintStatus_FOOTPRINT_STATUS_VERIFIED_CLEANED
	}
	entity := &pb.Entity{
		EntityId: fpID, EntityType: pb.EntityType_ENTITY_TYPE_FOOTPRINT, VrfId: p.vrfID,
		Body: &pb.Entity_Footprint{Footprint: &pb.Footprint{
			FootprintId: fpID, HostEntityId: p.hostEntityID, Kind: pb.FootprintKind_FOOTPRINT_KIND_FILE,
			CleanupRecipeId: "linux.rm", Status: fpStatus,
		}},
	}
	if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
		return err
	}
	if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_FOOTPRINT, "footprint", anchor, "footprint_record", map[string]any{
		"path": path, "capability_id": capID, "status": status,
	}); err != nil {
		return err
	}
	return nil
}

func (p *projectionContext) projectFileArtifact(ctx context.Context, tx *sql.Tx, path, sha string, size uint64) error {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if len(sha) != 64 || strings.TrimSpace(path) == "" {
		return nil
	}
	artID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "artifact_sha256", sha, p.now)
	if err != nil {
		return err
	}
	entity := &pb.Entity{
		EntityId: artID, EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, VrfId: p.vrfID,
		Body: &pb.Entity_Artifact{Artifact: &pb.Artifact{
			ArtifactId: artID, SizeBytes: size, Summary: truncateField(path, 255),
			ParseStatus: pb.ArtifactParseStatus_ARTIFACT_PARSE_STATUS_PENDING,
		}},
	}
	if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
		return err
	}
	if err := upsertEdge(ctx, tx, p.hostEntityID, artID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, p.traceID, p.now); err != nil {
		return err
	}
	return nil
}

func (p *projectionContext) projectSecretClue(ctx context.Context, tx *sql.Tx, anchor string, kind pb.SecretKind) error {
	secID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "secret_ref", anchor, p.now)
	if err != nil {
		return err
	}
	entity := &pb.Entity{
		EntityId: secID, EntityType: pb.EntityType_ENTITY_TYPE_SECRET, VrfId: p.vrfID,
		Body: &pb.Entity_Secret{Secret: &pb.Secret{SecretId: secID, Kind: kind, VaultRef: anchor}},
	}
	if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
		return err
	}
	return upsertEdge(ctx, tx, p.hostEntityID, secID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, p.traceID, p.now)
}

func (p *projectionContext) projectStructResult(ctx context.Context, tx *sql.Tx, capID string, res map[string]any) error {
	if len(res) == 0 {
		return nil
	}
	switch capID {
	case "linux.port_check":
		target, _ := res["target"].(string)
		reachable, _ := res["reachable"].(bool)
		if target != "" && reachable {
			// Canonical anchor: when target is host:port, split into IP and port
			// so endpoint identity can correlate with netstat/check-in.
			ipPart, portPart := target, uint32(0)
			if host, portStr, err := net.SplitHostPort(target); err == nil {
				ipPart = host
				var p uint64
				if _, scanErr := fmt.Sscanf(portStr, "%d", &p); scanErr == nil {
					portPart = uint32(p)
				}
			}
			anchor := fmt.Sprintf("%s:%d", ipPart, portPart)
			if portPart == 0 {
				anchor = ipPart
			}
			// port_check anchors use endpoint_port for host:port targets so they
			// converge with netstat listeners on the same endpoint, and
			// endpoint_ip for bare IPs (converging with check-in IP anchors).
			anchorType := "endpoint_ip"
			if portPart > 0 {
				anchorType = "endpoint_port"
			}
			epID, _, err := resolveOrCreate(ctx, tx, p.vrfID, anchorType, anchor, p.now)
			if err != nil {
				return err
			}
			entity := &pb.Entity{
				EntityId: epID, EntityType: pb.EntityType_ENTITY_TYPE_ENDPOINT, VrfId: p.vrfID,
				Body: &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: p.vrfID, Ip: ipPart, Port: portPart, Proto: "tcp", ServiceFingerprint: "reachable"}},
			}
			if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
				return err
			}
			if p.sessionID != "" {
				if err := upsertEdge(ctx, tx, p.sessionID, epID, pb.EdgeType_EDGE_TYPE_CAN_REACH, p.traceID, p.now); err != nil {
					return err
				}
			}
			if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_ENDPOINT, anchorType, anchor, "port_check", res); err != nil {
				return err
			}
		}
	case "linux.reg":
		// Aggregated matches (legacy/newer producers): {"matches":[{"kind":"credential","source":"..."}]}
		if matches, ok := res["matches"].([]any); ok {
			for i, item := range matches {
				if i >= 32 {
					break
				}
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				kind, _ := m["kind"].(string)
				source, _ := m["source"].(string)
				if strings.EqualFold(kind, "credential") {
					if err := p.projectSecretClue(ctx, tx, "credential:"+truncateField(source, 256), pb.SecretKind_SECRET_KIND_PASSWORD); err != nil {
						return err
					}
				}
			}
		}
		// Workhorse native shape: {"hive","path","subkeys":[...],"subkey_count":N}
		// or {"hive","path","name","type","value"} / {"supported":false,...}.
		hive, _ := res["hive"].(string)
		regPath, _ := res["path"].(string)
		base := strings.TrimSpace(strings.TrimRight(hive, "\\")) + `\` + strings.TrimLeft(strings.TrimSpace(regPath), `\`)
		base = strings.Trim(base, `\`)
		if base == "" {
			base = "registry"
		}
		if subkeys, ok := res["subkeys"].([]any); ok {
			for i, item := range subkeys {
				if i >= 32 {
					break
				}
				name, _ := item.(string)
				name = strings.TrimSpace(name)
				if name == "" {
					continue
				}
				full := base + `\` + name
				if ctrl := detectEDRFromText(full); ctrl != "" {
					if err := p.projectSecurityControl(ctx, tx, ctrl, "detected", "registry_persistence_or_edr", "HOST"); err != nil {
						return err
					}
				}
			}
		}
		if name, _ := res["name"].(string); strings.TrimSpace(name) != "" {
			full := base + `\` + strings.TrimSpace(name)
			value, _ := res["value"].(string)
			lower := strings.ToLower(full)
			if value != "" && (strings.Contains(lower, "pass") || strings.Contains(lower, "secret") ||
				strings.Contains(lower, "token") || strings.Contains(lower, "key") || strings.Contains(lower, "credential")) {
				kind := pb.SecretKind_SECRET_KIND_PASSWORD
				if strings.Contains(lower, "token") || strings.Contains(lower, "aws") || strings.Contains(lower, "key") {
					kind = pb.SecretKind_SECRET_KIND_CLOUD_TOKEN
				}
				if err := p.projectSecretClue(ctx, tx, "credential:reg:"+truncateField(full, 200), kind); err != nil {
					return err
				}
			} else if ctrl := detectEDRFromText(full); ctrl != "" {
				if err := p.projectSecurityControl(ctx, tx, ctrl, "detected", "registry_persistence_or_edr", "HOST"); err != nil {
					return err
				}
			}
		}
	case "linux.cred_enum":
		if shadow, ok := res["shadow_check"].(map[string]any); ok {
			if readable, _ := shadow["readable"].(bool); readable {
				if err := p.projectSecurityControl(ctx, tx, "readable_shadow", "linux", "weak_config", "HOST"); err != nil {
					return err
				}
			}
		}
		for _, key := range []string{"user_secret_files", "ssh_files"} {
			files, ok := res[key].([]any)
			if !ok {
				continue
			}
			for i, item := range files {
				if i >= 24 {
					break
				}
				s, _ := item.(string)
				if s == "" {
					continue
				}
				path := s
				if idx := strings.Index(s, " ("); idx > 0 {
					path = s[:idx]
				}
				kind := pb.SecretKind_SECRET_KIND_PASSWORD
				lower := strings.ToLower(path)
				if strings.Contains(lower, "id_rsa") || strings.Contains(lower, "id_ed25519") || strings.Contains(lower, ".ssh") {
					kind = pb.SecretKind_SECRET_KIND_SSH_KEY
				} else if strings.Contains(lower, "aws") || strings.Contains(lower, "git-credentials") {
					kind = pb.SecretKind_SECRET_KIND_CLOUD_TOKEN
				}
				if err := p.projectSecretClue(ctx, tx, "clue:"+path, kind); err != nil {
					return err
				}
			}
		}
	case "linux.cron":
		if entries, ok := res["entries"].([]any); ok {
			for i, item := range entries {
				if i >= 24 {
					break
				}
				var source, name string
				switch e := item.(type) {
				case string:
					source = strings.TrimSpace(e)
					trimmed := strings.TrimRight(strings.ReplaceAll(source, `\`, "/"), "/")
					if idx := strings.LastIndex(trimmed, "/"); idx >= 0 {
						name = trimmed[idx+1:]
					} else {
						name = trimmed
					}
				case map[string]any:
					source, _ = e["source"].(string)
					name, _ = e["name"].(string)
				default:
					continue
				}
				source = strings.TrimSpace(source)
				name = strings.TrimSpace(name)
				if source == "" && name == "" {
					continue
				}
				label := truncateField(name+"|"+source, 255)
				if ctrl := detectEDRFromText(label); ctrl != "" {
					if err := p.projectSecurityControl(ctx, tx, ctrl, "detected", "persistence_or_audit", "HOST"); err != nil {
						return err
					}
				}
				anchor := truncateField(source+"|"+name, 200)
				artID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "persistence_item", anchor, p.now)
				if err != nil {
					return err
				}
				entity := &pb.Entity{
					EntityId: artID, EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, VrfId: p.vrfID,
					Body: &pb.Entity_Artifact{Artifact: &pb.Artifact{
						ArtifactId: artID, Summary: label,
						ParseStatus: pb.ArtifactParseStatus_ARTIFACT_PARSE_STATUS_PENDING,
					}},
				}
				if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
					return err
				}
				if err := upsertEdge(ctx, tx, p.hostEntityID, artID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, p.traceID, p.now); err != nil {
					return err
				}
			}
		}
	case "linux.cred_collect":
		if path, _ := res["path"].(string); strings.TrimSpace(path) != "" {
			kind := pb.SecretKind_SECRET_KIND_PASSWORD
			switch fmt.Sprintf("%v", res["kind"]) {
			case "ssh_key":
				kind = pb.SecretKind_SECRET_KIND_SSH_KEY
			case "cloud_token":
				kind = pb.SecretKind_SECRET_KIND_CLOUD_TOKEN
			}
			if err := p.projectSecretClue(ctx, tx, "cred:"+truncateField(path, 200), kind); err != nil {
				return err
			}
		}
	case "linux.cloud_metadata":
		if supported, _ := res["supported"].(bool); !supported {
			return nil
		}
		provider, _ := res["provider"].(string)
		if strings.TrimSpace(provider) == "" {
			provider = "unknown"
		}
		if creds, ok := res["credentials"].(map[string]any); ok && len(creds) > 0 {
			anchor := "cloud_metadata:" + provider
			for _, field := range []string{"role", "service_account", "instance_id"} {
				if v, _ := res[field].(string); strings.TrimSpace(v) != "" {
					anchor += ":" + strings.TrimSpace(v)
				}
			}
			if err := p.projectSecretClue(ctx, tx, truncateField(anchor, 200), pb.SecretKind_SECRET_KIND_CLOUD_TOKEN); err != nil {
				return err
			}
		}
	case "linux.persist_install":
		mechanism, _ := res["mechanism"].(string)
		name, _ := res["name"].(string)
		path, _ := res["path"].(string)
		if strings.TrimSpace(path) != "" || strings.TrimSpace(name) != "" {
			anchor := truncateField("persist:"+mechanism+"|"+path+"|"+name, 200)
			label := truncateField(strings.TrimSpace(mechanism+" "+name+" "+path), 255)
			artID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "persistence_item", anchor, p.now)
			if err != nil {
				return err
			}
			entity := &pb.Entity{
				EntityId: artID, EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, VrfId: p.vrfID,
				Body: &pb.Entity_Artifact{Artifact: &pb.Artifact{
					ArtifactId: artID, Summary: label,
					ParseStatus: pb.ArtifactParseStatus_ARTIFACT_PARSE_STATUS_PENDING,
				}},
			}
			if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
				return err
			}
			if err := upsertEdge(ctx, tx, p.hostEntityID, artID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, p.traceID, p.now); err != nil {
				return err
			}
		}
	case "linux.port_scan":
		if supported, _ := res["supported"].(bool); !supported {
			return nil
		}
		open, _ := res["open"].([]any)
		for i, item := range open {
			if i >= 64 {
				break
			}
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			host, _ := m["host"].(string)
			port := uint32(0)
			switch pv := m["port"].(type) {
			case float64:
				port = uint32(pv)
			case int:
				port = uint32(pv)
			case int64:
				port = uint32(pv)
			}
			host = strings.TrimSpace(host)
			if host == "" || port == 0 || port > 65535 {
				continue
			}
			anchor := fmt.Sprintf("%s:%d", host, port)
			epID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "endpoint_port", anchor, p.now)
			if err != nil {
				return err
			}
			entity := &pb.Entity{
				EntityId: epID, EntityType: pb.EntityType_ENTITY_TYPE_ENDPOINT, VrfId: p.vrfID,
				Body: &pb.Entity_Endpoint{Endpoint: &pb.Endpoint{VrfId: p.vrfID, Ip: host, Port: port, Proto: "tcp", ServiceFingerprint: "port_scan_open"}},
			}
			if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
				return err
			}
			fromID := p.sessionID
			if fromID == "" {
				fromID = p.hostEntityID
			}
			if fromID != "" {
				if err := upsertEdge(ctx, tx, fromID, epID, pb.EdgeType_EDGE_TYPE_CAN_REACH, p.traceID, p.now); err != nil {
					return err
				}
			}
			if p.hostEntityID != "" {
				if err := upsertEdge(ctx, tx, p.hostEntityID, epID, pb.EdgeType_EDGE_TYPE_EXPOSES, p.traceID, p.now); err != nil {
					return err
				}
			}
			if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_ENDPOINT, "endpoint_port", anchor, "port_scan_open", map[string]any{
				"ip": host, "port": port, "protocol": "tcp", "scan_cidr": truncateField(fmt.Sprintf("%v", res["cidr"]), 128),
			}); err != nil {
				return err
			}
		}
	case "linux.service_enum":
		services, _ := res["services"].([]any)
		seen := 0
		for _, item := range services {
			if seen >= 32 {
				break
			}
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := m["name"].(string)
			state, _ := m["state"].(string)
			if ctrl := detectEDRFromText(name); ctrl != "" {
				if err := p.projectSecurityControl(ctx, tx, ctrl, "service", truncateField(state, 64), "HOST"); err != nil {
					return err
				}
				seen++
			}
		}
	case "linux.software_enum":
		if supported, _ := res["supported"].(bool); !supported {
			return nil
		}
		packages, _ := res["packages"].([]any)
		seen := 0
		for _, item := range packages {
			if seen >= 32 {
				break
			}
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := m["name"].(string)
			publisher, _ := m["publisher"].(string)
			if ctrl := detectEDRFromText(name + " " + publisher); ctrl != "" {
				if err := p.projectSecurityControl(ctx, tx, ctrl, "installed_software", "present", "HOST"); err != nil {
					return err
				}
				seen++
			}
		}
	case "linux.registry_write":
		if supported, _ := res["supported"].(bool); !supported {
			return nil
		}
		if written, _ := res["written"].(bool); !written {
			return nil
		}
		hive, _ := res["hive"].(string)
		regPath, _ := res["path"].(string)
		name, _ := res["name"].(string)
		full := strings.Trim(hive, `\`) + `\` + strings.TrimLeft(regPath, `\`) + `|` + name
		anchor := truncateField("registry|"+full, 200)
		label := truncateField("registry "+full, 255)
		artID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "persistence_item", anchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: artID, EntityType: pb.EntityType_ENTITY_TYPE_ARTIFACT, VrfId: p.vrfID,
			Body: &pb.Entity_Artifact{Artifact: &pb.Artifact{
				ArtifactId: artID, Summary: label,
				ParseStatus: pb.ArtifactParseStatus_ARTIFACT_PARSE_STATUS_PENDING,
			}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		if err := upsertEdge(ctx, tx, p.hostEntityID, artID, pb.EdgeType_EDGE_TYPE_EVIDENCED_BY, p.traceID, p.now); err != nil {
			return err
		}
		if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_ARTIFACT, "persistence_item", anchor, "registry_persistence", map[string]any{
			"hive": hive, "path": regPath, "name": name, "value_type": fmt.Sprintf("%v", res["value_type"]),
		}); err != nil {
			return err
		}
	case "linux.token_impersonate":
		if supported, _ := res["supported"].(bool); !supported {
			return nil
		}
		sid, _ := res["user_sid"].(string)
		account, _ := res["account"].(string)
		if strings.TrimSpace(sid) == "" && strings.TrimSpace(account) == "" {
			return nil
		}
		anchor := "windows_sid|" + truncateField(sid, 128) + "|" + truncateField(strings.ToLower(account), 128)
		idID, _, err := resolveOrCreate(ctx, tx, p.vrfID, "windows_sid", anchor, p.now)
		if err != nil {
			return err
		}
		entity := &pb.Entity{
			EntityId: idID, EntityType: pb.EntityType_ENTITY_TYPE_IDENTITY, VrfId: p.vrfID,
			Body: &pb.Entity_Identity{Identity: &pb.Identity{
				PrincipalType: pb.PrincipalType_PRINCIPAL_TYPE_LOCAL_USER,
				Name:          truncateField(account, 128), IsPrivileged: fmt.Sprintf("%v", res["elevated"]) == "true",
				SidOrArn: truncateField(sid, 128), Domain: truncateField(fmt.Sprintf("%v", res["domain"]), 128),
			}},
		}
		if err := upsertNode(ctx, tx, entity, p.traceID, p.now); err != nil {
			return err
		}
		fromID := p.sessionID
		if fromID == "" {
			fromID = p.hostEntityID
		}
		if fromID != "" {
			if err := upsertEdge(ctx, tx, fromID, idID, pb.EdgeType_EDGE_TYPE_CONTROLS, p.traceID, p.now); err != nil {
				return err
			}
		}
		if _, err := p.addEntityObservation(ctx, tx, pb.EntityType_ENTITY_TYPE_IDENTITY, "windows_sid", anchor, "token_impersonation", map[string]any{
			"account": account, "sid": sid, "elevated": res["elevated"], "reverted": res["reverted"],
		}); err != nil {
			return err
		}
	}
	return nil
}

func structDeceptionScore(res map[string]any) (uint32, bool) {
	for _, key := range []string{"deception_score", "deception_hint", "canary_score"} {
		if v, ok := res[key]; ok {
			switch n := v.(type) {
			case float64:
				if n > 0 {
					return uint32(n), true
				}
			case int:
				if n > 0 {
					return uint32(n), true
				}
			case int64:
				if n > 0 {
					return uint32(n), true
				}
			}
		}
	}
	return 0, false
}

func detectEDRFromText(text string) string {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "defender") || strings.Contains(lower, "msmpeng") || strings.Contains(lower, "windefend"):
		return "windows_defender"
	case strings.Contains(lower, "falcon") || strings.Contains(lower, "crowdstrike"):
		return "crowdstrike_falcon"
	case strings.Contains(lower, "sysmon"):
		return "sysmon"
	case strings.Contains(lower, "osquery"):
		return "osquery"
	case strings.Contains(lower, "wazuh"):
		return "wazuh"
	case strings.Contains(lower, "sentinel"):
		return "sentinelone"
	case strings.Contains(lower, "aardvark") || strings.Contains(lower, "auditd"):
		return "linux_auditd"
	default:
		return ""
	}
}
