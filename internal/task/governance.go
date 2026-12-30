package task

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/capability"
	"github.com/cyberstrike/cyberstrike/internal/hbpolicy"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/policy"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

// ErrStaleFencingToken rejects a task submission carrying an obsolete lease
// fencing token (or no token while an exclusive lease is active).
var ErrStaleFencingToken = errors.New("task: stale fencing token")

const (
	approvalPending          = "PENDING"
	approvalApproved         = "APPROVED"
	approvalRejected         = "REJECTED"
	approvalInvalidated      = "INVALIDATED"
	approvalInvalidatedStale = "INVALIDATED_STALE"
	approvalCancelled        = "CANCELLED"

	envelopeActive  = "ACTIVE"
	envelopeRevoked = "REVOKED"
	envelopeExpired = "EXPIRED"
	envelopeFrozen  = "FROZEN"
)

var errEnvelopeNotConsumable = errors.New("task: envelope expired, revoked, or risk budget exhausted")

type sqlQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type EvalRequest struct {
	SessionID     string
	CapabilityID  string
	ParamsJSON    []byte
	ActorID       string
	ActorKind     pb.ActorKind
	ActorPriority uint32
	Force         bool
	EnvelopeID    string
	TaskID        string
	// CapabilityOverride evaluates a built-in plugin contract that is not part
	// of the dispatchable task capability registry (for example linux.pty).
	CapabilityOverride *capability.Builtin
}

type sessionPolicyData struct {
	State        string
	HostEntityID string
	VRFID        string
	ListenerID   string
	// SleepSec/JitterPct are the effective values (operator override when
	// active, implant-reported values otherwise).
	SleepSec  uint32
	JitterPct uint32
	// LongTailPct is the active override's bounded long-tail percentage.
	LongTailPct uint32
	// WorkWindow is the active operator work window spec ("" when none).
	WorkWindow   string
	IPs          []string
	AllowedCIDRs []string
	ScopeErr     error
}

type preparedEval struct {
	Input    policy.Input
	CapDesc  capability.Builtin
	Verdict  *pb.PolicyVerdict
	Envelope *envelopeRow
	Session  sessionPolicyData
	Engine   *policy.Engine
}

type envelopeRow struct {
	ID              string
	IssuedBy        string
	VRFID           string
	TargetEntityIDs []string
	TargetCIDRs     []string
	CapabilityIDs   []string
	IntentTags      []string
	MaxNoiseTier    uint32
	RiskBudget      uint32
	RiskSpent       uint32
	ROEVersion      string
	PolicyVersion   string
	Status          string
	Reason          string
	IssuedAt        int64
	ExpiresAt       int64
}

func parseStringList(raw string) []string {
	var out []string
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func (e *Engine) policyEngine() *policy.Engine {
	if e.policyHolder != nil {
		if eng := e.policyHolder.Engine(); eng != nil {
			return eng
		}
	}
	eng, err := policy.DefaultEngine()
	if err != nil {
		panic("task: default policy failed to compile: " + err.Error())
	}
	return eng
}

// SetPolicy installs the hot-reloadable policy holder used by the task engine.
func (e *Engine) SetPolicy(h *policy.Holder) { e.policyHolder = h }

// Policy returns the current compiled policy engine.
func (e *Engine) Policy() *policy.Engine { return e.policyEngine() }

func builtinToPolicyCapability(b capability.Builtin) policy.CapabilityInput {
	edr := map[string]string{}
	for k, v := range b.EDRMatrix {
		edr[k] = v
	}
	behaviors := map[string]bool{}
	for k, v := range b.Behaviors {
		behaviors[k] = v
	}
	delivery := "AT_LEAST_ONCE"
	if b.Delivery == pb.DeliverySemantics_DELIVERY_SEMANTICS_AT_MOST_ONCE {
		delivery = "AT_MOST_ONCE"
	}
	lease := "SHARED_READ"
	if b.LeaseMode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE {
		lease = "EXCLUSIVE_MUTATE"
	}
	return policy.CapabilityInput{
		ID: b.ID, Version: b.Version, IntentTags: append([]string(nil), b.IntentTags...),
		NoiseTier: b.NoiseTier, RiskPoints: b.RiskPoints, MutatesState: b.MutatesState,
		AIAllowed: b.AIAllowed, MaxDeceptionScore: b.MaxDeceptionScore,
		RequiresCleanState: b.RequiresCleanState, OutputNormalizer: b.OutputNormalizer,
		BlobRoute: b.BlobRoute, Delivery: delivery, LeaseMode: lease,
		EDRMatrix: edr, Behaviors: behaviors,
		ExecUnit: pbExecUnitString(b.ExecUnit), OS: append([]string(nil), b.OS...),
		Arch: append([]string(nil), b.Arch...), ExtraDLLImports: append([]string(nil), b.ExtraDLLImports...),
		CleanupRecipeID: b.CleanupRecipeID,
		FootprintKind:   b.FootprintKind,
	}
}

func pbExecUnitString(u pb.ExecUnit) string {
	switch u {
	case pb.ExecUnit_EXEC_UNIT_COFF_BOF:
		return "coff_bof"
	case pb.ExecUnit_EXEC_UNIT_BOF_PE:
		return "bof_pe"
	case pb.ExecUnit_EXEC_UNIT_BYTECODE_VM:
		return "bytecode_vm"
	case pb.ExecUnit_EXEC_UNIT_CLOUD_API:
		return "cloud_api"
	default:
		return "native"
	}
}

func normalizeRoeScope(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case strings.Contains(s, "DO_NOT_TOUCH"):
		return "DO_NOT_TOUCH"
	case strings.Contains(s, "OUT_OF_SCOPE"):
		return "OUT_OF_SCOPE"
	default:
		return "IN_SCOPE"
	}
}

func (e *Engine) loadSessionPolicyData(ctx context.Context, sessionID string) (sessionPolicyData, error) {
	return loadSessionPolicyDataFrom(ctx, e.store.DB(), sessionID)
}

func loadSessionPolicyDataFrom(ctx context.Context, q sqlQueryer, sessionID string) (sessionPolicyData, error) {
	var d sessionPolicyData
	var metadataJSON, allowedJSON string
	var repSleep, repJitter, hbSleep, hbJitter, hbGen, hbTail uint32
	var hbWindow string
	err := q.QueryRowContext(ctx, `
SELECT s.state, s.host_entity_id, s.vrf_id, s.listener_id, s.sleep_sec, s.jitter_pct, s.metadata_json,
       COALESCE(l.allowed_cidrs_json, '[]'),
       s.hb_sleep_sec, s.hb_jitter_pct, s.hb_work_window, s.hb_generation, s.hb_long_tail_pct
FROM sessions s LEFT JOIN listeners l ON l.listener_id = s.listener_id
WHERE s.session_id = ?`, sessionID).Scan(&d.State, &d.HostEntityID, &d.VRFID, &d.ListenerID,
		&repSleep, &repJitter, &metadataJSON, &allowedJSON,
		&hbSleep, &hbJitter, &hbWindow, &hbGen, &hbTail)
	if errors.Is(err, sql.ErrNoRows) {
		return d, fmt.Errorf("task: session %q not found", sessionID)
	}
	if err != nil {
		return d, fmt.Errorf("task: load session: %w", err)
	}
	override := hbpolicy.Override{Generation: hbGen, SleepSec: hbSleep, JitterPct: hbJitter, WorkWindow: hbWindow, LongTailPct: hbTail}
	d.SleepSec, d.JitterPct = override.Effective(repSleep, repJitter)
	d.LongTailPct = override.EffectiveLongTail()
	if override.Active() {
		d.WorkWindow = hbWindow
	}
	var meta struct {
		IPs []string `json:"ips"`
	}
	if strings.TrimSpace(metadataJSON) != "" {
		if err := json.Unmarshal([]byte(metadataJSON), &meta); err != nil {
			return d, fmt.Errorf("task: session metadata: %w", err)
		}
	}
	d.IPs = meta.IPs
	d.AllowedCIDRs = parseStringList(allowedJSON)
	d.ScopeErr = checkRoE(d.IPs, d.AllowedCIDRs)
	return d, nil
}

func (e *Engine) loadTargetInput(ctx context.Context, hostEntityID string) (policy.TargetInput, error) {
	return loadTargetInputFrom(ctx, e.store.DB(), hostEntityID)
}

func loadTargetInputFrom(ctx context.Context, q sqlQueryer, hostEntityID string) (policy.TargetInput, error) {
	t := policy.TargetInput{EntityID: hostEntityID, RoeScope: "IN_SCOPE"}
	if hostEntityID != "" {
		var roeScope, propsJSON string
		var deception int64
		var dirty int
		err := q.QueryRowContext(ctx, `
SELECT epoch, roe_scope, deception_score, state_dirty, props_json
FROM canonical_nodes WHERE entity_id = ?`, hostEntityID).
			Scan(&t.Epoch, &roeScope, &deception, &dirty, &propsJSON)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return t, fmt.Errorf("task: load target entity: %w", err)
		}
		if err == nil {
			t.RoeScope = normalizeRoeScope(roeScope)
			t.DeceptionScore = uint32(deception)
			t.StateDirty = dirty != 0
			controls, cerr := loadTargetSecurityControls(ctx, q, hostEntityID, propsJSON)
			if cerr != nil {
				return t, cerr
			}
			t.SecurityControls = controls
		}
	}
	sort.Slice(t.SecurityControls, func(i, j int) bool {
		if t.SecurityControls[i].Product != t.SecurityControls[j].Product {
			return t.SecurityControls[i].Product < t.SecurityControls[j].Product
		}
		return t.SecurityControls[i].Rating < t.SecurityControls[j].Rating
	})
	sum := sha256.Sum256([]byte(securityControlsFingerprint(t.SecurityControls)))
	t.EDRFingerprintHash = hex.EncodeToString(sum[:16])
	return t, nil
}

type rawSecurityControl struct {
	Product   string `json:"product"`
	Rating    string `json:"rating"`
	Detection string `json:"detection"`
	Version   string `json:"version"`
}

func parseSecurityControlJSON(propsJSON string) []policy.SecurityControl {
	if strings.TrimSpace(propsJSON) == "" {
		return nil
	}
	var props struct {
		SecurityControls   []rawSecurityControl `json:"security_controls"`
		SecurityControl    *rawSecurityControl  `json:"security_control"`
		SecurityControlCam *rawSecurityControl  `json:"securityControl"`
		Product            string               `json:"product"`
		Rating             string               `json:"rating"`
		Detection          string               `json:"detection"`
		Version            string               `json:"version"`
		Host               *struct {
			SecurityControls []rawSecurityControl `json:"security_controls"`
		} `json:"host"`
	}
	if err := json.Unmarshal([]byte(propsJSON), &props); err != nil {
		return nil
	}
	var raws []rawSecurityControl
	if props.Host != nil {
		raws = append(raws, props.Host.SecurityControls...)
	}
	raws = append(raws, props.SecurityControls...)
	if props.SecurityControl != nil {
		raws = append(raws, *props.SecurityControl)
	}
	if props.SecurityControlCam != nil {
		raws = append(raws, *props.SecurityControlCam)
	}
	if props.Product != "" {
		raws = append(raws, rawSecurityControl{
			Product: props.Product, Rating: props.Rating, Detection: props.Detection, Version: props.Version,
		})
	}
	var out []policy.SecurityControl
	for _, raw := range raws {
		product := strings.ToLower(strings.TrimSpace(raw.Product))
		if product == "" {
			continue
		}
		rating := strings.ToUpper(strings.TrimSpace(raw.Rating))
		if rating == "" {
			rating = strings.ToUpper(strings.TrimSpace(raw.Detection))
		}
		if rating == "" {
			rating = strings.ToUpper(strings.TrimSpace(raw.Version))
		}
		if rating == "" {
			rating = "UNKNOWN"
		}
		out = append(out, policy.SecurityControl{Product: product, Rating: rating})
	}
	return out
}

func loadTargetSecurityControls(ctx context.Context, q sqlQueryer, hostEntityID, hostPropsJSON string) ([]policy.SecurityControl, error) {
	var controls []policy.SecurityControl
	controls = append(controls, parseSecurityControlJSON(hostPropsJSON)...)
	if hostEntityID != "" {
		rows, err := q.QueryContext(ctx, `
SELECT c.props_json FROM canonical_nodes c
JOIN canonical_edges e ON (
  (e.src_entity_id = c.entity_id AND e.dst_entity_id = ?) OR
  (e.src_entity_id = ? AND e.dst_entity_id = c.entity_id)
)
WHERE c.entity_type = ? AND e.edge_type IN ('EDGE_TYPE_RUNS_ON', 'EDGE_TYPE_HOSTS_APP')`,
			hostEntityID, hostEntityID, int32(pb.EntityType_ENTITY_TYPE_SECURITY_CONTROL))
		if err != nil {
			return nil, fmt.Errorf("task: load target security controls: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var props string
			if err := rows.Scan(&props); err != nil {
				return nil, fmt.Errorf("task: scan target security control: %w", err)
			}
			controls = append(controls, parseSecurityControlJSON(props)...)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("task: iterate target security controls: %w", err)
		}
	}
	sort.Slice(controls, func(i, j int) bool {
		if controls[i].Product != controls[j].Product {
			return controls[i].Product < controls[j].Product
		}
		return controls[i].Rating < controls[j].Rating
	})
	// Deduplicate exact (product, rating) pairs while preserving determinism.
	out := controls[:0]
	for _, c := range controls {
		if len(out) > 0 && out[len(out)-1] == c {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func securityControlsFingerprint(controls []policy.SecurityControl) string {
	var b strings.Builder
	for _, c := range controls {
		b.WriteString(c.Product)
		b.WriteByte(':')
		b.WriteString(c.Rating)
		b.WriteByte(';')
	}
	return b.String()
}

func (e *Engine) loadEnvelope(ctx context.Context, envelopeID string) (*envelopeRow, error) {
	return loadEnvelopeFrom(ctx, e.store.DB(), envelopeID)
}

func loadEnvelopeFrom(ctx context.Context, q sqlQueryer, envelopeID string) (*envelopeRow, error) {
	if strings.TrimSpace(envelopeID) == "" {
		return nil, nil
	}
	var row envelopeRow
	var targets, cidrs, caps, tags string
	err := q.QueryRowContext(ctx, `
SELECT envelope_id, issued_by, vrf_id, target_entity_ids_json, target_cidrs_json,
       capability_ids_json, intent_tags_json, max_noise_tier, risk_budget, risk_spent,
       roe_version, policy_version, status, reason, issued_at, expires_at
FROM envelopes WHERE envelope_id = ?`, envelopeID).
		Scan(&row.ID, &row.IssuedBy, &row.VRFID, &targets, &cidrs, &caps, &tags,
			&row.MaxNoiseTier, &row.RiskBudget, &row.RiskSpent, &row.ROEVersion,
			&row.PolicyVersion, &row.Status, &row.Reason, &row.IssuedAt, &row.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return &envelopeRow{ID: envelopeID, Status: "NOT_FOUND"}, nil
	}
	if err != nil {
		return nil, err
	}
	row.TargetEntityIDs = parseStringList(targets)
	row.TargetCIDRs = parseStringList(cidrs)
	row.CapabilityIDs = parseStringList(caps)
	row.IntentTags = parseStringList(tags)
	return &row, nil
}

func envelopeIPMatches(cidrs, ips []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			nets = append(nets, n)
		}
	}
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			continue
		}
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func evaluateEnvelope(row *envelopeRow, session sessionPolicyData, capDesc capability.Builtin,
	eng *policy.Engine, now time.Time) policy.EnvelopeInput {
	if row == nil {
		return policy.EnvelopeInput{Provided: false}
	}
	in := policy.EnvelopeInput{Provided: true, ID: row.ID, PolicyVersion: row.PolicyVersion,
		RoeVersion: row.ROEVersion, MaxNoiseTier: row.MaxNoiseTier}
	fail := func(reason string) policy.EnvelopeInput {
		in.Valid = false
		in.Covers = false
		in.Reason = reason
		return in
	}
	if row.Status == "NOT_FOUND" {
		return fail("envelope not found")
	}
	if row.Status != envelopeActive {
		return fail("envelope status is " + row.Status)
	}
	if row.ExpiresAt > 0 && now.UnixMilli() > row.ExpiresAt {
		return fail("envelope expired")
	}
	if row.VRFID != "" && row.VRFID != session.VRFID {
		return fail("envelope vrf mismatch")
	}
	if row.PolicyVersion != eng.PolicyVersion() {
		return fail("envelope policy_version is stale")
	}
	if row.ROEVersion != eng.RoeVersion() {
		return fail("envelope roe_version is stale")
	}
	if len(row.TargetEntityIDs) > 0 && !containsString(row.TargetEntityIDs, session.HostEntityID) {
		return fail("target entity is outside envelope scope")
	}
	if len(row.TargetCIDRs) > 0 && !envelopeIPMatches(row.TargetCIDRs, session.IPs) {
		return fail("target IP is outside envelope CIDR scope")
	}
	if len(row.CapabilityIDs) > 0 && !containsString(row.CapabilityIDs, capDesc.ID) {
		return fail("capability_id is not covered by envelope")
	}
	if len(row.IntentTags) > 0 {
		matched := false
		for _, tag := range capDesc.IntentTags {
			if containsString(row.IntentTags, tag) {
				matched = true
				break
			}
		}
		if !matched {
			return fail("capability intent tags are not covered by envelope")
		}
	}
	if capDesc.NoiseTier > row.MaxNoiseTier {
		return fail("capability noise tier exceeds envelope max_noise_tier")
	}
	if row.RiskBudget > 0 && row.RiskSpent+capDesc.RiskPoints > row.RiskBudget {
		return fail("envelope risk budget exhausted")
	}
	if row.RiskBudget > row.RiskSpent {
		in.RemainingRisk = row.RiskBudget - row.RiskSpent
	}
	in.Valid = true
	in.Covers = true
	in.Reason = "covered"
	return in
}

func (e *Engine) computeVelocity(ctx context.Context, session sessionPolicyData, targetEntityID string, now time.Time) policy.VelocityInput {
	out := policy.VelocityInput{WindowMinutes: 10}
	windowStart := now.Add(-10 * time.Minute).UnixMilli()
	rows, err := e.store.DB().QueryContext(ctx, `
SELECT capability_id FROM tasks
WHERE created_at >= ? AND session_id IN (SELECT session_id FROM sessions WHERE vrf_id = ?)`,
		windowStart, session.VRFID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var cid string
			if rows.Scan(&cid) == nil {
				if b, ok := capability.Lookup(cid); ok && b.NoiseTier >= 3 {
					out.HighNoiseCount++
				}
			}
		}
	}
	if targetEntityID != "" {
		_ = e.store.DB().QueryRowContext(ctx, `
SELECT COUNT(1) FROM tasks WHERE created_at >= ? AND target_entity_id = ?`,
			windowStart, targetEntityID).Scan(&out.TargetTaskCount)
	}
	return out
}

func (e *Engine) fillAlternatives(v *pb.PolicyVerdict, capDesc capability.Builtin, target policy.TargetInput) {
	if v.GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_DENY_WITH_ALTERNATIVE {
		return
	}
	current, _ := capability.Lookup(capDesc.ID)
	curPolicy := builtinToPolicyCapability(current)
	var candidates []policy.CapabilityInput
	for _, b := range capability.List() {
		if b.ID == current.ID {
			continue
		}
		candidates = append(candidates, builtinToPolicyCapability(b))
	}
	v.SuggestedAlternatives = policy.Alternatives(curPolicy, target, candidates)
}

func (e *Engine) prepareEval(ctx context.Context, req EvalRequest) (*preparedEval, error) {
	if strings.TrimSpace(req.SessionID) == "" {
		return nil, errors.New("task: session_id required")
	}
	session, err := e.loadSessionPolicyData(ctx, req.SessionID)
	if err != nil {
		return nil, err
	}
	if session.State == "CLOSED" || session.State == "REVOKED" {
		return nil, fmt.Errorf("task: session %q is %s", req.SessionID, session.State)
	}
	params := req.ParamsJSON
	if len(strings.TrimSpace(string(params))) == 0 {
		params = []byte("{}")
	}
	capDesc, ok := capability.Lookup(req.CapabilityID)
	if req.CapabilityOverride != nil {
		capDesc, ok = *req.CapabilityOverride, true
	}
	if !ok {
		return nil, fmt.Errorf("task: unknown capability %q", req.CapabilityID)
	}
	if err := capability.ValidateParams(capDesc, params); err != nil {
		return nil, fmt.Errorf("task: params for %s: %w", capDesc.ID, err)
	}
	now := e.now()
	eng := e.policyEngine()
	target, err := e.loadTargetInput(ctx, session.HostEntityID)
	if err != nil {
		return nil, err
	}
	actorKind := req.ActorKind
	if actorKind == pb.ActorKind_ACTOR_KIND_UNSPECIFIED {
		actorKind = pb.ActorKind_ACTOR_KIND_HUMAN
	}
	priority := req.ActorPriority
	if priority == 0 {
		switch actorKind {
		case pb.ActorKind_ACTOR_KIND_AI_AGENT:
			priority = 3
		case pb.ActorKind_ACTOR_KIND_SERVICE:
			priority = 2
		default:
			priority = 1
		}
	}
	actorID := strings.TrimSpace(req.ActorID)
	if actorID == "" {
		actorID = "operator"
	}
	isAI := actorKind == pb.ActorKind_ACTOR_KIND_AI_AGENT
	isHuman := actorKind == pb.ActorKind_ACTOR_KIND_HUMAN
	force := req.Force && isHuman
	capInput := builtinToPolicyCapability(capDesc)
	envRow, err := e.loadEnvelope(ctx, req.EnvelopeID)
	if err != nil {
		return nil, err
	}
	envInput := evaluateEnvelope(envRow, session, capDesc, eng, now)
	in := policy.Input{
		Actor: policy.ActorInput{ID: actorID, Kind: actorKindString(actorKind), Priority: priority,
			IsAI: isAI, IsHuman: isHuman, Force: force},
		Capability: capInput,
		Target:     target,
		Session:    policy.SessionInput{ID: req.SessionID, VRFID: session.VRFID, IPs: session.IPs, SleepSec: session.SleepSec},
		Roe: policy.RoeInput{ScopeValid: session.ScopeErr == nil, AllowedCIDRs: session.AllowedCIDRs,
			AllowDisruptiveActions: false, RoeVersion: eng.RoeVersion()},
		Envelope: envInput,
		Velocity: e.computeVelocity(ctx, session, session.HostEntityID, now),
		Task:     policy.TaskInput{TargetEntityID: session.HostEntityID, CapabilityID: capDesc.ID},
	}
	verdict := eng.Evaluate(in)
	if verdict.Track == pb.PolicyTrack_POLICY_TRACK_OPSEC {
		// populate alternatives using the original target controls
		e.fillAlternatives(verdict, capDesc, target)
	}
	return &preparedEval{Input: in, CapDesc: capDesc, Verdict: verdict, Envelope: envRow, Session: session, Engine: eng}, nil
}

func actorKindString(k pb.ActorKind) string {
	switch k {
	case pb.ActorKind_ACTOR_KIND_AI_AGENT:
		return "AI_AGENT"
	case pb.ActorKind_ACTOR_KIND_SERVICE:
		return "SERVICE"
	default:
		return "HUMAN"
	}
}

// SimulatePolicy evaluates the current policy without creating a task.
func (e *Engine) SimulatePolicy(ctx context.Context, req EvalRequest) (*pb.PolicyVerdict, error) {
	if req.Force && req.ActorKind == pb.ActorKind_ACTOR_KIND_AI_AGENT {
		req.Force = false
	}
	prep, err := e.prepareEval(ctx, req)
	if err != nil {
		return nil, err
	}
	return prep.Verdict, nil
}

func makePreconditionGuards(ctx context.Context, tx *sql.Tx, hostEntityID string,
	capDesc capability.Builtin, eng *policy.Engine, now time.Time) ([]byte, error) {
	guards := &pb.PreconditionGuards{
		RoeVersion:        eng.RoeVersion(),
		PolicyVersion:     eng.PolicyVersion(),
		MaxDeceptionScore: capDesc.MaxDeceptionScore,
	}
	target, err := loadTargetInputFrom(ctx, tx, hostEntityID)
	if err != nil {
		return nil, err
	}
	guards.EdrFingerprintHash = target.EDRFingerprintHash
	if hostEntityID != "" && target.Epoch > 0 {
		guards.EntityEpochs = append(guards.EntityEpochs, &pb.EntityEpochGuard{EntityId: hostEntityID, Epoch: target.Epoch})
	}
	_ = tx.QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&guards.WorldVersion)
	raw, err := protojson.Marshal(guards)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func verifyPreconditionGuards(ctx context.Context, tx *sql.Tx, guardJSON string, eng *policy.Engine, checkWorldVersion bool) (bool, string, error) {
	if strings.TrimSpace(guardJSON) == "" || guardJSON == "{}" {
		return true, "", nil
	}
	var guards pb.PreconditionGuards
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(guardJSON), &guards); err != nil {
		return false, "precondition guards unreadable", nil
	}
	if guards.GetPolicyVersion() != "" && guards.GetPolicyVersion() != eng.PolicyVersion() {
		return false, "policy version changed", nil
	}
	if guards.GetRoeVersion() != "" && guards.GetRoeVersion() != eng.RoeVersion() {
		return false, "RoE version changed", nil
	}
	if checkWorldVersion && guards.GetWorldVersion() > 0 {
		var worldVersion uint64
		if err := tx.QueryRowContext(ctx, `SELECT version_seq FROM world_meta WHERE id = 1`).Scan(&worldVersion); err != nil {
			return false, "", err
		}
		if worldVersion != guards.GetWorldVersion() {
			return false, "world model changed while pending", nil
		}
	}
	for _, eg := range guards.GetEntityEpochs() {
		var epoch uint64
		var deception int64
		var propsJSON string
		err := tx.QueryRowContext(ctx, `SELECT epoch, deception_score, props_json FROM canonical_nodes WHERE entity_id = ?`, eg.GetEntityId()).
			Scan(&epoch, &deception, &propsJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return false, "target entity disappeared", nil
		}
		if err != nil {
			return false, "", err
		}
		if epoch != eg.GetEpoch() {
			return false, fmt.Sprintf("target entity epoch changed (%d -> %d)", eg.GetEpoch(), epoch), nil
		}
		if max := guards.GetMaxDeceptionScore(); max > 0 && uint32(deception) > max {
			return false, fmt.Sprintf("target deception score %d exceeds max %d", deception, max), nil
		}
		if want := strings.TrimSpace(guards.GetEdrFingerprintHash()); want != "" {
			controls, cerr := loadTargetSecurityControls(ctx, tx, eg.GetEntityId(), propsJSON)
			if cerr != nil {
				return false, "", cerr
			}
			sum := sha256.Sum256([]byte(securityControlsFingerprint(controls)))
			if got := hex.EncodeToString(sum[:16]); got != want {
				return false, "target EDR fingerprint changed", nil
			}
		}
	}
	return true, "", nil
}

func consumeEnvelopeTx(ctx context.Context, tx *sql.Tx, env *envelopeRow, capDesc capability.Builtin, now time.Time) error {
	if env == nil || env.ID == "" || env.Status != envelopeActive {
		return nil
	}
	res, err := tx.ExecContext(ctx, `
UPDATE envelopes SET risk_spent = risk_spent + ?
WHERE envelope_id = ? AND status = 'ACTIVE'
  AND (expires_at = 0 OR expires_at >= ?)
  AND (risk_budget = 0 OR risk_spent + ? <= risk_budget)`,
		capDesc.RiskPoints, env.ID, now.UnixMilli(), capDesc.RiskPoints)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return errEnvelopeNotConsumable
	}
	return nil
}

func enqueueControlTx(ctx context.Context, tx *sql.Tx, sessionID, kind, taskID string,
	msg *pb.ControlMessage, now time.Time) error {
	payload, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO control_outbox (session_id, kind, task_id, payload_blob, created_at) VALUES (?, ?, ?, ?, ?)`,
		sessionID, kind, taskID, payload, now.UnixMilli())
	return err
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

func (e *Engine) DecideApproval(ctx context.Context, taskID string, approve bool, actorID, reason string) (*pb.Task, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("task: task_id required")
	}
	now := e.now()
	eng := e.policyEngine()
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		var state, sessionID, guardJSON, envelopeID, targetEntityID, traceID, capabilityID, policyVerdictJSON string
		err := tx.QueryRowContext(ctx, `
SELECT state, session_id, precondition_json, envelope_id, target_entity_id, trace_id, capability_id, policy_verdict_json
FROM tasks WHERE task_id = ?`, taskID).Scan(&state, &sessionID, &guardJSON, &envelopeID,
			&targetEntityID, &traceID, &capabilityID, &policyVerdictJSON)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task: %s not found", taskID)
		}
		if err != nil {
			return err
		}
		if state != StatePendingApproval {
			return fmt.Errorf("task: %s is not pending approval (state %s)", taskID, state)
		}
		var approvalID string
		err = tx.QueryRowContext(ctx, `SELECT approval_id FROM approvals WHERE task_id = ?`, taskID).Scan(&approvalID)
		if errors.Is(err, sql.ErrNoRows) {
			approvalID = id.New()
			if _, err := tx.ExecContext(ctx, `
INSERT INTO approvals (approval_id, task_id, session_id, capability_id, state, requested_by, requested_at)
VALUES (?, ?, ?, ?, 'PENDING', 'SYSTEM', ?)`, approvalID, taskID, sessionID, capabilityID, now.UnixMilli()); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}

		guardsOK, why, err := verifyPreconditionGuards(ctx, tx, guardJSON, eng, true)
		if err != nil {
			return err
		}
		if !guardsOK {
			return invalidateApprovalTx(ctx, tx, taskID, approvalID, sessionID, capabilityID, traceID,
				actorID, approvalInvalidated, why, now)
		}

		if approve && strings.TrimSpace(envelopeID) != "" {
			capDesc, ok := capability.Lookup(capabilityID)
			if !ok {
				return fmt.Errorf("task: unknown capability %q", capabilityID)
			}
			session, serr := loadSessionPolicyDataFrom(ctx, tx, sessionID)
			if serr != nil {
				return serr
			}
			envRow, eerr := loadEnvelopeFrom(ctx, tx, envelopeID)
			if eerr != nil {
				return eerr
			}
			envInput := evaluateEnvelope(envRow, session, capDesc, eng, now)
			if !envInput.Valid || !envInput.Covers {
				return invalidateApprovalTx(ctx, tx, taskID, approvalID, sessionID, capabilityID, traceID,
					actorID, approvalInvalidatedStale, envInput.Reason, now)
			}
			if cerr := consumeEnvelopeTx(ctx, tx, envRow, capDesc, now); cerr != nil {
				if errors.Is(cerr, errEnvelopeNotConsumable) {
					return invalidateApprovalTx(ctx, tx, taskID, approvalID, sessionID, capabilityID, traceID,
						actorID, approvalInvalidatedStale, errEnvelopeNotConsumable.Error(), now)
				}
				return cerr
			}
		}

		newState := StateRejectedHuman
		approvalState := approvalRejected
		transitionReason := "approval.rejected"
		auditAction := "approval.reject"
		if approve {
			newState = StateQueued
			approvalState = approvalApproved
			transitionReason = "approval.approved"
			auditAction = "approval.approve"
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
			newState, reason, now.UnixMilli(), taskID, StatePendingApproval); err != nil {
			return err
		}
		if err := appendTransition(ctx, tx, taskID, StatePendingApproval, newState, transitionReason, actorID, traceID, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ? WHERE task_id = ?`,
			approvalState, actorID, now.UnixMilli(), reason, taskID); err != nil {
			return err
		}
		if err := appendTaskEvent(ctx, tx, taskID, sessionID, newState, "", capabilityID, traceID, now); err != nil {
			return err
		}
		detailJSON, _ := json.Marshal(map[string]any{"task_id": taskID, "approval_state": approvalState, "reason": reason})
		if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, auditAction, "task", taskID, detailJSON, now.UnixMilli()); err != nil {
			return err
		}
		decidedPayload, _ := json.Marshal(map[string]any{
			"approval_id": approvalID, "task_id": taskID, "session_id": sessionID,
			"capability_id": capabilityID, "approval_state": approvalState,
			"reason": reason, "decided_by": actorID,
		})
		if _, err := store.AppendOutbox(ctx, tx, "approval.decided", "task", taskID, traceID, decidedPayload, now.UnixMilli()); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return e.GetTask(ctx, taskID)
}

func invalidateApprovalTx(ctx context.Context, tx *sql.Tx, taskID, approvalID, sessionID, capabilityID,
	traceID, actorID, approvalState, why string, now time.Time) error {
	detail := "approval invalidated: " + why
	if _, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
		StateInvalidatedStale, detail, now.UnixMilli(), taskID, StatePendingApproval); err != nil {
		return err
	}
	if err := appendTransition(ctx, tx, taskID, StatePendingApproval, StateInvalidatedStale, detail, actorID, traceID, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ? WHERE task_id = ?`,
		approvalState, actorID, now.UnixMilli(), why, taskID); err != nil {
		return err
	}
	if err := appendTaskEvent(ctx, tx, taskID, sessionID, StateInvalidatedStale, "", capabilityID, traceID, now); err != nil {
		return err
	}
	detailJSON, _ := json.Marshal(map[string]any{"task_id": taskID, "approval_state": approvalState, "why": why})
	if err := store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, "approval.invalidated", "task", taskID, detailJSON, now.UnixMilli()); err != nil {
		return err
	}
	decidedPayload, _ := json.Marshal(map[string]any{
		"approval_id": approvalID, "task_id": taskID, "session_id": sessionID,
		"capability_id": capabilityID, "approval_state": approvalState,
		"reason": why, "decided_by": actorID,
	})
	_, err := store.AppendOutbox(ctx, tx, "approval.decided", "task", taskID, traceID, decidedPayload, now.UnixMilli())
	return err
}

// InvalidatePendingApprovalsForEntityTx invalidates PENDING_APPROVAL tasks
// whose target entity or precondition entity guards reference entityID. It is
// designed to run inside a world-model merge/split transaction so approval
// invalidation commits atomically with the entity epoch bump.
func InvalidatePendingApprovalsForEntityTx(ctx context.Context, tx *sql.Tx, entityID, actorID, traceID, cause string, now time.Time) (int, error) {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	actorID = strings.TrimSpace(actorID)
	if actorID == "" {
		actorID = "SYSTEM"
	}
	cause = strings.TrimSpace(cause)
	if cause == "" {
		cause = "mutation"
	}
	rows, err := tx.QueryContext(ctx, `
SELECT task_id, session_id, capability_id, trace_id, precondition_json, target_entity_id
FROM tasks WHERE state = ?`, StatePendingApproval)
	if err != nil {
		return 0, err
	}
	type pendingTask struct {
		taskID, sessionID, capabilityID, traceID, guardJSON, targetEntityID string
	}
	var pending []pendingTask
	for rows.Next() {
		var p pendingTask
		if err := rows.Scan(&p.taskID, &p.sessionID, &p.capabilityID, &p.traceID, &p.guardJSON, &p.targetEntityID); err != nil {
			rows.Close()
			return 0, err
		}
		pending = append(pending, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	invalidated := 0
	for _, p := range pending {
		if !pendingTaskReferencesEntity(p.targetEntityID, p.guardJSON, entityID) {
			continue
		}
		var approvalID string
		err := tx.QueryRowContext(ctx, `SELECT approval_id FROM approvals WHERE task_id = ?`, p.taskID).Scan(&approvalID)
		if errors.Is(err, sql.ErrNoRows) {
			approvalID = id.New()
			if _, err := tx.ExecContext(ctx, `
INSERT INTO approvals (approval_id, task_id, session_id, capability_id, state, requested_by, requested_at)
VALUES (?, ?, ?, ?, 'PENDING', 'SYSTEM', ?)`, approvalID, p.taskID, p.sessionID, p.capabilityID, now.UnixMilli()); err != nil {
				return invalidated, err
			}
		} else if err != nil {
			return invalidated, err
		}
		taskTrace := strings.TrimSpace(p.traceID)
		if taskTrace == "" {
			taskTrace = traceID
		}
		reason := fmt.Sprintf("entity %s superseded by %s", entityID, cause)
		if err := invalidateApprovalTx(ctx, tx, p.taskID, approvalID, p.sessionID, p.capabilityID,
			taskTrace, actorID, approvalInvalidated, reason, now); err != nil {
			return invalidated, err
		}
		invalidated++
	}
	return invalidated, nil
}

func pendingTaskReferencesEntity(targetEntityID, guardJSON, entityID string) bool {
	if strings.TrimSpace(targetEntityID) == entityID {
		return true
	}
	if strings.TrimSpace(guardJSON) == "" || guardJSON == "{}" {
		return false
	}
	var guards pb.PreconditionGuards
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal([]byte(guardJSON), &guards); err == nil {
		for _, eg := range guards.GetEntityEpochs() {
			if strings.TrimSpace(eg.GetEntityId()) == entityID {
				return true
			}
		}
		return false
	}
	return strings.Contains(guardJSON, entityID)
}

func (e *Engine) ListApprovals(ctx context.Context, includeDecided bool) ([]*pb.Approval, error) {
	query := `SELECT approval_id, task_id, session_id, capability_id, state, requested_by,
                     requested_at, decided_by, decided_at, reason FROM approvals`
	if !includeDecided {
		query += ` WHERE state = 'PENDING'`
	}
	query += ` ORDER BY requested_at DESC`
	rows, err := e.store.DB().QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*pb.Approval
	for rows.Next() {
		var a pb.Approval
		var requested, decided int64
		if err := rows.Scan(&a.ApprovalId, &a.TaskId, &a.SessionId, &a.CapabilityId, &a.State,
			&a.RequestedBy, &requested, &a.DecidedBy, &decided, &a.Reason); err != nil {
			return nil, err
		}
		a.RequestedAt = timestamppb.New(time.UnixMilli(requested).UTC())
		if decided > 0 {
			a.DecidedAt = timestamppb.New(time.UnixMilli(decided).UTC())
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Leases, preemption and fencing tokens
// ---------------------------------------------------------------------------

type LeaseActor struct {
	ID       string
	Kind     string
	Priority uint32
}

func leaseModeShort(m pb.LeaseMode) string {
	switch m {
	case pb.LeaseMode_LEASE_MODE_SHARED_READ:
		return "SHARED_READ"
	case pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE:
		return "EXCLUSIVE_MUTATE"
	default:
		return "FREE"
	}
}

func leaseModeFromShort(s string) pb.LeaseMode {
	switch s {
	case "SHARED_READ":
		return pb.LeaseMode_LEASE_MODE_SHARED_READ
	case "EXCLUSIVE_MUTATE":
		return pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE
	default:
		return pb.LeaseMode_LEASE_MODE_FREE
	}
}

func leasePhaseShort(p pb.LeasePhase) string {
	switch p {
	case pb.LeasePhase_LEASE_PHASE_THINKING:
		return "THINKING"
	case pb.LeasePhase_LEASE_PHASE_AWAITING_TASK:
		return "AWAITING_TASK"
	case pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM:
		return "HUMAN_CLAIM"
	default:
		return "IDLE"
	}
}

func leasePhaseFromShort(s string) pb.LeasePhase {
	switch s {
	case "THINKING":
		return pb.LeasePhase_LEASE_PHASE_THINKING
	case "AWAITING_TASK":
		return pb.LeasePhase_LEASE_PHASE_AWAITING_TASK
	case "HUMAN_CLAIM":
		return pb.LeasePhase_LEASE_PHASE_HUMAN_CLAIM
	default:
		return pb.LeasePhase_LEASE_PHASE_IDLE
	}
}

func getLeaseTx(ctx context.Context, tx *sql.Tx, sessionID string, nowMS int64) (*pb.SessionLease, error) {
	var lockMode, holderID, holderKind, phase, boundTask string
	var holderPriority, fencing, expires, updated int64
	err := tx.QueryRowContext(ctx, `
SELECT lock_mode, holder_id, holder_priority, fencing_token, lease_phase, bound_task_id,
       expires_at, updated_at, holder_kind
FROM session_leases WHERE session_id = ?`, sessionID).
		Scan(&lockMode, &holderID, &holderPriority, &fencing, &phase, &boundTask,
			&expires, &updated, &holderKind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	}
	if err != nil {
		return nil, err
	}
	lease := &pb.SessionLease{
		SessionId: sessionID, LockMode: leaseModeFromShort(lockMode),
		HolderId: holderID, HolderPriority: uint32(holderPriority),
		FencingToken: uint64(fencing), LeasePhase: leasePhaseFromShort(phase),
		BoundTaskId: boundTask, HolderKind: holderKind,
		UpdatedAt: timestamppb.New(time.UnixMilli(updated).UTC()),
	}
	if expires > 0 {
		lease.ExpiresAt = timestamppb.New(time.UnixMilli(expires).UTC())
	}
	if lease.LockMode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
		holders, err := loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
		if err != nil {
			return nil, err
		}
		if len(holders) == 0 {
			lease.LockMode = pb.LeaseMode_LEASE_MODE_FREE
			lease.HolderId = ""
			lease.HolderPriority = 99
			lease.HolderKind = ""
			lease.LeasePhase = pb.LeasePhase_LEASE_PHASE_IDLE
			lease.BoundTaskId = ""
			lease.ExpiresAt = nil
			return lease, nil
		}
		applyLeaseHolders(lease, holders)
	}
	return lease, nil
}

type leaseQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type leaseHolderRow struct {
	HolderID       string
	HolderPriority uint32
	HolderKind     string
	FencingToken   uint64
	LeasePhase     string
	BoundTaskID    string
	ExpiresAt      int64
	UpdatedAt      int64
}

func loadActiveLeaseHolders(ctx context.Context, q leaseQueryer, sessionID string, nowMS int64) ([]leaseHolderRow, error) {
	rows, err := q.QueryContext(ctx, `
SELECT holder_id, holder_priority, holder_kind, fencing_token, lease_phase,
       bound_task_id, expires_at, updated_at
FROM session_lease_holders
WHERE session_id = ? AND expires_at > ?
ORDER BY fencing_token, holder_id`, sessionID, nowMS)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []leaseHolderRow
	for rows.Next() {
		var h leaseHolderRow
		var priority, token int64
		if err := rows.Scan(&h.HolderID, &priority, &h.HolderKind, &token, &h.LeasePhase,
			&h.BoundTaskID, &h.ExpiresAt, &h.UpdatedAt); err != nil {
			return nil, err
		}
		h.HolderPriority = uint32(priority)
		h.FencingToken = uint64(token)
		out = append(out, h)
	}
	return out, rows.Err()
}

func getLeaseHolder(ctx context.Context, q leaseQueryer, sessionID, holderID string) (leaseHolderRow, error) {
	var h leaseHolderRow
	var priority, token int64
	err := q.QueryRowContext(ctx, `
SELECT holder_id, holder_priority, holder_kind, fencing_token, lease_phase,
       bound_task_id, expires_at, updated_at
FROM session_lease_holders WHERE session_id = ? AND holder_id = ?`, sessionID, holderID).
		Scan(&h.HolderID, &priority, &h.HolderKind, &token, &h.LeasePhase,
			&h.BoundTaskID, &h.ExpiresAt, &h.UpdatedAt)
	if err != nil {
		return leaseHolderRow{}, err
	}
	h.HolderPriority = uint32(priority)
	h.FencingToken = uint64(token)
	return h, nil
}

func findLeaseHolder(holders []leaseHolderRow, holderID string) (leaseHolderRow, bool) {
	for _, h := range holders {
		if h.HolderID == holderID {
			return h, true
		}
	}
	return leaseHolderRow{}, false
}

func holderToPB(h leaseHolderRow) *pb.LeaseHolder {
	p := &pb.LeaseHolder{
		HolderId: h.HolderID, HolderPriority: h.HolderPriority, FencingToken: h.FencingToken,
		LeasePhase: leasePhaseFromShort(h.LeasePhase), HolderKind: h.HolderKind,
		BoundTaskId: h.BoundTaskID, UpdatedAt: timestamppb.New(time.UnixMilli(h.UpdatedAt).UTC()),
	}
	if h.ExpiresAt > 0 {
		p.ExpiresAt = timestamppb.New(time.UnixMilli(h.ExpiresAt).UTC())
	}
	return p
}

func applyLeaseHolders(lease *pb.SessionLease, holders []leaseHolderRow) {
	if len(holders) == 0 {
		return
	}
	lease.Holders = make([]*pb.LeaseHolder, 0, len(holders))
	maxExp := int64(0)
	for _, h := range holders {
		lease.Holders = append(lease.Holders, holderToPB(h))
		if h.ExpiresAt > maxExp {
			maxExp = h.ExpiresAt
		}
	}
	first := holders[0]
	lease.HolderId = first.HolderID
	lease.HolderPriority = first.HolderPriority
	lease.HolderKind = first.HolderKind
	lease.LeasePhase = leasePhaseFromShort(first.LeasePhase)
	lease.BoundTaskId = first.BoundTaskID
	if maxExp > 0 {
		lease.ExpiresAt = timestamppb.New(time.UnixMilli(maxExp).UTC())
	}
}

func leaseForHolder(lease *pb.SessionLease, h leaseHolderRow) *pb.SessionLease {
	out := &pb.SessionLease{
		SessionId: lease.SessionId, LockMode: lease.LockMode, HolderId: h.HolderID,
		HolderPriority: h.HolderPriority, FencingToken: h.FencingToken,
		LeasePhase: leasePhaseFromShort(h.LeasePhase), BoundTaskId: h.BoundTaskID,
		HolderKind: h.HolderKind, UpdatedAt: timestamppb.New(time.UnixMilli(h.UpdatedAt).UTC()),
		Holders: append([]*pb.LeaseHolder(nil), lease.Holders...),
	}
	if h.ExpiresAt > 0 {
		out.ExpiresAt = timestamppb.New(time.UnixMilli(h.ExpiresAt).UTC())
	}
	return out
}

// LeaseExpiryResult describes one lease state transition caused solely by
// elapsed time. It is returned by both the background scan and synchronous
// lease operations so they share the same fencing and event semantics.
type LeaseExpiryResult struct {
	SessionID      string
	Expired        bool
	Mode           string
	ExpiredHolders []string
	LockModeAfter  string
	FencingToken   uint64
}

// LeaseReclaimResult describes the forced release of a lost session's lease.
type LeaseReclaimResult struct {
	Reclaimed    bool
	OldMode      string
	FencingToken uint64
}

func nextFencingToken(token int64) int64 {
	token++
	if token <= 0 {
		token = 1
	}
	return token
}

// expireLeasesForSessionTx frees expired exclusive leases and removes expired
// shared readers, emitting lease.expired once for the transition. Callers must
// already be inside the store's serialized write path.
func (e *Engine) expireLeasesForSessionTx(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time) (*LeaseExpiryResult, error) {
	nowMS := now.UnixMilli()
	var lockMode string
	var fencing, expires int64
	err := tx.QueryRowContext(ctx, `
SELECT lock_mode, fencing_token, expires_at FROM session_leases WHERE session_id = ?`, sessionID).
		Scan(&lockMode, &fencing, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch lockMode {
	case "SHARED_READ":
		rows, err := tx.QueryContext(ctx, `
SELECT holder_id, fencing_token FROM session_lease_holders
WHERE session_id = ? AND expires_at <= ?
ORDER BY fencing_token, holder_id`, sessionID, nowMS)
		if err != nil {
			return nil, err
		}
		type expiredHolder struct {
			id    string
			token int64
		}
		var expired []expiredHolder
		for rows.Next() {
			var h expiredHolder
			if err := rows.Scan(&h.id, &h.token); err != nil {
				rows.Close()
				return nil, err
			}
			expired = append(expired, h)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		if len(expired) == 0 {
			return nil, nil
		}
		if _, err := tx.ExecContext(ctx, `
DELETE FROM session_lease_holders WHERE session_id = ? AND expires_at <= ?`, sessionID, nowMS); err != nil {
			return nil, err
		}
		if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
			return nil, err
		}
		holders, err := loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
		if err != nil {
			return nil, err
		}
		info := &LeaseExpiryResult{
			SessionID: sessionID, Expired: true, Mode: "SHARED_READ",
			LockModeAfter: "FREE", FencingToken: uint64(fencing),
		}
		if len(holders) > 0 {
			info.LockModeAfter = "SHARED_READ"
		}
		for _, h := range expired {
			info.ExpiredHolders = append(info.ExpiredHolders, h.id)
			if h.token > fencing {
				info.FencingToken = uint64(h.token)
			}
		}
		if err := appendLeaseEventAs(ctx, tx, "lease.expired", sessionID, "SYSTEM", info.FencingToken,
			map[string]any{
				"mode": info.Mode, "expired_holders": info.ExpiredHolders,
				"lock_mode_after": info.LockModeAfter, "reason": "ttl_expired",
			}, "SYSTEM", now); err != nil {
			return nil, err
		}
		return info, nil
	case "EXCLUSIVE_MUTATE":
		if expires <= 0 || expires > nowMS {
			return nil, nil
		}
		newToken := nextFencingToken(fencing)
		if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'FREE', holder_id = '', holder_priority = 99, holder_kind = '',
       fencing_token = ?, lease_phase = 'IDLE', bound_task_id = '', expires_at = 0, updated_at = ?
WHERE session_id = ?`, newToken, nowMS, sessionID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
			return nil, err
		}
		info := &LeaseExpiryResult{
			SessionID: sessionID, Expired: true, Mode: "EXCLUSIVE_MUTATE",
			LockModeAfter: "FREE", FencingToken: uint64(newToken),
		}
		if err := appendLeaseEventAs(ctx, tx, "lease.expired", sessionID, "SYSTEM", info.FencingToken,
			map[string]any{
				"mode": info.Mode, "lock_mode_after": info.LockModeAfter, "reason": "ttl_expired",
			}, "SYSTEM", now); err != nil {
			return nil, err
		}
		return info, nil
	default:
		return nil, nil
	}
}

// ExpireLease performs synchronous expiry cleanup for one session.
func (e *Engine) ExpireLease(ctx context.Context, sessionID string, now time.Time) (*LeaseExpiryResult, error) {
	var result *LeaseExpiryResult
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		info, err := e.expireLeasesForSessionTx(ctx, tx, sessionID, now)
		if err != nil {
			return err
		}
		result = info
		return nil
	})
	return result, err
}

// ExpireLeases scans lease tables without requiring session traffic and
// releases every lease whose TTL has elapsed.
func (e *Engine) ExpireLeases(ctx context.Context, now time.Time) (int, error) {
	nowMS := now.UnixMilli()
	rows, err := e.store.DB().QueryContext(ctx, `
SELECT DISTINCT sl.session_id
FROM session_leases sl
WHERE (sl.lock_mode = 'EXCLUSIVE_MUTATE' AND sl.expires_at > 0 AND sl.expires_at <= ?)
   OR (sl.lock_mode = 'SHARED_READ' AND EXISTS (
        SELECT 1 FROM session_lease_holders h
        WHERE h.session_id = sl.session_id AND h.expires_at <= ?
   ))
ORDER BY sl.session_id`, nowMS, nowMS)
	if err != nil {
		return 0, err
	}
	var sessionIDs []string
	for rows.Next() {
		var sessionID string
		if err := rows.Scan(&sessionID); err != nil {
			rows.Close()
			return 0, err
		}
		sessionIDs = append(sessionIDs, sessionID)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	expired := 0
	var errs []error
	for _, sessionID := range sessionIDs {
		res, err := e.ExpireLease(ctx, sessionID, now)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if res != nil && res.Expired {
			expired++
		}
	}
	return expired, errors.Join(errs...)
}

// reclaimSessionLeaseTx forcibly releases a lost session's lease and advances
// its fencing sequence so zombie submissions cannot reuse an old token.
func reclaimSessionLeaseTx(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time) (*LeaseReclaimResult, error) {
	var lockMode string
	var fencing, expires int64
	err := tx.QueryRowContext(ctx, `
SELECT lock_mode, fencing_token, expires_at FROM session_leases WHERE session_id = ?`, sessionID).
		Scan(&lockMode, &fencing, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return &LeaseReclaimResult{}, nil
	}
	if err != nil {
		return nil, err
	}
	var holders int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM session_lease_holders WHERE session_id = ?`, sessionID).
		Scan(&holders); err != nil {
		return nil, err
	}
	if lockMode == "FREE" && expires == 0 && holders == 0 {
		return &LeaseReclaimResult{}, nil
	}
	newToken := nextFencingToken(fencing)
	if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'FREE', holder_id = '', holder_priority = 99, holder_kind = '',
       fencing_token = ?, lease_phase = 'IDLE', bound_task_id = '', expires_at = 0, updated_at = ?
WHERE session_id = ?`, newToken, now.UnixMilli(), sessionID); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
		return nil, err
	}
	return &LeaseReclaimResult{Reclaimed: true, OldMode: lockMode, FencingToken: uint64(newToken)}, nil
}

func refreshSharedLeaseTx(ctx context.Context, tx *sql.Tx, sessionID string, nowMS int64) error {
	holders, err := loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
	if err != nil {
		return err
	}
	if len(holders) == 0 {
		_, err = tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'FREE', holder_id = '', holder_priority = 99, holder_kind = '',
       lease_phase = 'IDLE', bound_task_id = '', expires_at = 0, updated_at = ?
WHERE session_id = ?`, nowMS, sessionID)
		return err
	}
	first := holders[0]
	maxExp := first.ExpiresAt
	for _, h := range holders[1:] {
		if h.ExpiresAt > maxExp {
			maxExp = h.ExpiresAt
		}
	}
	_, err = tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'SHARED_READ', holder_id = ?, holder_priority = ?, holder_kind = ?,
       lease_phase = ?, bound_task_id = ?, expires_at = ?, updated_at = ?
WHERE session_id = ?`, first.HolderID, first.HolderPriority, first.HolderKind, first.LeasePhase,
		first.BoundTaskID, maxExp, nowMS, sessionID)
	return err
}

func minHolderPriority(holders []leaseHolderRow) uint32 {
	var min uint32
	for i, h := range holders {
		if i == 0 || h.HolderPriority < min {
			min = h.HolderPriority
		}
	}
	return min
}

func holderIDs(holders []leaseHolderRow) []string {
	out := make([]string, 0, len(holders))
	for _, h := range holders {
		out = append(out, h.HolderID)
	}
	return out
}

func (e *Engine) cancelPreemptedTasksTx(ctx context.Context, tx *sql.Tx, sessionID string,
	oldHolderIDs []string, actorID string, now time.Time) ([]string, error) {
	var cancelled []string
	for _, oldHolder := range oldHolderIDs {
		rows, err := tx.QueryContext(ctx, `
SELECT task_id, state, trace_id FROM tasks
WHERE session_id = ? AND actor_id = ? AND state IN (?, ?)`,
			sessionID, oldHolder, StateQueued, StatePendingApproval)
		if err != nil {
			return nil, err
		}
		type pendingTask struct{ taskID, state, traceID string }
		var pendings []pendingTask
		for rows.Next() {
			var p pendingTask
			if err := rows.Scan(&p.taskID, &p.state, &p.traceID); err != nil {
				rows.Close()
				return nil, err
			}
			pendings = append(pendings, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		for _, p := range pendings {
			res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ?
WHERE task_id = ? AND state = ?`, StateCancelledPreempted, "preempted by "+actorID,
				now.UnixMilli(), p.taskID, p.state)
			if err != nil {
				return nil, err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				continue
			}
			cancelled = append(cancelled, p.taskID)
			if err := appendTransition(ctx, tx, p.taskID, p.state, StateCancelledPreempted,
				"lease.preempted by "+actorID, actorID, p.traceID, now); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ? WHERE task_id = ? AND state = 'PENDING'`,
				approvalCancelled, actorID, now.UnixMilli(), "preempted by "+actorID, p.taskID); err != nil {
				return nil, err
			}
		}
	}
	return cancelled, nil
}

func ensureLeaseTx(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO session_leases (session_id, updated_at) VALUES (?, ?)`,
		sessionID, now.UnixMilli())
	return err
}

func (e *Engine) RequireSessionExists(ctx context.Context, sessionID string) error {
	var state string
	err := e.store.DB().QueryRowContext(ctx, `SELECT state FROM sessions WHERE session_id = ?`, sessionID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task: session %q not found", sessionID)
	}
	if err != nil {
		return err
	}
	if state == "CLOSED" || state == "REVOKED" {
		return fmt.Errorf("task: session %q is %s", sessionID, state)
	}
	return nil
}

// AcquireLease atomically acquires or renews a session lease. SHARED_READ
// supports multiple concurrent holders, each with its own monotonic fencing
// token in session_lease_holders. An EXCLUSIVE_MUTATE request blocks while
// active shared readers exist unless a higher-priority actor (lower numeric
// priority, e.g. human=1 over AI=3) preempts them or an existing exclusive
// holder, incrementing the session fencing counter and cancelling preempted
// actors' un-dispatched tasks.
func (e *Engine) AcquireLease(ctx context.Context, sessionID string, mode pb.LeaseMode,
	ttl time.Duration, phase pb.LeasePhase, actor LeaseActor) (*pb.SessionLease, error) {
	if err := e.RequireSessionExists(ctx, sessionID); err != nil {
		return nil, err
	}
	if mode != pb.LeaseMode_LEASE_MODE_SHARED_READ && mode != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE {
		return nil, errors.New("task: lock_mode must be SHARED_READ or EXCLUSIVE_MUTATE")
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	if actor.ID == "" {
		return nil, errors.New("task: lease actor id required")
	}
	if actor.Priority == 0 {
		if strings.EqualFold(actor.Kind, "AI_AGENT") {
			actor.Priority = 3
		} else {
			actor.Priority = 1
		}
	}
	if phase == pb.LeasePhase_LEASE_PHASE_UNSPECIFIED {
		if mode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE {
			phase = pb.LeasePhase_LEASE_PHASE_THINKING
		} else {
			phase = pb.LeasePhase_LEASE_PHASE_IDLE
		}
	}
	now := e.now()
	nowMS := now.UnixMilli()
	var result *pb.SessionLease
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		if err := ensureLeaseTx(ctx, tx, sessionID, now); err != nil {
			return err
		}
		if _, err := e.expireLeasesForSessionTx(ctx, tx, sessionID, now); err != nil {
			return err
		}
		lease, err := getLeaseTx(ctx, tx, sessionID, nowMS)
		if err != nil {
			return err
		}
		if lease.LockMode == pb.LeaseMode_LEASE_MODE_FREE {
			newToken := lease.FencingToken + 1
			if newToken == 0 {
				newToken = 1
			}
			if mode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
				expires := now.Add(ttl).UnixMilli()
				if _, err := tx.ExecContext(ctx, `
INSERT INTO session_lease_holders (session_id, holder_id, holder_priority, holder_kind, fencing_token,
                                    lease_phase, bound_task_id, expires_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`, sessionID, actor.ID, actor.Priority, actor.Kind, newToken,
					leasePhaseShort(phase), expires, nowMS); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'SHARED_READ', fencing_token = ?, updated_at = ?
WHERE session_id = ?`, newToken, nowMS, sessionID); err != nil {
					return err
				}
				if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
					return err
				}
				updated, err := getLeaseTx(ctx, tx, sessionID, nowMS)
				if err != nil {
					return err
				}
				holders, err := loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
				if err != nil {
					return err
				}
				if h, ok := findLeaseHolder(holders, actor.ID); ok {
					result = leaseForHolder(updated, h)
				} else {
					result = updated
				}
				return appendLeaseEvent(ctx, tx, "lease.acquired", sessionID, actor.ID, newToken,
					map[string]any{"mode": "SHARED_READ", "holders": len(updated.Holders)}, now)
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = ?, holder_id = ?, holder_priority = ?, holder_kind = ?,
       fencing_token = ?, lease_phase = ?, bound_task_id = '', expires_at = ?, updated_at = ?
WHERE session_id = ?`, leaseModeShort(mode), actor.ID, actor.Priority, actor.Kind,
				newToken, leasePhaseShort(phase), now.Add(ttl).UnixMilli(), nowMS, sessionID); err != nil {
				return err
			}
			result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
			if err != nil {
				return err
			}
			return appendLeaseEvent(ctx, tx, "lease.acquired", sessionID, actor.ID, newToken,
				map[string]any{"mode": "EXCLUSIVE_MUTATE"}, now)
		}
		if lease.LockMode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
			holders, err := loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
			if err != nil {
				return err
			}
			if mode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
				if existing, ok := findLeaseHolder(holders, actor.ID); ok {
					expires := now.Add(ttl).UnixMilli()
					if existing.ExpiresAt > expires {
						expires = existing.ExpiresAt
					}
					if _, err := tx.ExecContext(ctx, `
UPDATE session_lease_holders SET holder_priority = ?, holder_kind = ?, lease_phase = ?,
       expires_at = ?, updated_at = ?
WHERE session_id = ? AND holder_id = ?`, actor.Priority, actor.Kind, leasePhaseShort(phase),
						expires, nowMS, sessionID, actor.ID); err != nil {
						return err
					}
					if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
						return err
					}
					updated, err := getLeaseTx(ctx, tx, sessionID, nowMS)
					if err != nil {
						return err
					}
					existing.HolderPriority = actor.Priority
					existing.HolderKind = actor.Kind
					existing.LeasePhase = leasePhaseShort(phase)
					existing.ExpiresAt = expires
					existing.UpdatedAt = nowMS
					result = leaseForHolder(updated, existing)
					return nil
				}
				newToken := lease.FencingToken + 1
				if newToken == 0 {
					newToken = 1
				}
				expires := now.Add(ttl).UnixMilli()
				if _, err := tx.ExecContext(ctx, `
INSERT INTO session_lease_holders (session_id, holder_id, holder_priority, holder_kind, fencing_token,
                                    lease_phase, bound_task_id, expires_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`, sessionID, actor.ID, actor.Priority, actor.Kind, newToken,
					leasePhaseShort(phase), expires, nowMS); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE session_leases SET fencing_token = ?, updated_at = ? WHERE session_id = ?`,
					newToken, nowMS, sessionID); err != nil {
					return err
				}
				if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
					return err
				}
				updated, err := getLeaseTx(ctx, tx, sessionID, nowMS)
				if err != nil {
					return err
				}
				holders, err = loadActiveLeaseHolders(ctx, tx, sessionID, nowMS)
				if err != nil {
					return err
				}
				if h, ok := findLeaseHolder(holders, actor.ID); ok {
					result = leaseForHolder(updated, h)
				} else {
					result = updated
				}
				return appendLeaseEvent(ctx, tx, "lease.acquired", sessionID, actor.ID, newToken,
					map[string]any{"mode": "SHARED_READ", "holders": len(updated.Holders)}, now)
			}
			// EXCLUSIVE_MUTATE while shared readers exist: only a strictly
			// higher-priority actor may preempt all readers.
			if actor.Priority < minHolderPriority(holders) {
				oldIDs := holderIDs(holders)
				cancelled, err := e.cancelPreemptedTasksTx(ctx, tx, sessionID, oldIDs, actor.ID, now)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
					return err
				}
				newToken := lease.FencingToken + 1
				if newToken == 0 {
					newToken = 1
				}
				if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = ?, holder_id = ?, holder_priority = ?, holder_kind = ?,
       fencing_token = ?, lease_phase = ?, bound_task_id = '', expires_at = ?, updated_at = ?
WHERE session_id = ?`, leaseModeShort(mode), actor.ID, actor.Priority, actor.Kind,
					newToken, leasePhaseShort(phase), now.Add(ttl).UnixMilli(), nowMS, sessionID); err != nil {
					return err
				}
				result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
				if err != nil {
					return err
				}
				return appendLeaseEvent(ctx, tx, "lease.preempted", sessionID, actor.ID, newToken,
					map[string]any{"old_holder": oldIDs[0], "old_holders": oldIDs, "cancelled_tasks": cancelled}, now)
			}
			return ErrLeaseHeld
		}
		// EXCLUSIVE_MUTATE is active.
		if mode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE && lease.HolderId == actor.ID {
			expires := now.Add(ttl).UnixMilli()
			if lease.ExpiresAt != nil && lease.ExpiresAt.AsTime().UnixMilli() > expires {
				expires = lease.ExpiresAt.AsTime().UnixMilli()
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lease_phase = ?, holder_kind = ?, expires_at = ?, updated_at = ? WHERE session_id = ?`,
				leasePhaseShort(phase), actor.Kind, expires, nowMS, sessionID); err != nil {
				return err
			}
			result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
			return err
		}
		if mode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE && actor.Priority < lease.HolderPriority {
			oldHolder := lease.HolderId
			cancelled, err := e.cancelPreemptedTasksTx(ctx, tx, sessionID, []string{oldHolder}, actor.ID, now)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
				return err
			}
			newToken := lease.FencingToken + 1
			if newToken == 0 {
				newToken = 1
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = ?, holder_id = ?, holder_priority = ?, holder_kind = ?,
       fencing_token = ?, lease_phase = ?, bound_task_id = '', expires_at = ?, updated_at = ?
WHERE session_id = ?`, leaseModeShort(mode), actor.ID, actor.Priority, actor.Kind,
				newToken, leasePhaseShort(phase), now.Add(ttl).UnixMilli(), nowMS, sessionID); err != nil {
				return err
			}
			result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
			if err != nil {
				return err
			}
			return appendLeaseEvent(ctx, tx, "lease.preempted", sessionID, actor.ID, newToken,
				map[string]any{"old_holder": oldHolder, "cancelled_tasks": cancelled}, now)
		}
		return ErrLeaseHeld
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func appendLeaseEvent(ctx context.Context, tx *sql.Tx, topic, sessionID, actorID string,
	token uint64, extra map[string]any, now time.Time) error {
	return appendLeaseEventAs(ctx, tx, topic, sessionID, actorID, token, extra, "HUMAN", now)
}

func appendLeaseEventAs(ctx context.Context, tx *sql.Tx, topic, sessionID, actorID string,
	token uint64, extra map[string]any, actorKind string, now time.Time) error {
	payload := map[string]any{"session_id": sessionID, "actor_id": actorID, "fencing_token": token}
	for k, v := range extra {
		payload[k] = v
	}
	raw, _ := json.Marshal(payload)
	if _, err := store.AppendOutbox(ctx, tx, topic, "session", sessionID, "", raw, now.UnixMilli()); err != nil {
		return err
	}
	return store.AppendAudit(ctx, tx, "", actorKind, actorID, topic, "session", sessionID, raw, now.UnixMilli())
}

func (e *Engine) RenewLease(ctx context.Context, sessionID string, token uint64, ttl time.Duration, actorID string) (*pb.SessionLease, error) {
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	now := e.now()
	nowMS := now.UnixMilli()
	var result *pb.SessionLease
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := e.expireLeasesForSessionTx(ctx, tx, sessionID, now); err != nil {
			return err
		}
		lease, err := getLeaseTx(ctx, tx, sessionID, nowMS)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrStaleFencingToken
		}
		if err != nil {
			return err
		}
		if lease.LockMode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
			h, err := getLeaseHolder(ctx, tx, sessionID, actorID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleFencingToken
			}
			if err != nil {
				return err
			}
			if h.FencingToken != token || h.ExpiresAt <= nowMS {
				return ErrStaleFencingToken
			}
			expires := now.Add(ttl).UnixMilli()
			if h.ExpiresAt > expires {
				expires = h.ExpiresAt
			}
			if _, err := tx.ExecContext(ctx, `
UPDATE session_lease_holders SET expires_at = ?, updated_at = ? WHERE session_id = ? AND holder_id = ?`,
				expires, nowMS, sessionID, actorID); err != nil {
				return err
			}
			if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
				return err
			}
			updated, err := getLeaseTx(ctx, tx, sessionID, nowMS)
			if err != nil {
				return err
			}
			h.ExpiresAt = expires
			h.UpdatedAt = nowMS
			result = leaseForHolder(updated, h)
			return nil
		}
		if lease.LockMode != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE || lease.HolderId != actorID || lease.FencingToken != token {
			return ErrStaleFencingToken
		}
		if lease.ExpiresAt != nil && lease.ExpiresAt.AsTime().UnixMilli() <= nowMS {
			return ErrStaleFencingToken
		}
		bind := now.Add(ttl).UnixMilli()
		if _, err := tx.ExecContext(ctx, `UPDATE session_leases SET expires_at = ?, updated_at = ? WHERE session_id = ?`,
			bind, nowMS, sessionID); err != nil {
			return err
		}
		result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (e *Engine) ReleaseLease(ctx context.Context, sessionID string, token uint64, actorID string) (*pb.SessionLease, error) {
	now := e.now()
	nowMS := now.UnixMilli()
	var result *pb.SessionLease
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := e.expireLeasesForSessionTx(ctx, tx, sessionID, now); err != nil {
			return err
		}
		lease, err := getLeaseTx(ctx, tx, sessionID, nowMS)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task: lease for %s not found", sessionID)
		}
		if err != nil {
			return err
		}
		if lease.LockMode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
			h, err := getLeaseHolder(ctx, tx, sessionID, actorID)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleFencingToken
			}
			if err != nil {
				return err
			}
			if h.FencingToken != token || h.ExpiresAt <= nowMS {
				return ErrStaleFencingToken
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ? AND holder_id = ?`,
				sessionID, actorID); err != nil {
				return err
			}
			if err := refreshSharedLeaseTx(ctx, tx, sessionID, nowMS); err != nil {
				return err
			}
			updated, err := getLeaseTx(ctx, tx, sessionID, nowMS)
			if err != nil {
				return err
			}
			result = updated
			return appendLeaseEvent(ctx, tx, "lease.released", sessionID, actorID, h.FencingToken,
				map[string]any{"holders_remaining": len(updated.Holders)}, now)
		}
		if lease.LockMode != pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE || lease.HolderId != actorID || lease.FencingToken != token {
			return ErrStaleFencingToken
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE session_leases SET lock_mode = 'FREE', holder_id = '', holder_priority = 99, holder_kind = '',
       lease_phase = 'IDLE', bound_task_id = '', expires_at = 0, updated_at = ?
WHERE session_id = ?`, nowMS, sessionID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM session_lease_holders WHERE session_id = ?`, sessionID); err != nil {
			return err
		}
		result, err = getLeaseTx(ctx, tx, sessionID, nowMS)
		if err != nil {
			return err
		}
		return appendLeaseEvent(ctx, tx, "lease.released", sessionID, actorID, lease.FencingToken, nil, now)
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (e *Engine) ListLeases(ctx context.Context) ([]*pb.SessionLease, error) {
	nowMS := e.now().UnixMilli()
	rows, err := e.store.DB().QueryContext(ctx, `
SELECT session_id, lock_mode, holder_id, holder_priority, fencing_token, lease_phase,
       bound_task_id, expires_at, updated_at, holder_kind
FROM session_leases ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	type rawLease struct {
		sessionID, lockMode, holderID, holderKind, phase, boundTask string
		holderPriority, fencing, expires, updated                   int64
	}
	var rawRows []rawLease
	for rows.Next() {
		var r rawLease
		if err := rows.Scan(&r.sessionID, &r.lockMode, &r.holderID, &r.holderPriority, &r.fencing,
			&r.phase, &r.boundTask, &r.expires, &r.updated, &r.holderKind); err != nil {
			rows.Close()
			return nil, err
		}
		rawRows = append(rawRows, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var out []*pb.SessionLease
	for _, r := range rawRows {
		lease := &pb.SessionLease{
			SessionId: r.sessionID, LockMode: leaseModeFromShort(r.lockMode), HolderId: r.holderID,
			HolderPriority: uint32(r.holderPriority), FencingToken: uint64(r.fencing),
			LeasePhase: leasePhaseFromShort(r.phase), BoundTaskId: r.boundTask, HolderKind: r.holderKind,
			UpdatedAt: timestamppb.New(time.UnixMilli(r.updated).UTC()),
		}
		if r.expires > 0 {
			lease.ExpiresAt = timestamppb.New(time.UnixMilli(r.expires).UTC())
		}
		if lease.LockMode == pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE && r.expires > 0 && r.expires <= nowMS {
			lease.LockMode = pb.LeaseMode_LEASE_MODE_FREE
			lease.HolderId = ""
			lease.HolderPriority = 99
			lease.HolderKind = ""
			lease.LeasePhase = pb.LeasePhase_LEASE_PHASE_IDLE
			lease.BoundTaskId = ""
			lease.ExpiresAt = nil
		} else if lease.LockMode == pb.LeaseMode_LEASE_MODE_SHARED_READ {
			holders, err := loadActiveLeaseHolders(ctx, e.store.DB(), r.sessionID, nowMS)
			if err != nil {
				return nil, err
			}
			if len(holders) == 0 {
				lease.LockMode = pb.LeaseMode_LEASE_MODE_FREE
				lease.HolderId = ""
				lease.HolderPriority = 99
				lease.HolderKind = ""
				lease.LeasePhase = pb.LeasePhase_LEASE_PHASE_IDLE
				lease.BoundTaskId = ""
				lease.ExpiresAt = nil
			} else {
				applyLeaseHolders(lease, holders)
			}
		}
		out = append(out, lease)
	}
	return out, nil
}

func (e *Engine) checkLeaseForTaskTx(ctx context.Context, tx *sql.Tx, sessionID, actorID, actorKind string,
	actorPriority uint32, fencing uint64, needsExclusive bool, now time.Time) error {
	if err := ensureLeaseTx(ctx, tx, sessionID, now); err != nil {
		return err
	}
	nowMS := now.UnixMilli()
	if _, err := e.expireLeasesForSessionTx(ctx, tx, sessionID, now); err != nil {
		return err
	}
	lease, err := getLeaseTx(ctx, tx, sessionID, nowMS)
	if err != nil {
		return err
	}
	if lease.LockMode == pb.LeaseMode_LEASE_MODE_FREE {
		return nil
	}
	switch lease.LockMode {
	case pb.LeaseMode_LEASE_MODE_EXCLUSIVE_MUTATE:
		if fencing == 0 || fencing != lease.FencingToken || actorID != lease.HolderId {
			return ErrStaleFencingToken
		}
	case pb.LeaseMode_LEASE_MODE_SHARED_READ:
		if needsExclusive {
			return ErrLeaseHeld
		}
		for _, h := range lease.Holders {
			if h.GetHolderId() != actorID {
				continue
			}
			if fencing == 0 || fencing != h.GetFencingToken() {
				return ErrStaleFencingToken
			}
			return nil
		}
		return ErrLeaseHeld
	}
	_ = actorKind
	_ = actorPriority
	return nil
}

// ---------------------------------------------------------------------------
// Cancellation, probing and cross-hop state reconciliation
// ---------------------------------------------------------------------------

func (e *Engine) CancelTask(ctx context.Context, taskID, reason, actorID string) (*pb.Task, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, errors.New("task: task_id required")
	}
	if reason == "" {
		reason = "cancelled by operator"
	}
	now := e.now()
	err := e.store.Write(ctx, func(tx *sql.Tx) error {
		var state, sessionID, traceID string
		err := tx.QueryRowContext(ctx, `SELECT state, session_id, trace_id FROM tasks WHERE task_id = ?`, taskID).
			Scan(&state, &sessionID, &traceID)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task: %s not found", taskID)
		}
		if err != nil {
			return err
		}
		switch state {
		case StateQueued, StatePendingApproval:
			res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
				StateCancelledLocal, reason, now.UnixMilli(), taskID, state)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			if err := appendTransition(ctx, tx, taskID, state, StateCancelledLocal, "cancel.local: "+reason, actorID, traceID, now); err != nil {
				return err
			}
			if state == StatePendingApproval {
				if _, err := tx.ExecContext(ctx, `
UPDATE approvals SET state = ?, decided_by = ?, decided_at = ?, reason = ? WHERE task_id = ? AND state = 'PENDING'`,
					approvalCancelled, actorID, now.UnixMilli(), reason, taskID); err != nil {
					return err
				}
			}
			if err := appendTaskEvent(ctx, tx, taskID, sessionID, StateCancelledLocal, "", "", traceID, now); err != nil {
				return err
			}
		case StateDispatched, StateRunning, StateProbingTarget:
			res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
				StateCancelRequested, reason, now.UnixMilli(), taskID, state)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			if err := appendTransition(ctx, tx, taskID, state, StateCancelRequested, "cancel.requested: "+reason, actorID, traceID, now); err != nil {
				return err
			}
			msg := &pb.ControlMessage{Body: &pb.ControlMessage_CancelTask{CancelTask: &pb.CancelTask{TaskId: taskID, Reason: reason}}}
			if err := enqueueControlTx(ctx, tx, sessionID, "CANCEL_TASK", taskID, msg, now); err != nil {
				return err
			}
			if err := appendTaskEvent(ctx, tx, taskID, sessionID, StateCancelRequested, "", "", traceID, now); err != nil {
				return err
			}
		default:
			// Terminal or already cancelling state: idempotent no-op.
			return nil
		}
		detail, _ := json.Marshal(map[string]any{"task_id": taskID, "reason": reason, "from_state": state})
		return store.AppendAudit(ctx, tx, traceID, "HUMAN", actorID, "task.cancel", "task", taskID, detail, now.UnixMilli())
	})
	if err != nil {
		return nil, err
	}
	return e.GetTask(ctx, taskID)
}

// CancelSessionTasks cancels every non-terminal task owned by the given
// sessions. It is used by the control plane to propagate a cascade cancel
// across a P2P session subtree; queued tasks terminate locally while already
// dispatched tasks receive a P0 CANCEL_TASK control frame on their next poll.
func (e *Engine) CancelSessionTasks(ctx context.Context, sessionIDs []string, reason, actorID string) ([]*pb.Task, error) {
	if reason == "" {
		reason = "cancelled by operator"
	}
	seen := map[string]bool{}
	var taskIDs []string
	for _, sessionID := range sessionIDs {
		sessionID = strings.TrimSpace(sessionID)
		if sessionID == "" {
			continue
		}
		rows, err := e.store.DB().QueryContext(ctx, `
SELECT task_id, state FROM tasks WHERE session_id = ? ORDER BY created_at, task_id`, sessionID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var taskID, state string
			if err := rows.Scan(&taskID, &state); err != nil {
				rows.Close()
				return nil, err
			}
			if IsTerminal(stateFromShort(state)) || state == StateCancelRequested || seen[taskID] {
				continue
			}
			seen[taskID] = true
			taskIDs = append(taskIDs, taskID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	out := make([]*pb.Task, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		tk, err := e.CancelTask(ctx, taskID, reason, actorID)
		if err != nil {
			return out, err
		}
		if tk != nil {
			out = append(out, tk)
		}
	}
	return out, nil
}

func (e *Engine) HandleTaskCancelled(ctx context.Context, sessionID string, tc *pb.TaskCancelled) error {
	if tc == nil || tc.GetTaskId() == "" {
		return nil
	}
	now := e.now()
	return e.store.Write(ctx, func(tx *sql.Tx) error {
		var state, taskSession, traceID string
		err := tx.QueryRowContext(ctx, `SELECT state, session_id, trace_id FROM tasks WHERE task_id = ?`, tc.GetTaskId()).
			Scan(&state, &taskSession, &traceID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if taskSession != sessionID || state != StateCancelRequested || !tc.GetCancelled() {
			return nil
		}
		res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
			StateCancelledOnTarget, now.UnixMilli(), tc.GetTaskId(), StateCancelRequested)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		if err := appendTransition(ctx, tx, tc.GetTaskId(), StateCancelRequested, StateCancelledOnTarget,
			"target.cancelled", "IMPLANT", traceID, now); err != nil {
			return err
		}
		return appendTaskEvent(ctx, tx, tc.GetTaskId(), sessionID, StateCancelledOnTarget, "", "", traceID, now)
	})
}

func (e *Engine) HandleTaskStateReply(ctx context.Context, sessionID string, reply *pb.TaskStateReply) error {
	if reply == nil || reply.GetTaskId() == "" {
		return nil
	}
	if reply.GetCachedResult() != nil {
		return e.HandleResults(ctx, sessionID, []*pb.TaskResult{reply.GetCachedResult()})
	}
	now := e.now()
	return e.store.Write(ctx, func(tx *sql.Tx) error {
		var state, taskSession, traceID, delivery string
		err := tx.QueryRowContext(ctx, `SELECT state, session_id, trace_id, delivery_semantics FROM tasks WHERE task_id = ?`,
			reply.GetTaskId()).Scan(&state, &taskSession, &traceID, &delivery)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if taskSession != sessionID || state != StateProbingTarget {
			return nil
		}
		newState := ""
		reason := ""
		switch reply.GetState() {
		case pb.TargetTaskState_TARGET_TASK_STATE_RUNNING:
			newState = StateRunning
			reason = "probe.target_running"
		case pb.TargetTaskState_TARGET_TASK_STATE_NOT_RECEIVED:
			if delivery == "AT_LEAST_ONCE" {
				newState = StateQueued
				reason = "probe.not_received_requeue"
			} else {
				newState = StateUncertainManualCheck
				reason = "probe.not_received_at_most_once"
			}
		case pb.TargetTaskState_TARGET_TASK_STATE_UNKNOWN_EVICTED:
			newState = StateUncertainManualCheck
			reason = "probe.unknown_evicted"
		case pb.TargetTaskState_TARGET_TASK_STATE_ALREADY_EXECUTED:
			newState = StateUncertainManualCheck
			reason = "probe.already_executed_without_receipt"
		}
		if newState == "" {
			return nil
		}
		res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
			newState, reason, now.UnixMilli(), reply.GetTaskId(), StateProbingTarget)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		if err := appendTransition(ctx, tx, reply.GetTaskId(), StateProbingTarget, newState, reason, "IMPLANT", traceID, now); err != nil {
			return err
		}
		return appendTaskEvent(ctx, tx, reply.GetTaskId(), sessionID, newState, "", "", traceID, now)
	})
}

// ProbeOverdue transitions overdue DISPATCHED/RUNNING tasks to PROBING_TARGET
// (enqueueing a lightweight P0 ProbeTaskState frame) and unresolved probes to
// UNCERTAIN_MANUAL_CHECK. It never re-sends the original AT_MOST_ONCE task.
func (e *Engine) ProbeOverdue(ctx context.Context, sessionID string, now time.Time) error {
	return e.store.Write(ctx, func(tx *sql.Tx) error {
		var state string
		var repSleep, repJitter, hbSleep, hbJitter, hbGen, hbTail uint32
		var hbWindow string
		err := tx.QueryRowContext(ctx, `
SELECT state, sleep_sec, jitter_pct, hb_sleep_sec, hb_jitter_pct, hb_work_window, hb_generation, hb_long_tail_pct
FROM sessions WHERE session_id = ?`, sessionID).
			Scan(&state, &repSleep, &repJitter, &hbSleep, &hbJitter, &hbWindow, &hbGen, &hbTail)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if state != "ONLINE" {
			return nil
		}
		override := hbpolicy.Override{Generation: hbGen, SleepSec: hbSleep, JitterPct: hbJitter, WorkWindow: hbWindow, LongTailPct: hbTail}
		sleepSec, jitterPct := override.Effective(repSleep, repJitter)
		windowSpec := ""
		if override.Active() {
			windowSpec = hbWindow
		}
		if sleepSec == 0 {
			sleepSec = 1
		}
		overdueMS := int64(2*time.Duration(sleepSec)*time.Second/time.Millisecond) + 12_000
		if jitterPct > 1000 {
			jitterPct = 1000
		}
		expectedPollMS := hbpolicy.MaxInterval(sleepSec, jitterPct, override.EffectiveLongTail()).Milliseconds()
		// A background scan can enqueue a probe between polls. Allow two full
		// worst-case poll intervals for delivery and the state reply before
		// declaring the target unknown.
		uncertainMS := 2*expectedPollMS + 60_000
		rows, err := tx.QueryContext(ctx, `
SELECT task_id, state, trace_id, updated_at FROM tasks
WHERE session_id = ? AND state IN (?, ?, ?)`, sessionID, StateDispatched, StateRunning, StateProbingTarget)
		if err != nil {
			return err
		}
		type row struct {
			taskID, state, traceID string
			updated                int64
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.taskID, &r.state, &r.traceID, &r.updated); err != nil {
				rows.Close()
				return err
			}
			list = append(list, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, r := range list {
			// Only in-window time counts towards probe thresholds: a task
			// dispatched before an off-window sleep is not probed (and not
			// declared uncertain) while the implant is expected to be asleep.
			age := hbpolicy.ActiveElapsed(windowSpec, time.UnixMilli(r.updated).UTC(), now).Milliseconds()
			switch r.state {
			case StateDispatched, StateRunning:
				if age < overdueMS {
					continue
				}
				res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
					StateProbingTarget, now.UnixMilli(), r.taskID, r.state)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					continue
				}
				if err := appendTransition(ctx, tx, r.taskID, r.state, StateProbingTarget, "probe.overdue", "SYSTEM", r.traceID, now); err != nil {
					return err
				}
				msg := &pb.ControlMessage{Body: &pb.ControlMessage_ProbeTaskState{
					ProbeTaskState: &pb.ProbeTaskState{TaskId: r.taskID},
				}}
				if err := enqueueControlTx(ctx, tx, sessionID, "PROBE_TASK_STATE", r.taskID, msg, now); err != nil {
					return err
				}
				if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, StateProbingTarget, "", "", r.traceID, now); err != nil {
					return err
				}
			case StateProbingTarget:
				if age < uncertainMS {
					continue
				}
				res, err := tx.ExecContext(ctx, `
UPDATE tasks SET state = ?, error_detail = ?, version = version + 1, updated_at = ? WHERE task_id = ? AND state = ?`,
					StateUncertainManualCheck, "probe timed out without state reply", now.UnixMilli(), r.taskID, StateProbingTarget)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					continue
				}
				if err := appendTransition(ctx, tx, r.taskID, StateProbingTarget, StateUncertainManualCheck, "probe.timeout", "SYSTEM", r.traceID, now); err != nil {
					return err
				}
				if err := appendTaskEvent(ctx, tx, r.taskID, sessionID, StateUncertainManualCheck, "", "", r.traceID, now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
