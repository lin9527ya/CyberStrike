package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"testing"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/provision"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

const canaryTestSpecV1 = `{"hosts":["cdn.example.test"],"paths":["/api/v1/telemetry"]}`
const canaryTestSpecV2 = `{"hosts":["cdn.example.test"],"paths":["/api/v2/telemetry"],"chaff":{"min_bytes":16,"max_bytes":32}}`
const canaryTestSpecWS = `{"hosts":["cdn.example.test"],"methods":["GET"],"paths":["/ws/telemetry"]}`

func canaryTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func canaryTestClient(t *testing.T, endpointURL, transport string, baselineBeacon bool) *implantClient {
	t.Helper()
	c := &implantClient{
		cfg:       provision.ImplantConfig{ListenerID: "L1"},
		endpoints: []endpointState{{URL: endpointURL, Transport: transport}},
		http:      &http.Client{},
	}
	if baselineBeacon {
		spec, err := shaping.Parse([]byte(canaryTestSpecV1))
		if err != nil {
			t.Fatal(err)
		}
		c.profile = &spec
		c.profileVersion = 1
		c.beacon = true
		c.edgeKey = bytes.Repeat([]byte{0x11}, 32)
	}
	return c
}

func canaryStageDirective(version uint32, maxFailures uint32) *pb.ShapingProfileDirective {
	return &pb.ShapingProfileDirective{
		RolloutId: "rollout-1", Action: "STAGE", ListenerId: "L1", ProfileId: "p1",
		Version: version, SpecJson: canaryTestSpecV2, GateKey: bytes.Repeat([]byte{0x22}, 32),
		ProbeTimeoutMs: 5000, MaxFailures: maxFailures,
	}
}

func TestShapingDirectiveStageProbeRollbackRestoresBaseline(t *testing.T) {
	logger := canaryTestLogger()
	c := canaryTestClient(t, "http://127.0.0.1:1", "http", true)
	baselineSpec := *c.profile
	baselineKey := append([]byte(nil), c.edgeKey...)

	dir := canaryStageDirective(2, 2)
	if report := c.applyShapingDirective(dir, logger); report != nil {
		t.Fatalf("STAGE returned unexpected immediate report: %+v", report)
	}
	if c.stagedShaping == nil || c.stagedShaping.rolloutID != "rollout-1" || c.stagedShaping.version != 2 {
		t.Fatalf("staged profile = %+v", c.stagedShaping)
	}
	if !c.probeDue || c.candidateActive {
		t.Fatalf("after STAGE probeDue=%v candidateActive=%v", c.probeDue, c.candidateActive)
	}
	if c.profileVersion != 1 || c.profile == nil || c.profile.Paths[0] != baselineSpec.Paths[0] || !bytes.Equal(c.edgeKey, baselineKey) {
		t.Fatal("STAGE must not switch the active profile before probing")
	}
	// Duplicate STAGE is ignored and does not reset state.
	if report := c.applyShapingDirective(dir, logger); report != nil || c.stagedShaping.version != 2 {
		t.Fatal("duplicate STAGE handling mismatch")
	}

	if !c.activateStagedProfile() {
		t.Fatal("activateStagedProfile returned false")
	}
	if !c.candidateActive || c.profileVersion != 2 || c.profile.Paths[0] != "/api/v2/telemetry" ||
		!c.beacon || !bytes.Equal(c.edgeKey, dir.GateKey) {
		t.Fatalf("active candidate state = version=%d beacon=%v paths=%v", c.profileVersion, c.beacon, c.profile.Paths)
	}

	if report := c.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "rollout-1", Action: "ROLLBACK", ListenerId: "L1", ProfileId: "p1", Version: 2,
	}, logger); report != nil {
		t.Fatalf("ROLLBACK unexpected report: %+v", report)
	}
	if c.candidateActive || c.stagedShaping != nil || c.probeDue {
		t.Fatalf("rollback left rollout state: candidate=%v staged=%+v probeDue=%v", c.candidateActive, c.stagedShaping, c.probeDue)
	}
	if c.profileVersion != 1 || c.profile == nil || c.profile.Paths[0] != baselineSpec.Paths[0] ||
		!c.beacon || !bytes.Equal(c.edgeKey, baselineKey) {
		t.Fatalf("rollback did not restore baseline: version=%d profile=%+v beacon=%v", c.profileVersion, c.profile, c.beacon)
	}
}

func TestShapingDirectiveCommitAdoptsCandidateAndClearsBaseline(t *testing.T) {
	logger := canaryTestLogger()
	c := canaryTestClient(t, "http://127.0.0.1:1", "http", false)
	if c.profile != nil || c.beacon {
		t.Fatal("plain HTTP test baseline should have no shaping profile")
	}
	dir := canaryStageDirective(2, 2)
	if report := c.applyShapingDirective(dir, logger); report != nil {
		t.Fatalf("STAGE report = %+v", report)
	}
	c.probeDue = false
	if !c.activateStagedProfile() {
		t.Fatal("activate staged failed")
	}
	if report := c.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "rollout-1", Action: "COMMIT", ListenerId: "L1", ProfileId: "p1", Version: 2,
		SpecJson: canaryTestSpecV2, GateKey: dir.GateKey,
	}, logger); report != nil {
		t.Fatalf("COMMIT unexpected report: %+v", report)
	}
	if c.profile == nil || c.profileVersion != 2 || c.profile.Paths[0] != "/api/v2/telemetry" ||
		!c.beacon || !bytes.Equal(c.edgeKey, dir.GateKey) {
		t.Fatalf("committed profile state mismatch: version=%d beacon=%v profile=%+v", c.profileVersion, c.beacon, c.profile)
	}
	if c.stagedShaping != nil || c.baselineShaping.set || c.candidateActive || c.probeDue {
		t.Fatalf("commit did not clear rollout state: staged=%+v baseline=%+v candidate=%v",
			c.stagedShaping, c.baselineShaping, c.candidateActive)
	}

	// Direct COMMIT without a prior local STAGE still adopts the embedded
	// candidate (for example after an implant restart or lost STAGE).
	c2 := canaryTestClient(t, "http://127.0.0.1:1", "http", false)
	if report := c2.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "rollout-2", Action: "COMMIT", ListenerId: "L1", ProfileId: "p1", Version: 3,
		SpecJson: canaryTestSpecV1, GateKey: dir.GateKey,
	}, logger); report != nil {
		t.Fatalf("direct COMMIT report = %+v", report)
	}
	if c2.profile == nil || c2.profileVersion != 3 || !c2.beacon || c2.profile.Paths[0] != "/api/v1/telemetry" {
		t.Fatalf("direct COMMIT state = version=%d beacon=%v profile=%+v", c2.profileVersion, c2.beacon, c2.profile)
	}
}

func TestShapingDirectiveImmediateRejections(t *testing.T) {
	logger := canaryTestLogger()
	goodKey := bytes.Repeat([]byte{0x33}, 32)

	c := canaryTestClient(t, "http://127.0.0.1:1", "http", false)
	rep := c.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "L1", ProfileId: "p1", Version: 2,
		SpecJson: "{not-json", GateKey: goodKey,
	}, logger)
	if rep == nil || rep.GetShapingProbeResult().GetOk() || rep.GetShapingProbeResult().GetErrorCode() != "E_PROFILE_INVALID" {
		t.Fatalf("invalid spec report = %+v", rep)
	}
	if c.stagedShaping != nil {
		t.Fatal("invalid spec must not stage a profile")
	}

	rep = c.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "other-listener", ProfileId: "p1", Version: 2,
		SpecJson: canaryTestSpecV2, GateKey: goodKey,
	}, logger)
	if rep == nil || rep.GetShapingProbeResult().GetErrorCode() != "E_PROFILE_INVALID" {
		t.Fatalf("listener mismatch report = %+v", rep)
	}

	rep = c.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "L1", ProfileId: "p1", Version: 2,
		SpecJson: canaryTestSpecV2, GateKey: nil,
	}, logger)
	if rep == nil || rep.GetShapingProbeResult().GetErrorCode() != "E_PROFILE_INVALID" {
		t.Fatalf("missing gate key report = %+v", rep)
	}

	tcp := canaryTestClient(t, "tcp://127.0.0.1:7447", "tcp", false)
	rep = tcp.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "L1", ProfileId: "p1", Version: 2,
		SpecJson: canaryTestSpecV2, GateKey: goodKey,
	}, logger)
	if rep == nil || rep.GetShapingProbeResult().GetErrorCode() != "E_PROFILE_UNSUPPORTED" {
		t.Fatalf("tcp carrier report = %+v", rep)
	}

	ws := canaryTestClient(t, "ws://127.0.0.1:1", "ws", false)
	rep = ws.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "L1", ProfileId: "p1", Version: 2,
		SpecJson: canaryTestSpecV2, GateKey: goodKey,
	}, logger)
	if rep == nil || rep.GetShapingProbeResult().GetErrorCode() != "E_PROFILE_UNSUPPORTED" {
		t.Fatalf("ws POST-only profile report = %+v", rep)
	}
	if rep := ws.applyShapingDirective(&pb.ShapingProfileDirective{
		RolloutId: "r1", Action: "STAGE", ListenerId: "L1", ProfileId: "p2", Version: 2,
		SpecJson: canaryTestSpecWS, GateKey: goodKey, MaxFailures: 2,
	}, logger); rep != nil {
		t.Fatalf("ws GET profile should stage: %+v", rep)
	}
	if ws.stagedShaping == nil || ws.stagedShaping.version != 2 {
		t.Fatal("ws GET candidate was not staged")
	}
}

func TestShapingProbeFailureRetriesThenClears(t *testing.T) {
	logger := canaryTestLogger()
	c := canaryTestClient(t, "http://127.0.0.1:1", "http", true)
	dir := canaryStageDirective(2, 2)
	if report := c.applyShapingDirective(dir, logger); report != nil {
		t.Fatalf("STAGE report = %+v", report)
	}
	if !c.activateStagedProfile() {
		t.Fatal("activate staged failed")
	}
	c.stagedShaping.attempts = 1
	rep := c.finishProbeFailure(http.StatusForbidden, "edge gate rejected", "E_PROFILE_BLOCKED")
	res := rep.GetShapingProbeResult()
	if res == nil || res.GetOk() || res.GetErrorCode() != "E_PROFILE_BLOCKED" ||
		res.GetHttpStatus() != http.StatusForbidden || res.GetAttempts() != 1 ||
		res.GetRolloutId() != "rollout-1" || res.GetVersion() != 2 {
		t.Fatalf("failure report = %+v", res)
	}
	if c.candidateActive || c.profileVersion != 1 || c.profile.Paths[0] != "/api/v1/telemetry" {
		t.Fatalf("failure did not restore baseline: candidate=%v version=%d", c.candidateActive, c.profileVersion)
	}
	if c.stagedShaping == nil || !c.probeRetryAfterReport || c.probeDue {
		t.Fatalf("first failure should keep staging for retry after report: staged=%+v retry=%v due=%v",
			c.stagedShaping, c.probeRetryAfterReport, c.probeDue)
	}
	// Simulate the retry attempt failing too.
	c.probeRetryAfterReport = false
	c.stagedShaping.attempts = 2
	rep = c.finishProbeFailure(0, "probe timeout", "E_PROFILE_BLOCKED")
	if rep.GetShapingProbeResult().GetAttempts() != 2 {
		t.Fatalf("second failure attempts = %d", rep.GetShapingProbeResult().GetAttempts())
	}
	if c.stagedShaping != nil || c.baselineShaping.set || c.probeRetryAfterReport || c.candidateActive {
		t.Fatalf("exhausted failures did not clear staging: staged=%+v baseline=%+v", c.stagedShaping, c.baselineShaping)
	}
	if c.profileVersion != 1 || c.profile == nil || !c.beacon {
		t.Fatalf("exhausted failures did not restore baseline: version=%d profile=%+v beacon=%v", c.profileVersion, c.profile, c.beacon)
	}
}
