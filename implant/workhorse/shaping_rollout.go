package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/noisechan"
	"github.com/cyberstrike/cyberstrike/internal/shaping"
	"github.com/cyberstrike/cyberstrike/internal/wire"
)

const (
	shapingProbeDefaultTimeout = 30 * time.Second
	shapingProbeMaxTimeout     = 10 * time.Minute
)

type stagedShapingProfile struct {
	rolloutID   string
	listenerID  string
	profileID   string
	version     uint32
	profile     shaping.Profile
	gateKey     []byte
	maxFailures int
	attempts    int
}

type baselineShapingState struct {
	set     bool
	profile *shaping.Profile
	version uint32
	beacon  bool
	edgeKey []byte
}

func cloneShapingProfile(p *shaping.Profile) *shaping.Profile {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (c *implantClient) closeWSForProfileSwitch() {
	if c.ws != nil {
		c.ws.close()
		c.ws = nil
		c.wsEndpoint = ""
	}
}

func shapingProbeControl(rolloutID, profileID string, version uint32, ok bool, status int,
	errMsg, errCode string, attempts uint32) *pb.ControlMessage {
	return &pb.ControlMessage{Body: &pb.ControlMessage_ShapingProbeResult{
		ShapingProbeResult: &pb.ShapingProbeResult{
			RolloutId: rolloutID, ProfileId: profileID, Version: version,
			Ok: ok, Error: errMsg, HttpStatus: int32(status), ErrorCode: errCode, Attempts: attempts,
		},
	}}
}

func (c *implantClient) probeReportForStaged(ok bool, status int, errMsg, errCode string) *pb.ControlMessage {
	st := c.stagedShaping
	if st == nil {
		return nil
	}
	return shapingProbeControl(st.rolloutID, st.profileID, st.version, ok, status, errMsg, errCode, uint32(st.attempts))
}

func endpointSupportsShapingProbe(ep endpointState) bool {
	tr := strings.ToLower(strings.TrimSpace(ep.Transport))
	if tr == "tcp" || tr == "doh" || tr == "dohs" || tr == "doh+http" {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(ep.URL))
	for _, prefix := range []string{"tcp://", "doh://", "dohs://", "doh+http://"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

func endpointUsesWSStyle(ep endpointState) bool {
	tr := strings.ToLower(strings.TrimSpace(ep.Transport))
	if tr == "ws" || tr == "wss" {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(ep.URL))
	return strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://")
}

// applyShapingDirective applies one in-band canary directive. It returns a
// ShapingProbeResult control message only when the directive can be rejected
// immediately (invalid spec/gate key or unsupported carrier).
func (c *implantClient) applyShapingDirective(dir *pb.ShapingProfileDirective, logger *slog.Logger) *pb.ControlMessage {
	if dir == nil {
		return nil
	}
	action := strings.ToUpper(strings.TrimSpace(dir.GetAction()))
	rolloutID := strings.TrimSpace(dir.GetRolloutId())
	profileID := strings.TrimSpace(dir.GetProfileId())
	version := dir.GetVersion()
	switch action {
	case "STAGE":
		if c.stagedShaping != nil && c.stagedShaping.rolloutID == rolloutID &&
			c.stagedShaping.profileID == profileID && c.stagedShaping.version == version {
			logger.Info("shaping canary stage duplicate ignored", "rollout_id", rolloutID, "profile", profileID, "version", version)
			return nil
		}
		if dir.GetListenerId() != "" && c.cfg.ListenerID != "" && dir.GetListenerId() != c.cfg.ListenerID {
			msg := fmt.Sprintf("listener mismatch: directive=%s implant=%s", dir.GetListenerId(), c.cfg.ListenerID)
			return shapingProbeControl(rolloutID, profileID, version, false, 0, msg, "E_PROFILE_INVALID", 0)
		}
		spec, err := shaping.Parse([]byte(dir.GetSpecJson()))
		if err != nil {
			return shapingProbeControl(rolloutID, profileID, version, false, 0, err.Error(), "E_PROFILE_INVALID", 0)
		}
		if len(dir.GetGateKey()) == 0 {
			return shapingProbeControl(rolloutID, profileID, version, false, 0, "directive missing listener gate key", "E_PROFILE_INVALID", 0)
		}
		ep := c.currentEndpoint()
		if !endpointSupportsShapingProbe(ep) {
			return shapingProbeControl(rolloutID, profileID, version, false, 0,
				fmt.Sprintf("carrier %q does not support shaped canary probes", ep.Transport), "E_PROFILE_UNSUPPORTED", 0)
		}
		if endpointUsesWSStyle(ep) {
			if !spec.MethodAllowed(http.MethodGet) || len(spec.Paths) == 0 {
				return shapingProbeControl(rolloutID, profileID, version, false, 0,
					"candidate profile must allow GET on a path for shaped WebSocket probes", "E_PROFILE_UNSUPPORTED", 0)
			}
		}
		if c.candidateActive {
			c.restoreBaselineShaping()
		}
		if !c.baselineShaping.set {
			c.baselineShaping = baselineShapingState{
				set: true, profile: cloneShapingProfile(c.profile), version: c.profileVersion,
				beacon: c.beacon, edgeKey: append([]byte(nil), c.edgeKey...),
			}
		}
		maxFailures := int(dir.GetMaxFailures())
		if maxFailures <= 0 {
			maxFailures = 2
		}
		timeout := time.Duration(dir.GetProbeTimeoutMs()) * time.Millisecond
		if timeout <= 0 {
			timeout = shapingProbeDefaultTimeout
		}
		if timeout > shapingProbeMaxTimeout {
			timeout = shapingProbeMaxTimeout
		}
		if c.stagedShaping != nil {
			zeroBytes(c.stagedShaping.gateKey)
		}
		c.stagedShaping = &stagedShapingProfile{
			rolloutID: rolloutID, listenerID: dir.GetListenerId(), profileID: profileID, version: version,
			profile: spec, gateKey: append([]byte(nil), dir.GetGateKey()...), maxFailures: maxFailures,
		}
		c.probeDue = true
		c.probeRetryAfterReport = false
		c.rolloutDeadline = time.Now().Add(timeout)
		logger.Info("shaping canary profile staged", "rollout_id", rolloutID, "profile", profileID,
			"version", version, "max_failures", maxFailures)
		return nil
	case "COMMIT":
		matchesStaged := c.stagedShaping != nil &&
			(rolloutID == "" || c.stagedShaping.rolloutID == rolloutID) &&
			(profileID == "" || c.stagedShaping.profileID == profileID) &&
			(version == 0 || c.stagedShaping.version == version)
		if matchesStaged {
			if !c.candidateActive {
				c.activateStagedProfile()
			}
			c.clearRolloutState()
			logger.Info("shaping canary profile committed", "rollout_id", rolloutID, "profile", profileID, "version", version)
			return nil
		}
		// COMMIT may arrive when STAGE was already cleared locally. Adopt the
		// directive's embedded candidate directly when it is complete.
		if dir.GetSpecJson() != "" && len(dir.GetGateKey()) > 0 {
			spec, err := shaping.Parse([]byte(dir.GetSpecJson()))
			if err == nil {
				p := spec
				c.closeWSForProfileSwitch()
				c.profile = &p
				c.profileVersion = version
				c.edgeKey = append([]byte(nil), dir.GetGateKey()...)
				c.beacon = true
				c.clearRolloutState()
				logger.Info("shaping canary profile committed from directive", "rollout_id", rolloutID, "profile", profileID, "version", version)
			}
		}
		return nil
	case "ROLLBACK":
		matches := c.stagedShaping != nil &&
			(rolloutID == "" || c.stagedShaping.rolloutID == rolloutID) &&
			(profileID == "" || c.stagedShaping.profileID == profileID) &&
			(version == 0 || c.stagedShaping.version == version)
		if matches || c.candidateActive {
			c.restoreBaselineShaping()
			c.clearRolloutState()
			logger.Info("shaping canary profile rolled back", "rollout_id", rolloutID, "profile", profileID, "version", version)
		}
		return nil
	default:
		return nil
	}
}

func (c *implantClient) restoreBaselineShaping() {
	if c.baselineShaping.set {
		c.closeWSForProfileSwitch()
		if c.baselineShaping.profile != nil {
			cp := *c.baselineShaping.profile
			c.profile = &cp
		} else {
			c.profile = nil
		}
		c.profileVersion = c.baselineShaping.version
		c.beacon = c.baselineShaping.beacon
		c.edgeKey = append([]byte(nil), c.baselineShaping.edgeKey...)
	}
	c.candidateActive = false
	c.probeDue = false
	c.probeRetryAfterReport = false
	c.rolloutDeadline = time.Time{}
}

func (c *implantClient) clearRolloutState() {
	if c.stagedShaping != nil {
		zeroBytes(c.stagedShaping.gateKey)
	}
	if c.baselineShaping.edgeKey != nil {
		zeroBytes(c.baselineShaping.edgeKey)
	}
	c.stagedShaping = nil
	c.baselineShaping = baselineShapingState{}
	c.candidateActive = false
	c.probeDue = false
	c.probeRetryAfterReport = false
	c.rolloutDeadline = time.Time{}
}

// activateStagedProfile switches the active shaping configuration to the
// staged candidate while retaining the baseline snapshot for rollback.
func (c *implantClient) activateStagedProfile() bool {
	st := c.stagedShaping
	if st == nil {
		return false
	}
	if !c.baselineShaping.set {
		c.baselineShaping = baselineShapingState{
			set: true, profile: cloneShapingProfile(c.profile), version: c.profileVersion,
			beacon: c.beacon, edgeKey: append([]byte(nil), c.edgeKey...),
		}
	}
	c.closeWSForProfileSwitch()
	p := st.profile
	c.profile = &p
	c.profileVersion = st.version
	c.edgeKey = append([]byte(nil), st.gateKey...)
	c.beacon = true
	c.candidateActive = true
	return true
}

// finishProbeFailure restores the baseline after a failed candidate probe,
// queues the failure report, and schedules a retry (or clears local staging
// once max_failures attempts were spent; the Teamserver then auto-rolls back).
func (c *implantClient) finishProbeFailure(status int, errMsg, errCode string) *pb.ControlMessage {
	report := c.probeReportForStaged(false, status, errMsg, errCode)
	st := c.stagedShaping
	attempts := 0
	maxFailures := 0
	if st != nil {
		attempts = st.attempts
		maxFailures = st.maxFailures
	}
	c.restoreBaselineShaping()
	if st == nil || attempts >= maxFailures {
		c.clearRolloutState()
	} else {
		c.probeRetryAfterReport = true
	}
	return report
}

// pollProbe sends one poll bundle using the currently active (candidate)
// shaping configuration without mapping non-200 statuses to errTransportLost,
// so a blocked candidate can be reported and rolled back cleanly.
func (c *implantClient) pollProbe(ctx context.Context, bundle *pb.FrameBundle) (*pb.FrameBundle, int, error) {
	if c.send == nil || c.recv == nil || c.transportID == "" {
		return nil, 0, errors.New("implant: probe transport not established")
	}
	plain, err := wire.EncodeFrameBundle(bundle)
	if err != nil {
		return nil, 0, err
	}
	c.sendSeq++
	ct, err := noisechan.Seal(c.send, c.sendSeq, plain)
	if err != nil {
		return nil, 0, err
	}
	reqBytes, err := proto.Marshal(&pb.SealedEnvelope{KeyEpoch: c.epoch, Sequence: c.sendSeq, Ciphertext: ct})
	if err != nil {
		return nil, 0, err
	}
	data, status, err := c.post(ctx, "/v1/poll", reqBytes, map[string]string{"X-CS-Transport": c.transportID}, c.transportID)
	if err != nil {
		return nil, status, fmt.Errorf("implant: probe post: %w", err)
	}
	c.bytesSinceRekey += uint64(len(reqBytes)) + uint64(len(data))
	if status != http.StatusOK {
		return nil, status, fmt.Errorf("implant: probe rejected: status %d: %s", status, snippet(data))
	}
	var env pb.SealedEnvelope
	if err := proto.Unmarshal(data, &env); err != nil {
		return nil, status, fmt.Errorf("implant: unmarshal probe envelope: %w", err)
	}
	if env.GetSequence() <= c.lastRecvSeq {
		return nil, status, errors.New("implant: replayed probe response")
	}
	respPlain, err := noisechan.Open(c.recv, env.GetSequence(), env.GetCiphertext())
	if err != nil {
		return nil, status, err
	}
	c.lastRecvSeq = env.GetSequence()
	resp, err := wire.DecodeFrameBundle(respPlain)
	if err != nil {
		return nil, status, err
	}
	return resp, status, nil
}
