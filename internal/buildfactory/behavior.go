package buildfactory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/cyberstrike/cyberstrike/internal/sandbox"
)

// RunBehaviorCheck turns one isolated sandbox execution into the structured
// behavior-verification scorecard entry: expected markers, forbidden markers,
// wall-clock budget and a deterministic digest of stdout for lineage.
func RunBehaviorCheck(res sandbox.Result, spec VerificationSpec, summary, templateName string) Check {
	expected := spec.BehaviorExpectedMarkers()
	forbidden := spec.BehaviorForbiddenMarkers()
	combined := string(res.Stdout) + "\n" + string(res.Stderr)
	missing := []string{}
	for _, marker := range expected {
		if !strings.Contains(combined, marker) {
			missing = append(missing, marker)
		}
	}
	forbiddenHit := []string{}
	for _, marker := range forbidden {
		if strings.Contains(combined, marker) {
			forbiddenHit = append(forbiddenHit, marker)
		}
	}
	duration := res.Duration.Milliseconds()
	tooSlow := spec.Behavior.MaxDurationMS > 0 && duration > int64(spec.Behavior.MaxDurationMS)
	sum := sha256.Sum256(res.Stdout)
	evidence := map[string]any{
		"exit_code": res.ExitCode, "timed_out": res.TimedOut,
		"duration_ms": duration, "stdout_bytes": len(res.Stdout), "stderr_bytes": len(res.Stderr),
		"stdout_sha256": hex.EncodeToString(sum[:]), "network_namespace": res.NetworkNS,
		"rlimits": res.RlimitsApplied, "mutation": summary, "template": templateName,
		"markers_expected": len(expected), "markers_missing": missing,
		"forbidden_hit": forbiddenHit,
	}
	reasons := []string{}
	if res.StartError != "" {
		reasons = append(reasons, "start: "+res.StartError)
	}
	if res.TimedOut {
		reasons = append(reasons, "timed out")
	}
	if res.ExitCode != 0 {
		reasons = append(reasons, fmt.Sprintf("exit code %d", res.ExitCode))
	}
	if len(missing) > 0 {
		reasons = append(reasons, "missing expected marker(s): "+strings.Join(missing, ", "))
	}
	if len(forbiddenHit) > 0 {
		reasons = append(reasons, "forbidden marker(s) observed: "+strings.Join(forbiddenHit, ", "))
	}
	if tooSlow {
		reasons = append(reasons, fmt.Sprintf("duration %dms exceeds budget %dms", duration, spec.Behavior.MaxDurationMS))
	}
	if len(reasons) > 0 {
		return Check{ID: "verification.behavior", Status: "FAIL", Detail: strings.Join(reasons, "; "), Evidence: evidence}
	}
	return Check{ID: "verification.behavior", Status: "PASS",
		Detail: fmt.Sprintf("behavior verified: %d marker(s), exit=0, %dms", len(expected), duration), Evidence: evidence}
}

// BehaviorExpectedMarkers returns the effective expected markers (default
// "self-test ok" for both workhorse and native templates).
func (s VerificationSpec) BehaviorExpectedMarkers() []string {
	if len(s.Behavior.ExpectedMarkers) > 0 {
		out := make([]string, 0, len(s.Behavior.ExpectedMarkers))
		for _, m := range s.Behavior.ExpectedMarkers {
			if strings.TrimSpace(m) != "" {
				out = append(out, m)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"self-test ok"}
}

// BehaviorForbiddenMarkers returns the configured forbidden output markers.
func (s VerificationSpec) BehaviorForbiddenMarkers() []string {
	out := make([]string, 0, len(s.Behavior.ForbiddenMarkers))
	for _, m := range s.Behavior.ForbiddenMarkers {
		if strings.TrimSpace(m) != "" {
			out = append(out, m)
		}
	}
	return out
}
