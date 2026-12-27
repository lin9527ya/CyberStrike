package main

import (
	"errors"
	"fmt"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

// runSelfTest is the builder sandbox's network-free functional smoke test. It
// validates the embedded config/keys and runs two local native capabilities.
func runSelfTest(cfg provision.ImplantConfig) error {
	if labFault == "crash" {
		panic("simulated over-mutation crash in self-test")
	}
	if _, err := cfg.StaticKey(); err != nil {
		return fmt.Errorf("static key: %w", err)
	}
	if _, err := cfg.PeerStatic(); err != nil {
		return fmt.Errorf("peer static key: %w", err)
	}
	if cfg.Edge != nil {
		key, err := cfg.EdgeGateKey()
		if err != nil {
			return err
		}
		clear(key)
	}
	ring := newExecutedRing(8)
	for _, capabilityID := range []string{"linux.whoami", "linux.hostname"} {
		res := executeTask("self-test-"+capabilityID, capabilityID, []byte(`{}`))
		if res.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
			return fmt.Errorf("%s failed: %s %s", capabilityID, res.GetErrorCode().String(), res.GetDetail())
		}
		if len(res.GetPayload()) == 0 {
			return fmt.Errorf("%s returned empty payload", capabilityID)
		}
		ring.Put(res)
	}
	if ring.Get("self-test-linux.whoami") == nil {
		return errors.New("executed-task ring did not retain self-test result")
	}
	return nil
}
