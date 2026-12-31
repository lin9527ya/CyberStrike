package main

import (
	"os"
	"testing"
)

// TestMain lets the BOF isolation tests spawn this test binary as the
// isolated worker (CS_WORKHORSE_BOF_HELPER=1) before the test framework runs.
func TestMain(m *testing.M) {
	if maybeRunBOFHelper() {
		os.Exit(0)
	}
	os.Exit(m.Run())
}
