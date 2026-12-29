package task

import (
	"testing"

	"github.com/cyberstrike/cyberstrike/internal/capability"
)

func capabilityLookupForTest(t *testing.T, id string) capability.Builtin {
	t.Helper()
	b, ok := capability.Lookup(id)
	if !ok {
		t.Fatalf("capability %q not found", id)
	}
	return b
}
