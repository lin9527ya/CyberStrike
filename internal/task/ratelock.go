package task

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/cyberstrike/cyberstrike/internal/capability"
)

var (
	// ErrTargetRateLockHeld rejects a task whose capability lock key is held by
	// another operator (mutual exclusion for noisy/auth actions).
	ErrTargetRateLockHeld = errors.New("task: target rate lock held by another holder")
	// ErrTargetRateLockExceeded rejects a task when the active lock's request
	// budget for the current window is exhausted.
	ErrTargetRateLockExceeded = errors.New("task: target rate lock request budget exhausted")
)

const maxTargetRateLockKeyLen = 512

// TargetRateLockKey formats the canonical lock key for one capability param.
// Operators acquire the same key via AcquireTargetRateLock (for example
// "target=10.0.0.5" for linux.port_check).
func TargetRateLockKey(name, value string) string {
	return strings.TrimSpace(name) + "=" + strings.TrimSpace(value)
}

// TargetRateLockKeys derives the sorted, deduplicated lock keys declared by a
// capability's runtime_semantics.target_locks from the task params. Only
// scalar string/number/bool params participate; missing or non-scalar values
// simply produce no key.
func TargetRateLockKeys(capDesc capability.Builtin, paramsJSON []byte) []string {
	if len(capDesc.RuntimeTargetLocks) == 0 {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(paramsJSON, &raw); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, name := range capDesc.RuntimeTargetLocks {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		value, ok := raw[name]
		if !ok {
			continue
		}
		scalar := scalarParamValue(value)
		if scalar == "" {
			continue
		}
		key := TargetRateLockKey(name, scalar)
		if len(key) > maxTargetRateLockKeyLen || seen[key] {
			continue
		}
		seen[key] = true
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func scalarParamValue(raw json.RawMessage) string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

// consumeTargetLocksTx enforces and accounts target rate locks inside the
// task creation transaction. A lock row only restricts tasks while it exists
// and is unexpired: the lock holder may submit up to max_req_per_window tasks
// per window_seconds; another actor is rejected with ErrTargetRateLockHeld.
// No row means unrestricted. Expired rows are removed lazily.
func consumeTargetLocksTx(ctx context.Context, tx *sql.Tx, capDesc capability.Builtin, paramsJSON []byte, holderID string, nowMs int64) error {
	keys := TargetRateLockKeys(capDesc, paramsJSON)
	for _, key := range keys {
		var rowHolder string
		var windowStart, expires int64
		var count, maxReq, windowSec uint32
		err := tx.QueryRowContext(ctx, `
SELECT active_holder_id, window_start_at, window_req_count, max_req_per_window, window_seconds, expires_at
FROM target_rate_locks WHERE lock_key = ?`, key).
			Scan(&rowHolder, &windowStart, &count, &maxReq, &windowSec, &expires)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return fmt.Errorf("task: load target rate lock %q: %w", key, err)
		}
		if expires > 0 && expires <= nowMs {
			if _, err := tx.ExecContext(ctx, `DELETE FROM target_rate_locks WHERE lock_key = ? AND expires_at <= ?`, key, nowMs); err != nil {
				return fmt.Errorf("task: expire target rate lock %q: %w", key, err)
			}
			continue
		}
		if holderID == "" || rowHolder != holderID {
			return fmt.Errorf("%w: lock %q is held by %q", ErrTargetRateLockHeld, key, rowHolder)
		}
		if windowSec == 0 {
			windowSec = 60
		}
		if windowStart <= 0 || nowMs-windowStart >= int64(windowSec)*1000 {
			windowStart = nowMs
			count = 0
		}
		if maxReq > 0 && count >= maxReq {
			return fmt.Errorf("%w: lock %q allows %d requests per %ds", ErrTargetRateLockExceeded, key, maxReq, windowSec)
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE target_rate_locks SET window_start_at = ?, window_req_count = ? WHERE lock_key = ?`,
			windowStart, count+1, key); err != nil {
			return fmt.Errorf("task: account target rate lock %q: %w", key, err)
		}
	}
	return nil
}
