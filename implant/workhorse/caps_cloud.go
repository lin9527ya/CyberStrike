package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/cloudmeta"
)

// runCloudMetadata queries the host's cloud instance metadata service (AWS
// IMDSv2/v1, GCP or Azure) using bounded, redirect-free HTTP requests. The
// endpoint override is restricted to loopback/link-local/metadata hosts.
func runCloudMetadata(ctx context.Context, params map[string]json.RawMessage) (capabilityResult, error) {
	allowed := map[string]bool{"provider": true, "endpoint": true, "timeout_ms": true}
	for key := range params {
		if !allowed[key] {
			return capabilityResult{}, fmt.Errorf("%w: unknown param %q", errInvalidParams, key)
		}
	}
	provider, err := stringParam(params, "provider", cloudmeta.DefaultProvider)
	if err != nil {
		return capabilityResult{}, err
	}
	provider, ok := cloudmeta.ValidProvider(provider)
	if !ok {
		return capabilityResult{}, fmt.Errorf("%w: provider must be one of auto, aws, gcp, azure", errInvalidParams)
	}
	endpoint, err := stringParam(params, "endpoint", "")
	if err != nil {
		return capabilityResult{}, err
	}
	base, err := cloudmeta.ValidateEndpoint(endpoint)
	if err != nil {
		return capabilityResult{}, fmt.Errorf("%w: %v", errInvalidParams, err)
	}
	timeoutMS, err := int64Param(params, "timeout_ms", cloudmeta.DefaultTimeoutMS)
	if err != nil {
		return capabilityResult{}, err
	}
	if timeoutMS < cloudmeta.MinTimeoutMS || timeoutMS > cloudmeta.MaxTimeoutMS {
		return capabilityResult{}, fmt.Errorf("%w: timeout_ms must be in [%d,%d]",
			errInvalidParams, cloudmeta.MinTimeoutMS, cloudmeta.MaxTimeoutMS)
	}
	if err := ctx.Err(); err != nil {
		return capabilityResult{}, err
	}
	result, err := cloudmeta.Collect(ctx, provider, base, time.Duration(timeoutMS)*time.Millisecond)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return capabilityResult{}, err
		}
		// Keep internal failures deterministic without echoing response bodies
		// (which could contain ambient metadata).
		return capabilityResult{}, fmt.Errorf("cloud metadata: %s", strings.TrimSpace(err.Error()))
	}
	return bytesPayloadResult("cloud_metadata", result)
}
