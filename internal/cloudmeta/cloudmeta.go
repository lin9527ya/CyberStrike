// Package cloudmeta implements bounded, SSRF-resistant cloud instance metadata
// probing for the linux.cloud_metadata capability. It only contacts loopback,
// link-local or the well-known metadata hostnames (or an explicit endpoint
// restricted to those hosts) with redirects disabled and strict response-size
// limits.
package cloudmeta

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultProvider  = "auto"
	DefaultTimeoutMS = 2000
	MinTimeoutMS     = 50
	MaxTimeoutMS     = 10000
	MaxEndpointLen   = 512
	maxResponseBytes = 64 << 10
)

var providers = []string{"aws", "gcp", "azure"}

// ValidProvider normalizes and validates a provider name ("auto", "aws",
// "gcp" or "azure"). An empty value means auto.
func ValidProvider(raw string) (string, bool) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return DefaultProvider, true
	}
	for _, known := range []string{DefaultProvider, "aws", "gcp", "azure"} {
		if p == known {
			return p, true
		}
	}
	return "", false
}

// ValidateEndpoint validates an optional base endpoint override and returns it
// trimmed of a trailing slash. Empty input is valid and returns "". Only
// http(s) URLs without userinfo/query/fragment/path prefix and whose host is
// loopback, link-local, localhost or a cloud metadata hostname are accepted.
func ValidateEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > MaxEndpointLen {
		return "", fmt.Errorf("endpoint exceeds %d characters", MaxEndpointLen)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("endpoint is not a valid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("endpoint scheme must be http or https")
	}
	if u.User != nil {
		return "", fmt.Errorf("endpoint must not contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("endpoint must not contain query or fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("endpoint must not contain a path prefix")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("endpoint host is required")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("endpoint port is invalid")
		}
	}
	if !allowedHost(host) {
		return "", fmt.Errorf("endpoint host %q is not a loopback, link-local or cloud metadata host", host)
	}
	u.Scheme = scheme
	u.Path = ""
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func allowedHost(host string) bool {
	if host == "localhost" || host == "metadata.google.internal" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	return ip.Equal(net.ParseIP("fd00:ec2::254"))
}

func defaultEndpoint(provider string) string {
	return "http://169.254.169.254"
}

// Collect queries the requested provider metadata endpoints and returns a
// structured result map. The overall operation is bounded by timeout.
func Collect(ctx context.Context, provider, endpoint string, timeout time.Duration) (map[string]any, error) {
	prov, ok := ValidProvider(provider)
	if !ok {
		return nil, fmt.Errorf("unsupported cloud metadata provider %q", provider)
	}
	base, err := ValidateEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if timeout < MinTimeoutMS*time.Millisecond || timeout > MaxTimeoutMS*time.Millisecond {
		return nil, fmt.Errorf("timeout_ms must be in [%d,%d]", MinTimeoutMS, MaxTimeoutMS)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("cloud metadata redirect refused")
		},
	}
	if prov != DefaultProvider {
		b := base
		if b == "" {
			b = defaultEndpoint(prov)
		}
		return collectOne(ctx, client, prov, b)
	}
	var errs []string
	for _, candidate := range providers {
		b := base
		if b == "" {
			b = defaultEndpoint(candidate)
		}
		result, err := collectOne(ctx, client, candidate, b)
		if err == nil {
			return result, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("cloud metadata: %w", ctx.Err())
		}
		errs = append(errs, candidate+": "+err.Error())
	}
	return nil, fmt.Errorf("cloud metadata auto-detect failed: %s", strings.Join(errs, "; "))
}

func collectOne(ctx context.Context, client *http.Client, provider, base string) (map[string]any, error) {
	switch provider {
	case "aws":
		return collectAWS(ctx, client, base)
	case "gcp":
		return collectGCP(ctx, client, base)
	case "azure":
		return collectAzure(ctx, client, base)
	default:
		return nil, fmt.Errorf("unsupported provider %q", provider)
	}
}

func doRequest(ctx context.Context, client *http.Client, method, target string, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, err
	}
	if len(data) > maxResponseBytes {
		return 0, nil, fmt.Errorf("response exceeds %d bytes", maxResponseBytes)
	}
	return resp.StatusCode, data, nil
}

func validRoleName(role string) bool {
	if len(role) == 0 || len(role) > 128 {
		return false
	}
	for _, r := range role {
		if r > 0x7f || r <= 0x20 {
			return false
		}
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("+=,.@_-", r)) {
			return false
		}
	}
	return true
}

func collectAWS(ctx context.Context, client *http.Client, base string) (map[string]any, error) {
	token := ""
	status, body, err := doRequest(ctx, client, http.MethodPut, base+"/latest/api/token",
		map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "21600"})
	if err != nil {
		return nil, fmt.Errorf("aws token: %w", err)
	}
	if status == http.StatusOK {
		t := strings.TrimSpace(string(body))
		if t == "" || len(t) > 4096 {
			return nil, errors.New("aws token invalid")
		}
		token = t
	}
	headers := map[string]string{"Accept": "text/plain"}
	if token != "" {
		headers["X-aws-ec2-metadata-token"] = token
	}
	instanceID := ""
	status, body, err = doRequest(ctx, client, http.MethodGet, base+"/latest/meta-data/instance-id", headers)
	if err != nil {
		return nil, fmt.Errorf("aws instance-id: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("aws metadata status %d", status)
	}
	instanceID = strings.TrimSpace(string(body))
	if instanceID == "" || len(instanceID) > 256 {
		return nil, errors.New("aws instance-id invalid")
	}
	availabilityZone := ""
	status, body, err = doRequest(ctx, client, http.MethodGet, base+"/latest/meta-data/placement/availability-zone", headers)
	if err == nil && status == http.StatusOK {
		availabilityZone = strings.TrimSpace(string(body))
		if len(availabilityZone) > 256 {
			availabilityZone = ""
		}
	}
	role := ""
	status, body, err = doRequest(ctx, client, http.MethodGet, base+"/latest/meta-data/iam/security-credentials/", headers)
	if err != nil {
		return nil, fmt.Errorf("aws role list: %w", err)
	}
	var credentials map[string]any
	credentialsPresent := false
	switch status {
	case http.StatusOK:
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				role = line
				break
			}
		}
		if role != "" {
			if !validRoleName(role) {
				return nil, errors.New("aws role name invalid")
			}
			status, body, err = doRequest(ctx, client, http.MethodGet,
				base+"/latest/meta-data/iam/security-credentials/"+role, headers)
			if err != nil {
				return nil, fmt.Errorf("aws role credentials: %w", err)
			}
			if status != http.StatusOK {
				return nil, fmt.Errorf("aws role credentials status %d", status)
			}
			var doc map[string]any
			if err := json.Unmarshal(body, &doc); err != nil {
				return nil, errors.New("aws role credentials invalid JSON")
			}
			str := func(key string) string {
				v, _ := doc[key].(string)
				return v
			}
			credentials = map[string]any{
				"access_key_id":     str("AccessKeyId"),
				"secret_access_key": str("SecretAccessKey"),
				"session_token":     str("Token"),
				"token_type":        str("Type"),
				"expiration":        str("Expiration"),
				"code":              str("Code"),
			}
			credentialsPresent = true
		}
	case http.StatusNotFound:
	default:
		return nil, fmt.Errorf("aws role list status %d", status)
	}
	result := map[string]any{
		"supported":           true,
		"provider":            "aws",
		"endpoint":            base,
		"instance_id":         instanceID,
		"availability_zone":   availabilityZone,
		"role":                role,
		"credentials_present": credentialsPresent,
	}
	if credentialsPresent {
		result["credentials"] = credentials
	}
	return result, nil
}

func collectGCP(ctx context.Context, client *http.Client, base string) (map[string]any, error) {
	headers := map[string]string{"Metadata-Flavor": "Google"}
	status, body, err := doRequest(ctx, client, http.MethodGet, base+"/computeMetadata/v1/instance/id", headers)
	if err != nil {
		return nil, fmt.Errorf("gcp instance-id: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("gcp metadata status %d", status)
	}
	instanceID := strings.TrimSpace(string(body))
	if instanceID == "" || len(instanceID) > 256 {
		return nil, errors.New("gcp instance-id invalid")
	}
	zone := ""
	status, body, err = doRequest(ctx, client, http.MethodGet, base+"/computeMetadata/v1/instance/zone", headers)
	if err == nil && status == http.StatusOK {
		z := strings.TrimSpace(string(body))
		if idx := strings.LastIndex(z, "/"); idx >= 0 {
			z = z[idx+1:]
		}
		if len(z) <= 128 {
			zone = z
		}
	}
	serviceAccount := ""
	status, body, err = doRequest(ctx, client, http.MethodGet,
		base+"/computeMetadata/v1/instance/service-accounts/default/email", headers)
	if err == nil && status == http.StatusOK {
		email := strings.TrimSpace(string(body))
		if len(email) <= 256 {
			serviceAccount = email
		}
	}
	credentialsPresent := false
	var credentials map[string]any
	status, body, err = doRequest(ctx, client, http.MethodGet,
		base+"/computeMetadata/v1/instance/service-accounts/default/token", headers)
	if err != nil {
		return nil, fmt.Errorf("gcp token: %w", err)
	}
	switch status {
	case http.StatusOK:
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, errors.New("gcp token invalid JSON")
		}
		accessToken, _ := doc["access_token"].(string)
		tokenType, _ := doc["token_type"].(string)
		expiresIn := int64(0)
		switch v := doc["expires_in"].(type) {
		case float64:
			expiresIn = int64(v)
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				expiresIn = n
			}
		}
		if accessToken != "" {
			credentialsPresent = true
			credentials = map[string]any{
				"access_token": accessToken,
				"expires_in":   expiresIn,
				"token_type":   tokenType,
			}
		}
	case http.StatusForbidden, http.StatusNotFound:
	default:
		return nil, fmt.Errorf("gcp token status %d", status)
	}
	result := map[string]any{
		"supported":           true,
		"provider":            "gcp",
		"endpoint":            base,
		"instance_id":         instanceID,
		"zone":                zone,
		"service_account":     serviceAccount,
		"credentials_present": credentialsPresent,
	}
	if credentialsPresent {
		result["credentials"] = credentials
	}
	return result, nil
}

func flexString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		return ""
	}
}

func collectAzure(ctx context.Context, client *http.Client, base string) (map[string]any, error) {
	headers := map[string]string{"Metadata": "true"}
	status, body, err := doRequest(ctx, client, http.MethodGet,
		base+"/metadata/instance/compute?api-version=2021-02-01&format=json", headers)
	if err != nil {
		return nil, fmt.Errorf("azure instance: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("azure metadata status %d", status)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, errors.New("azure instance invalid JSON")
	}
	str := func(key string) string {
		v, _ := doc[key].(string)
		return v
	}
	instanceID := str("vmId")
	name := str("name")
	if instanceID == "" {
		instanceID = name
	}
	if instanceID == "" {
		return nil, errors.New("azure metadata missing vmId/name")
	}
	result := map[string]any{
		"supported":       true,
		"provider":        "azure",
		"endpoint":        base,
		"instance_id":     instanceID,
		"name":            name,
		"location":        str("location"),
		"resource_group":  str("resourceGroupName"),
		"subscription_id": str("subscriptionId"),
	}
	credentialsPresent := false
	var credentials map[string]any
	status, body, err = doRequest(ctx, client, http.MethodGet,
		base+"/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F", headers)
	if err != nil {
		return nil, fmt.Errorf("azure token: %w", err)
	}
	switch status {
	case http.StatusOK:
		var tokenDoc map[string]any
		if err := json.Unmarshal(body, &tokenDoc); err != nil {
			return nil, errors.New("azure token invalid JSON")
		}
		accessToken := flexString(tokenDoc["access_token"])
		if accessToken != "" {
			credentialsPresent = true
			credentials = map[string]any{
				"access_token":  accessToken,
				"expires_on":    flexString(tokenDoc["expires_on"]),
				"expires_in":    flexString(tokenDoc["expires_in"]),
				"token_type":    flexString(tokenDoc["token_type"]),
				"resource":      flexString(tokenDoc["resource"]),
				"refresh_token": flexString(tokenDoc["refresh_token"]),
			}
		}
	case http.StatusBadRequest, http.StatusNotFound:
	default:
		return nil, fmt.Errorf("azure token status %d", status)
	}
	result["credentials_present"] = credentialsPresent
	if credentialsPresent {
		result["credentials"] = credentials
	}
	return result, nil
}
