package oob

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ChunkBackend optionally stores OOB ciphertext chunks outside the local
// Teamserver filesystem. The default nil backend keeps the existing local
// persistent hub. With a remote backend, Workhorse still PUTs to the usual
// /oob/<transfer>/<index> bearer-token endpoint; the hub answers 307 with a
// short-lived presigned PUT URL so ciphertext uploads go directly to object
// storage. Server-side FetchChunks pulls the objects back with signed S3 API
// requests. The transfer key never leaves the control channel / implant, so
// object storage only ever sees XChaCha20-Poly1305 ciphertext.
type ChunkBackend interface {
	Name() string
	PresignPut(ctx context.Context, transferID string, index uint32, ttl time.Duration) (string, error)
	Get(ctx context.Context, transferID string, index uint32) ([]byte, error)
	DeleteTransfer(ctx context.Context, transferID string, chunkCount int) error
}

// S3Options configures an S3-compatible (AWS S3 / MinIO / OSS S3 gateway /
// Ceph RGW) object storage backend using AWS Signature Version 4 and the
// standard library HTTP client only.
type S3Options struct {
	Endpoint     string
	Bucket       string
	Region       string
	AccessKey    string
	SecretKey    string
	SessionToken string
	Prefix       string
	// PathStyle selects endpoint/bucket/key addressing (true, recommended for
	// MinIO and custom endpoints); false uses bucket.endpoint/key.
	PathStyle  bool
	HTTPClient *http.Client
}

// S3Backend is a ChunkBackend backed by an S3-compatible object store.
type S3Backend struct {
	endpoint     *url.URL
	bucket       string
	region       string
	accessKey    string
	secretKey    string
	sessionToken string
	prefix       string
	pathStyle    bool
	client       *http.Client
	Now          func() time.Time
}

var (
	errS3Config = errors.New("oob s3: invalid configuration")
	errS3Object = errors.New("oob s3: object request failed")
)

func validBucketName(bucket string) bool {
	if len(bucket) < 1 || len(bucket) > 63 {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func validS3Prefix(prefix string) bool {
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c == '/') {
			return false
		}
	}
	return !strings.HasPrefix(prefix, "/") && !strings.Contains(prefix, "..")
}

// NewS3Backend validates options and builds a signer/client wrapper. The
// secret key is retained in memory only and never logged or exposed.
func NewS3Backend(opts S3Options) (*S3Backend, error) {
	rawEndpoint := strings.TrimSpace(opts.Endpoint)
	if rawEndpoint == "" {
		return nil, fmt.Errorf("%w: endpoint required", errS3Config)
	}
	u, err := url.Parse(rawEndpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%w: endpoint must be an absolute http(s) URL", errS3Config)
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: endpoint must not include path/query/fragment", errS3Config)
	}
	bucket := strings.TrimSpace(opts.Bucket)
	if !validBucketName(bucket) {
		return nil, fmt.Errorf("%w: invalid bucket name", errS3Config)
	}
	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = "us-east-1"
	}
	if strings.TrimSpace(opts.AccessKey) == "" || strings.TrimSpace(opts.SecretKey) == "" {
		return nil, fmt.Errorf("%w: access_key and secret_key are required", errS3Config)
	}
	prefix := strings.Trim(strings.TrimSpace(opts.Prefix), "/")
	if prefix != "" {
		if !validS3Prefix(prefix) {
			return nil, fmt.Errorf("%w: prefix contains unsupported characters", errS3Config)
		}
		prefix += "/"
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	u.Path = ""
	u.RawPath = ""
	return &S3Backend{
		endpoint: u, bucket: bucket, region: region,
		accessKey: strings.TrimSpace(opts.AccessKey), secretKey: strings.TrimSpace(opts.SecretKey),
		sessionToken: strings.TrimSpace(opts.SessionToken), prefix: prefix,
		pathStyle: opts.PathStyle, client: client, Now: func() time.Time { return time.Now().UTC() },
	}, nil
}

func (b *S3Backend) Name() string { return "s3" }

func (b *S3Backend) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func (b *S3Backend) objectKey(transferID string, index uint32) string {
	return b.prefix + transferID + "/chunk-" + strconv.FormatUint(uint64(index), 10) + ".bin"
}

// hostAndPath returns the request host and canonical URI path (already using
// only unreserved characters from validated bucket/prefix/transfer id).
func (b *S3Backend) hostAndPath(key string) (host, canonicalURI string) {
	if b.pathStyle {
		return b.endpoint.Host, "/" + b.bucket + "/" + key
	}
	host = b.bucket + "." + b.endpoint.Host
	return host, "/" + key
}

func awsURIEncode(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			sb.WriteByte(c)
			continue
		}
		sb.WriteString(fmt.Sprintf("%%%02X", c))
	}
	return sb.String()
}

func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (b *S3Backend) scope(date string) string {
	return date + "/" + b.region + "/s3/aws4_request"
}

func (b *S3Backend) signingKey(date string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+b.secretKey), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(b.region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func (b *S3Backend) signature(now time.Time, method, canonicalURI, canonicalQueryStr, canonicalHeaders, signedHeaders, payloadHash string) (amzDate, scope, sig string) {
	amzDate = now.Format("20060102T150405Z")
	date := now.Format("20060102")
	scope = b.scope(date)
	canonicalRequest := strings.Join([]string{
		method, canonicalURI, canonicalQueryStr, canonicalHeaders, signedHeaders, payloadHash,
	}, "\n")
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256", amzDate, scope, sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	sig = hex.EncodeToString(hmacSHA256(b.signingKey(date), []byte(stringToSign)))
	return amzDate, scope, sig
}

// PresignPut builds a SigV4 query-authenticated PUT URL for one chunk object.
func (b *S3Backend) PresignPut(ctx context.Context, transferID string, index uint32, ttl time.Duration) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	if !validTransferID(transferID) {
		return "", fmt.Errorf("%w: invalid transfer id", errS3Config)
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	if ttl > 7*24*time.Hour {
		ttl = 7 * 24 * time.Hour
	}
	now := b.now()
	key := b.objectKey(transferID, index)
	host, canonicalURI := b.hostAndPath(key)
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	scope := b.scope(date)
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", b.accessKey+"/"+scope)
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.FormatInt(int64(ttl/time.Second), 10))
	q.Set("X-Amz-SignedHeaders", "host")
	if b.sessionToken != "" {
		q.Set("X-Amz-Security-Token", b.sessionToken)
	}
	canonicalHeaders := "host:" + host + "\n"
	_, _, sig := b.signature(now, http.MethodPut, canonicalURI, canonicalQuery(q), canonicalHeaders, "host", "UNSIGNED-PAYLOAD")
	q.Set("X-Amz-Signature", sig)
	scheme := b.endpoint.Scheme
	return scheme + "://" + host + canonicalURI + "?" + canonicalQuery(q), nil
}

func (b *S3Backend) do(ctx context.Context, method, key string, body []byte) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, canonicalURI := b.hostAndPath(key)
	now := b.now()
	amzDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	scope := b.scope(date)
	payloadHash := sha256Hex(body)
	headers := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if b.sessionToken != "" {
		headers["x-amz-security-token"] = b.sessionToken
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headers[k]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")
	_, _, sig := b.signature(now, method, canonicalURI, "", canonicalHeaders.String(), signedHeaders, payloadHash)
	reqURL := b.endpoint.Scheme + "://" + host + canonicalURI
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, reader)
	if err != nil {
		return nil, err
	}
	req.Host = host
	for k, v := range headers {
		if k == "host" {
			continue
		}
		req.Header.Set(k, v)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+b.accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+sig)
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}
	return b.client.Do(req)
}

// Get fetches one ciphertext chunk with a signed S3 GET request.
func (b *S3Backend) Get(ctx context.Context, transferID string, index uint32) ([]byte, error) {
	if !validTransferID(transferID) {
		return nil, fmt.Errorf("%w: invalid transfer id", errS3Config)
	}
	resp, err := b.do(ctx, http.MethodGet, b.objectKey(transferID, index), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%w: GET status %d", errS3Object, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(MaxChunkLen)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxChunkLen {
		return nil, fmt.Errorf("%w: object exceeds max chunk length", errS3Object)
	}
	return data, nil
}

// DeleteTransfer deletes every chunk object for a transfer (best-effort per
// object; 404 is treated as already deleted).
func (b *S3Backend) DeleteTransfer(ctx context.Context, transferID string, chunkCount int) error {
	if !validTransferID(transferID) {
		return fmt.Errorf("%w: invalid transfer id", errS3Config)
	}
	if chunkCount < 0 || chunkCount > 16384 {
		return fmt.Errorf("%w: chunk count %d out of range", errS3Config, chunkCount)
	}
	var firstErr error
	for i := 0; i < chunkCount; i++ {
		resp, err := b.do(ctx, http.MethodDelete, b.objectKey(transferID, uint32(i)), nil)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
			if firstErr == nil {
				firstErr = fmt.Errorf("%w: DELETE status %d", errS3Object, resp.StatusCode)
			}
		}
	}
	return firstErr
}
