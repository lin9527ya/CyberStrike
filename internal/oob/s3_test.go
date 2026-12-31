package oob

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeS3 struct {
	mu            sync.Mutex
	bucket        string
	accessKey     string
	objects       map[string][]byte
	deletes       []string
	sawPresignPUT int
	sawSignedGet  int
	sawSignedDel  int
	srv           *httptest.Server
}

func newFakeS3(t *testing.T, bucket, accessKey string) *fakeS3 {
	t.Helper()
	f := &fakeS3{bucket: bucket, accessKey: accessKey, objects: map[string][]byte{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeS3) handle(w http.ResponseWriter, r *http.Request) {
	prefix := "/" + f.bucket + "/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, prefix)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodPut:
		q := r.URL.Query()
		if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" || q.Get("X-Amz-Signature") == "" ||
			!strings.HasPrefix(q.Get("X-Amz-Credential"), f.accessKey+"/") || q.Get("X-Amz-Expires") == "" {
			http.Error(w, "bad presign", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxChunkLen+1))
		if err != nil || len(body) == 0 || len(body) > MaxChunkLen {
			http.Error(w, "bad body", http.StatusRequestEntityTooLarge)
			return
		}
		f.objects[key] = body
		f.sawPresignPUT++
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential="+f.accessKey+"/") ||
			!strings.Contains(auth, "SignedHeaders=host;x-amz-content-sha256;x-amz-date") ||
			!strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "") || r.Header.Get("X-Amz-Date") == "" {
			http.Error(w, "bad auth", http.StatusForbidden)
			return
		}
		data, ok := f.objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		f.sawSignedGet++
		_, _ = w.Write(data)
	case http.MethodDelete:
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+f.accessKey+"/") {
			http.Error(w, "bad auth", http.StatusForbidden)
			return
		}
		f.deletes = append(f.deletes, key)
		delete(f.objects, key)
		f.sawSignedDel++
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	}
}

func TestS3BackendHubDirectUploadFetchReloadAndDelete(t *testing.T) {
	s3 := newFakeS3(t, "oob-bucket", "AKTEST")
	backend, err := NewS3Backend(S3Options{
		Endpoint: s3.srv.URL, Bucket: "oob-bucket", Region: "us-east-1",
		AccessKey: "AKTEST", SecretKey: "SKTEST", Prefix: "cyberstrike/oob",
		PathStyle: true, HTTPClient: s3.srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	if backend.Name() != "s3" {
		t.Fatalf("backend name = %q", backend.Name())
	}
	dir := t.TempDir()
	hub, err := OpenHubWithBackend(dir, DefaultHubOptions(), backend)
	if err != nil {
		t.Fatalf("OpenHubWithBackend: %v", err)
	}
	usage := hub.Usage()
	if !usage.Remote || usage.Backend != "s3" || !usage.Persistent {
		t.Fatalf("usage = %+v", usage)
	}
	hubSrv := httptest.NewServer(hub)
	defer hubSrv.Close()

	offer, err := hub.Offer(hubSrv.URL, 2, time.Minute)
	if err != nil {
		t.Fatalf("Offer: %v", err)
	}
	key, err := NewTransferKey()
	if err != nil {
		t.Fatal(err)
	}
	plain0 := []byte("oob plaintext chunk zero")
	plain1 := bytes.Repeat([]byte("b"), 5000)
	sealed0, err := SealChunk(key, offer.TransferID, 0, plain0)
	if err != nil {
		t.Fatal(err)
	}
	sealed1, err := SealChunk(key, offer.TransferID, 1, plain1)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a Workhorse client: PUT to the hub bearer endpoint follows the
	// 307 redirect to the presigned S3 URL while preserving the PUT body.
	client := &http.Client{Timeout: 5 * time.Second}
	for i, sealed := range [][]byte{sealed0, sealed1} {
		req, err := http.NewRequest(http.MethodPut, offer.Endpoint+"/"+string(rune('0'+i)), bytes.NewReader(sealed))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+offer.Token)
		req.Header.Set("Content-Type", "application/octet-stream")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("direct upload %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("direct upload %d final status = %d", i, resp.StatusCode)
		}
	}
	s3.mu.Lock()
	if s3.sawPresignPUT != 2 {
		s3.mu.Unlock()
		t.Fatalf("presigned PUTs = %d, want 2", s3.sawPresignPUT)
	}
	if got := s3.objects["cyberstrike/oob/"+offer.TransferID+"/chunk-0.bin"]; !bytes.Equal(got, sealed0) {
		s3.mu.Unlock()
		t.Fatalf("stored chunk0 mismatch len=%d", len(got))
	}
	s3.mu.Unlock()
	// Direct GET to the hub stays bearer-gated and fetches through the signed
	// server-side backend request.
	getReq, _ := http.NewRequest(http.MethodGet, offer.Endpoint+"/0", nil)
	getReq.Header.Set("Authorization", "Bearer "+offer.Token)
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("hub GET: %v", err)
	}
	gotDirect, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotDirect, sealed0) {
		t.Fatalf("hub GET status=%d len=%d", getResp.StatusCode, len(gotDirect))
	}
	// Bad token is rejected before any redirect/backend call.
	badReq, _ := http.NewRequest(http.MethodPut, offer.Endpoint+"/0", bytes.NewReader([]byte("x")))
	badReq.Header.Set("Authorization", "Bearer wrong")
	badClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	badResp, err := badClient.Do(badReq)
	if err != nil || badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("bad token status = %v err=%v", badResp, err)
	}
	badResp.Body.Close()

	// FetchChunks pulls both objects via signed GETs; decryption still happens
	// only on the server side with the transfer key.
	chunks, err := hub.FetchChunks(offer.TransferID, offer.Token)
	if err != nil || len(chunks) != 2 {
		t.Fatalf("FetchChunks = %d err=%v", len(chunks), err)
	}
	open0, err := OpenChunk(key, offer.TransferID, 0, chunks[0])
	if err != nil || !bytes.Equal(open0, plain0) {
		t.Fatalf("OpenChunk 0 = %q err=%v", open0, err)
	}
	open1, err := OpenChunk(key, offer.TransferID, 1, chunks[1])
	if err != nil || !bytes.Equal(open1, plain1) {
		t.Fatalf("OpenChunk 1 len=%d err=%v", len(open1), err)
	}
	s3.mu.Lock()
	if s3.sawSignedGet < 3 { // 1 hub GET + 2 FetchChunks
		s3.mu.Unlock()
		t.Fatalf("signed GETs = %d, want >= 3", s3.sawSignedGet)
	}
	s3.mu.Unlock()

	// Offer metadata survives restart while chunks stay in object storage.
	hub2, err := OpenHubWithBackend(dir, DefaultHubOptions(), backend)
	if err != nil {
		t.Fatalf("reopen hub: %v", err)
	}
	offers := hub2.ActiveOffers()
	if len(offers) != 1 || offers[0].TransferID != offer.TransferID {
		t.Fatalf("reloaded offers = %+v", offers)
	}
	reloadedChunks, err := hub2.FetchChunks(offer.TransferID, offer.Token)
	if err != nil || len(reloadedChunks) != 2 || !bytes.Equal(reloadedChunks[0], sealed0) {
		t.Fatalf("reloaded FetchChunks = %d err=%v", len(reloadedChunks), err)
	}
	hub2.DeleteTransfer(offer.TransferID)
	s3.mu.Lock()
	for i := 0; i < 2; i++ {
		objKey := "cyberstrike/oob/" + offer.TransferID + "/chunk-" + string(rune('0'+i)) + ".bin"
		if _, exists := s3.objects[objKey]; exists {
			s3.mu.Unlock()
			t.Fatalf("object %s still exists after delete", objKey)
		}
	}
	if s3.sawSignedDel < 2 {
		s3.mu.Unlock()
		t.Fatalf("signed DELETEs = %d", s3.sawSignedDel)
	}
	s3.mu.Unlock()
	if hub2.Usage().ActiveOffers != 0 {
		t.Fatalf("active offers after delete = %d", hub2.Usage().ActiveOffers)
	}
}

func TestS3BackendExpiryCleanupDeletesRemoteObjects(t *testing.T) {
	s3 := newFakeS3(t, "oob-bucket", "AKTEST")
	backend, err := NewS3Backend(S3Options{
		Endpoint: s3.srv.URL, Bucket: "oob-bucket", AccessKey: "AKTEST", SecretKey: "SKTEST",
		PathStyle: true, HTTPClient: s3.srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHubWithBackend(DefaultHubOptions(), backend)
	now := time.Unix(1_800_000_000, 0)
	hub.Now = func() time.Time { return now }
	srv := httptest.NewServer(hub)
	defer srv.Close()
	offer, err := hub.Offer(srv.URL, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodPut, offer.Endpoint+"/0", bytes.NewReader([]byte("cipher")))
	req.Header.Set("Authorization", "Bearer "+offer.Token)
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("upload status=%v err=%v", resp, err)
	}
	resp.Body.Close()
	now = now.Add(2 * time.Minute)
	if removed := hub.CleanupExpired(); removed != 1 {
		t.Fatalf("cleanup removed = %d, want 1", removed)
	}
	s3.mu.Lock()
	defer s3.mu.Unlock()
	if len(s3.objects) != 0 {
		t.Fatalf("remote objects after expiry = %d", len(s3.objects))
	}
}

func TestS3OptionsValidationAndAddressing(t *testing.T) {
	good := S3Options{Endpoint: "http://127.0.0.1:9000", Bucket: "bkt", AccessKey: "ak", SecretKey: "sk", PathStyle: true}
	backend, err := NewS3Backend(good)
	if err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}
	host, path := backend.hostAndPath("tx/chunk-0.bin")
	if host != "127.0.0.1:9000" || path != "/bkt/tx/chunk-0.bin" {
		t.Fatalf("path-style host/path = %q %q", host, path)
	}
	virtual := good
	virtual.Bucket = "my-bucket"
	virtual.PathStyle = false
	vb, err := NewS3Backend(virtual)
	if err != nil {
		t.Fatal(err)
	}
	host, path = vb.hostAndPath("tx/chunk-0.bin")
	if host != "my-bucket.127.0.0.1:9000" || path != "/tx/chunk-0.bin" {
		t.Fatalf("virtual host/path = %q %q", host, path)
	}
	if _, err := vb.PresignPut(context.Background(), "bad/id", 0, time.Minute); err == nil {
		t.Fatal("invalid transfer id accepted")
	}
	bad := []S3Options{
		{Bucket: "bkt", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "ftp://host", Bucket: "bkt", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "http://host/path", Bucket: "bkt", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "http://host", Bucket: "bad bucket", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "http://host", Bucket: "bkt", AccessKey: "ak"},
		{Endpoint: "http://host", Bucket: "bkt", SecretKey: "sk"},
		{Endpoint: "http://host", Bucket: "bkt", AccessKey: "ak", SecretKey: "sk", Prefix: "bad prefix"},
	}
	for i, opts := range bad {
		if _, err := NewS3Backend(opts); err == nil {
			t.Errorf("bad options %d accepted: %+v", i, opts)
		}
	}
}
