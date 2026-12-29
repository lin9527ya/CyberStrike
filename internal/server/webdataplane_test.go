package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/pivot"
)

func TestWebDataPlaneAndOOBEndpoints(t *testing.T) {
	env := newWebTestEnv(t)
	token, _ := env.app.tokens.Issue("dp-op", time.Hour)

	// Seed one blob_transfers row to prove ledger listing.
	now := time.Now().UTC().UnixMilli()
	if err := env.app.store.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(context.Background(), `
INSERT INTO blob_transfers (transfer_id, session_id, task_id, kind, direction, state, total_bytes,
    chunk_size, total_chunks, received_bytes, ack_bitmap, payload_type, detail, error_code,
    expected_sha256, artifact_id, created_at, updated_at)
VALUES ('tx-dp-001', 'sess-1', 'task-1', 'task_result', 'UPLINK', 'TRANSFERRING', 131072,
    65536, 2, 65536, X'01', 'cyberstrike.v1.FileContentResult', '', 0,
    '', '', ?, ?)`, now, now)
		return err
	}); err != nil {
		t.Fatalf("insert blob_transfers: %v", err)
	}
	// Create one active pivot stream to verify snapshot listing.
	if _, err := env.app.pivot.Open(context.Background(), "sess-1", "10.0.0.5", 22); err != nil {
		t.Fatalf("open pivot stream: %v", err)
	}

	// Unauthenticated -> 401
	req := httptest.NewRequest(http.MethodGet, "/api/web/data-plane", nil)
	rec := httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth data-plane status=%d, want 401", rec.Code)
	}

	// Authenticated GET returns transfers + pivot stream.
	req = httptest.NewRequest(http.MethodGet, "/api/web/data-plane", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("data-plane status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dp struct {
		OOBEnabled    bool               `json:"oobEnabled"`
		OOBOffers     []map[string]any   `json:"oobOffers"`
		BlobTransfers []map[string]any   `json:"blobTransfers"`
		PivotStreams  []pivot.StreamInfo `json:"pivotStreams"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &dp); err != nil {
		t.Fatal(err)
	}
	if !dp.OOBEnabled {
		t.Fatal("oobEnabled=false, want true")
	}
	if len(dp.BlobTransfers) != 1 || dp.BlobTransfers[0]["transferId"] != "tx-dp-001" || dp.BlobTransfers[0]["state"] != "TRANSFERRING" {
		t.Fatalf("blobTransfers = %+v", dp.BlobTransfers)
	}
	if len(dp.PivotStreams) != 1 || dp.PivotStreams[0].SessionID != "sess-1" || dp.PivotStreams[0].StreamID != 1 {
		t.Fatalf("pivotStreams = %+v", dp.PivotStreams)
	}

	// POST /api/web/oob/offers issues a short-lived offer with token.
	req = httptest.NewRequest(http.MethodPost, "/api/web/oob/offers", strings.NewReader(`{"chunk_count":4,"ttl_seconds":120}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Host = "127.0.0.1:7446"
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("oob offer status=%d body=%s", rec.Code, rec.Body.String())
	}
	var offerResp struct {
		Offer struct {
			TransferID string `json:"transfer_id"`
			Endpoint   string `json:"endpoint"`
			Token      string `json:"token"`
			ChunkCount int    `json:"chunk_count"`
		} `json:"offer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &offerResp); err != nil {
		t.Fatal(err)
	}
	if offerResp.Offer.TransferID == "" || offerResp.Offer.Token == "" || offerResp.Offer.ChunkCount != 4 {
		t.Fatalf("offer = %+v", offerResp.Offer)
	}
	if !strings.HasPrefix(offerResp.Offer.Endpoint, "http://127.0.0.1:7446/") {
		t.Fatalf("plain offer endpoint = %q, want http URL", offerResp.Offer.Endpoint)
	}

	// Direct TLS requests must issue https:// OOB endpoints even without proxy headers.
	req = httptest.NewRequest(http.MethodPost, "/api/web/oob/offers", strings.NewReader(`{"chunk_count":2,"ttl_seconds":120}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Host = "oob.example.test"
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("tls oob offer status=%d body=%s", rec.Code, rec.Body.String())
	}
	var tlsOfferResp struct {
		Offer struct {
			TransferID string `json:"transfer_id"`
			Endpoint   string `json:"endpoint"`
		} `json:"offer"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &tlsOfferResp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tlsOfferResp.Offer.Endpoint, "https://oob.example.test/") {
		t.Fatalf("TLS offer endpoint = %q, want https URL", tlsOfferResp.Offer.Endpoint)
	}
	env.app.oobHub.DeleteTransfer(tlsOfferResp.Offer.TransferID)

	// GET shows active offer count.
	req = httptest.NewRequest(http.MethodGet, "/api/web/data-plane", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), offerResp.Offer.TransferID) {
		t.Fatalf("data-plane missing active offer %s: %s", offerResp.Offer.TransferID, rec.Body.String())
	}

	// Invalid chunk_count -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/web/oob/offers", strings.NewReader(`{"chunk_count":0}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad chunk_count status=%d, want 400", rec.Code)
	}

	// POST /api/web/oob/burn removes the offer.
	req = httptest.NewRequest(http.MethodPost, "/api/web/oob/burn",
		strings.NewReader(`{"transfer_id":"`+offerResp.Offer.TransferID+`"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	env.web.handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("oob burn status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(env.app.oobHub.ActiveOffers()) != 0 {
		t.Fatalf("offer still present after burn: %+v", env.app.oobHub.ActiveOffers())
	}
}

func TestWebOOBBaseURLSelection(t *testing.T) {
	env := newWebTestEnv(t)
	token, _ := env.app.tokens.Issue("dp-oob", time.Hour)
	now := time.Now().UTC().UnixMilli()
	if _, err := env.app.store.DB().ExecContext(context.Background(), `
INSERT INTO listeners (listener_id, name, kind, url, vrf_id, allowed_cidrs_json, status, created_at, updated_at)
VALUES ('lis-oob', 'lab', 'HTTP', 'http://10.1.2.3:8080/', 'vrf-1', '["10.0.0.0/8"]', 'ACTIVE', ?, ?)`, now, now); err != nil {
		t.Fatalf("insert listener: %v", err)
	}

	issue := func(body string) (int, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/web/oob/offers", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Host = "127.0.0.1:7446"
		rec := httptest.NewRecorder()
		env.web.handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Default: active listener URL (served by the same gateway that mounts /oob/).
	status, body := issue(`{"chunk_count":1,"ttl_seconds":60}`)
	if status != http.StatusCreated {
		t.Fatalf("listener-default offer status=%d body=%s", status, body)
	}
	var resp struct {
		Offer struct {
			TransferID string `json:"transfer_id"`
			Endpoint   string `json:"endpoint"`
		} `json:"offer"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Offer.Endpoint, "http://10.1.2.3:8080/oob/"+resp.Offer.TransferID) {
		t.Fatalf("listener-default endpoint = %q", resp.Offer.Endpoint)
	}
	env.app.oobHub.DeleteTransfer(resp.Offer.TransferID)

	// Explicit base_url (e.g. edge public URL) overrides the listener default.
	status, body = issue(`{"chunk_count":1,"ttl_seconds":60,"base_url":"https://edge.example.test/c2/"}`)
	if status != http.StatusCreated {
		t.Fatalf("custom-base offer status=%d body=%s", status, body)
	}
	resp.Offer.Endpoint = ""
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(resp.Offer.Endpoint, "https://edge.example.test/c2/oob/"+resp.Offer.TransferID) {
		t.Fatalf("custom-base endpoint = %q", resp.Offer.Endpoint)
	}
	env.app.oobHub.DeleteTransfer(resp.Offer.TransferID)

	// Invalid base_url is rejected.
	if status, body = issue(`{"chunk_count":1,"ttl_seconds":60,"base_url":"ftp://bad"}`); status != http.StatusBadRequest {
		t.Fatalf("bad base_url status=%d body=%s, want 400", status, body)
	}
}
