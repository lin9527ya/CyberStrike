package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/oob"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
)

type webOOBOfferRequest struct {
	ChunkCount int    `json:"chunk_count"`
	TTLSeconds int    `json:"ttl_seconds"`
	BaseURL    string `json:"base_url,omitempty"`
}

type webOOBBurnRequest struct {
	TransferID string `json:"transfer_id"`
}

func (w *connectWeb) handleWebDataPlane(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, _, err := w.authorizeOperatorAPI(r)
	if err != nil {
		writeWebAuthError(rw, err)
		return
	}
	transfers, err := w.listBlobTransfersForWeb(ctx)
	if err != nil {
		writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"error": "读取 Blob 传输账本失败：" + err.Error()})
		return
	}
	offers := []oob.Summary{}
	oobEnabled := false
	var oobUsage *oob.UsageStats
	if w.app != nil && w.app.oobHub != nil {
		oobEnabled = true
		offers = w.app.oobHub.ActiveOffers()
		u := w.app.oobHub.Usage()
		oobUsage = &u
	}
	streams := []pivot.StreamInfo{}
	queues := []map[string]any{}
	if w.app != nil && w.app.pivot != nil {
		snap, outFrames, outBytes := w.app.pivot.Snapshot()
		if snap != nil {
			streams = snap
		}
		for sid, count := range outFrames {
			queues = append(queues, map[string]any{
				"sessionId": sid, "outboundFrames": count, "outboundBytes": outBytes[sid],
			})
		}
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"oobEnabled":    oobEnabled,
		"oobOffers":     offers,
		"oobUsage":      oobUsage,
		"blobTransfers": transfers,
		"pivotStreams":  streams,
		"pivotQueues":   queues,
	})
}

func (w *connectWeb) listBlobTransfersForWeb(ctx context.Context) ([]map[string]any, error) {
	if w.app == nil || w.app.store == nil {
		return []map[string]any{}, nil
	}
	rows, err := w.app.store.DB().QueryContext(ctx, `
SELECT transfer_id, session_id, task_id, kind, direction, state, total_bytes,
       chunk_size, total_chunks, received_bytes, payload_type, detail, error_code,
       expected_sha256, artifact_id, created_at, updated_at
FROM blob_transfers ORDER BY updated_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0, 16)
	for rows.Next() {
		var (
			transferID, sessionID, taskID, kind, direction, state string
			totalBytes, receivedBytes                             int64
			chunkSize, totalChunks, errorCode                     int64
			payloadType, detail, expectedSHA, artifactID          string
			createdAt, updatedAt                                  int64
		)
		if err := rows.Scan(
			&transferID, &sessionID, &taskID, &kind, &direction, &state,
			&totalBytes, &chunkSize, &totalChunks, &receivedBytes,
			&payloadType, &detail, &errorCode, &expectedSHA, &artifactID,
			&createdAt, &updatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"transferId":     transferID,
			"sessionId":      sessionID,
			"taskId":         taskID,
			"kind":           kind,
			"direction":      direction,
			"state":          state,
			"totalBytes":     totalBytes,
			"receivedBytes":  receivedBytes,
			"chunkSize":      chunkSize,
			"totalChunks":    totalChunks,
			"payloadType":    payloadType,
			"detail":         detail,
			"errorCode":      errorCode,
			"expectedSha256": expectedSHA,
			"artifactId":     artifactID,
			"createdAt":      time.UnixMilli(createdAt).UTC().Format(time.RFC3339),
			"updatedAt":      time.UnixMilli(updatedAt).UTC().Format(time.RFC3339),
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func (w *connectWeb) handleWebOOB(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 POST"})
		return
	}
	if _, _, err := w.authorizeOperatorAPI(r); err != nil {
		writeWebAuthError(rw, err)
		return
	}
	if w.app == nil || w.app.oobHub == nil {
		writeWebJSON(rw, http.StatusServiceUnavailable, map[string]any{"error": "OOB Hub 未启用"})
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/api/web/oob")
	body, err := readSmallBody(r, 16<<10)
	if err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "请求体过大或读取失败"})
		return
	}
	switch sub {
	case "/offers":
		var req webOOBOfferRequest
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "无效 JSON：" + err.Error()})
				return
			}
		}
		if req.ChunkCount <= 0 || req.ChunkCount > 8192 {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "chunk_count 必须在 1..8192 之间"})
			return
		}
		ttlSec := req.TTLSeconds
		if ttlSec <= 0 {
			ttlSec = 1800
		}
		if ttlSec < 30 || ttlSec > 86400 {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "ttl_seconds 必须在 30..86400 之间"})
			return
		}
		baseURL, err := w.oobBaseURL(r, req.BaseURL)
		if err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		offer, err := w.app.oobHub.Offer(baseURL, req.ChunkCount, time.Duration(ttlSec)*time.Second)
		if err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeWebJSON(rw, http.StatusCreated, map[string]any{"offer": offer})
	case "/burn":
		var req webOOBBurnRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "无效 JSON：" + err.Error()})
			return
		}
		id := strings.TrimSpace(req.TransferID)
		if id == "" {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"error": "transfer_id 必填"})
			return
		}
		w.app.oobHub.DeleteTransfer(id)
		writeWebJSON(rw, http.StatusOK, map[string]any{"burned": true, "transfer_id": id})
	default:
		writeWebJSON(rw, http.StatusNotFound, map[string]any{"error": "接口不存在"})
	}
}

// oobBaseURL chooses the externally reachable base for /oob/<transfer>/<idx>.
// An explicit base_url wins (for edge/public URLs); otherwise the most recent
// active listener URL is preferred because the same gateway listener serves
// /oob/; local Web-only tests fall back to the request host.
func (w *connectWeb) oobBaseURL(r *http.Request, requested string) (string, error) {
	if raw := strings.TrimSpace(requested); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return "", errors.New("base_url 必须是 http(s) URL")
		}
		return strings.TrimRight(raw, "/"), nil
	}
	if w.app != nil && w.app.store != nil {
		var listenerURL string
		if qerr := w.app.store.DB().QueryRowContext(r.Context(),
			`SELECT url FROM listeners WHERE status = 'ACTIVE' ORDER BY updated_at DESC LIMIT 1`).Scan(&listenerURL); qerr == nil {
			trimmed := strings.TrimRight(strings.TrimSpace(listenerURL), "/")
			if u, perr := url.Parse(trimmed); perr == nil && u.Host != "" && (u.Scheme == "http" || u.Scheme == "https") {
				return trimmed, nil
			}
		}
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host, nil
}

func readSmallBody(r *http.Request, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("body too large")
	}
	return data, nil
}
