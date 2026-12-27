package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ServeStdio serves newline-delimited JSON-RPC on r/w. Server notifications
// are written asynchronously through the same mutex-protected writer.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	var wmu sync.Mutex
	writeLine := func(b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
		return nil
	}
	s.SetNotifySink(func(method string, params any) {
		raw, err := json.Marshal(Notification{JSONRPC: "2.0", Method: method, Params: params})
		if err == nil {
			_ = writeLine(raw)
		}
	})
	defer s.SetNotifySink(nil)
	reader := bufio.NewReaderSize(r, 64*1024)
	for {
		line, err := reader.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if resp := s.HandleRequest(ctx, bytes.TrimSpace(line)); resp != nil {
				if werr := writeLine(resp); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// HTTPHandler exposes Streamable-HTTP-like JSON-RPC POST and an SSE GET stream
// for server notifications.
func (s *Server) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			s.serveHTTPPost(w, r)
		case http.MethodGet:
			s.serveHTTPGet(w, r)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

const maxRPCBody = 4 << 20

func (s *Server) serveHTTPPost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRPCBody))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	trimmed := bytes.TrimSpace(body)
	w.Header().Set("Content-Type", "application/json")
	if len(trimmed) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}
	if trimmed[0] == '[' {
		var batch []json.RawMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			_ = json.NewEncoder(w).Encode(Response{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "parse error"}})
			return
		}
		var responses [][]byte
		for _, item := range batch {
			if resp := s.HandleRequest(r.Context(), item); resp != nil {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_, _ = w.Write([]byte("[" + strings.Join(func() []string {
			out := make([]string, len(responses))
			for i, b := range responses {
				out[i] = string(b)
			}
			return out
		}(), ",") + "]"))
		return
	}
	resp := s.HandleRequest(r.Context(), trimmed)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	_, _ = w.Write(resp)
}

func (s *Server) serveHTTPGet(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	ch, cancel := s.SubscribeNotifications(64)
	defer cancel()
	keep := time.NewTicker(15 * time.Second)
	defer keep.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case n, ok := <-ch:
			if !ok {
				return
			}
			raw, err := json.Marshal(n)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", raw); err != nil {
				return
			}
			flusher.Flush()
		case <-keep.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
