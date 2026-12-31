package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func (c *ControlServer) loadPayloadRecord(ctx context.Context, payloadID string) (*pb.PayloadRecord, error) {
	row := c.app.store.DB().QueryRowContext(ctx, `
SELECT payload_id, implant_uuid, listener_id, name, sha256, build_spec_json, kill_date_at, created_at,
       version, parent_payload_id, origin, size_bytes
FROM payloads WHERE payload_id = ?`, payloadID)
	var rec pb.PayloadRecord
	var killDate, created int64
	if err := row.Scan(&rec.PayloadId, &rec.ImplantUuid, &rec.ListenerId, &rec.Name,
		&rec.Sha256, &rec.BuildSpecJson, &killDate, &created,
		&rec.Version, &rec.ParentPayloadId, &rec.Origin, &rec.SizeBytes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, status.Errorf(codes.NotFound, "payload %q not found", payloadID)
		}
		return nil, status.Error(codes.Internal, err.Error())
	}
	if killDate > 0 {
		rec.KillDate = timestamppb.New(time.UnixMilli(killDate).UTC())
	}
	rec.CreatedAt = timestamppb.New(time.UnixMilli(created).UTC())
	return &rec, nil
}

// flattenJSONValue flattens a JSON object into dotted leaf fields. Arrays and
// scalar values are rendered as compact JSON strings so structural diffs stay
// deterministic and human-readable.
func flattenJSONValue(prefix string, v any, out map[string]string) {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			name := k
			if prefix != "" {
				name = prefix + "." + k
			}
			flattenJSONValue(name, t[k], out)
		}
	case nil:
		out[prefix] = "null"
	default:
		b, err := json.Marshal(t)
		if err != nil {
			out[prefix] = fmt.Sprint(t)
			return
		}
		out[prefix] = string(b)
	}
}

func flattenBuildSpec(raw string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	var parsed any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&parsed); err != nil {
		out["build_spec"] = raw
		return out
	}
	if m, ok := parsed.(map[string]any); ok {
		for k, v := range m {
			flattenJSONValue(k, v, out)
		}
		return out
	}
	b, _ := json.Marshal(parsed)
	out["build_spec"] = string(b)
	return out
}

func payloadTS(ts *timestamppb.Timestamp) string {
	if ts == nil || !ts.IsValid() || ts.AsTime().IsZero() {
		return ""
	}
	return ts.AsTime().UTC().Format(time.RFC3339)
}

// diffPayloadRecords computes a deterministic structural diff between two
// lineage records: lineage metadata, binary digest/size and every flattened
// build_spec_json leaf.
func diffPayloadRecords(from, to *pb.PayloadRecord) *pb.DiffPayloadsResponse {
	resp := &pb.DiffPayloadsResponse{
		FromPayloadId: from.GetPayloadId(), ToPayloadId: to.GetPayloadId(),
		Sha256Changed: from.GetSha256() != to.GetSha256(),
		SizeDelta:     to.GetSizeBytes() - from.GetSizeBytes(),
	}
	add := func(field, prev, cur string) {
		if prev != cur {
			resp.Changes = append(resp.Changes, &pb.PayloadChange{Field: field, Previous: prev, Current: cur})
		}
	}
	add("version", fmt.Sprintf("%d", from.GetVersion()), fmt.Sprintf("%d", to.GetVersion()))
	add("parent_payload_id", from.GetParentPayloadId(), to.GetParentPayloadId())
	add("name", from.GetName(), to.GetName())
	add("listener_id", from.GetListenerId(), to.GetListenerId())
	add("implant_uuid", from.GetImplantUuid(), to.GetImplantUuid())
	add("origin", from.GetOrigin(), to.GetOrigin())
	add("sha256", from.GetSha256(), to.GetSha256())
	add("size_bytes", fmt.Sprintf("%d", from.GetSizeBytes()), fmt.Sprintf("%d", to.GetSizeBytes()))
	add("kill_date", payloadTS(from.GetKillDate()), payloadTS(to.GetKillDate()))
	fa, fb := flattenBuildSpec(from.GetBuildSpecJson()), flattenBuildSpec(to.GetBuildSpecJson())
	seen := map[string]bool{}
	for k := range fa {
		seen[k] = true
	}
	for k := range fb {
		seen[k] = true
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		av, aok := fa[k]
		bv, bok := fb[k]
		if !aok {
			av = "<unset>"
		}
		if !bok {
			bv = "<unset>"
		}
		if av != bv {
			resp.Changes = append(resp.Changes, &pb.PayloadChange{Field: "build_spec." + k, Previous: av, Current: bv})
		}
	}
	resp.Identical = len(resp.Changes) == 0
	return resp
}

// DiffPayloads compares two payload lineage records without mutating state.
func (c *ControlServer) DiffPayloads(ctx context.Context, req *pb.DiffPayloadsRequest) (*pb.DiffPayloadsResponse, error) {
	if _, err := c.auth(ctx); err != nil {
		return nil, err
	}
	fromID := strings.TrimSpace(req.GetFromPayloadId())
	toID := strings.TrimSpace(req.GetToPayloadId())
	if fromID == "" || toID == "" {
		return nil, status.Error(codes.InvalidArgument, "from_payload_id and to_payload_id are required")
	}
	from, err := c.loadPayloadRecord(ctx, fromID)
	if err != nil {
		return nil, err
	}
	to, err := c.loadPayloadRecord(ctx, toID)
	if err != nil {
		return nil, err
	}
	return diffPayloadRecords(from, to), nil
}
