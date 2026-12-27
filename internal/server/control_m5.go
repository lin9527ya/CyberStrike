package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/store"
)

func validSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ApplyGraphDiff validates and atomically applies an offline parser's strict
// Graph Diff. Idempotency is keyed by (artifact_id, parser_version).
func (c *ControlServer) ApplyGraphDiff(ctx context.Context, req *pb.ApplyGraphDiffRequest) (*pb.ApplyGraphDiffResponse, error) {
	operator, err := c.auth(ctx)
	if err != nil {
		return nil, err
	}
	diff := req.GetDiff()
	if diff == nil {
		return nil, status.Error(codes.InvalidArgument, "diff required")
	}
	artifactID := strings.ToLower(strings.TrimSpace(diff.GetArtifactId()))
	if !validSHA256Hex(artifactID) {
		return nil, status.Error(codes.InvalidArgument, "artifact_id must be a sha256 hex id")
	}
	if diff.GetSha256() != "" && strings.ToLower(diff.GetSha256()) != artifactID {
		return nil, status.Error(codes.InvalidArgument, "sha256 does not match artifact_id")
	}
	diff.ArtifactId = artifactID
	diff.Sha256 = artifactID
	if strings.TrimSpace(diff.GetParserVersion()) == "" {
		return nil, status.Error(codes.InvalidArgument, "parser_version required")
	}
	var taskID, vrfID string
	err = c.app.store.DB().QueryRowContext(ctx, `
SELECT b.created_by_task_id, COALESCE(s.vrf_id, '')
FROM blobs b LEFT JOIN tasks t ON t.task_id = b.created_by_task_id
LEFT JOIN sessions s ON s.session_id = t.session_id
WHERE b.artifact_id = ?`, artifactID).Scan(&taskID, &vrfID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, status.Error(codes.NotFound, "artifact not found")
	}
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	if vrfID == "" {
		return nil, status.Error(codes.FailedPrecondition, "artifact is not linked to a session VRF")
	}
	// Validate blob content hash matches its id.
	data, err := c.app.blobs.Get(artifactID)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "artifact unreadable: %v", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != artifactID {
		return nil, status.Error(codes.FailedPrecondition, "artifact content hash mismatch")
	}

	now := c.now()
	traceID := id.New()
	diffJSON, err := protojson.Marshal(diff)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	var resp *pb.ApplyGraphDiffResponse
	err = c.app.store.Write(ctx, func(tx *sql.Tx) error {
		var existing int
		if err := tx.QueryRowContext(ctx, `
SELECT COUNT(1) FROM offline_parse_results WHERE artifact_id = ? AND parser_version = ?`,
			artifactID, diff.GetParserVersion()).Scan(&existing); err != nil {
			return err
		}
		if existing > 0 {
			resp = &pb.ApplyGraphDiffResponse{Duplicate: true}
			return nil
		}
		entities, edges, err := c.app.world.ApplyGraphDiffTx(ctx, tx, vrfID, artifactID, taskID, traceID, diff, now)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO offline_parse_results (artifact_id, parser_version, parser_id, sha256, graph_diff_json,
                                   facts_count, entities_count, edges_count, applied_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			artifactID, diff.GetParserVersion(), diff.GetDetector(), artifactID, string(diffJSON),
			len(diff.GetFacts()), entities, edges, now.UnixMilli()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE blobs SET parse_status = 'PARSED' WHERE artifact_id = ?`, artifactID); err != nil {
			return err
		}
		detail, _ := json.Marshal(map[string]any{
			"artifact_id": artifactID, "parser_version": diff.GetParserVersion(),
			"facts": len(diff.GetFacts()), "entities": entities, "edges": edges, "detector": diff.GetDetector(),
		})
		if err := store.AppendAudit(ctx, tx, traceID, "SERVICE", operator, "analyzer.graph_diff.apply", "artifact", artifactID, detail, now.UnixMilli()); err != nil {
			return err
		}
		payload, _ := json.Marshal(map[string]any{
			"artifact_id": artifactID, "parser_version": diff.GetParserVersion(),
			"facts": len(diff.GetFacts()), "entities": entities, "edges": edges,
		})
		if _, err := store.AppendOutbox(ctx, tx, "analyzer.graph_diff.applied", "artifact", artifactID, traceID, payload, now.UnixMilli()); err != nil {
			return err
		}
		resp = &pb.ApplyGraphDiffResponse{
			FactsApplied: uint32(len(diff.GetFacts())), EntitiesUpserted: uint32(entities),
			EdgesUpserted: uint32(edges),
		}
		return nil
	})
	if err != nil {
		return nil, mapTaskError(err)
	}
	return resp, nil
}
