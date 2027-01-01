package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func formatTime(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return "-"
	}
	return ts.AsTime().UTC().Format(time.RFC3339)
}

func formatResult(payload []byte, payloadType string) string {
	if len(payload) == 0 {
		return ""
	}
	var msg proto.Message
	switch payloadType {
	case "cyberstrike.v1.WhoamiResult":
		msg = &pb.WhoamiResult{}
	case "cyberstrike.v1.HostnameResult":
		msg = &pb.HostnameResult{}
	case "cyberstrike.v1.ProcessListResult":
		msg = &pb.ProcessListResult{}
	case "cyberstrike.v1.DirectoryListingResult":
		msg = &pb.DirectoryListingResult{}
	case "cyberstrike.v1.FileContentResult":
		msg = &pb.FileContentResult{}
	case "cyberstrike.v1.FileUploadResult":
		msg = &pb.FileUploadResult{}
	case "cyberstrike.v1.FileDeleteResult":
		msg = &pb.FileDeleteResult{}
	case "cyberstrike.v1.FileStatResult":
		msg = &pb.FileStatResult{}
	case "cyberstrike.v1.BofResult":
		msg = &pb.BofResult{}
	case "cyberstrike.v1.P2PListenResult":
		msg = &pb.P2PListenResult{}
	case "cyberstrike.v1.NetstatResult":
		msg = &pb.NetstatResult{}
	case "cyberstrike.v1.LocalUsersResult":
		msg = &pb.LocalUsersResult{}
	case "cyberstrike.v1.EnvResult":
		msg = &pb.EnvResult{}
	case "cyberstrike.v1.SysInfoResult":
		msg = &pb.SysInfoResult{}
	case "cyberstrike.v1.FileHashResult":
		msg = &pb.FileHashResult{}
	case "cyberstrike.v1.ExecResult":
		msg = &pb.ExecResult{}
	case "google.protobuf.Struct":
		msg = &structpb.Struct{}
	default:
		return fmt.Sprintf("<%s: %d bytes>", payloadType, len(payload))
	}
	if err := proto.Unmarshal(payload, msg); err != nil {
		return fmt.Sprintf("<decode %s failed: %v>", payloadType, err)
	}
	compact, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(msg)
	if err != nil {
		return fmt.Sprintf("<format %s failed: %v>", payloadType, err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return string(compact)
	}
	return out.String()
}

func payloadPreview(payload []byte, limit int) string {
	s := strings.TrimSpace(string(payload))
	if len(s) > limit {
		s = s[:limit] + "..."
	}
	return s
}

func printTaskDetail(t *pb.Task) {
	fmt.Printf("Task:        %s\n", t.GetTaskId())
	fmt.Printf("State:       %s\n", t.GetState().String())
	fmt.Printf("Session:     %s\n", t.GetSessionId())
	fmt.Printf("Capability:  %s@%s\n", t.GetCapabilityId(), t.GetCapabilityVersion())
	fmt.Printf("Trace:       %s\n", t.GetTraceId())
	if t.GetActor() != nil {
		fmt.Printf("Actor:       %s (%s priority=%d)\n", t.GetActor().GetActorId(),
			t.GetActor().GetKind().String(), t.GetActorPriority())
	}
	if t.GetFencingToken() > 0 {
		fmt.Printf("Fencing:     %d\n", t.GetFencingToken())
	}
	if t.GetEnvelopeId() != "" {
		fmt.Printf("Envelope:    %s\n", t.GetEnvelopeId())
	}
	if t.GetApprovalId() != "" {
		fmt.Printf("Approval:    %s\n", t.GetApprovalId())
	}
	fmt.Printf("Error:       %s %s\n", t.GetErrorCode().String(), t.GetErrorDetail())
	fmt.Printf("Created:     %s  Updated: %s\n", formatTime(t.GetCreatedAt()), formatTime(t.GetUpdatedAt()))
	if v := t.GetPolicyVerdict(); v != nil && v.GetVerdict() != pb.PolicyVerdictKind_POLICY_VERDICT_KIND_UNSPECIFIED {
		fmt.Printf("Policy:      %s rule=%s track=%s\n", v.GetVerdict().String(),
			v.GetMatchedRuleId(), v.GetTrack().String())
		if v.GetReason() != "" {
			fmt.Printf("Policy why:  %s\n", v.GetReason())
		}
		for _, alt := range v.GetSuggestedAlternatives() {
			fmt.Printf("Alternative: %s@%s noise=%d edr=%s\n", alt.GetCapabilityId(),
				alt.GetVersion(), alt.GetNoiseTier(), alt.GetEdrRating())
		}
	}
	if t.GetResultArtifactId() != "" {
		fmt.Printf("Artifact:    %s (use `c2ctl artifact get %s --out -`)\n", t.GetResultArtifactId(), t.GetResultArtifactId())
	}
	if len(t.GetResultPayload()) > 0 {
		fmt.Println("Result:")
		fmt.Println(formatResult(t.GetResultPayload(), t.GetResultPayloadType()))
	}
}
