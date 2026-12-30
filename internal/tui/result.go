package tui

import (
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

func tsString(ts *timestamppb.Timestamp) string {
	if ts == nil {
		return "-"
	}
	return ts.AsTime().UTC().Format("2006-01-02T15:04:05Z")
}

func protojsonUnmarshalKnown(payload []byte, msg proto.Message) error {
	return proto.Unmarshal(payload, msg)
}

func resultMessage(payloadType string) proto.Message {
	switch payloadType {
	case "cyberstrike.v1.WhoamiResult":
		return &pb.WhoamiResult{}
	case "cyberstrike.v1.HostnameResult":
		return &pb.HostnameResult{}
	case "cyberstrike.v1.ProcessListResult":
		return &pb.ProcessListResult{}
	case "cyberstrike.v1.DirectoryListingResult":
		return &pb.DirectoryListingResult{}
	case "cyberstrike.v1.FileContentResult":
		return &pb.FileContentResult{}
	case "cyberstrike.v1.FileUploadResult":
		return &pb.FileUploadResult{}
	case "cyberstrike.v1.FileDeleteResult":
		return &pb.FileDeleteResult{}
	case "cyberstrike.v1.FileStatResult":
		return &pb.FileStatResult{}
	case "cyberstrike.v1.BofResult":
		return &pb.BofResult{}
	case "cyberstrike.v1.P2PListenResult":
		return &pb.P2PListenResult{}
	case "cyberstrike.v1.NetstatResult":
		return &pb.NetstatResult{}
	case "cyberstrike.v1.LocalUsersResult":
		return &pb.LocalUsersResult{}
	case "cyberstrike.v1.EnvResult":
		return &pb.EnvResult{}
	case "cyberstrike.v1.SysInfoResult":
		return &pb.SysInfoResult{}
	case "cyberstrike.v1.FileHashResult":
		return &pb.FileHashResult{}
	case "cyberstrike.v1.ExecResult":
		return &pb.ExecResult{}
	case "google.protobuf.Struct":
		return &structpb.Struct{}
	default:
		return nil
	}
}
