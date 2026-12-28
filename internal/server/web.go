package server

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	webassets "github.com/cyberstrike/cyberstrike/web"
)

const connectMaxBody = 2 << 20

type connectWeb struct {
	app      *App
	control  *ControlServer
	assets   http.Handler
	buildSem chan struct{}
}

func newConnectWeb(app *App) *connectWeb {
	public, err := fs.Sub(webassets.Assets, "public")
	var assets http.Handler = http.NotFoundHandler()
	if err == nil {
		assets = http.FileServer(http.FS(public))
	}
	return &connectWeb{app: app, control: NewControlServer(app), assets: assets, buildSem: make(chan struct{}, 1)}
}

func (w *connectWeb) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/ui" {
			http.Redirect(rw, r, "/ui/", http.StatusFound)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/ui/") {
			http.StripPrefix("/ui/", w.assets).ServeHTTP(rw, r)
			return
		}
		http.NotFound(rw, r)
	})
	mux.Handle("/cyberstrike.v1.ControlService/", http.HandlerFunc(w.handleConnect))
	mux.HandleFunc("/api/web/build/info", w.handleWebBuildInfo)
	mux.HandleFunc("/api/web/build", w.handleWebBuild)
	mux.HandleFunc("/api/web/builds", w.handleWebBuilds)
	mux.HandleFunc("/api/web/builds/", w.handleWebBuildDownload)
	mux.HandleFunc("/api/web/tasks/", w.handleWebTaskResult)
	return mux
}

func (w *connectWeb) handleConnect(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", "POST")
		http.Error(rw, "connect unary requests must use POST", http.StatusMethodNotAllowed)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, "/cyberstrike.v1.ControlService/")
	ctx := r.Context()
	if auth := r.Header.Get("Authorization"); auth != "" {
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", auth))
	}
	switch method {
	case "Login":
		handleJSONUnary(rw, r, ctx, func() *pb.LoginRequest { return &pb.LoginRequest{} }, w.control.Login)
	case "GetServerInfo":
		handleJSONUnary(rw, r, ctx, func() *pb.GetServerInfoRequest { return &pb.GetServerInfoRequest{} }, w.control.GetServerInfo)
	case "CreateListener":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateListenerRequest { return &pb.CreateListenerRequest{} }, w.control.CreateListener)
	case "ListListeners":
		handleJSONUnary(rw, r, ctx, func() *pb.ListListenersRequest { return &pb.ListListenersRequest{} }, w.control.ListListeners)
	case "EnrollImplant":
		handleJSONUnary(rw, r, ctx, func() *pb.EnrollImplantRequest { return &pb.EnrollImplantRequest{} }, w.control.EnrollImplant)
	case "GetImplant":
		handleJSONUnary(rw, r, ctx, func() *pb.GetImplantRequest { return &pb.GetImplantRequest{} }, w.control.GetImplant)
	case "RevokeImplant":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeImplantRequest { return &pb.RevokeImplantRequest{} }, w.control.RevokeImplant)
	case "ListSessions":
		handleJSONUnary(rw, r, ctx, func() *pb.ListSessionsRequest { return &pb.ListSessionsRequest{} }, w.control.ListSessions)
	case "CloseSession":
		handleJSONUnary(rw, r, ctx, func() *pb.CloseSessionRequest { return &pb.CloseSessionRequest{} }, w.control.CloseSession)
	case "CancelSessionTasks":
		handleJSONUnary(rw, r, ctx, func() *pb.CancelSessionTasksRequest { return &pb.CancelSessionTasksRequest{} }, w.control.CancelSessionTasks)
	case "ListTasks":
		handleJSONUnary(rw, r, ctx, func() *pb.ListTasksRequest { return &pb.ListTasksRequest{} }, w.control.ListTasks)
	case "GetTask":
		handleJSONUnary(rw, r, ctx, func() *pb.GetTaskRequest { return &pb.GetTaskRequest{} }, w.control.GetTask)
	case "CreateTask":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateTaskRequest { return &pb.CreateTaskRequest{} }, w.control.CreateTask)
	case "CancelTask":
		handleJSONUnary(rw, r, ctx, func() *pb.CancelTaskRequest { return &pb.CancelTaskRequest{} }, w.control.CancelTask)
	case "ListCapabilities":
		handleJSONUnary(rw, r, ctx, func() *pb.ListCapabilitiesRequest { return &pb.ListCapabilitiesRequest{} }, w.control.ListCapabilities)
	case "PublishCapability":
		handleJSONUnary(rw, r, ctx, func() *pb.PublishCapabilityRequest { return &pb.PublishCapabilityRequest{} }, w.control.PublishCapability)
	case "ListEvents":
		handleJSONUnary(rw, r, ctx, func() *pb.ListEventsRequest { return &pb.ListEventsRequest{} }, w.control.ListEvents)
	case "GetTrace":
		handleJSONUnary(rw, r, ctx, func() *pb.GetTraceRequest { return &pb.GetTraceRequest{} }, w.control.GetTrace)
	case "GetArtifact":
		handleJSONUnary(rw, r, ctx, func() *pb.GetArtifactRequest { return &pb.GetArtifactRequest{} }, w.control.GetArtifact)
	case "ListFootprints":
		handleJSONUnary(rw, r, ctx, func() *pb.ListFootprintsRequest { return &pb.ListFootprintsRequest{} }, w.control.ListFootprints)
	case "ListPayloads":
		handleJSONUnary(rw, r, ctx, func() *pb.ListPayloadsRequest { return &pb.ListPayloadsRequest{} }, w.control.ListPayloads)
	case "RecordPayload":
		handleJSONUnary(rw, r, ctx, func() *pb.RecordPayloadRequest { return &pb.RecordPayloadRequest{} }, w.control.RecordPayload)
	case "CreateEdgeNode":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateEdgeNodeRequest { return &pb.CreateEdgeNodeRequest{} }, w.control.CreateEdgeNode)
	case "ListEdgeNodes":
		handleJSONUnary(rw, r, ctx, func() *pb.ListEdgeNodesRequest { return &pb.ListEdgeNodesRequest{} }, w.control.ListEdgeNodes)
	case "RevokeEdgeNode":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeEdgeNodeRequest { return &pb.RevokeEdgeNodeRequest{} }, w.control.RevokeEdgeNode)
	case "PublishShapingProfile":
		handleJSONUnary(rw, r, ctx, func() *pb.PublishShapingProfileRequest { return &pb.PublishShapingProfileRequest{} }, w.control.PublishShapingProfile)
	case "ListShapingProfiles":
		handleJSONUnary(rw, r, ctx, func() *pb.ListShapingProfilesRequest { return &pb.ListShapingProfilesRequest{} }, w.control.ListShapingProfiles)
	case "GetEdgeBundle":
		handleJSONUnary(rw, r, ctx, func() *pb.GetEdgeBundleRequest { return &pb.GetEdgeBundleRequest{} }, w.control.GetEdgeBundle)
	case "SetListenerEndpoints":
		handleJSONUnary(rw, r, ctx, func() *pb.SetListenerEndpointsRequest { return &pb.SetListenerEndpointsRequest{} }, w.control.SetListenerEndpoints)
	case "IssueRoleCertificate":
		handleJSONUnary(rw, r, ctx, func() *pb.IssueRoleCertificateRequest { return &pb.IssueRoleCertificateRequest{} }, w.control.IssueRoleCertificate)
	case "RevokeCertificate":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeCertificateRequest { return &pb.RevokeCertificateRequest{} }, w.control.RevokeCertificate)
	case "ListCertificates":
		handleJSONUnary(rw, r, ctx, func() *pb.ListCertificatesRequest { return &pb.ListCertificatesRequest{} }, w.control.ListCertificates)
	case "ListApprovals":
		handleJSONUnary(rw, r, ctx, func() *pb.ListApprovalsRequest { return &pb.ListApprovalsRequest{} }, w.control.ListApprovals)
	case "DecideApproval":
		handleJSONUnary(rw, r, ctx, func() *pb.DecideApprovalRequest { return &pb.DecideApprovalRequest{} }, w.control.DecideApproval)
	case "ListEnvelopes":
		handleJSONUnary(rw, r, ctx, func() *pb.ListEnvelopesRequest { return &pb.ListEnvelopesRequest{} }, w.control.ListEnvelopes)
	case "CreateEnvelope":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateEnvelopeRequest { return &pb.CreateEnvelopeRequest{} }, w.control.CreateEnvelope)
	case "RevokeEnvelope":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeEnvelopeRequest { return &pb.RevokeEnvelopeRequest{} }, w.control.RevokeEnvelope)
	case "ListLeases":
		handleJSONUnary(rw, r, ctx, func() *pb.ListLeasesRequest { return &pb.ListLeasesRequest{} }, w.control.ListLeases)
	case "AcquireLease":
		handleJSONUnary(rw, r, ctx, func() *pb.AcquireLeaseRequest { return &pb.AcquireLeaseRequest{} }, w.control.AcquireLease)
	case "RenewLease":
		handleJSONUnary(rw, r, ctx, func() *pb.RenewLeaseRequest { return &pb.RenewLeaseRequest{} }, w.control.RenewLease)
	case "ReleaseLease":
		handleJSONUnary(rw, r, ctx, func() *pb.ReleaseLeaseRequest { return &pb.ReleaseLeaseRequest{} }, w.control.ReleaseLease)
	case "GetWorldGraph":
		handleJSONUnary(rw, r, ctx, func() *pb.GetWorldGraphRequest { return &pb.GetWorldGraphRequest{} }, w.control.GetWorldGraph)
	case "GetDiagnostics":
		handleJSONUnary(rw, r, ctx, func() *pb.GetDiagnosticsRequest { return &pb.GetDiagnosticsRequest{} }, w.control.GetDiagnostics)
	case "SimulatePolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.SimulatePolicyRequest { return &pb.SimulatePolicyRequest{} }, w.control.SimulatePolicy)
	case "ListPolicyRules":
		handleJSONUnary(rw, r, ctx, func() *pb.ListPolicyRulesRequest { return &pb.ListPolicyRulesRequest{} }, w.control.ListPolicyRules)
	case "ReloadPolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.ReloadPolicyRequest { return &pb.ReloadPolicyRequest{} }, w.control.ReloadPolicy)
	default:
		writeConnectError(rw, status.Errorf(codes.Unimplemented, "method %s is not exposed over web JSON", method))
	}
}

func handleJSONUnary[Req any, PReq interface {
	*Req
	proto.Message
}, Resp proto.Message](
	rw http.ResponseWriter, r *http.Request, ctx context.Context,
	newReq func() PReq, call func(context.Context, PReq) (Resp, error),
) {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, connectMaxBody))
	if err != nil {
		writeConnectError(rw, status.Error(codes.InvalidArgument, "request body too large"))
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		body = []byte("{}")
	}
	req := newReq()
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, req); err != nil {
		writeConnectError(rw, status.Errorf(codes.InvalidArgument, "invalid JSON request: %v", err))
		return
	}
	resp, err := call(ctx, req)
	if err != nil {
		writeConnectError(rw, err)
		return
	}
	raw, err := protojson.MarshalOptions{}.Marshal(resp)
	if err != nil {
		writeConnectError(rw, status.Errorf(codes.Internal, "encode response: %v", err))
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(raw)
}

func writeConnectError(rw http.ResponseWriter, err error) {
	st, ok := status.FromError(err)
	if !ok {
		st = status.New(codes.Internal, err.Error())
	}
	codeName := map[codes.Code]string{
		codes.Canceled: "canceled", codes.Unknown: "unknown", codes.InvalidArgument: "invalid_argument",
		codes.DeadlineExceeded: "deadline_exceeded", codes.NotFound: "not_found",
		codes.AlreadyExists: "already_exists", codes.PermissionDenied: "permission_denied",
		codes.ResourceExhausted: "resource_exhausted", codes.FailedPrecondition: "failed_precondition",
		codes.Aborted: "aborted", codes.OutOfRange: "out_of_range", codes.Unimplemented: "unimplemented",
		codes.Internal: "internal", codes.Unavailable: "unavailable", codes.DataLoss: "data_loss",
		codes.Unauthenticated: "unauthenticated",
	}[st.Code()]
	if codeName == "" {
		codeName = "unknown"
	}
	httpStatus := map[codes.Code]int{
		codes.InvalidArgument: 400, codes.FailedPrecondition: 412, codes.OutOfRange: 400,
		codes.Unauthenticated: 401, codes.PermissionDenied: 403, codes.NotFound: 404,
		codes.AlreadyExists: 409, codes.Aborted: 409, codes.ResourceExhausted: 429,
		codes.Unimplemented: 501, codes.Unavailable: 503, codes.DeadlineExceeded: 504,
	}[st.Code()]
	if httpStatus == 0 {
		httpStatus = 500
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(httpStatus)
	_ = json.NewEncoder(rw).Encode(map[string]string{"code": codeName, "message": st.Message()})
}
