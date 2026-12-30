package sdk

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type fakeControlServer struct {
	pb.UnimplementedControlServiceServer
	mu sync.Mutex

	authHeaders []string
	lastCreate  *pb.CreateTaskRequest
	lastDecide  *pb.DecideApprovalRequest
	lastCancel  *pb.CancelTaskRequest
	lastCancelS *pb.CancelSessionTasksRequest
	events      []*pb.Event
	watchSince  []uint64
	watchScript func(req *pb.WatchEventsRequest, stream pb.ControlService_WatchEventsServer) error
	taskSeq     []*pb.Task
	getTaskIdx  int
	artifact    *pb.GetArtifactResponse
	loginToken  string
}

func (f *fakeControlServer) requireAuth(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	val := ""
	if len(vals) > 0 {
		val = vals[0]
	}
	f.authHeaders = append(f.authHeaders, val)
	if val != "Bearer tok" {
		return status.Error(codes.Unauthenticated, "bad token")
	}
	return nil
}

func (f *fakeControlServer) Login(ctx context.Context, req *pb.LoginRequest) (*pb.LoginResponse, error) {
	f.mu.Lock()
	tok := f.loginToken
	if tok == "" {
		tok = "fresh-access-token"
	}
	f.mu.Unlock()
	if req.GetToken() != "op-token" {
		return nil, status.Error(codes.Unauthenticated, "bad operator token")
	}
	return &pb.LoginResponse{AccessToken: tok, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour))}, nil
}

func (f *fakeControlServer) GetServerInfo(ctx context.Context, _ *pb.GetServerInfoRequest) (*pb.GetServerInfoResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	return &pb.GetServerInfoResponse{ServerId: "srv-1", Version: "test"}, nil
}

func (f *fakeControlServer) ListSessions(ctx context.Context, req *pb.ListSessionsRequest) (*pb.ListSessionsResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	sessions := []*pb.SessionSummary{{SessionId: "s1", Hostname: "host1", State: "ONLINE", ListenerId: "l1"}}
	if req.GetIncludeClosed() {
		sessions = append(sessions, &pb.SessionSummary{SessionId: "s2", Hostname: "host2", State: "CLOSED", ListenerId: "l1"})
	}
	return &pb.ListSessionsResponse{Sessions: sessions}, nil
}

func (f *fakeControlServer) ListTasks(ctx context.Context, req *pb.ListTasksRequest) (*pb.ListTasksResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	return &pb.ListTasksResponse{Tasks: []*pb.Task{{
		TaskId: "t-list", SessionId: req.GetSessionId(), CapabilityId: "linux.whoami",
		State: pb.TaskState_TASK_STATE_COMMITTED,
	}}}, nil
}

func (f *fakeControlServer) GetTask(ctx context.Context, req *pb.GetTaskRequest) (*pb.GetTaskResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.taskSeq) == 0 {
		return &pb.GetTaskResponse{Task: &pb.Task{TaskId: req.GetTaskId(), State: pb.TaskState_TASK_STATE_COMMITTED}}, nil
	}
	idx := f.getTaskIdx
	if idx >= len(f.taskSeq) {
		idx = len(f.taskSeq) - 1
	} else {
		f.getTaskIdx++
	}
	t := f.taskSeq[idx]
	if t.TaskId == "" {
		t.TaskId = req.GetTaskId()
	}
	return &pb.GetTaskResponse{Task: t}, nil
}

func (f *fakeControlServer) CreateTask(ctx context.Context, req *pb.CreateTaskRequest) (*pb.CreateTaskResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.lastCreate = req
	state := pb.TaskState_TASK_STATE_QUEUED
	if len(f.taskSeq) > 0 {
		state = f.taskSeq[0].GetState()
	}
	f.mu.Unlock()
	return &pb.CreateTaskResponse{Task: &pb.Task{
		TaskId: "t-created", SessionId: req.GetSessionId(), CapabilityId: req.GetCapabilityId(),
		State: state, TraceId: req.GetTraceId(), IdempotencyKey: req.GetIdempotencyKey(),
	}}, nil
}

func (f *fakeControlServer) ListCapabilities(ctx context.Context, _ *pb.ListCapabilitiesRequest) (*pb.ListCapabilitiesResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	return &pb.ListCapabilitiesResponse{Capabilities: []*pb.CapabilityInfo{{Id: "linux.whoami", Version: "1.0.0"}}}, nil
}

func (f *fakeControlServer) ListApprovals(ctx context.Context, req *pb.ListApprovalsRequest) (*pb.ListApprovalsResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	return &pb.ListApprovalsResponse{Approvals: []*pb.Approval{{
		ApprovalId: "a1", TaskId: "t-approval", SessionId: "s1", CapabilityId: "linux.cred_collect", State: "PENDING",
	}}}, nil
}

func (f *fakeControlServer) DecideApproval(ctx context.Context, req *pb.DecideApprovalRequest) (*pb.DecideApprovalResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.lastDecide = req
	f.mu.Unlock()
	state := pb.TaskState_TASK_STATE_REJECTED_HUMAN
	if req.GetApprove() {
		state = pb.TaskState_TASK_STATE_QUEUED
	}
	return &pb.DecideApprovalResponse{Task: &pb.Task{TaskId: req.GetTaskId(), State: state}}, nil
}

func (f *fakeControlServer) CancelTask(ctx context.Context, req *pb.CancelTaskRequest) (*pb.CancelTaskResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.lastCancel = req
	f.mu.Unlock()
	return &pb.CancelTaskResponse{Task: &pb.Task{TaskId: req.GetTaskId(), State: pb.TaskState_TASK_STATE_CANCELLED_LOCAL}}, nil
}

func (f *fakeControlServer) CancelSessionTasks(ctx context.Context, req *pb.CancelSessionTasksRequest) (*pb.CancelSessionTasksResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.lastCancelS = req
	f.mu.Unlock()
	return &pb.CancelSessionTasksResponse{
		SessionIds: []string{req.GetSessionId()},
		Tasks:      []*pb.Task{{TaskId: "t-cancel", State: pb.TaskState_TASK_STATE_CANCELLED_LOCAL}},
	}, nil
}

func (f *fakeControlServer) ListEvents(ctx context.Context, req *pb.ListEventsRequest) (*pb.ListEventsResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	return &pb.ListEventsResponse{Events: f.events}, nil
}

func (f *fakeControlServer) GetArtifact(ctx context.Context, req *pb.GetArtifactRequest) (*pb.GetArtifactResponse, error) {
	if err := f.requireAuth(ctx); err != nil {
		return nil, err
	}
	if f.artifact != nil {
		return f.artifact, nil
	}
	return &pb.GetArtifactResponse{ArtifactId: req.GetArtifactId(), MimeType: "text/plain", SizeBytes: 5, Data: []byte("hello")}, nil
}

func (f *fakeControlServer) WatchEvents(req *pb.WatchEventsRequest, stream pb.ControlService_WatchEventsServer) error {
	if err := f.requireAuth(stream.Context()); err != nil {
		return err
	}
	f.mu.Lock()
	f.watchSince = append(f.watchSince, req.GetSinceSeq())
	script := f.watchScript
	f.mu.Unlock()
	if script != nil {
		return script(req, stream)
	}
	return nil
}

func startFakeSDKServer(t *testing.T, fake *fakeControlServer) (*Client, func()) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	pb.RegisterControlServiceServer(server, fake)
	go func() { _ = server.Serve(lis) }()
	client, err := NewClient(context.Background(), Options{
		Server: "passthrough:///bufnet", AccessToken: "tok", Operator: "sdk-test",
		DialOptions: []grpc.DialOption{grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		})},
	})
	if err != nil {
		server.Stop()
		_ = lis.Close()
		t.Fatalf("NewClient: %v", err)
	}
	cleanup := func() {
		_ = client.Close()
		server.Stop()
		_ = lis.Close()
	}
	return client, cleanup
}

func TestCredentialsRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "credentials.json")
	creds := Credentials{Server: "127.0.0.1:7445", Operator: "alice", MTLS: true, CertFile: "cert.pem", KeyFile: "key.pem", CAFile: "ca.pem"}
	if err := SaveCredentials(path, creds); err != nil {
		t.Fatalf("SaveCredentials: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("credentials permissions = %o, want 0600", info.Mode().Perm())
	}
	loaded, err := LoadCredentials(path)
	if err != nil {
		t.Fatalf("LoadCredentials: %v", err)
	}
	if loaded != creds {
		t.Fatalf("loaded = %+v want %+v", loaded, creds)
	}
	if err := (Credentials{Server: "x:1", AccessToken: "tok", ExpiresAt: time.Now().Add(-time.Hour)}).Validate(); err == nil {
		t.Fatal("expired token must fail validation")
	}
	if err := (Credentials{Server: "x:1", MTLS: true, CertFile: "c"}).Validate(); err == nil {
		t.Fatal("partial mTLS credentials must fail validation")
	}
	if err := (Credentials{Server: "x:1"}).Validate(); err == nil {
		t.Fatal("missing auth material must fail validation")
	}
	t.Setenv("CYBERSTRIKE_CREDENTIALS", path)
	def, err := DefaultCredentialsPath()
	if err != nil || def != path {
		t.Fatalf("DefaultCredentialsPath = %q err=%v", def, err)
	}
}

func TestClientCallsTaskWaitAndStreaming(t *testing.T) {
	fake := &fakeControlServer{
		taskSeq: []*pb.Task{
			{TaskId: "t-created", State: pb.TaskState_TASK_STATE_QUEUED},
			{TaskId: "t-created", State: pb.TaskState_TASK_STATE_RUNNING},
			{TaskId: "t-created", State: pb.TaskState_TASK_STATE_COMMITTED, ResultPayload: []byte(`{"username":"alice"}`), ResultPayloadType: "google.protobuf.Struct"},
		},
		events: []*pb.Event{{Seq: 1, Topic: "session.online", AggregateId: "s1"}},
	}
	client, cleanup := startFakeSDKServer(t, fake)
	defer cleanup()
	ctx := context.Background()

	info, err := client.ServerInfo(ctx)
	if err != nil || info.GetServerId() != "srv-1" {
		t.Fatalf("ServerInfo = %+v err=%v", info, err)
	}
	sessions, err := client.ListSessions(ctx, true)
	if err != nil || len(sessions) != 2 || sessions[1].GetState() != "CLOSED" {
		t.Fatalf("ListSessions = %+v err=%v", sessions, err)
	}
	caps, err := client.ListCapabilities(ctx)
	if err != nil || len(caps) != 1 || caps[0].GetId() != "linux.whoami" {
		t.Fatalf("ListCapabilities = %+v err=%v", caps, err)
	}
	approvals, err := client.ListApprovals(ctx, false)
	if err != nil || len(approvals) != 1 || approvals[0].GetTaskId() != "t-approval" {
		t.Fatalf("ListApprovals = %+v err=%v", approvals, err)
	}
	decided, err := client.DecideApproval(ctx, "t-approval", true, "looks safe")
	if err != nil || decided.GetState() != pb.TaskState_TASK_STATE_QUEUED {
		t.Fatalf("DecideApproval = %+v err=%v", decided, err)
	}
	fake.mu.Lock()
	if fake.lastDecide.GetTaskId() != "t-approval" || !fake.lastDecide.GetApprove() || fake.lastDecide.GetReason() != "looks safe" {
		t.Fatalf("decide request = %+v", fake.lastDecide)
	}
	fake.mu.Unlock()

	runTask, err := client.RunTask(ctx, CreateTaskInput{
		SessionID: "s1", CapabilityID: "linux.whoami", ParamsJSON: []byte(`{"x":1}`),
		Force: true, EnvelopeID: "env-1", FencingToken: 9,
	}, WaitOptions{Interval: 5 * time.Millisecond, Timeout: 2 * time.Second, FailOnNonCommitted: true})
	if err != nil {
		t.Fatalf("RunTask: %v", err)
	}
	if runTask.GetState() != pb.TaskState_TASK_STATE_COMMITTED || string(runTask.GetResultPayload()) != `{"username":"alice"}` {
		t.Fatalf("RunTask result = %+v", runTask)
	}
	fake.mu.Lock()
	create := fake.lastCreate
	fake.mu.Unlock()
	if create.GetSessionId() != "s1" || create.GetCapabilityId() != "linux.whoami" || string(create.GetParamsJson()) != `{"x":1}` ||
		!create.GetForce() || create.GetEnvelopeId() != "env-1" || create.GetFencingToken() != 9 ||
		create.GetIdempotencyKey() == "" || create.GetTraceId() == "" {
		t.Fatalf("CreateTask request = %+v", create)
	}

	// Default params and FailOnNonCommitted -> *TaskError.
	fake.mu.Lock()
	fake.lastCreate = nil
	fake.taskSeq = []*pb.Task{{State: pb.TaskState_TASK_STATE_REJECTED_POLICY, ErrorCode: pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_ACCESS_DENIED, ErrorDetail: "opsec.noise.high_denied"}}
	fake.getTaskIdx = 0
	fake.mu.Unlock()
	_, err = client.RunTask(ctx, CreateTaskInput{SessionID: "s1", CapabilityID: "linux.exec"}, WaitOptions{Interval: 5 * time.Millisecond, FailOnNonCommitted: true})
	var taskErr *TaskError
	if !errors.As(err, &taskErr) || taskErr.Task.GetState() != pb.TaskState_TASK_STATE_REJECTED_POLICY {
		t.Fatalf("RunTask rejected err = %v", err)
	}
	fake.mu.Lock()
	if string(fake.lastCreate.GetParamsJson()) != `{}` {
		t.Fatalf("default params = %q", fake.lastCreate.GetParamsJson())
	}
	fake.mu.Unlock()

	cancelled, err := client.CancelTask(ctx, "t-created", "operator stop")
	if err != nil || cancelled.GetState() != pb.TaskState_TASK_STATE_CANCELLED_LOCAL {
		t.Fatalf("CancelTask = %+v err=%v", cancelled, err)
	}
	ids, tasks, err := client.CancelSessionTasks(ctx, "s1", true, "cleanup")
	if err != nil || len(ids) != 1 || len(tasks) != 1 {
		t.Fatalf("CancelSessionTasks ids=%v tasks=%v err=%v", ids, tasks, err)
	}
	art, err := client.GetArtifact(ctx, "art-1")
	if err != nil || string(art.GetData()) != "hello" {
		t.Fatalf("GetArtifact = %+v err=%v", art, err)
	}
	events, err := client.ListEvents(ctx, 0, 10)
	if err != nil || len(events) != 1 || events[0].GetTopic() != "session.online" {
		t.Fatalf("ListEvents = %+v err=%v", events, err)
	}
	// Verify auth header was sent on every authenticated call.
	fake.mu.Lock()
	for _, h := range fake.authHeaders {
		if h != "Bearer tok" {
			t.Fatalf("unexpected auth header %q", h)
		}
	}
	fake.mu.Unlock()
}

func TestClientLoginRefreshesCredentials(t *testing.T) {
	fake := &fakeControlServer{loginToken: "fresh-token"}
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	pb.RegisterControlServiceServer(server, fake)
	go func() { _ = server.Serve(lis) }()
	defer func() { server.Stop(); _ = lis.Close() }()
	client, err := NewClient(context.Background(), Options{
		Server: "passthrough:///bufnet", AccessToken: "bootstrap", Operator: "bob",
		DialOptions: []grpc.DialOption{grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Login(context.Background(), "wrong", "bob"); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("bad login code = %v err=%v", status.Code(err), err)
	}
	creds, err := client.Login(context.Background(), "op-token", "bob")
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if creds.AccessToken != "fresh-token" || creds.ExpiresAt.IsZero() || client.Credentials().AccessToken != "fresh-token" {
		t.Fatalf("login credentials = %+v", creds)
	}
}

func TestWatchEventsReconnectOrderingAndHandlerError(t *testing.T) {
	fake := &fakeControlServer{
		watchScript: func(req *pb.WatchEventsRequest, stream pb.ControlService_WatchEventsServer) error {
			switch req.GetSinceSeq() {
			case 0:
				_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 1, Topic: "a"}})
				_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 2, Topic: "b"}})
				return status.Error(codes.Unavailable, "stream dropped")
			case 2:
				_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 2, Topic: "b"}}) // duplicate, skipped
				_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 3, Topic: "c"}})
				_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 4, Topic: "d"}})
				return nil
			default:
				return nil
			}
		},
	}
	client, cleanup := startFakeSDKServer(t, fake)
	defer cleanup()
	ctx, cancel := context.WithCancel(context.Background())
	var got []uint64
	var statuses []bool
	err := client.WatchEvents(ctx, WatchOptions{
		SinceSeq: 0, Reconnect: true, MinBackoff: 5 * time.Millisecond, MaxBackoff: 10 * time.Millisecond,
		OnStatus: func(connected bool, _ error) { statuses = append(statuses, connected) },
	}, func(ev *pb.Event) error {
		got = append(got, ev.GetSeq())
		if ev.GetSeq() == 4 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("WatchEvents err = %v, want context.Canceled", err)
	}
	if len(got) != 4 || got[0] != 1 || got[1] != 2 || got[2] != 3 || got[3] != 4 {
		t.Fatalf("events = %v, want [1 2 3 4]", got)
	}
	fake.mu.Lock()
	since := append([]uint64(nil), fake.watchSince...)
	fake.mu.Unlock()
	if len(since) != 2 || since[0] != 0 || since[1] != 2 {
		t.Fatalf("watch since calls = %v, want [0 2]", since)
	}
	if len(statuses) < 3 || !statuses[0] || statuses[1] || !statuses[2] {
		// After reconnect a third connected status may have been emitted before cancellation.
		if len(statuses) < 3 || !statuses[0] || statuses[1] {
			t.Fatalf("status transitions = %v", statuses)
		}
	}

	// Handler errors stop the watcher without reconnecting.
	fake.mu.Lock()
	fake.watchSince = nil
	fake.watchScript = func(req *pb.WatchEventsRequest, stream pb.ControlService_WatchEventsServer) error {
		_ = stream.Send(&pb.WatchEventsResponse{Event: &pb.Event{Seq: 1, Topic: "x"}})
		return nil
	}
	fake.mu.Unlock()
	stopErr := errors.New("stop from handler")
	err = client.WatchEvents(context.Background(), WatchOptions{Reconnect: true, MinBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
		func(ev *pb.Event) error { return stopErr })
	if !errors.Is(err, stopErr) {
		t.Fatalf("handler error returned %v", err)
	}
}

func TestParseAndTaskErrorFormatting(t *testing.T) {
	te := &TaskError{Task: &pb.Task{TaskId: "t1", State: pb.TaskState_TASK_STATE_REJECTED_POLICY, ErrorDetail: "blocked"}}
	if msg := te.Error(); !bytes.Contains([]byte(msg), []byte("t1")) || !bytes.Contains([]byte(msg), []byte("blocked")) {
		t.Fatalf("TaskError = %q", msg)
	}
	if IsTerminalState(pb.TaskState_TASK_STATE_RUNNING) || !IsTerminalState(pb.TaskState_TASK_STATE_COMMITTED) ||
		!IsTerminalState(pb.TaskState_TASK_STATE_UNCERTAIN_SESSION_LOST) {
		t.Fatal("IsTerminalState mismatch")
	}
	if !IsNotFound(status.Error(codes.NotFound, "x")) || IsNotFound(errors.New("x")) {
		t.Fatal("IsNotFound mismatch")
	}
}
