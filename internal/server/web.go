package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pki"
	webassets "github.com/cyberstrike/cyberstrike/web"
)

const connectMaxBody = 2 << 20

type connectWeb struct {
	app          *App
	control      *ControlServer
	assets       http.Handler
	buildSem     chan struct{}
	vaultUnlocks *vaultUnlockStore
}

func newConnectWeb(app *App) *connectWeb {
	return &connectWeb{
		app: app, control: NewControlServer(app), assets: newSPAHandler(webassets.Assets, "dist"),
		buildSem: make(chan struct{}, 1), vaultUnlocks: newVaultUnlockStore(),
	}
}

// newSPAHandler serves the embedded single-page workbench. Existing files
// (index.html, favicon.svg and the hashed Vite assets under assets/) are
// served directly; unknown GET paths fall back to index.html so client-side
// routes survive reloads, while missing hashed assets stay 404.
func newSPAHandler(embedded fs.FS, root string) http.Handler {
	dist, err := fs.Sub(embedded, root)
	if err != nil {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			http.Error(rw, "web workbench assets are not embedded", http.StatusInternalServerError)
		})
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		if data, readErr := fs.ReadFile(dist, name); readErr == nil {
			serveEmbeddedFile(rw, r, name, data)
			return
		}
		if strings.HasPrefix(name, "assets/") || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
			http.NotFound(rw, r)
			return
		}
		indexData, indexErr := fs.ReadFile(dist, "index.html")
		if indexErr != nil {
			http.NotFound(rw, r)
			return
		}
		serveEmbeddedFile(rw, r, "index.html", indexData)
	})
}

func serveEmbeddedFile(rw http.ResponseWriter, r *http.Request, name string, data []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		rw.Header().Set("Allow", "GET, HEAD")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	contentType := ""
	switch path.Ext(name) {
	case ".html":
		contentType = "text/html; charset=utf-8"
	case ".js":
		contentType = "text/javascript; charset=utf-8"
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".svg":
		contentType = "image/svg+xml"
	case ".json":
		contentType = "application/json; charset=utf-8"
	case ".png":
		contentType = "image/png"
	case ".ico":
		contentType = "image/x-icon"
	}
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}
	rw.Header().Set("Content-Type", contentType)
	rw.Header().Set("Content-Length", strconv.Itoa(len(data)))
	rw.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = rw.Write(data)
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
	mux.HandleFunc("/api/web/session", w.handleWebSession)
	mux.HandleFunc("/api/web/events/stream", w.handleWebEventStream)
	mux.HandleFunc("/api/web/build/info", w.handleWebBuildInfo)
	mux.HandleFunc("/api/web/preflight", w.handleWebPreflight)
	mux.HandleFunc("/api/web/playbook", w.handleWebPlaybook)
	mux.HandleFunc("/api/web/playbook/runs", w.handleWebPlaybookRuns)
	mux.HandleFunc("/api/web/ai-runtime", w.handleWebAIRuntime)
	mux.HandleFunc("/api/web/projects", w.handleWebProjects)
	mux.HandleFunc("/api/web/projects/", w.handleWebProjectItem)
	mux.HandleFunc("/api/web/vault/", w.handleWebVault)
	mux.HandleFunc("/api/web/data-plane", w.handleWebDataPlane)
	mux.HandleFunc("/api/web/oob/", w.handleWebOOB)
	mux.HandleFunc("/api/web/build", w.handleWebBuild)
	mux.HandleFunc("/api/web/builds", w.handleWebBuilds)
	mux.HandleFunc("/api/web/builds/", w.handleWebBuildItem)
	mux.HandleFunc("/api/web/tasks/", w.handleWebTaskResult)
	mux.HandleFunc("/api/web/pty", w.handleWebPty)
	mux.HandleFunc("/api/web/report", w.handleWebReport)
	mux.HandleFunc("/api/web/bytecode/lint", w.handleWebBytecodeLint)
	mux.HandleFunc("/api/web/bytecode/compile", w.handleWebBytecodeCompile)
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		setWebSecurityHeaders(rw)
		ctx := r.Context()
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			// Re-validate on every request, not only at handshake time, so
			// revoking or expiring a role certificate takes effect immediately.
			principal, err := w.certPrincipal(r.TLS.PeerCertificates[0])
			if err != nil {
				writeWebJSON(rw, http.StatusUnauthorized, map[string]any{"error": err.Error()})
				return
			}
			ctx = context.WithValue(ctx, controlPrincipalKey{}, principal)
		}
		mux.ServeHTTP(rw, r.WithContext(ctx))
	})
}

func setWebSecurityHeaders(rw http.ResponseWriter) {
	h := rw.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
}

func (w *connectWeb) certPrincipal(leaf *x509.Certificate) (controlPrincipal, error) {
	if w.app == nil || w.app.controlMTLS == nil {
		return controlPrincipal{}, errors.New("client certificate authentication is not configured")
	}
	role, serial, err := w.app.controlMTLS.validateCertificate(leaf)
	if err != nil {
		return controlPrincipal{}, err
	}
	return controlPrincipal{Role: role, CommonName: leaf.Subject.CommonName, Serial: serial}, nil
}

// handleWebSession lets the single-page UI discover whether the caller is
// already authenticated by a client certificate (strict mTLS mode) or needs
// the bootstrap-token login form.
func (w *connectWeb) handleWebSession(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "仅支持 GET"})
		return
	}
	ctx, who, err := w.authorizeAPI(r)
	if err != nil {
		writeWebJSON(rw, http.StatusOK, map[string]any{"authenticated": false, "mode": "token"})
		return
	}
	out := map[string]any{
		"authenticated": true, "mode": "token", "name": who, "role": pki.RoleOperator,
	}
	if tp, ok := w.tokenPrincipalFromRequest(r); ok {
		out["role"] = tp.Role
		out["projects"] = append([]string(nil), tp.Projects...)
	}
	if p, ok := controlPrincipalFromContext(ctx); ok {
		out["mode"] = "mtls"
		out["role"] = p.Role
		out["name"] = p.CommonName
		out["serial"] = p.Serial
	}
	writeWebJSON(rw, http.StatusOK, out)
}

func (w *connectWeb) handleConnect(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", "POST")
		http.Error(rw, "connect unary requests must use POST", http.StatusMethodNotAllowed)
		return
	}
	method := strings.TrimPrefix(r.URL.Path, "/cyberstrike.v1.ControlService/")
	ctx := r.Context()
	if principal, ok := controlPrincipalFromContext(ctx); ok {
		if !controlRoleAllowed(principal.Role, controlServicePrefix+method) {
			writeConnectError(rw, status.Errorf(codes.PermissionDenied,
				"role %q is not permitted to call %s", principal.Role, method))
			return
		}
	} else if auth := r.Header.Get("Authorization"); auth != "" {
		if method != "Login" {
			token := requestBearerToken(r)
			if p, ok := w.app.tokens.ValidatePrincipal(token); ok && !controlAccountMethodAllowed(p.Role, method) {
				writeConnectError(rw, status.Errorf(codes.PermissionDenied,
					"account role %q is not permitted to call %s", p.Role, method))
				return
			}
		}
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", auth))
	}
	switch method {
	case "Login":
		handleJSONUnary(rw, r, ctx, func() *pb.LoginRequest { return &pb.LoginRequest{} }, w.control.Login)
	case "GetServerInfo":
		handleJSONUnary(rw, r, ctx, func() *pb.GetServerInfoRequest { return &pb.GetServerInfoRequest{} }, w.control.GetServerInfo)
	case "CreateListener":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateListenerRequest { return &pb.CreateListenerRequest{} }, w.control.CreateListener)
	case "UpdateListener":
		handleJSONUnary(rw, r, ctx, func() *pb.UpdateListenerRequest { return &pb.UpdateListenerRequest{} }, w.control.UpdateListener)
	case "DeleteListener":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteListenerRequest { return &pb.DeleteListenerRequest{} }, w.control.DeleteListener)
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
	case "SetSessionHeartbeatPolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.SetSessionHeartbeatPolicyRequest { return &pb.SetSessionHeartbeatPolicyRequest{} }, w.control.SetSessionHeartbeatPolicy)
	case "GetServerKeyStatus":
		handleJSONUnary(rw, r, ctx, func() *pb.GetServerKeyStatusRequest { return &pb.GetServerKeyStatusRequest{} }, w.control.GetServerKeyStatus)
	case "PrepareServerKeyRotation":
		handleJSONUnary(rw, r, ctx, func() *pb.PrepareServerKeyRotationRequest { return &pb.PrepareServerKeyRotationRequest{} }, w.control.PrepareServerKeyRotation)
	case "ActivateServerKeyRotation":
		handleJSONUnary(rw, r, ctx, func() *pb.ActivateServerKeyRotationRequest { return &pb.ActivateServerKeyRotationRequest{} }, w.control.ActivateServerKeyRotation)
	case "RetireServerKey":
		handleJSONUnary(rw, r, ctx, func() *pb.RetireServerKeyRequest { return &pb.RetireServerKeyRequest{} }, w.control.RetireServerKey)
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
	case "DiffPayloads":
		handleJSONUnary(rw, r, ctx, func() *pb.DiffPayloadsRequest { return &pb.DiffPayloadsRequest{} }, w.control.DiffPayloads)
	case "CreateWebhookSubscription":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateWebhookSubscriptionRequest { return &pb.CreateWebhookSubscriptionRequest{} }, w.control.CreateWebhookSubscription)
	case "ListWebhookSubscriptions":
		handleJSONUnary(rw, r, ctx, func() *pb.ListWebhookSubscriptionsRequest { return &pb.ListWebhookSubscriptionsRequest{} }, w.control.ListWebhookSubscriptions)
	case "DeleteWebhookSubscription":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteWebhookSubscriptionRequest { return &pb.DeleteWebhookSubscriptionRequest{} }, w.control.DeleteWebhookSubscription)
	case "ListWebhookDeliveries":
		handleJSONUnary(rw, r, ctx, func() *pb.ListWebhookDeliveriesRequest { return &pb.ListWebhookDeliveriesRequest{} }, w.control.ListWebhookDeliveries)
	case "RedeliverWebhookDelivery":
		handleJSONUnary(rw, r, ctx, func() *pb.RedeliverWebhookDeliveryRequest { return &pb.RedeliverWebhookDeliveryRequest{} }, w.control.RedeliverWebhookDelivery)
	case "TestWebhookSubscription":
		handleJSONUnary(rw, r, ctx, func() *pb.TestWebhookSubscriptionRequest { return &pb.TestWebhookSubscriptionRequest{} }, w.control.TestWebhookSubscription)
	case "ListJobs":
		handleJSONUnary(rw, r, ctx, func() *pb.ListJobsRequest { return &pb.ListJobsRequest{} }, w.control.ListJobs)
	case "CancelJob":
		handleJSONUnary(rw, r, ctx, func() *pb.CancelJobRequest { return &pb.CancelJobRequest{} }, w.control.CancelJob)
	case "CreateEdgeNode":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateEdgeNodeRequest { return &pb.CreateEdgeNodeRequest{} }, w.control.CreateEdgeNode)
	case "UpdateEdgeNode":
		handleJSONUnary(rw, r, ctx, func() *pb.UpdateEdgeNodeRequest { return &pb.UpdateEdgeNodeRequest{} }, w.control.UpdateEdgeNode)
	case "ListEdgeNodes":
		handleJSONUnary(rw, r, ctx, func() *pb.ListEdgeNodesRequest { return &pb.ListEdgeNodesRequest{} }, w.control.ListEdgeNodes)
	case "RevokeEdgeNode":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeEdgeNodeRequest { return &pb.RevokeEdgeNodeRequest{} }, w.control.RevokeEdgeNode)
	case "PublishShapingProfile":
		handleJSONUnary(rw, r, ctx, func() *pb.PublishShapingProfileRequest { return &pb.PublishShapingProfileRequest{} }, w.control.PublishShapingProfile)
	case "ListShapingProfiles":
		handleJSONUnary(rw, r, ctx, func() *pb.ListShapingProfilesRequest { return &pb.ListShapingProfilesRequest{} }, w.control.ListShapingProfiles)
	case "DeleteShapingProfile":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteShapingProfileRequest { return &pb.DeleteShapingProfileRequest{} }, w.control.DeleteShapingProfile)
	case "StartShapingRollout":
		handleJSONUnary(rw, r, ctx, func() *pb.StartShapingRolloutRequest { return &pb.StartShapingRolloutRequest{} }, w.control.StartShapingRollout)
	case "GetShapingRollout":
		handleJSONUnary(rw, r, ctx, func() *pb.GetShapingRolloutRequest { return &pb.GetShapingRolloutRequest{} }, w.control.GetShapingRollout)
	case "ListShapingRollouts":
		handleJSONUnary(rw, r, ctx, func() *pb.ListShapingRolloutsRequest { return &pb.ListShapingRolloutsRequest{} }, w.control.ListShapingRollouts)
	case "CommitShapingRollout":
		handleJSONUnary(rw, r, ctx, func() *pb.CommitShapingRolloutRequest { return &pb.CommitShapingRolloutRequest{} }, w.control.CommitShapingRollout)
	case "RollbackShapingRollout":
		handleJSONUnary(rw, r, ctx, func() *pb.RollbackShapingRolloutRequest { return &pb.RollbackShapingRolloutRequest{} }, w.control.RollbackShapingRollout)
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
	case "MergeEntities":
		handleJSONUnary(rw, r, ctx, func() *pb.MergeEntitiesRequest { return &pb.MergeEntitiesRequest{} }, w.control.MergeEntities)
	case "SplitEntity":
		handleJSONUnary(rw, r, ctx, func() *pb.SplitEntityRequest { return &pb.SplitEntityRequest{} }, w.control.SplitEntity)
	case "QueryAttackPaths":
		handleJSONUnary(rw, r, ctx, func() *pb.QueryAttackPathsRequest { return &pb.QueryAttackPathsRequest{} }, w.control.QueryAttackPaths)
	case "QueryUnexploredFrontier":
		handleJSONUnary(rw, r, ctx, func() *pb.QueryUnexploredFrontierRequest { return &pb.QueryUnexploredFrontierRequest{} }, w.control.QueryUnexploredFrontier)
	case "GetDiagnostics":
		handleJSONUnary(rw, r, ctx, func() *pb.GetDiagnosticsRequest { return &pb.GetDiagnosticsRequest{} }, w.control.GetDiagnostics)
	case "SimulatePolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.SimulatePolicyRequest { return &pb.SimulatePolicyRequest{} }, w.control.SimulatePolicy)
	case "ListPolicyRules":
		handleJSONUnary(rw, r, ctx, func() *pb.ListPolicyRulesRequest { return &pb.ListPolicyRulesRequest{} }, w.control.ListPolicyRules)
	case "ReloadPolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.ReloadPolicyRequest { return &pb.ReloadPolicyRequest{} }, w.control.ReloadPolicy)
	case "ListPlaybooks":
		handleJSONUnary(rw, r, ctx, func() *pb.ListPlaybooksRequest { return &pb.ListPlaybooksRequest{} }, w.control.ListPlaybooks)
	case "GetPlaybook":
		handleJSONUnary(rw, r, ctx, func() *pb.GetPlaybookRequest { return &pb.GetPlaybookRequest{} }, w.control.GetPlaybook)
	case "UpsertPlaybook":
		handleJSONUnary(rw, r, ctx, func() *pb.UpsertPlaybookRequest { return &pb.UpsertPlaybookRequest{} }, w.control.UpsertPlaybook)
	case "DeletePlaybook":
		handleJSONUnary(rw, r, ctx, func() *pb.DeletePlaybookRequest { return &pb.DeletePlaybookRequest{} }, w.control.DeletePlaybook)
	case "RunPlaybook":
		handleJSONUnary(rw, r, ctx, func() *pb.RunPlaybookRequest { return &pb.RunPlaybookRequest{} }, w.control.RunPlaybook)
	case "ListPlaybookRuns":
		handleJSONUnary(rw, r, ctx, func() *pb.ListPlaybookRunsRequest { return &pb.ListPlaybookRunsRequest{} }, w.control.ListPlaybookRuns)
	case "ListArsenalEntries":
		handleJSONUnary(rw, r, ctx, func() *pb.ListArsenalEntriesRequest { return &pb.ListArsenalEntriesRequest{} }, w.control.ListArsenalEntries)
	case "UpsertArsenalEntry":
		handleJSONUnary(rw, r, ctx, func() *pb.UpsertArsenalEntryRequest { return &pb.UpsertArsenalEntryRequest{} }, w.control.UpsertArsenalEntry)
	case "DeleteArsenalEntry":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteArsenalEntryRequest { return &pb.DeleteArsenalEntryRequest{} }, w.control.DeleteArsenalEntry)
	case "MatchArsenal":
		handleJSONUnary(rw, r, ctx, func() *pb.MatchArsenalRequest { return &pb.MatchArsenalRequest{} }, w.control.MatchArsenal)
	case "ListModulePackages":
		handleJSONUnary(rw, r, ctx, func() *pb.ListModulePackagesRequest { return &pb.ListModulePackagesRequest{} }, w.control.ListModulePackages)
	case "UpsertModulePackage":
		handleJSONUnary(rw, r, ctx, func() *pb.UpsertModulePackageRequest { return &pb.UpsertModulePackageRequest{} }, w.control.UpsertModulePackage)
	case "DeleteModulePackage":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteModulePackageRequest { return &pb.DeleteModulePackageRequest{} }, w.control.DeleteModulePackage)
	case "DispatchModulePackage":
		handleJSONUnary(rw, r, ctx, func() *pb.DispatchModulePackageRequest { return &pb.DispatchModulePackageRequest{} }, w.control.DispatchModulePackage)
	case "ListProjects":
		handleJSONUnary(rw, r, ctx, func() *pb.ListProjectsRequest { return &pb.ListProjectsRequest{} }, w.control.ListProjects)
	case "UpsertProject":
		handleJSONUnary(rw, r, ctx, func() *pb.UpsertProjectRequest { return &pb.UpsertProjectRequest{} }, w.control.UpsertProject)
	case "ArchiveProject":
		handleJSONUnary(rw, r, ctx, func() *pb.ArchiveProjectRequest { return &pb.ArchiveProjectRequest{} }, w.control.ArchiveProject)
	case "CreateOperator":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateOperatorRequest { return &pb.CreateOperatorRequest{} }, w.control.CreateOperator)
	case "ListOperators":
		handleJSONUnary(rw, r, ctx, func() *pb.ListOperatorsRequest { return &pb.ListOperatorsRequest{} }, w.control.ListOperators)
	case "UpdateOperator":
		handleJSONUnary(rw, r, ctx, func() *pb.UpdateOperatorRequest { return &pb.UpdateOperatorRequest{} }, w.control.UpdateOperator)
	case "RotateOperatorToken":
		handleJSONUnary(rw, r, ctx, func() *pb.RotateOperatorTokenRequest { return &pb.RotateOperatorTokenRequest{} }, w.control.RotateOperatorToken)
	case "DeleteOperator":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteOperatorRequest { return &pb.DeleteOperatorRequest{} }, w.control.DeleteOperator)
	case "CreateTeam":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateTeamRequest { return &pb.CreateTeamRequest{} }, w.control.CreateTeam)
	case "ListTeams":
		handleJSONUnary(rw, r, ctx, func() *pb.ListTeamsRequest { return &pb.ListTeamsRequest{} }, w.control.ListTeams)
	case "UpdateTeam":
		handleJSONUnary(rw, r, ctx, func() *pb.UpdateTeamRequest { return &pb.UpdateTeamRequest{} }, w.control.UpdateTeam)
	case "DeleteTeam":
		handleJSONUnary(rw, r, ctx, func() *pb.DeleteTeamRequest { return &pb.DeleteTeamRequest{} }, w.control.DeleteTeam)
	case "ListTeamMembers":
		handleJSONUnary(rw, r, ctx, func() *pb.ListTeamMembersRequest { return &pb.ListTeamMembersRequest{} }, w.control.ListTeamMembers)
	case "AddTeamMember":
		handleJSONUnary(rw, r, ctx, func() *pb.AddTeamMemberRequest { return &pb.AddTeamMemberRequest{} }, w.control.AddTeamMember)
	case "UpdateTeamMember":
		handleJSONUnary(rw, r, ctx, func() *pb.UpdateTeamMemberRequest { return &pb.UpdateTeamMemberRequest{} }, w.control.UpdateTeamMember)
	case "RemoveTeamMember":
		handleJSONUnary(rw, r, ctx, func() *pb.RemoveTeamMemberRequest { return &pb.RemoveTeamMemberRequest{} }, w.control.RemoveTeamMember)
	case "CreateTeamInvite":
		handleJSONUnary(rw, r, ctx, func() *pb.CreateTeamInviteRequest { return &pb.CreateTeamInviteRequest{} }, w.control.CreateTeamInvite)
	case "ListTeamInvites":
		handleJSONUnary(rw, r, ctx, func() *pb.ListTeamInvitesRequest { return &pb.ListTeamInvitesRequest{} }, w.control.ListTeamInvites)
	case "RevokeTeamInvite":
		handleJSONUnary(rw, r, ctx, func() *pb.RevokeTeamInviteRequest { return &pb.RevokeTeamInviteRequest{} }, w.control.RevokeTeamInvite)
	case "AcceptTeamInvite":
		handleJSONUnary(rw, r, ctx, func() *pb.AcceptTeamInviteRequest { return &pb.AcceptTeamInviteRequest{} }, w.control.AcceptTeamInvite)
	case "SetProjectTeam":
		handleJSONUnary(rw, r, ctx, func() *pb.SetProjectTeamRequest { return &pb.SetProjectTeamRequest{} }, w.control.SetProjectTeam)
	case "ListTargetRateLocks":
		handleJSONUnary(rw, r, ctx, func() *pb.ListTargetRateLocksRequest { return &pb.ListTargetRateLocksRequest{} }, w.control.ListTargetRateLocks)
	case "AcquireTargetRateLock":
		handleJSONUnary(rw, r, ctx, func() *pb.AcquireTargetRateLockRequest { return &pb.AcquireTargetRateLockRequest{} }, w.control.AcquireTargetRateLock)
	case "RenewTargetRateLock":
		handleJSONUnary(rw, r, ctx, func() *pb.RenewTargetRateLockRequest { return &pb.RenewTargetRateLockRequest{} }, w.control.RenewTargetRateLock)
	case "ReleaseTargetRateLock":
		handleJSONUnary(rw, r, ctx, func() *pb.ReleaseTargetRateLockRequest { return &pb.ReleaseTargetRateLockRequest{} }, w.control.ReleaseTargetRateLock)
	case "SetSessionTrafficPolicy":
		handleJSONUnary(rw, r, ctx, func() *pb.SetSessionTrafficPolicyRequest { return &pb.SetSessionTrafficPolicyRequest{} }, w.control.SetSessionTrafficPolicy)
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
