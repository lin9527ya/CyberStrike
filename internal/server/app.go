// Package server wires the Teamserver components into one process.
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/flynn/noise"
	"google.golang.org/grpc"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/blob"
	"github.com/cyberstrike/cyberstrike/internal/events"
	"github.com/cyberstrike/cyberstrike/internal/gateway"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
	"github.com/cyberstrike/cyberstrike/internal/store"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/worldmodel"
)

// Version is the M1 implementation version.
const Version = "0.1.0-m1"

type Config struct {
	DataDir       string
	AdminAddr     string
	ImplantAddr   string
	OperatorToken string
	Logger        *slog.Logger
}

// App is a running Teamserver process.
type App struct {
	cfg               Config
	logger            *slog.Logger
	store             *store.Store
	world             *worldmodel.Service
	tasks             *task.Engine
	blobs             *blob.Store
	pivot             *pivot.Manager
	bus               *events.Bus
	projection        *worldmodel.Projection
	serverKey         noise.DHKey
	serverID          string
	operatorToken     string
	operatorTokenPath string
	tokens            *tokenStore
	gateway           *gateway.Gateway
	grpcServer        *grpc.Server
	httpServer        *http.Server
	adminLn           net.Listener
	implantLn         net.Listener
	cancel            context.CancelFunc
	dispatcherDone    chan struct{}
	closeOnce         sync.Once
}

// Start opens the data directory, runs migrations and starts both servers.
func Start(ctx context.Context, cfg Config) (*App, error) {
	if cfg.DataDir == "" {
		cfg.DataDir = "./var/teamserver"
	}
	if cfg.AdminAddr == "" {
		cfg.AdminAddr = "127.0.0.1:7443"
	}
	if cfg.ImplantAddr == "" {
		cfg.ImplantAddr = "127.0.0.1:8080"
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("server: create data dir: %w", err)
	}
	serverKey, err := loadOrCreateServerKey(filepath.Join(cfg.DataDir, "server_key.json"))
	if err != nil {
		return nil, err
	}
	operatorToken := cfg.OperatorToken
	tokenPath := filepath.Join(cfg.DataDir, "operator.token")
	if operatorToken == "" {
		operatorToken, err = loadOrCreateOperatorToken(tokenPath)
		if err != nil {
			return nil, err
		}
	}

	db, err := store.Open(filepath.Join(cfg.DataDir, "teamserver.db"))
	if err != nil {
		return nil, err
	}
	cleanupDB := true
	defer func() {
		if cleanupDB {
			_ = db.Close()
		}
	}()
	if err := store.Migrate(ctx, db); err != nil {
		return nil, err
	}
	st := store.New(db)
	blobs, err := blob.New(filepath.Join(cfg.DataDir, "blobs"))
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	world := worldmodel.New(st)
	tasks := task.New(st, world, blobs)
	bus := events.NewBus()
	projection := worldmodel.NewProjection()
	if err := projection.Load(ctx, db); err != nil {
		_ = st.Close()
		return nil, err
	}

	adminLn, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("server: listen admin: %w", err)
	}
	implantLn, err := net.Listen("tcp", cfg.ImplantAddr)
	if err != nil {
		_ = adminLn.Close()
		_ = st.Close()
		return nil, fmt.Errorf("server: listen implant: %w", err)
	}

	pivotManager := pivot.NewManager(logger)
	gw := gateway.New(st, world, tasks, serverKey, pivotManager, logger)
	app := &App{
		cfg: cfg, logger: logger, store: st, world: world, tasks: tasks, blobs: blobs, pivot: pivotManager,
		bus: bus, projection: projection, serverKey: serverKey, serverID: serverID(serverKey.Public),
		operatorToken: operatorToken, operatorTokenPath: tokenPath, tokens: newTokenStore(),
		gateway: gw, adminLn: adminLn, implantLn: implantLn,
	}
	if cfg.OperatorToken != "" {
		app.operatorTokenPath = ""
	}
	appCtx, cancel := context.WithCancel(context.Background())
	app.cancel = cancel
	app.dispatcherDone = make(chan struct{})
	dispatcher := events.NewDispatcher(st, bus, 50*time.Millisecond, logger, projection.HandleEvent)
	go func() {
		defer close(app.dispatcherDone)
		dispatcher.Run(appCtx)
	}()

	app.grpcServer = grpc.NewServer()
	pb.RegisterControlServiceServer(app.grpcServer, NewControlServer(app))
	app.httpServer = &http.Server{Handler: gw, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := app.grpcServer.Serve(adminLn); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			logger.Error("grpc server stopped", "err", err)
		}
	}()
	go func() {
		if err := app.httpServer.Serve(implantLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("implant http server stopped", "err", err)
		}
	}()

	cleanupDB = false
	logger.Info("teamserver started", "admin_addr", app.AdminAddr(), "implant_addr", app.ImplantAddr(),
		"operator_token_file", app.operatorTokenPath)
	return app, nil
}

func serverID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func (a *App) AdminAddr() string                  { return a.adminLn.Addr().String() }
func (a *App) ImplantAddr() string                { return a.implantLn.Addr().String() }
func (a *App) ServerID() string                   { return a.serverID }
func (a *App) ServerPublicKey() []byte            { return append([]byte(nil), a.serverKey.Public...) }
func (a *App) OperatorToken() string              { return a.operatorToken }
func (a *App) OperatorTokenPath() string          { return a.operatorTokenPath }
func (a *App) Projection() *worldmodel.Projection { return a.projection }

// Close shuts down servers, the dispatcher and the database.
func (a *App) Close() error {
	var closeErr error
	a.closeOnce.Do(func() {
		a.cancel()
		<-a.dispatcherDone
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := a.httpServer.Shutdown(shutdownCtx); err != nil {
			closeErr = err
		}
		a.grpcServer.Stop()
		if err := a.store.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	})
	return closeErr
}
