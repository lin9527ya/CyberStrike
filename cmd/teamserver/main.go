// Command teamserver is the single-binary CyberStrike control plane.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cyberstrike/cyberstrike/internal/server"
)

func main() {
	var cfg server.Config
	flag.StringVar(&cfg.DataDir, "data-dir", "./var/teamserver", "teamserver data directory")
	flag.StringVar(&cfg.AdminAddr, "admin-addr", "127.0.0.1:7443", "gRPC control-plane listen address")
	flag.StringVar(&cfg.ImplantAddr, "implant-addr", "127.0.0.1:8080", "implant HTTP carrier listen address")
	flag.StringVar(&cfg.OperatorToken, "operator-token", "", "operator bootstrap token (default: generated in <data-dir>/operator.token)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("teamserver %s\n", server.Version)
		return
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app, err := server.Start(ctx, cfg)
	if err != nil {
		logger.Error("teamserver start failed", "err", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "admin: %s\nimplant: %s\n", app.AdminAddr(), app.ImplantAddr())
	if app.OperatorTokenPath() != "" {
		fmt.Fprintf(os.Stderr, "operator token file: %s\n", app.OperatorTokenPath())
	}
	<-ctx.Done()
	if err := app.Close(); err != nil {
		logger.Warn("shutdown completed with error", "err", err)
	}
}
