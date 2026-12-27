// Command gateway is the stateless CyberStrike edge redirector. It terminates
// HTTP/1.1, HTTP/2 and WebSocket carrier traffic, enforces L1 admission, sends
// failures to a decoy, and forwards only raw L2 ciphertext over an outbound
// mTLS backhaul stream.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/cyberstrike/cyberstrike/internal/edge"
)

func main() {
	configPath := flag.String("config", "edge.json", "path to edge config JSON")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("edge gateway 0.1.0-m3")
		return
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := edge.LoadConfig(*configPath)
	if err != nil {
		logger.Error("load edge config failed", "err", err)
		os.Exit(1)
	}
	gw, err := edge.New(cfg, logger)
	if err != nil {
		logger.Error("init edge gateway failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := gw.Start(ctx); err != nil {
		logger.Error("edge gateway start failed", "err", err)
		os.Exit(1)
	}
	<-ctx.Done()
	if err := gw.Close(); err != nil {
		logger.Warn("edge shutdown completed with error", "err", err)
	}
}
