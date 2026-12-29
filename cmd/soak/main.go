// Command soak runs the CyberStrike Teamserver scale baseline entirely
// in-process: synthetic sessions, governed task submission through the real
// task engine/policy pipeline, and outbox drain through the real dispatcher.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/soak"
)

func main() {
	sessions := flag.Int("sessions", soak.DefaultSessions, "number of synthetic sessions to register")
	tasks := flag.Int("tasks", soak.DefaultTasks, "number of governed tasks to create")
	workers := flag.Int("workers", soak.DefaultWorkers, "concurrent task-submit workers")
	dataDir := flag.String("data-dir", "", "optional empty directory to retain the soak database (default temporary, removed after run)")
	capability := flag.String("capability", "linux.whoami", "low-noise capability used for synthetic tasks")
	timeout := flag.Duration("timeout", 5*time.Minute, "overall soak timeout")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	m, err := soak.Run(ctx, soak.Config{
		Sessions: *sessions, Tasks: *tasks, Workers: *workers, DataDir: *dataDir,
		Capability: *capability, OutboxTimeout: *timeout,
	})
	if m != nil {
		raw, _ := json.MarshalIndent(m, "", "  ")
		fmt.Println(string(raw))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "soak failed:", err)
		os.Exit(1)
	}
	if m.TasksFailed > 0 || m.TasksCreated != m.TasksRequested || m.OutboxPublished != m.OutboxEvents {
		fmt.Fprintf(os.Stderr, "soak assertions failed: created=%d/%d failed=%d outbox=%d/%d first_error=%s\n",
			m.TasksCreated, m.TasksRequested, m.TasksFailed, m.OutboxPublished, m.OutboxEvents, m.FirstError)
		os.Exit(1)
	}
}
