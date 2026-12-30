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
	duration := flag.Duration("duration", 0, "continuous soak duration (0 = single batch baseline); tasks per cycle are repeated with the same sessions")
	progressInterval := flag.Duration("progress-interval", time.Minute, "progress JSON line interval for continuous soak")
	timeout := flag.Duration("timeout", 0, "overall timeout (0 = 5m for single batch, duration+5m for continuous soak)")
	flag.Parse()
	if *duration < 0 {
		fmt.Fprintln(os.Stderr, "soak: --duration must not be negative")
		os.Exit(2)
	}
	if *timeout <= 0 {
		if *duration > 0 {
			*timeout = *duration + 5*time.Minute
		} else {
			*timeout = 5 * time.Minute
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	m, err := soak.Run(ctx, soak.Config{
		Sessions: *sessions, Tasks: *tasks, Workers: *workers, DataDir: *dataDir,
		Capability: *capability, OutboxTimeout: *timeout,
		Duration: *duration, ProgressInterval: *progressInterval,
		Progress: func(p soak.Progress) {
			raw, _ := json.Marshal(p)
			fmt.Fprintln(os.Stderr, "soak progress:", string(raw))
		},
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
