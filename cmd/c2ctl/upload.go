package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

var uploadFlags struct {
	chunkSize uint32
	rateKBps  uint32
	state     string
	noResume  bool
	force     bool
}

type uploadState struct {
	LocalPath   string `json:"local_path"`
	RemotePath  string `json:"remote_path"`
	UploadID    string `json:"upload_id"`
	Offset      int64  `json:"offset"`
	Size        int64  `json:"size"`
	ModTimeUnix int64  `json:"mod_time_unix"`
}

var uploadCmd = &cobra.Command{
	Use:   "upload <session_id> <local_path> <remote_path>",
	Short: "Chunked, resumable file upload to a session",
	Args:  cobra.ExactArgs(3),
	RunE:  runUploadCommand,
}

func init() {
	rootCmd.AddCommand(uploadCmd)
	uploadCmd.Flags().Uint32Var(&uploadFlags.chunkSize, "chunk-size", 65536, "chunk size in bytes (max 1 MiB)")
	uploadCmd.Flags().Uint32Var(&uploadFlags.rateKBps, "rate-kbps", 0, "optional rate limit in KiB/s (0 = unlimited)")
	uploadCmd.Flags().StringVar(&uploadFlags.state, "state", "", "resume state file (default <local_path>.upload.json)")
	uploadCmd.Flags().BoolVar(&uploadFlags.noResume, "no-resume", false, "ignore any existing state and start over")
	uploadCmd.Flags().BoolVar(&uploadFlags.force, "force", false, "human OPSEC override for high-noise upload chunks")
}

func runUploadCommand(cmd *cobra.Command, args []string) error {
	sessionID, remotePath := args[0], args[2]
	chunkSize := uploadFlags.chunkSize
	if chunkSize == 0 {
		chunkSize = 65536
	}
	if chunkSize > 1<<20 {
		return errors.New("--chunk-size must be <= 1048576")
	}
	localPath, err := filepath.Abs(args[1])
	if err != nil {
		return err
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("local_path is a directory")
	}
	statePath := uploadFlags.state
	if statePath == "" {
		statePath = localPath + ".upload.json"
	}
	if statePath, err = filepath.Abs(statePath); err != nil {
		return err
	}

	state := uploadState{
		LocalPath: localPath, RemotePath: remotePath, UploadID: id.New(),
		Offset: 0, Size: info.Size(), ModTimeUnix: info.ModTime().Unix(),
	}
	resuming := false
	if !uploadFlags.noResume {
		if raw, readErr := os.ReadFile(statePath); readErr == nil {
			var saved uploadState
			if json.Unmarshal(raw, &saved) == nil &&
				saved.LocalPath == localPath && saved.RemotePath == remotePath &&
				saved.UploadID != "" && saved.Size == info.Size() &&
				saved.ModTimeUnix == info.ModTime().Unix() &&
				saved.Offset >= 0 && saved.Offset <= info.Size() {
				state = saved
				resuming = true
			}
		}
	}
	if resuming {
		fmt.Printf("resuming upload at offset %d\n", state.Offset)
	} else if err := saveUploadState(statePath, state); err != nil {
		return err
	}

	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()

	client, conn, creds, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	authCtx := authenticatedContext(ctx, creds)

	chunks := 0
	sentEmpty := false
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := info.Size() - state.Offset
		if remaining <= 0 && !(info.Size() == 0 && !sentEmpty && state.Offset == 0) {
			break
		}
		var n int64 = int64(chunkSize)
		if remaining < n {
			n = remaining
		}
		if info.Size() == 0 {
			n = 0
			sentEmpty = true
		}
		data := make([]byte, n)
		if n > 0 {
			if _, err := f.ReadAt(data, state.Offset); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
		params, _ := json.Marshal(map[string]any{
			"path": remotePath, "offset": state.Offset,
			"data_base64": base64.StdEncoding.EncodeToString(data),
			"truncate":    state.Offset == 0,
		})
		createCtx, cancel := context.WithTimeout(authCtx, 15*time.Second)
		created, err := client.CreateTask(createCtx, &pb.CreateTaskRequest{
			SessionId: sessionID, CapabilityId: "linux.upload_chunk", ParamsJson: params,
			IdempotencyKey: fmt.Sprintf("upload-%s-%d", state.UploadID, state.Offset),
			TraceId:        id.New(), Force: uploadFlags.force,
		})
		cancel()
		if err != nil {
			return err
		}
		tk := created.GetTask()
		deadline := time.Now().Add(2 * time.Minute)
		for !task.IsTerminal(tk.GetState()) {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for upload chunk at offset %d", state.Offset)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
			getCtx, cancel := context.WithTimeout(authCtx, 15*time.Second)
			updated, err := client.GetTask(getCtx, &pb.GetTaskRequest{TaskId: tk.GetTaskId()})
			cancel()
			if err != nil {
				return err
			}
			tk = updated.GetTask()
		}
		if tk.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
			return fmt.Errorf("upload chunk task %s failed: %s %s", tk.GetTaskId(),
				tk.GetErrorCode().String(), tk.GetErrorDetail())
		}
		state.Offset += int64(len(data))
		if err := saveUploadState(statePath, state); err != nil {
			return err
		}
		chunks++
		fmt.Printf("uploaded %d/%d bytes\n", state.Offset, info.Size())
		if info.Size() == 0 {
			break
		}
		if uploadFlags.rateKBps > 0 && len(data) > 0 {
			delay := time.Duration(float64(len(data)) / (float64(uploadFlags.rateKBps) * 1024) * float64(time.Second))
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
	}
	_ = os.Remove(statePath)
	fmt.Printf("uploaded %s (%d bytes, %d chunks)\n", remotePath, info.Size(), chunks)
	return nil
}

func saveUploadState(path string, state uploadState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
