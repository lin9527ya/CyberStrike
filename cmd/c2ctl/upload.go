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
	"github.com/cyberstrike/cyberstrike/internal/transfer"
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
	ChunkSize   int64  `json:"chunk_size,omitempty"`
	TotalChunks int    `json:"total_chunks,omitempty"`
	SackBitmap  string `json:"sack_bitmap,omitempty"`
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
	totalChunks := int((info.Size() + int64(chunkSize) - 1) / int64(chunkSize))
	if totalChunks == 0 {
		totalChunks = 1 // empty file is represented as one zero-length chunk
	}
	var sack *transfer.SACK
	if resuming {
		if state.SackBitmap != "" && state.ChunkSize == int64(chunkSize) && state.TotalChunks == totalChunks {
			sack, err = transfer.DecodeSACK(totalChunks, int64(chunkSize), state.SackBitmap)
		}
		if sack == nil || err != nil {
			sack, err = transfer.NewSACK(totalChunks, int64(chunkSize))
			if err != nil {
				return err
			}
			sack.MarkPrefix(state.Offset)
		}
		state.ChunkSize = int64(chunkSize)
		state.TotalChunks = totalChunks
		state.Offset = int64(sack.PrefixChunks()) * int64(chunkSize)
		state.SackBitmap = sack.Encode()
		fmt.Printf("resuming upload at offset %d\n", state.Offset)
		if err := saveUploadState(statePath, state); err != nil {
			return err
		}
	} else {
		sack, err = transfer.NewSACK(totalChunks, int64(chunkSize))
		if err != nil {
			return err
		}
		state.ChunkSize = int64(chunkSize)
		state.TotalChunks = totalChunks
		state.SackBitmap = sack.Encode()
		if err := saveUploadState(statePath, state); err != nil {
			return err
		}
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
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		missing := sack.Missing()
		if len(missing) == 0 {
			break
		}
		idx := missing[0]
		offset := int64(idx) * int64(chunkSize)
		var n int64 = int64(chunkSize)
		if offset >= info.Size() {
			n = 0
		} else if remaining := info.Size() - offset; remaining < n {
			n = remaining
		}
		data := make([]byte, n)
		if n > 0 {
			if _, err := f.ReadAt(data, offset); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
		params, _ := json.Marshal(map[string]any{
			"path": remotePath, "offset": offset,
			"data_base64": base64.StdEncoding.EncodeToString(data),
			"truncate":    offset == 0,
		})
		createCtx, cancel := context.WithTimeout(authCtx, 15*time.Second)
		created, err := client.CreateTask(createCtx, &pb.CreateTaskRequest{
			SessionId: sessionID, CapabilityId: "linux.upload_chunk", ParamsJson: params,
			IdempotencyKey: fmt.Sprintf("upload-%s-%d", state.UploadID, offset),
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
				return fmt.Errorf("timed out waiting for upload chunk at offset %d", offset)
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
		if sack.Set(idx) {
			chunks++
		}
		state.Offset = int64(sack.PrefixChunks()) * int64(chunkSize)
		state.SackBitmap = sack.Encode()
		if err := saveUploadState(statePath, state); err != nil {
			return err
		}
		fmt.Printf("uploaded %d/%d bytes\n", sackedBytes(sack, info.Size(), int64(chunkSize)), info.Size())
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

func sackedBytes(s *transfer.SACK, size, chunkSize int64) int64 {
	var total int64
	for _, rg := range s.Ranges() {
		for i := rg[0]; i < rg[1]; i++ {
			start := int64(i) * chunkSize
			end := start + chunkSize
			if end > size {
				end = size
			}
			if end > start {
				total += end - start
			}
		}
	}
	return total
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
