package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/task"
	"github.com/cyberstrike/cyberstrike/internal/transfer"
)

var downloadFlags struct {
	out       string
	chunkSize uint32
	rateKBps  uint32
	noResume  bool
}

type downloadState struct {
	RemotePath  string `json:"remote_path"`
	Offset      int64  `json:"offset"`
	DownloadID  string `json:"download_id"`
	ChunkSize   int64  `json:"chunk_size,omitempty"`
	TotalChunks int    `json:"total_chunks,omitempty"`
	SackBitmap  string `json:"sack_bitmap,omitempty"`
}

var downloadCmd = &cobra.Command{
	Use:   "download <session_id> <remote_path>",
	Short: "Chunked, resumable file download from a session",
	Args:  cobra.ExactArgs(2),
	RunE:  runDownload,
}

func init() {
	rootCmd.AddCommand(downloadCmd)
	downloadCmd.Flags().StringVar(&downloadFlags.out, "out", "", "local output path (required)")
	downloadCmd.Flags().Uint32Var(&downloadFlags.chunkSize, "chunk-size", 65536, "chunk size in bytes (max 1 MiB)")
	downloadCmd.Flags().Uint32Var(&downloadFlags.rateKBps, "rate-kbps", 0, "optional rate limit in KiB/s (0 = unlimited)")
	downloadCmd.Flags().BoolVar(&downloadFlags.noResume, "no-resume", false, "ignore an existing .part state and start over")
}

func runDownload(cmd *cobra.Command, args []string) error {
	sessionID, remotePath := args[0], args[1]
	if downloadFlags.out == "" {
		return errors.New("--out is required")
	}
	chunkSize := downloadFlags.chunkSize
	if chunkSize == 0 {
		chunkSize = 65536
	}
	if chunkSize > 1<<20 {
		return errors.New("--chunk-size must be <= 1048576")
	}
	outPath, err := filepath.Abs(downloadFlags.out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	partPath := outPath + ".part"
	statePath := partPath + ".json"

	state := downloadState{RemotePath: remotePath, Offset: 0, DownloadID: id.New()}
	resuming := false
	if !downloadFlags.noResume {
		if raw, err := os.ReadFile(statePath); err == nil {
			var saved downloadState
			if json.Unmarshal(raw, &saved) == nil && saved.RemotePath == remotePath &&
				saved.Offset >= 0 && saved.DownloadID != "" {
				if _, statErr := os.Stat(partPath); statErr == nil {
					state = saved
					resuming = true
				}
			}
		}
	}
	if resuming {
		if err := os.Truncate(partPath, state.Offset); err != nil {
			return fmt.Errorf("resume truncate: %w", err)
		}
		fmt.Printf("resuming download at offset %d\n", state.Offset)
	} else {
		if err := os.WriteFile(partPath, nil, 0o600); err != nil {
			return err
		}
		if err := saveDownloadState(statePath, state); err != nil {
			return err
		}
	}

	client, conn, creds, err := connect()
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	authCtx := authenticatedContext(ctx, creds)

	var sack *transfer.SACK
	if resuming && state.SackBitmap != "" && state.ChunkSize == int64(chunkSize) && state.TotalChunks > 0 {
		if decoded, decErr := transfer.DecodeSACK(state.TotalChunks, int64(chunkSize), state.SackBitmap); decErr == nil {
			sack = decoded
		}
	}
	chunks := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		offset := state.Offset
		if sack != nil {
			missing := sack.Missing()
			if len(missing) == 0 {
				break
			}
			offset = int64(missing[0]) * int64(chunkSize)
		}
		params, _ := json.Marshal(map[string]any{
			"path": remotePath, "offset": offset, "max_bytes": chunkSize,
		})
		createCtx, cancel := context.WithTimeout(authCtx, 15*time.Second)
		created, err := client.CreateTask(createCtx, &pb.CreateTaskRequest{
			SessionId: sessionID, CapabilityId: "linux.cat", ParamsJson: params,
			IdempotencyKey: fmt.Sprintf("download-%s-%d", state.DownloadID, offset),
			TraceId:        id.New(),
		})
		cancel()
		if err != nil {
			return err
		}
		tk := created.GetTask()
		deadline := time.Now().Add(2 * time.Minute)
		for !task.IsTerminal(tk.GetState()) {
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for chunk at offset %d", offset)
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
			return fmt.Errorf("chunk task %s failed: %s %s", tk.GetTaskId(),
				tk.GetErrorCode().String(), tk.GetErrorDetail())
		}
		payload := tk.GetResultPayload()
		if len(payload) == 0 && tk.GetResultArtifactId() != "" {
			artCtx, cancel := context.WithTimeout(authCtx, 30*time.Second)
			artifact, err := client.GetArtifact(artCtx, &pb.GetArtifactRequest{ArtifactId: tk.GetResultArtifactId()})
			cancel()
			if err != nil {
				return err
			}
			payload = artifact.GetData()
		}
		var chunk pb.FileContentResult
		if err := proto.Unmarshal(payload, &chunk); err != nil {
			return fmt.Errorf("decode chunk task %s: %w", tk.GetTaskId(), err)
		}
		if sack == nil {
			total := int((int64(chunk.GetSize()) + int64(chunkSize) - 1) / int64(chunkSize))
			if total == 0 {
				total = 1 // empty file: one zero-length chunk
			}
			s, sErr := transfer.NewSACK(total, int64(chunkSize))
			if sErr != nil {
				return sErr
			}
			s.MarkPrefix(state.Offset)
			sack = s
			state.ChunkSize = int64(chunkSize)
			state.TotalChunks = total
		}
		data := chunk.GetData()
		if len(data) > 0 {
			f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if _, err := f.WriteAt(data, offset); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return err
			}
			_ = f.Close()
		}
		idx := int(offset / int64(chunkSize))
		if sack.Set(idx) {
			chunks++
		}
		state.Offset = int64(sack.PrefixChunks()) * int64(chunkSize)
		if state.Offset > int64(chunk.GetSize()) {
			state.Offset = int64(chunk.GetSize())
		}
		state.SackBitmap = sack.Encode()
		if err := saveDownloadState(statePath, state); err != nil {
			return err
		}
		fmt.Printf("downloaded %d/%d bytes\n", sackedBytes(sack, int64(chunk.GetSize()), int64(chunkSize)), chunk.GetSize())
		if sack.Complete() {
			break
		}
		if downloadFlags.rateKBps > 0 && len(data) > 0 {
			delay := time.Duration(float64(len(data)) / (float64(downloadFlags.rateKBps) * 1024) * float64(time.Second))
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
	if err := os.Rename(partPath, outPath); err != nil {
		return err
	}
	_ = os.Remove(statePath)
	fmt.Printf("downloaded %s (%d bytes, %d chunks)\n", outPath, state.Offset, chunks)
	return nil
}

func saveDownloadState(path string, state downloadState) error {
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
