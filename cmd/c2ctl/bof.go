package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/id"
	"github.com/cyberstrike/cyberstrike/internal/task"
)

var bofFlags struct {
	entry     string
	args      []string
	timeout   time.Duration
	force     bool
	envelope  string
	inProcess bool
}

var bofCmd = &cobra.Command{
	Use:   "bof <session_id> <coff_path>",
	Short: "Run a COFF BOF in a session via the BOF capability",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		sessionID, coffPath := args[0], args[1]
		coff, err := os.ReadFile(coffPath)
		if err != nil {
			return err
		}
		if len(coff) == 0 || len(coff) > 8<<20 {
			return errors.New("COFF object must be between 1 byte and 8 MiB")
		}
		packedArgs, err := packBOFArgs(bofFlags.args)
		if err != nil {
			return err
		}
		entry := bofFlags.entry
		if entry == "" {
			entry = "go"
		}
		paramsMap := map[string]any{
			"coff_base64": base64.StdEncoding.EncodeToString(coff),
			"args_base64": base64.StdEncoding.EncodeToString(packedArgs),
			"entry":       entry,
		}
		if bofFlags.inProcess {
			paramsMap["in_process"] = true
		}
		params, _ := json.Marshal(paramsMap)
		client, conn, creds, err := connect()
		if err != nil {
			return err
		}
		defer conn.Close()
		ctx, cancel := context.WithTimeout(authenticatedContext(context.Background(), creds), bofFlags.timeout)
		defer cancel()
		created, err := client.CreateTask(ctx, &pb.CreateTaskRequest{
			SessionId: sessionID, CapabilityId: "linux.bof", ParamsJson: params,
			IdempotencyKey: id.New(), TraceId: id.New(), Force: bofFlags.force,
			EnvelopeId: bofFlags.envelope,
		})
		if err != nil {
			return err
		}
		tk := created.GetTask()
		for !task.IsTerminal(tk.GetState()) {
			select {
			case <-ctx.Done():
				return fmt.Errorf("timed out waiting for BOF task %s", tk.GetTaskId())
			case <-time.After(200 * time.Millisecond):
			}
			updated, err := client.GetTask(ctx, &pb.GetTaskRequest{TaskId: tk.GetTaskId()})
			if err != nil {
				return err
			}
			tk = updated.GetTask()
		}
		if tk.GetErrorCode() != pb.SemanticErrorCode_SEMANTIC_ERROR_CODE_OK {
			return fmt.Errorf("BOF failed: %s %s", tk.GetErrorCode().String(), tk.GetErrorDetail())
		}
		payload := tk.GetResultPayload()
		if len(payload) == 0 && tk.GetResultArtifactId() != "" {
			art, err := client.GetArtifact(ctx, &pb.GetArtifactRequest{ArtifactId: tk.GetResultArtifactId()})
			if err != nil {
				return err
			}
			payload = art.GetData()
		}
		var res pb.BofResult
		if err := proto.Unmarshal(payload, &res); err != nil {
			return fmt.Errorf("decode BOF result: %w", err)
		}
		fmt.Printf("bof %s completed: return=%d\n", res.GetEntry(), res.GetReturnValue())
		if res.GetOutput() != "" {
			fmt.Print(res.GetOutput())
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(bofCmd)
	bofCmd.Flags().StringVar(&bofFlags.entry, "entry", "go", "COFF entry symbol")
	bofCmd.Flags().StringArrayVar(&bofFlags.args, "arg", nil,
		"packed BOF argument: s:<string>, z:<nul-terminated string>, b:<base64>, i:<int32>, S:<int16>")
	bofCmd.Flags().DurationVar(&bofFlags.timeout, "timeout", 30*time.Second, "wait timeout")
	bofCmd.Flags().BoolVar(&bofFlags.force, "force", false, "human OPSEC override for high-noise BOF execution")
	bofCmd.Flags().StringVar(&bofFlags.envelope, "envelope", "", "tactical envelope id covering this BOF task")
	bofCmd.Flags().BoolVar(&bofFlags.inProcess, "in-process", false, "run the BOF in-process under the native crash guard (Windows VEH or Linux signal guard; default: subprocess isolation)")
}

func packBOFArgs(specs []string) ([]byte, error) {
	var payload bytes.Buffer
	writeLen := func(data []byte) error {
		if len(data) > 1<<20 {
			return errors.New("single BOF argument exceeds 1 MiB")
		}
		if err := binary.Write(&payload, binary.LittleEndian, uint32(len(data))); err != nil {
			return err
		}
		_, err := payload.Write(data)
		return err
	}
	for _, spec := range specs {
		typ, value, ok := strings.Cut(spec, ":")
		if !ok || typ == "" {
			return nil, fmt.Errorf("invalid --arg %q (want type:value)", spec)
		}
		switch typ {
		case "s":
			if err := writeLen([]byte(value)); err != nil {
				return nil, err
			}
		case "z":
			if err := writeLen(append([]byte(value), 0)); err != nil {
				return nil, err
			}
		case "b":
			data, err := base64.StdEncoding.DecodeString(value)
			if err != nil {
				return nil, fmt.Errorf("bad base64 in --arg: %w", err)
			}
			if err := writeLen(data); err != nil {
				return nil, err
			}
		case "i":
			n, err := strconv.ParseInt(value, 0, 32)
			if err != nil {
				return nil, fmt.Errorf("bad int32 in --arg: %w", err)
			}
			if err := binary.Write(&payload, binary.LittleEndian, int32(n)); err != nil {
				return nil, err
			}
		case "S":
			n, err := strconv.ParseInt(value, 0, 16)
			if err != nil {
				return nil, fmt.Errorf("bad int16 in --arg: %w", err)
			}
			if err := binary.Write(&payload, binary.LittleEndian, int16(n)); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unknown BOF arg type %q", typ)
		}
	}
	if payload.Len() > 1<<20 {
		return nil, errors.New("packed BOF arguments exceed 1 MiB")
	}
	out := make([]byte, 4+payload.Len())
	binary.LittleEndian.PutUint32(out[:4], uint32(payload.Len()))
	copy(out[4:], payload.Bytes())
	return out, nil
}
