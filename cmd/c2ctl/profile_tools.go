package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/cyberstrike/cyberstrike/internal/shaping"
)

var profileLintFlags struct{ file string }

var lintProfileCmd = &cobra.Command{
	Use:   "lint",
	Short: "Validate a shaping profile (v2 transforms/placements) and print lint warnings",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(profileLintFlags.file) == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(profileLintFlags.file)
		if err != nil {
			return err
		}
		spec, err := shaping.Parse(raw)
		if err != nil {
			return err
		}
		warnings := shaping.LintProfile(spec)
		summary := shaping.SummarizeProfile(spec)
		fmt.Printf("profile ok: upstream=%s/%s transforms=%v downstream=%s/%s transforms=%v chaff=%d..%d\n",
			summary.Upstream.Placement, summary.Upstream.Encoding, summary.Upstream.Transforms,
			summary.Downstream.Placement, summary.Downstream.Encoding, summary.Downstream.Transforms,
			summary.Chaff.MinBytes, summary.Chaff.MaxBytes)
		for _, w := range warnings {
			fmt.Printf("warning: %s\n", w)
		}
		return nil
	},
}

var profileDryRunFlags struct {
	file, compare, sample string
	jsonOut               bool
}

var dryRunProfileCmd = &cobra.Command{
	Use:   "dry-run",
	Short: "Round-trip a sample payload through a shaping profile and optionally diff against another",
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(profileDryRunFlags.file) == "" {
			return errors.New("--file is required")
		}
		raw, err := os.ReadFile(profileDryRunFlags.file)
		if err != nil {
			return err
		}
		spec, err := shaping.Parse(raw)
		if err != nil {
			return err
		}
		sample := []byte(profileDryRunFlags.sample)
		if len(sample) == 0 {
			sample = []byte("cyberstrike-shaping-dry-run")
		}
		result, err := shaping.DryRunProfile(spec, sample, time.Now().UTC())
		if err != nil {
			return err
		}
		var diffs []string
		if strings.TrimSpace(profileDryRunFlags.compare) != "" {
			otherRaw, readErr := os.ReadFile(profileDryRunFlags.compare)
			if readErr != nil {
				return readErr
			}
			other, parseErr := shaping.Parse(otherRaw)
			if parseErr != nil {
				return parseErr
			}
			diffs, err = shaping.DiffProfiles(spec, other)
			if err != nil {
				return err
			}
		}
		if profileDryRunFlags.jsonOut {
			out := map[string]any{"dry_run": result, "diff": diffs}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(out)
		}
		fmt.Printf("request: %s %s host=%s query=%q body_bytes=%d\n",
			result.Request.Method, result.Request.Path, result.Request.Host, result.Request.Query, result.RequestBodySize)
		fmt.Printf("request preview: %s\n", result.RequestPreview)
		fmt.Printf("response: status=%d headers=%v body_bytes=%d\n", result.ResponseStatus, result.ResponseHeaders, result.ResponseBodySize)
		fmt.Printf("response preview: %s\n", result.ResponsePreview)
		for _, w := range result.Warnings {
			fmt.Printf("warning: %s\n", w)
		}
		if len(diffs) > 0 {
			fmt.Println("diff:")
			for _, d := range diffs {
				fmt.Printf("  %s\n", d)
			}
		} else if strings.TrimSpace(profileDryRunFlags.compare) != "" {
			fmt.Println("diff: profiles are structurally identical")
		}
		return nil
	},
}

func init() {
	profileCmd.AddCommand(lintProfileCmd, dryRunProfileCmd)
	lintProfileCmd.Flags().StringVar(&profileLintFlags.file, "file", "", "structured JSON shaping profile file")
	dryRunProfileCmd.Flags().StringVar(&profileDryRunFlags.file, "file", "", "structured JSON shaping profile file")
	dryRunProfileCmd.Flags().StringVar(&profileDryRunFlags.compare, "compare", "", "optional second profile to diff structurally")
	dryRunProfileCmd.Flags().StringVar(&profileDryRunFlags.sample, "sample", "", "sample payload text for the round-trip (default built-in marker)")
	dryRunProfileCmd.Flags().BoolVar(&profileDryRunFlags.jsonOut, "json", false, "emit the dry-run result and diff as JSON")
}
