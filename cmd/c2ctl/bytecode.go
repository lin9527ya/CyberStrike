package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cyberstrike/cyberstrike/internal/bytecode"
)

const bytecodeMaxSourceBytes = 64 * 1024

func readBytecodeSource(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("--file is required")
	}
	if path == "-" {
		data, err := io.ReadAll(io.LimitReader(os.Stdin, bytecodeMaxSourceBytes+1))
		if err != nil {
			return "", err
		}
		if len(data) > bytecodeMaxSourceBytes {
			return "", fmt.Errorf("source exceeds %d bytes", bytecodeMaxSourceBytes)
		}
		return string(data), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if len(data) > bytecodeMaxSourceBytes {
		return "", fmt.Errorf("source exceeds %d bytes", bytecodeMaxSourceBytes)
	}
	return string(data), nil
}

var bytecodeCmd = &cobra.Command{
	Use:   "bytecode",
	Short: "Compile and lint restricted pure-data DSL modules for the BYTECODE_VM track",
}

var bytecodeLintFlags struct {
	file    string
	jsonOut bool
}

var bytecodeLintCmd = &cobra.Command{
	Use:   "lint",
	Short: "Parse, compile and lint a restricted VM DSL source file",
	RunE: func(cmd *cobra.Command, args []string) error {
		src, err := readBytecodeSource(bytecodeLintFlags.file)
		if err != nil {
			return err
		}
		res := bytecode.Lint(src)
		if bytecodeLintFlags.jsonOut {
			out, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(out))
			if !res.OK {
				return errors.New("bytecode lint failed")
			}
			return nil
		}
		for _, e := range res.Errors {
			fmt.Printf("error: %s\n", e)
		}
		for _, w := range res.Warnings {
			fmt.Printf("warning: %s\n", w)
		}
		if res.OK {
			fmt.Printf("bytecode lint ok: locals=%d constants=%d code_bytes=%d max_steps=%d params_used=%v sha256=%s\n",
				res.Info.Locals, res.Info.Constants, res.Info.CodeBytes, res.Info.MaxSteps,
				res.Info.ParamsUsed, res.Info.SHA256)
			return nil
		}
		return errors.New("bytecode lint failed")
	},
}

var bytecodeCompileFlags struct {
	file, out string
	maxSteps  uint32
	jsonOut   bool
	base64Out bool
}

var bytecodeCompileCmd = &cobra.Command{
	Use:   "compile",
	Short: "Compile a restricted VM DSL source file into compact binary bytecode",
	RunE: func(cmd *cobra.Command, args []string) error {
		src, err := readBytecodeSource(bytecodeCompileFlags.file)
		if err != nil {
			return err
		}
		opts := bytecode.CompileOptions{MaxSteps: bytecodeCompileFlags.maxSteps}
		prog, info, warnings, err := bytecode.CompileWithOptions(src, opts)
		if err != nil {
			return err
		}
		enc, err := prog.Encode()
		if err != nil {
			return err
		}
		outPath := strings.TrimSpace(bytecodeCompileFlags.out)
		if outPath != "" && outPath != "-" {
			if err := os.WriteFile(outPath, enc, 0o600); err != nil {
				return err
			}
		}
		b64 := base64.StdEncoding.EncodeToString(enc)
		if bytecodeCompileFlags.jsonOut {
			out := map[string]any{
				"ok": true, "info": info, "warnings": warnings,
				"bytecode_base64": b64, "bytecode_size": len(enc),
			}
			if outPath != "" && outPath != "-" {
				out["output"] = outPath
			}
			pretty, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(pretty))
			return nil
		}
		if bytecodeCompileFlags.base64Out || outPath == "-" {
			fmt.Println(b64)
			return nil
		}
		for _, w := range warnings {
			fmt.Printf("warning: %s\n", w)
		}
		fmt.Printf("bytecode compiled: size=%d locals=%d constants=%d code_bytes=%d max_steps=%d params_used=%v sha256=%s\n",
			len(enc), info.Locals, info.Constants, info.CodeBytes, info.MaxSteps, info.ParamsUsed, info.SHA256)
		if outPath != "" {
			fmt.Printf("written to %s (mode 0600)\n", outPath)
		} else {
			fmt.Printf("bytecode_base64: %s\n", b64)
		}
		return nil
	},
}

var bytecodeDisasmFlags struct{ file string }

var bytecodeDisasmCmd = &cobra.Command{
	Use:   "disasm",
	Short: "Disassemble a compiled .csb bytecode module",
	RunE: func(cmd *cobra.Command, args []string) error {
		path := strings.TrimSpace(bytecodeDisasmFlags.file)
		if path == "" {
			return errors.New("--file is required")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) > bytecode.MaxModuleBytes {
			return fmt.Errorf("module exceeds %d bytes", bytecode.MaxModuleBytes)
		}
		out, err := bytecode.Disassemble(data)
		if err != nil {
			return err
		}
		fmt.Print(out)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(bytecodeCmd)
	bytecodeCmd.AddCommand(bytecodeLintCmd, bytecodeCompileCmd, bytecodeDisasmCmd)
	bytecodeLintCmd.Flags().StringVar(&bytecodeLintFlags.file, "file", "", "restricted VM DSL source file (or - for stdin)")
	bytecodeLintCmd.Flags().BoolVar(&bytecodeLintFlags.jsonOut, "json", false, "emit diagnostics and info as JSON")
	bytecodeCompileCmd.Flags().StringVar(&bytecodeCompileFlags.file, "file", "", "restricted VM DSL source file (or - for stdin)")
	bytecodeCompileCmd.Flags().StringVar(&bytecodeCompileFlags.out, "out", "", "output .csb path (empty or - prints base64 to stdout)")
	bytecodeCompileCmd.Flags().Uint32Var(&bytecodeCompileFlags.maxSteps, "max-steps", 0, "instruction step budget (0 = default 200000, max 1000000)")
	bytecodeCompileCmd.Flags().BoolVar(&bytecodeCompileFlags.jsonOut, "json", false, "emit compile result as JSON (includes bytecode_base64)")
	bytecodeCompileCmd.Flags().BoolVar(&bytecodeCompileFlags.base64Out, "base64", false, "print only the base64-encoded module to stdout")
	bytecodeDisasmCmd.Flags().StringVar(&bytecodeDisasmFlags.file, "file", "", "compiled .csb module file")
}
