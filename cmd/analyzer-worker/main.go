// Command analyzer-worker parses one isolated artifact file and emits a strict
// Graph Diff as protojson on stdout. It never opens network sockets or writes
// files; the coordinator runs it inside a network-isolated sandbox.
package main

import (
	"flag"
	"fmt"
	"github.com/cyberstrike/cyberstrike/internal/harden"
	"os"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/cyberstrike/cyberstrike/internal/analyzer"
)

const version = "0.1.0-m5"

func main() {
	_ = harden.DisableCoreDumps()
	blob := flag.String("blob", "", "read-only artifact blob path")
	artifactID := flag.String("artifact-id", "", "expected artifact sha256 id")
	parserVersion := flag.String("parser-version", "", "parser version string")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("analyzer-worker %s\n", version)
		return
	}
	if *blob == "" || *parserVersion == "" {
		fmt.Fprintln(os.Stderr, "error: --blob and --parser-version are required")
		os.Exit(2)
	}
	diff, err := analyzer.ParseBlobFile(*blob, *artifactID, *parserVersion)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	out, err := protojson.Marshal(diff)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
