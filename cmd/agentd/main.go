// Command agentd is the optional AI orchestration runtime. It is never a
// dependency of the control plane or the manual workflow.
package main

import (
	"flag"
	"fmt"
	"os"
)

const version = "0.1.0-dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("agentd %s\n", version)
		return
	}
	fmt.Fprintln(os.Stderr, "agentd: M0 skeleton; AI runtime implementation starts in M6")
	os.Exit(2)
}
