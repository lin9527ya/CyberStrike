//go:build linux

package main

import (
	"os/exec"
	"syscall"
	"time"
)

// configureExec puts the child in its own process group so timeout/cancel can
// terminate the whole tree, and lets CommandContext kill the group.
func configureExec(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
}
