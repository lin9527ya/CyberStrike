//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// configureExec suppresses console window creation for the child process.
func configureExec(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}
