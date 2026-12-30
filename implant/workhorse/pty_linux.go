//go:build !ghost && linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

type ptyMeta struct {
	PID   uint32
	Shell string
}

type ptyAddr struct{ name string }

func (a ptyAddr) Network() string { return "pty" }
func (a ptyAddr) String() string  { return a.name }

// ptyConn adapts a Linux PTY master fd to net.Conn so the existing L3 pivot
// flow-control loops (credit window, read/write loops, close semantics) carry
// the glass-cabinet terminal stream without a second transport implementation.
type ptyConn struct {
	master    *os.File
	cmd       *exec.Cmd
	closeOnce sync.Once
}

func (p *ptyConn) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *ptyConn) Write(b []byte) (int, error) { return p.master.Write(b) }

func (p *ptyConn) Close() error {
	p.closeOnce.Do(func() {
		_ = p.master.Close()
		if p.cmd != nil && p.cmd.Process != nil {
			// The child is a session leader (Setsid+Setctty), so signal the
			// whole process group and let the Wait goroutine reap it.
			_ = unix.Kill(-p.cmd.Process.Pid, unix.SIGHUP)
			_ = unix.Kill(-p.cmd.Process.Pid, unix.SIGTERM)
		}
	})
	return nil
}

func (p *ptyConn) LocalAddr() net.Addr              { return ptyAddr{"pty-local"} }
func (p *ptyConn) RemoteAddr() net.Addr             { return ptyAddr{"pty-remote"} }
func (p *ptyConn) SetDeadline(time.Time) error      { return nil }
func (p *ptyConn) SetReadDeadline(time.Time) error  { return nil }
func (p *ptyConn) SetWriteDeadline(time.Time) error { return nil }

func (p *ptyConn) Resize(cols, rows uint32) error {
	if cols == 0 || rows == 0 || cols > 500 || rows > 200 {
		return errors.New("pty: invalid window size")
	}
	return unix.IoctlSetWinsize(int(p.master.Fd()), unix.TIOCSWINSZ,
		&unix.Winsize{Row: uint16(rows), Col: uint16(cols)})
}

func isPTYConn(conn net.Conn) bool {
	_, ok := conn.(*ptyConn)
	return ok
}

func resolvePTYShell(raw string) (string, error) {
	shell := strings.TrimSpace(raw)
	if shell == "" {
		shell = "/bin/sh"
	}
	if len(shell) > 256 || strings.ContainsAny(shell, "\x00\r\n") {
		return "", errors.New("pty: invalid shell path")
	}
	if !strings.ContainsRune(shell, '/') {
		resolved, err := exec.LookPath(shell)
		if err != nil {
			return "", fmt.Errorf("pty: shell %q not found", shell)
		}
		shell = resolved
	}
	info, err := os.Stat(shell)
	if err != nil {
		return "", fmt.Errorf("pty: shell %q: %w", shell, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("pty: shell %q is a directory", shell)
	}
	if info.Mode()&0o111 == 0 {
		return "", fmt.Errorf("pty: shell %q is not executable", shell)
	}
	if abs, absErr := filepath.Abs(shell); absErr == nil {
		shell = abs
	}
	return shell, nil
}

// openPTYConn creates a new PTY pair, starts an interactive shell with the
// slave as controlling terminal, and returns the master wrapped as net.Conn.
// On unsupported platforms pty_other.go returns an explicit error.
func openPTYConn(open *pb.PivotOpen) (net.Conn, ptyMeta, error) {
	shell, err := resolvePTYShell(open.GetShell())
	if err != nil {
		return nil, ptyMeta{}, err
	}
	term := strings.TrimSpace(open.GetTerm())
	if term == "" {
		term = "xterm-256color"
	}
	if len(term) > 64 || strings.ContainsAny(term, "\x00\r\n") {
		return nil, ptyMeta{}, errors.New("pty: invalid TERM value")
	}
	cols, rows := open.GetCols(), open.GetRows()
	if cols == 0 {
		cols = 100
	}
	if rows == 0 {
		rows = 30
	}
	if cols > 500 {
		cols = 500
	}
	if rows > 200 {
		rows = 200
	}

	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ptyMeta{}, fmt.Errorf("pty: open /dev/ptmx: %w", err)
	}
	master := os.NewFile(uintptr(fd), "/dev/ptmx")
	fail := func(e error) (net.Conn, ptyMeta, error) {
		_ = master.Close()
		return nil, ptyMeta{}, e
	}
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		return fail(fmt.Errorf("pty: unlock ptmx: %w", err))
	}
	ptyNum, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		return fail(fmt.Errorf("pty: get pty number: %w", err))
	}
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: uint16(rows), Col: uint16(cols)}); err != nil {
		return fail(fmt.Errorf("pty: set winsize: %w", err))
	}
	slaveName := "/dev/pts/" + strconv.Itoa(ptyNum)
	slave, err := os.OpenFile(slaveName, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return fail(fmt.Errorf("pty: open slave %s: %w", slaveName, err))
	}
	cmd := exec.Command(shell)
	cmd.Env = append(os.Environ(), "TERM="+term, "COLORTERM=truecolor", "SHELL="+shell)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return fail(fmt.Errorf("pty: start %s: %w", shell, err))
	}
	_ = slave.Close()
	conn := &ptyConn{master: master, cmd: cmd}
	go func() { _ = cmd.Wait() }()
	pid := uint32(0)
	if cmd.Process != nil {
		pid = uint32(cmd.Process.Pid)
	}
	return conn, ptyMeta{PID: pid, Shell: shell}, nil
}
