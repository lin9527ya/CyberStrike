//go:build windows

package main

import (
	"context"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func platformIsTerminal(fd int) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(fd), &mode) == nil
}

func platformTerminalSize(fd int) (uint32, uint32) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(windows.Handle(fd), &info); err != nil {
		return 100, 30
	}
	cols := uint32(info.Window.Right-info.Window.Left) + 1
	rows := uint32(info.Window.Bottom-info.Window.Top) + 1
	if cols == 0 || rows == 0 {
		return 100, 30
	}
	return cols, rows
}

func platformMakeRaw(fd int) (func(), error) {
	in := windows.Handle(fd)
	var inMode uint32
	if err := windows.GetConsoleMode(in, &inMode); err != nil {
		return func() {}, err
	}
	rawIn := (inMode &^ (windows.ENABLE_LINE_INPUT | windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT)) |
		windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if err := windows.SetConsoleMode(in, rawIn); err != nil {
		return func() {}, err
	}
	out := windows.Handle(os.Stdout.Fd())
	var outMode uint32
	outChanged := false
	if err := windows.GetConsoleMode(out, &outMode); err == nil {
		vt := outMode | windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
		if vt != outMode && windows.SetConsoleMode(out, vt) == nil {
			outChanged = true
		}
	}
	return func() {
		_ = windows.SetConsoleMode(in, inMode)
		if outChanged {
			_ = windows.SetConsoleMode(out, outMode)
		}
	}, nil
}

func platformResizeEvents(ctx context.Context, fd int) <-chan [2]uint32 {
	ch := make(chan [2]uint32, 1)
	go func() {
		lastC, lastR := platformTerminalSize(fd)
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c, r := platformTerminalSize(fd)
				if c != lastC || r != lastR {
					lastC, lastR = c, r
					select {
					case ch <- [2]uint32{c, r}:
					default:
					}
				}
			}
		}
	}()
	return ch
}
