//go:build !linux && !windows

package main

import "context"

func platformIsTerminal(int) bool                                { return false }
func platformTerminalSize(int) (uint32, uint32)                  { return 100, 30 }
func platformMakeRaw(int) (func(), error)                        { return func() {}, nil }
func platformResizeEvents(context.Context, int) <-chan [2]uint32 { return nil }
