//go:build ghost

package main

import pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"

// Ghost profile has no P2P/relay engine; these stubs keep the shared poll loop
// compiling with zero relay surface.
type ghostRelay struct{}

var l3Relays = &ghostRelay{}

func (g *ghostRelay) DrainOutbound(int, int) []*pb.Frame { return nil }
func (g *ghostRelay) HandleFrame(*pb.Frame) error        { return nil }
func (g *ghostRelay) Busy() bool                         { return false }
func (g *ghostRelay) CloseAll()                          {}
