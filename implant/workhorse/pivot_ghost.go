//go:build ghost

package main

import (
	"log/slog"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// implantPivot is a no-op in the Ghost build profile: Ghost intentionally
// carries no multiplexed proxy/relay engine.
type implantPivot struct{}

func newImplantPivot(*slog.Logger) *implantPivot           { return &implantPivot{} }
func (p *implantPivot) DrainOutbound(int, int) []*pb.Frame { return nil }
func (p *implantPivot) HandleFrame(*pb.Frame) error        { return nil }
func (p *implantPivot) Active() int                        { return 0 }
func (p *implantPivot) PTYActive() int                     { return 0 }
func (p *implantPivot) Pending() bool                      { return false }
func (p *implantPivot) CloseAll()                          {}
