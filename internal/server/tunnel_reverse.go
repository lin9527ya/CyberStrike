package server

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/pivot"
)

type reverseTunnelRecv struct {
	req *pb.TunnelRequest
	err error
}

type reverseTunnelEvent struct {
	id     uint32
	data   []byte
	closed bool
	reset  bool
}

type reverseTunnelBridge struct {
	st   *pivot.Stream
	in   chan []byte
	done chan struct{}
	once sync.Once
}

func (b *reverseTunnelBridge) close() {
	b.once.Do(func() { close(b.done) })
}

// tunnelReverse handles the reverse port-forward mode of the Tunnel RPC. The
// implant binds bind_host:bind_port and every accepted TCP connection arrives
// as an inbound pivot stream multiplexed over this one Tunnel stream. The
// operator client receives accepted stream ids and supplies the local target
// bytes with stream_id-tagged TunnelData/TunnelClose messages.
func (c *ControlServer) tunnelReverse(ctx context.Context, stream grpc.BidiStreamingServer[pb.TunnelRequest, pb.TunnelResponse], open *pb.TunnelOpen, jobID string) error {
	bindHost := strings.TrimSpace(open.GetBindHost())
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	bindPort := open.GetBindPort()
	if bindPort == 0 || bindPort > 65535 {
		_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{Open: &pb.TunnelOpenResult{
			Ok: false, Error: "bind_port must be 1..65535",
		}}})
		return nil
	}
	listener, err := c.app.pivot.OpenReverse(ctx, open.GetSessionId(), bindHost, bindPort)
	if err != nil {
		_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{Open: &pb.TunnelOpenResult{
			Ok: false, Error: err.Error(),
		}}})
		return nil
	}
	defer listener.Close()
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	openErr := listener.WaitOpen(waitCtx)
	cancel()
	if openErr != nil {
		_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{Open: &pb.TunnelOpenResult{
			Ok: false, Error: openErr.Error(),
		}}})
		return nil
	}
	if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{Open: &pb.TunnelOpenResult{Ok: true}}}); err != nil {
		return nil
	}
	c.logger.Debug("reverse tunnel opened", "session_id", open.GetSessionId(), "bind", bindHost, "port", bindPort)

	recvCh := make(chan reverseTunnelRecv, 16)
	go func() {
		for {
			req, rerr := stream.Recv()
			if req != nil && req.GetData() != nil {
				c.app.addJobBytes(jobID, uint64(len(req.GetData().GetData())), 0)
			}
			select {
			case recvCh <- reverseTunnelRecv{req: req, err: rerr}:
			case <-ctx.Done():
				return
			}
			if rerr != nil {
				return
			}
		}
	}()

	bridges := make(map[uint32]*reverseTunnelBridge)
	events := make(chan reverseTunnelEvent, 128)
	writerErrs := make(chan uint32, 16)
	cleanup := func(id uint32, reset bool) {
		br := bridges[id]
		if br == nil {
			return
		}
		delete(bridges, id)
		br.close()
		if reset {
			br.st.Reset()
		}
		br.st.Close()
	}
	defer func() {
		for id := range bridges {
			cleanup(id, true)
		}
	}()
	startBridge := func(st *pivot.Stream) {
		id := st.ID()
		if _, exists := bridges[id]; exists {
			st.Reset()
			st.Close()
			return
		}
		br := &reverseTunnelBridge{st: st, in: make(chan []byte, 16), done: make(chan struct{})}
		bridges[id] = br
		go func() {
			for {
				select {
				case <-br.done:
					return
				case <-ctx.Done():
					return
				case data := <-br.in:
					if err := st.Send(data); err != nil {
						select {
						case writerErrs <- id:
						default:
						}
						return
					}
				}
			}
		}()
		go func() {
			for {
				select {
				case <-br.done:
					return
				case <-ctx.Done():
					return
				case ev, ok := <-st.Incoming():
					if !ok {
						return
					}
					if ev.Closed {
						select {
						case events <- reverseTunnelEvent{id: id, closed: true, reset: ev.Reset}:
						case <-ctx.Done():
						}
						return
					}
					if len(ev.Data) > 0 {
						select {
						case events <- reverseTunnelEvent{id: id, data: ev.Data}:
						case <-ctx.Done():
							return
						}
					}
				case <-st.Done():
					select {
					case events <- reverseTunnelEvent{id: id, closed: true, reset: true}:
					case <-ctx.Done():
					}
					return
				}
			}
		}()
	}

	control := listener.Control()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-control.Done():
			return nil
		case ev, ok := <-control.Incoming():
			if ok && ev.Closed {
				return nil
			}
		case st := <-listener.Accepted():
			if st == nil {
				continue
			}
			if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Open{Open: &pb.TunnelOpenResult{
				Ok: true, Accepted: true, StreamId: st.ID(), Peer: st.Peer(),
			}}}); err != nil {
				st.Reset()
				st.Close()
				return nil
			}
			startBridge(st)
		case ev := <-events:
			if ev.closed {
				if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Close{Close: &pb.TunnelClose{
					IsReset: ev.reset, StreamId: ev.id,
				}}}); err != nil {
					return nil
				}
				cleanup(ev.id, false)
			} else if len(ev.data) > 0 {
				if err := stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Data{Data: &pb.TunnelData{
					Data: ev.data, StreamId: ev.id,
				}}}); err != nil {
					return nil
				}
				c.app.addJobBytes(jobID, 0, uint64(len(ev.data)))
				if br := bridges[ev.id]; br != nil {
					_ = br.st.Consume(len(ev.data))
				}
			}
		case id := <-writerErrs:
			if bridges[id] != nil {
				_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Close{Close: &pb.TunnelClose{
					IsReset: true, StreamId: id,
				}}})
				cleanup(id, true)
			}
		case rr := <-recvCh:
			if rr.err != nil {
				if !errors.Is(rr.err, io.EOF) && ctx.Err() == nil {
					c.logger.Debug("reverse tunnel recv ended", "err", rr.err)
				}
				return nil
			}
			req := rr.req
			switch body := req.GetBody().(type) {
			case *pb.TunnelRequest_Data:
				id := body.Data.GetStreamId()
				br := bridges[id]
				if br == nil {
					continue
				}
				data := append([]byte(nil), body.Data.GetData()...)
				select {
				case br.in <- data:
				case <-br.done:
				case <-ctx.Done():
					return nil
				default:
					_ = stream.Send(&pb.TunnelResponse{Body: &pb.TunnelResponse_Error{Error: &pb.TunnelError{
						Code: "E_BACKPRESSURE", Message: "reverse stream input queue full", StreamId: id,
					}}})
					cleanup(id, true)
				}
			case *pb.TunnelRequest_Close:
				id := body.Close.GetStreamId()
				br := bridges[id]
				if br == nil {
					continue
				}
				if body.Close.GetIsReset() {
					cleanup(id, true)
				} else {
					_ = br.st.CloseWrite()
				}
			}
		}
	}
}
