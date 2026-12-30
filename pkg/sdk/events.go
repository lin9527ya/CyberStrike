package sdk

import (
	"context"
	"errors"
	"time"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
)

// WatchOptions configures WatchEvents.
type WatchOptions struct {
	SinceSeq uint64
	// Reconnect keeps retrying with exponential backoff after stream errors
	// or EOF until ctx is done. Handler errors are returned immediately.
	Reconnect  bool
	MinBackoff time.Duration
	MaxBackoff time.Duration
	// OnStatus reports subscribe transitions: connected=true when a stream is
	// established, false with the stream error when it drops.
	OnStatus func(connected bool, err error)
}

// WatchEvents streams outbox events after opts.SinceSeq. Events are delivered
// in ascending sequence order; duplicates at or below the last delivered seq
// are skipped. With Reconnect set it resumes from the last delivered seq and
// backs off exponentially; otherwise it returns on the first stream error.
func (c *Client) WatchEvents(ctx context.Context, opts WatchOptions, handler func(*pb.Event) error) error {
	if handler == nil {
		return errors.New("sdk: WatchEvents handler required")
	}
	minBackoff := opts.MinBackoff
	if minBackoff <= 0 {
		minBackoff = 250 * time.Millisecond
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = 5 * time.Second
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}
	since := opts.SinceSeq
	backoff := minBackoff
	notify := func(connected bool, err error) {
		if opts.OnStatus != nil {
			opts.OnStatus(connected, err)
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		stream, err := c.raw.WatchEvents(c.WithAuth(ctx), &pb.WatchEventsRequest{SinceSeq: since})
		if err != nil {
			if !opts.Reconnect || ctx.Err() != nil {
				return err
			}
			notify(false, err)
			if !sleepCtx(ctx, backoff) {
				return ctx.Err()
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		notify(true, nil)
		backoff = minBackoff
		var streamErr error
		gotEvent := false
		for {
			resp, recvErr := stream.Recv()
			if recvErr != nil {
				streamErr = recvErr
				break
			}
			ev := resp.GetEvent()
			if ev == nil || ev.GetSeq() <= since {
				continue
			}
			since = ev.GetSeq()
			gotEvent = true
			backoff = minBackoff
			if hErr := handler(ev); hErr != nil {
				return hErr
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		notify(false, streamErr)
		if !opts.Reconnect {
			return streamErr
		}
		if !gotEvent {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
		if !sleepCtx(ctx, backoff) {
			return ctx.Err()
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
