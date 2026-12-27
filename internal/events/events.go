// Package events defines the in-process event bus and the outbox dispatcher.
package events

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/cyberstrike/cyberstrike/internal/store"
)

// Event is a delivered outbox record.
type Event struct {
	Seq           int64
	EventID       string
	Topic         string
	AggregateType string
	AggregateID   string
	TraceID       string
	Payload       []byte
	OccurredAt    int64
}

// Bus fan-outs events to live subscribers. Slow subscribers drop messages;
// they can always backfill through ListEvents.
type Bus struct {
	mu     sync.RWMutex
	nextID int
	subs   map[int]chan Event
}

func NewBus() *Bus {
	return &Bus{subs: make(map[int]chan Event)}
}

func (b *Bus) Subscribe(buffer int) (<-chan Event, func()) {
	if buffer <= 0 {
		buffer = 64
	}
	ch := make(chan Event, buffer)
	b.mu.Lock()
	id := b.nextID
	b.nextID++
	b.subs[id] = ch
	b.mu.Unlock()
	return ch, func() {
		b.mu.Lock()
		if c, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(c)
		}
		b.mu.Unlock()
	}
}

func (b *Bus) Publish(e Event) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, ch := range b.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// Handler processes one event before it is marked published.
type Handler func(context.Context, Event) error

// Dispatcher polls the outbox and drives handlers, the bus and publication.
type Dispatcher struct {
	store      *store.Store
	bus        *Bus
	handlers   []Handler
	interval   time.Duration
	logger     *slog.Logger
	batchLimit int
}

func NewDispatcher(s *store.Store, bus *Bus, interval time.Duration, logger *slog.Logger, handlers ...Handler) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	return &Dispatcher{store: s, bus: bus, handlers: handlers, interval: interval, logger: logger, batchLimit: 128}
}

// Run processes the outbox until ctx is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		d.drain(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *Dispatcher) drain(ctx context.Context) {
	for {
		rows, err := d.store.ListUnpublishedOutbox(ctx, d.batchLimit)
		if err != nil {
			if ctx.Err() == nil {
				d.logger.Error("outbox list failed", "err", err)
			}
			return
		}
		if len(rows) == 0 {
			return
		}
		for _, row := range rows {
			ev := Event{
				Seq: row.Seq, EventID: row.EventID, Topic: row.Topic,
				AggregateType: row.AggregateType, AggregateID: row.AggregateID,
				TraceID: row.TraceID, Payload: row.Payload, OccurredAt: row.CreatedAt,
			}
			failed := false
			for _, h := range d.handlers {
				if err := h(ctx, ev); err != nil {
					d.logger.Error("outbox handler failed", "topic", ev.Topic, "seq", ev.Seq, "err", err)
					failed = true
					break
				}
			}
			if failed {
				return
			}
			if err := d.store.MarkOutboxPublished(ctx, row.Seq, time.Now().UTC().UnixMilli()); err != nil {
				if ctx.Err() == nil {
					d.logger.Error("outbox mark published failed", "seq", row.Seq, "err", err)
				}
				return
			}
			if d.bus != nil {
				d.bus.Publish(ev)
			}
		}
		if len(rows) < d.batchLimit {
			return
		}
	}
}
