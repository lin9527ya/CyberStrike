//go:build ghost && windows

package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/proto"

	pb "github.com/cyberstrike/cyberstrike/gen/go/cyberstrike/v1"
	"github.com/cyberstrike/cyberstrike/internal/provision"
)

func noiseKey(b byte) noise.DHKey {
	return noise.DHKey{Private: bytes.Repeat([]byte{b}, 32), Public: bytes.Repeat([]byte{b + 1}, 32)}
}

func TestGhostTimerSleepRotatesMaskAndHonorsWake(t *testing.T) {
	oldMin := ghostTimerRotationMin
	ghostTimerRotationMin = 40 * time.Millisecond
	defer func() { ghostTimerRotationMin = oldMin }()

	c := &implantClient{
		cfg:        provision.ImplantConfig{ListenerID: "l1"},
		static:     noiseKey(0x21),
		peerStatic: bytes.Repeat([]byte{0x22}, 32),
		edgeKey:    bytes.Repeat([]byte{0x23}, 32),
	}
	ring := newExecutedRing(8)
	ring.Put(&pb.TaskResult{TaskId: "ghost-sleep-task", Payload: []byte("ghost timer ring payload")})
	guard, err := sealSleepState(c, ring)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	oldKey := append([]byte(nil), guard.key...)
	start := time.Now()
	if !profileSleepWithGuard(context.Background(), nil, 320*time.Millisecond, guard, ring) {
		t.Fatal("timer sleep returned false without cancellation")
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("timer sleep elapsed = %v, want ~320ms", elapsed)
	}
	if bytes.Equal(guard.key, oldKey) {
		t.Fatal("timer sleep >= rotation threshold did not rotate the sleep-mask key")
	}
	if err := guard.Restore(c, ring); err != nil {
		t.Fatalf("restore after timer sleep: %v", err)
	}
	if !bytes.Equal(c.peerStatic, bytes.Repeat([]byte{0x22}, 32)) || !bytes.Equal(c.edgeKey, bytes.Repeat([]byte{0x23}, 32)) {
		t.Fatal("client keys did not round-trip through timer-driven rotation")
	}
	res := ring.Get("ghost-sleep-task")
	if res == nil || string(res.GetPayload()) != "ghost timer ring payload" {
		t.Fatalf("ring payload after timer sleep = %q", res.GetPayload())
	}
	if _, err := proto.Marshal(res); err != nil {
		t.Fatalf("restored ring task result invalid: %v", err)
	}
	guard.Destroy()

	// Early wake via the event-gated path must return promptly well before a
	// long sleep duration.
	c2 := &implantClient{cfg: provision.ImplantConfig{ListenerID: "l1"}, static: noiseKey(0x31)}
	guard2, err := sealSleepState(c2, nil)
	if err != nil {
		t.Fatalf("seal2: %v", err)
	}
	wake := make(chan struct{})
	go func() {
		time.Sleep(60 * time.Millisecond)
		close(wake)
	}()
	start = time.Now()
	if !profileSleepWithGuard(context.Background(), wake, 5*time.Second, guard2, nil) {
		t.Fatal("early wake returned false")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("early wake took %v, want <2s", elapsed)
	}
	if err := guard2.Restore(c2, nil); err != nil {
		t.Fatalf("restore after early wake: %v", err)
	}
	guard2.Destroy()

	// Context cancellation maps to false from the sleep loop.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	if profileSleepWithGuard(ctx, nil, 5*time.Second, nil, nil) {
		t.Fatal("canceled timer sleep returned true")
	}
}
