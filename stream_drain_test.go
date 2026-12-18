package main

import (
	"testing"
	"time"
)

// Regression tests for graceful stream close. On local EOF the sender used to
// call closeStream immediately, which discards unacknowledged DATA and stops
// retransmitting it, so tail chunks lost in transit were silently dropped.
// tcpReadLoop now waits for the inflight set to drain first.

func newDrainTestStream(t *testing.T, tun *Tunnel, s *Session, pending ...uint32) *Stream {
	t.Helper()
	st := newTestStream(1)
	st.mu.Lock()
	for _, seq := range pending {
		st.inflight[seq] = &Inflight{sess: s, stream: st, seq: seq, bytes: 1}
	}
	st.mu.Unlock()
	return st
}

func ackAll(s *Session, st *Stream) {
	st.mu.Lock()
	for seq := range st.inflight {
		delete(st.inflight, seq)
	}
	st.mu.Unlock()
	s.signalInflight()
}

func TestWaitInflightDrained_ReturnsImmediatelyWhenNothingPending(t *testing.T) {
	tun := newTestTunnel(t)
	defer tun.cancel()
	s := makeSession(t, 1)
	st := newDrainTestStream(t, tun, s)

	start := time.Now()
	if !tun.waitInflightDrained(s, st, time.Second) {
		t.Fatal("expected drained=true with an empty inflight set")
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("waited although nothing was in flight")
	}
}

func TestWaitInflightDrained_WaitsForAcks(t *testing.T) {
	tun := newTestTunnel(t)
	defer tun.cancel()
	s := makeSession(t, 1)
	st := newDrainTestStream(t, tun, s, 10, 11, 12)

	ackDelay := 150 * time.Millisecond
	go func() {
		time.Sleep(ackDelay)
		ackAll(s, st)
	}()

	start := time.Now()
	if !tun.waitInflightDrained(s, st, 5*time.Second) {
		t.Fatal("expected drained=true once every chunk was acknowledged")
	}
	if elapsed := time.Since(start); elapsed < ackDelay {
		t.Fatalf("returned after %v, before the ACKs arrived (%v)", elapsed, ackDelay)
	}
}

func TestWaitInflightDrained_TimesOut(t *testing.T) {
	tun := newTestTunnel(t)
	defer tun.cancel()
	s := makeSession(t, 1)
	st := newDrainTestStream(t, tun, s, 1)

	start := time.Now()
	if tun.waitInflightDrained(s, st, 120*time.Millisecond) {
		t.Fatal("expected drained=false when ACKs never arrive")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not honoured: waited %v", elapsed)
	}
}

func TestWaitInflightDrained_StopsWhenStreamClosed(t *testing.T) {
	tun := newTestTunnel(t)
	defer tun.cancel()
	s := makeSession(t, 1)
	st := newDrainTestStream(t, tun, s, 1)

	go func() {
		time.Sleep(50 * time.Millisecond)
		st.markClosing()
		s.signalInflight()
	}()

	start := time.Now()
	if tun.waitInflightDrained(s, st, 10*time.Second) {
		t.Fatal("expected drained=false when the stream is closed underneath the waiter")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("did not notice the closed stream promptly: waited %v", elapsed)
	}
}

func TestWaitInflightDrained_StopsWhenSessionExpires(t *testing.T) {
	tun := newTestTunnel(t)
	defer tun.cancel()
	s := makeSession(t, 1)
	st := newDrainTestStream(t, tun, s, 1)
	s.state.Store(stateExpired)

	if tun.waitInflightDrained(s, st, 10*time.Second) {
		t.Fatal("expected drained=false for an expired session")
	}
}

func TestStreamDrainTimeout_UsesIdleTimeout(t *testing.T) {
	cfg := testConfig()
	cfg.StreamIdleTimeout = 7 * time.Second
	tun, err := NewTunnel(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.cancel()
	if got := tun.streamDrainTimeout(); got != 7*time.Second {
		t.Fatalf("streamDrainTimeout = %v, want 7s", got)
	}
	tun.cfg.StreamIdleTimeout = 0
	if got := tun.streamDrainTimeout(); got != 30*time.Second {
		t.Fatalf("fallback streamDrainTimeout = %v, want 30s", got)
	}
}
