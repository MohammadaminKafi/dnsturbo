package main

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"time"
)

func (t *Tunnel) keepaliveLoop() {
	ticker := time.NewTicker(t.cfg.Keepalive)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if t.isServer {
				t.sessions.forEach(func(s *Session) {
					if s.handshakeDone.Load() {
						t.queueFrame(s, 0, pktKeepalive, nil, true)
					}
				})
			} else {
				if s := t.getClientSession(); s != nil && s.handshakeDone.Load() {
					t.queueFrame(s, 0, pktKeepalive, nil, true)
				}
			}
		case <-t.ctx.Done():
			return
		}
	}
}

// sessionSweepLoop is the heart of Phase 2 (G + H). It walks every session
// once per tick and drives the session/stream state machines:
//
//   - ACTIVE -> SUSPECT  when no packet arrived for SessionSuspectAfter
//   - SUSPECT -> EXPIRED when no packet arrived for SessionExpireAfter
//   - any stream idle for StreamIdleTimeout is force-closed.
func (t *Tunnel) sessionSweepLoop() {
	tick := t.cfg.SessionSuspectAfter / 4
	if tick < 500*time.Millisecond {
		tick = 500 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	check := func(s *Session) {
		now := time.Now()
		idle := now.Sub(s.lastRxTime())
		st := s.state.Load()
		switch st {
		case stateActive:
			if idle > t.cfg.SessionSuspectAfter {
				s.state.Store(stateSuspect)
				s.suspectSince.Store(now.UnixNano())
				t.metrics.SessionSuspect.Add(1)
			}
		case stateSuspect:
			if idle > t.cfg.SessionExpireAfter {
				t.metrics.SessionExpired.Add(1)
				t.closeSession(s)
				return
			}
		}
		// Stream-idle scan (Phase 2 H).
		s.eachStream(func(str *Stream) {
			str.mu.Lock()
			la := str.lastActivity
			state := str.state
			str.mu.Unlock()
			if state == "CLOSING" || state == "CLOSED" {
				return
			}
			if t.cfg.StreamIdleTimeout > 0 && now.Sub(la) > t.cfg.StreamIdleTimeout {
				t.metrics.StreamIdleClosed.Add(1)
				t.closeStream(s, str.id, true)
			}
		})
	}

	for {
		select {
		case <-ticker.C:
			if t.isServer {
				t.sessions.forEach(check)
			} else {
				if s := t.getClientSession(); s != nil {
					check(s)
				}
			}
			// Phase 7 (S3): proactively reap closed streams from the
			// round-robin list. The sender already does this lazily during
			// rrPullOne, but under low traffic + high stream churn the list
			// can grow unbounded between visits.
			if removed := t.rrSweep(); removed > 0 {
				t.metrics.RrSweepEvicted.Add(uint64(removed))
			}
		case <-t.ctx.Done():
			return
		}
	}
}

// ackFlushLoop honours the 40ms upper bound on delayed ACKs (Phase 3 C).
func (t *Tunnel) ackFlushLoop() {
	tick := t.cfg.DelayedAckMs / 2
	if tick < 10*time.Millisecond {
		tick = 10 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	flush := func(s *Session) {
		now := time.Now()
		s.eachStream(func(str *Stream) {
			str.mu.Lock()
			if !str.pendingAck || now.Before(str.ackDeadline) {
				str.mu.Unlock()
				return
			}
			cum := str.recvNext - 1
			bm := str.recvBitmap
			echo := str.ackEchoMs
			str.pendingAck = false
			str.ackPacketCount = 0
			str.mu.Unlock()
			t.queueFrame(s, str.id, pktAck, encodeAck(cum, bm, echo), true)
			t.metrics.DelayedAcks.Add(1)
		})
	}

	for {
		select {
		case <-ticker.C:
			if t.isServer {
				t.sessions.forEach(flush)
			} else {
				if s := t.getClientSession(); s != nil {
					flush(s)
				}
			}
		case <-t.ctx.Done():
			return
		}
	}
}

// tryRecoverUDP attempts to rebind the UDP socket after a permanent error.
// Phase 2 (W): exponential backoff up to UDPRecoverAttempts tries.
func (t *Tunnel) tryRecoverUDP() bool {
	old := t.udp.Load()
	if old != nil {
		_ = old.Close()
	}
	backoff := time.Second
	for i := 0; i < maxInt(1, t.cfg.UDPRecoverAttempts); i++ {
		select {
		case <-t.ctx.Done():
			return false
		case <-time.After(backoff):
		}
		var (
			udp *net.UDPConn
			err error
		)
		if t.isServer {
			udp, err = net.ListenUDP("udp", t.listenAddr)
		} else {
			udp, err = net.ListenUDP("udp", nil)
		}
		if err == nil {
			_ = setUDPBuffers(udp)
			t.udp.Store(udp)
			t.metrics.UDPRecover.Add(1)
			return true
		}
		backoff *= 2
		if backoff > 16*time.Second {
			backoff = 16 * time.Second
		}
	}
	t.cancel()
	return false
}

// clientReconnectLoop rebuilds the session whenever the previous one expires
// (Phase 2 X). Backoff doubles up to ReconnectMaxBackoff.
func (t *Tunnel) clientReconnectLoop() {
	if t.isServer {
		return
	}
	backoff := time.Second
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
		s := t.getClientSession()
		// Phase 7 (S4): if the session has been SUSPECT for longer than the
		// fast-reconnect threshold, tear it down now instead of waiting for
		// the full SessionExpireAfter window. This catches "server restarted
		// silently" cases where no further packets arrive to drive expiry.
		if s != nil && s.state.Load() == stateSuspect && t.cfg.SuspectFastReconnect > 0 {
			ts := s.suspectSince.Load()
			if ts != 0 && time.Since(time.Unix(0, ts)) > t.cfg.SuspectFastReconnect {
				t.metrics.FastSuspectReconnect.Add(1)
				t.closeSession(s)
				s = nil
			}
		}
		if s != nil && s.state.Load() != stateExpired && !s.nonceWrapped.Load() {
			backoff = time.Second
			continue
		}
		// Need to reconnect.
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if err := t.createClientSession(); err != nil {
			t.metrics.ClientReconnect.Add(1)
			backoff *= 2
			if backoff > t.cfg.ReconnectMaxBackoff {
				backoff = t.cfg.ReconnectMaxBackoff
			}
			continue
		}
		t.metrics.ClientReconnect.Add(1)
		backoff = time.Second
	}
}

func (t *Tunnel) snapshotDiagnostics() (opening, open, closing, closedState int, streamInBytes int64, recvBufEntries int, inflightEntries int, retxHeapLen int) {
	countStream := func(st *Stream) {
		st.mu.Lock()
		switch st.state {
		case "OPENING":
			opening++
		case "OPEN":
			open++
		case "CLOSING":
			closing++
		case "CLOSED":
			closedState++
		default:
			open++
		}
		streamInBytes += st.inBytes.Load()
		recvBufEntries += len(st.recvBuffer)
		inflightEntries += len(st.inflight)
		st.mu.Unlock()
	}

	if t.isServer {
		t.sessions.forEach(func(s *Session) { s.eachStream(countStream) })
	} else if s := t.getClientSession(); s != nil {
		s.eachStream(countStream)
	}

	t.retx.mu.Lock()
	retxHeapLen = t.retx.h.Len()
	t.retx.mu.Unlock()
	return
}

func (t *Tunnel) metricsLoop() {
	ticker := time.NewTicker(t.cfg.MetricsEvery)
	defer ticker.Stop()
	var lastTxPackets, lastRxPackets, lastTxBytes, lastRxBytes uint64
	var lastRetx, lastQueueDrop, lastByteDrop uint64
	for {
		select {
		case <-ticker.C:
			streams := 0
			inflightP := int64(0)
			inflightB := int64(0)
			sessions := 0
			if t.isServer {
				sessions = t.sessions.count()
				t.sessions.forEach(func(s *Session) {
					streams += s.streamCount()
					inflightP += s.inflightPackets.Load()
					inflightB += s.inflightBytes.Load()
				})
			} else if s := t.getClientSession(); s != nil {
				sessions = 1
				streams = s.streamCount()
				inflightP = s.inflightPackets.Load()
				inflightB = s.inflightBytes.Load()
			}
			opening, open, closing, closedState, streamInBytes, recvBufEntries, _, retxHeapLen := t.snapshotDiagnostics()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			role := "CLIENT"
			if t.isServer {
				role = "SERVER"
			}
			txPackets := t.metrics.TxPackets.Load()
			rxPackets := t.metrics.RxPackets.Load()
			txBytes := t.metrics.TxBytes.Load()
			rxBytes := t.metrics.RxBytes.Load()
			retx := t.metrics.Retx.Load()
			qdrop := t.metrics.QueueDrop.Load()
			bdrop := t.metrics.ByteDrop.Load()
			dt := t.cfg.MetricsEvery.Seconds()
			txPPS := float64(txPackets-lastTxPackets) / dt
			rxPPS := float64(rxPackets-lastRxPackets) / dt
			txMiB := float64(txBytes-lastTxBytes) / 1024 / 1024 / dt
			rxMiB := float64(rxBytes-lastRxBytes) / 1024 / 1024 / dt
			retxRate := float64(retx-lastRetx) / dt
			qdropRate := float64(qdrop-lastQueueDrop) / dt
			bdropRate := float64(bdrop-lastByteDrop) / dt
			lastTxPackets, lastRxPackets, lastTxBytes, lastRxBytes = txPackets, rxPackets, txBytes, rxBytes
			lastRetx, lastQueueDrop, lastByteDrop = retx, qdrop, bdrop

			var srttMs, rttvarMs, cwndAvg float64
			var dataQDepth int
			collect := func(s *Session) {
				var nstreams, sumSrtt, sumRttvar int64
				var cwndSum float64
				var cwndN int64
				s.eachStream(func(st *Stream) {
					st.mu.Lock()
					if st.srtt > 0 {
						nstreams++
						sumSrtt += int64(st.srtt / time.Millisecond)
						sumRttvar += int64(st.rttvar / time.Millisecond)
					}
					cwndSum += st.cwnd
					cwndN++
					st.mu.Unlock()
					dataQDepth += len(st.sendCh)
				})
				if nstreams > 0 {
					srttMs = float64(sumSrtt) / float64(nstreams)
					rttvarMs = float64(sumRttvar) / float64(nstreams)
				}
				if cwndN > 0 {
					cwndAvg = cwndSum / float64(cwndN)
				}
			}
			if t.isServer {
				t.sessions.forEach(collect)
			} else if s := t.getClientSession(); s != nil {
				collect(s)
			}
			t.rrMu.Lock()
			rrSize := len(t.rrList)
			t.rrMu.Unlock()

			fmt.Printf("[%s v6] sessions=%d streams=%d open=%d/%d/%d/%d inflight=%d/%dMB streamInMB=%.1f recvBuf=%d retxHeap=%d/%d ctrlq=%d dataq=%d rr=%d udpwork=%d qMB=%.1f cwnd=%.1f goroutines=%d heapMB=%.1f tx=%d rx=%d txMiBps=%.2f rxMiBps=%.2f txpps=%.0f rxpps=%.0f retx=%d/%.1f fastRetx=%d rtt=%.0f/%.0fms hsOK=%d hsFail=%d helloRx=%d helloAckRx=%d replayDrop=%d nonceWrap=%d sessSusp=%d sessExp=%d streamIdle=%d drainTimeout=%d udpRecover=%d clientReconnect=%d delayedAcks=%d rttUpdates=%d openOK=%d openFail=%d connOK=%d connFail=%d qdrop=%d/%.1f bdrop=%d/%.1f udpDrop=%d streamOverflow=%d streamQFull=%d parseDrop=%d decryptDrop=%d closed=%d\n",
				role, sessions, streams,
				opening, open, closing, closedState,
				inflightP, inflightB/1024/1024, float64(streamInBytes)/1024/1024,
				recvBufEntries, retxHeapLen, t.metrics.RetxHeapMax.Load(),
				len(t.ctrlQ), dataQDepth, rrSize, len(t.udpWork),
				float64(t.queueBytes.Load())/1024/1024, cwndAvg,
				runtime.NumGoroutine(), float64(ms.HeapAlloc)/1024/1024,
				txPackets, rxPackets,
				txMiB, rxMiB, txPPS, rxPPS,
				retx, retxRate, t.metrics.FastRetx.Load(),
				srttMs, rttvarMs,
				t.metrics.HandshakeOK.Load(), t.metrics.HandshakeFail.Load(),
				t.metrics.HelloRx.Load(), t.metrics.HelloAckRx.Load(),
				t.metrics.ReplayDrop.Load(), t.metrics.NonceWrap.Load(),
				t.metrics.SessionSuspect.Load(), t.metrics.SessionExpired.Load(),
				t.metrics.StreamIdleClosed.Load(), t.metrics.StreamDrainTimeout.Load(),
				t.metrics.UDPRecover.Load(),
				t.metrics.ClientReconnect.Load(),
				t.metrics.DelayedAcks.Load(), t.metrics.RTTUpdates.Load(),
				t.metrics.OpenOK.Load(), t.metrics.OpenFail.Load(),
				t.metrics.ConnectOK.Load(), t.metrics.ConnectFail.Load(),
				qdrop, qdropRate, bdrop, bdropRate,
				t.metrics.UDPWorkDrop.Load(),
				t.metrics.StreamInputOverflow.Load(), t.metrics.StreamQueueFull.Load(),
				t.metrics.ParseDrop.Load(), t.metrics.DecryptDrop.Load(),
				t.metrics.StreamsClosed.Load(),
			)
		case <-t.ctx.Done():
			return
		}
	}
}

// silence unused import warnings on certain build paths.
var (
	_ = atomic.LoadInt64
	_ = errors.Is
)
