package main

import (
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"strconv"
	"time"
)

// handleStreamOpen runs on the server when STREAM_OPEN arrives.
func (t *Tunnel) handleStreamOpen(s *Session, sid uint16, target string) {
	if s.streamCount() >= t.cfg.MaxStreams {
		t.metrics.OpenFail.Add(1)
		t.metrics.OpenFailMaxStreams.Add(1)
		t.queueFrame(s, sid, pktStreamClose, nil, true)
		return
	}
	if old := s.getStream(sid); old != nil {
		old.mu.Lock()
		ready := old.state == "OPEN"
		closed := old.state == "CLOSING" || old.state == "CLOSED"
		old.mu.Unlock()
		if ready {
			t.queueFrame(s, sid, pktStreamReady, nil, true)
		} else if closed {
			t.queueFrame(s, sid, pktStreamClose, nil, true)
		}
		return
	}
	st := newStream(sid, nil, target, t.cfg)
	if !s.addStream(st) {
		return
	}
	t.rrRegister(st)
	select {
	case t.connectQ <- connectReq{sess: s, st: st}:
		t.metrics.ConnectTotal.Add(1)
	default:
		t.metrics.OpenFail.Add(1)
		t.metrics.OpenFailConnectQueueFull.Add(1)
		t.queueFrame(s, sid, pktStreamClose, nil, true)
		t.closeStream(s, sid, false)
	}
}

func (t *Tunnel) connectWorker() {
	for {
		select {
		case req := <-t.connectQ:
			t.handleConnectRequest(req)
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *Tunnel) handleConnectRequest(req connectReq) {
	s := req.sess
	st := req.st
	if s == nil || st == nil {
		return
	}
	st.mu.Lock()
	if st.state == "CLOSING" || st.state == "CLOSED" {
		st.mu.Unlock()
		t.metrics.OpenFail.Add(1)
		t.metrics.OpenFailClosedBeforeConnect.Add(1)
		return
	}
	target := st.target
	sid := st.id
	st.mu.Unlock()

	t.connectActive.Add(1)
	defer t.connectActive.Add(-1)

	ctx, cancel := context.WithTimeout(t.ctx, t.cfg.ConnectTimeout)
	defer cancel()
	d := net.Dialer{Timeout: t.cfg.ConnectTimeout, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		t.metrics.OpenFail.Add(1)
		t.metrics.ConnectFail.Add(1)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			t.metrics.OpenFailConnectTimeout.Add(1)
		} else {
			t.metrics.OpenFailDialError.Add(1)
		}
		t.queueFrame(s, sid, pktStreamClose, nil, true)
		t.closeStream(s, sid, false)
		return
	}
	st.mu.Lock()
	if st.state == "CLOSING" || st.state == "CLOSED" {
		st.mu.Unlock()
		_ = conn.Close()
		t.metrics.OpenFail.Add(1)
		t.metrics.OpenFailClosedBeforeConnect.Add(1)
		t.metrics.ConnectFail.Add(1)
		return
	}
	st.conn = conn
	st.mu.Unlock()
	st.setReady()
	t.metrics.ConnectOK.Add(1)
	t.metrics.OpenOK.Add(1)
	t.queueFrame(s, sid, pktStreamReady, nil, true)
	go t.tcpReadLoop(s, st)
	go t.tcpWriteLoop(s, st)
}

// openStreamClient repeatedly sends STREAM_OPEN until the server replies.
// Phase 3 (D): retry interval scales with the stream's measured RTT.
func (t *Tunnel) openStreamClient(s *Session, st *Stream) {
	payload := []byte(st.target)
	deadline := time.NewTimer(t.cfg.StreamOpenTimeout)
	defer deadline.Stop()

	retry := t.cfg.OpenRetry
	if retry <= 0 {
		retry = 700 * time.Millisecond
	}
	ticker := time.NewTicker(retry)
	defer ticker.Stop()

	t.queueFrame(s, st.id, pktStreamOpen, payload, true)
	for {
		select {
		case <-st.ready:
			go t.tcpReadLoop(s, st)
			go t.tcpWriteLoop(s, st)
			return
		case <-st.closed:
			return
		case <-ticker.C:
			if st.isClosed() {
				return
			}
			st.mu.Lock()
			srtt := st.srtt
			st.mu.Unlock()
			next := maxDur(t.cfg.OpenRetry, 2*srtt)
			if next != retry && next > 0 {
				retry = next
				ticker.Reset(retry)
			}
			t.queueFrame(s, st.id, pktStreamOpen, payload, true)
		case <-deadline.C:
			t.metrics.OpenFail.Add(1)
			t.metrics.OpenTimeout.Add(1)
			t.closeStream(s, st.id, true)
			return
		case <-t.ctx.Done():
			t.closeStream(s, st.id, false)
			return
		}
	}
}

// waitInflightCapacity blocks until per-stream and global inflight caps allow
// sending another packet, or until shutdown / partition is detected.
// Phase 2 (I): a periodic AfterFunc wakes the waiter so that a missing-ACK
// stall is bounded by the session-expire timeout instead of forever.
// Phase 4 (E): also gate on st.cwnd so the congestion window throttles the
// sender even when the static PerStreamInflight cap would not.
func (t *Tunnel) waitInflightCapacity(s *Session, st *Stream) bool {
	deadline := time.Now().Add(t.cfg.SessionExpireAfter * 2)
	for {
		if st.isClosed() || t.ctx.Err() != nil || s.state.Load() == stateExpired {
			return false
		}
		st.mu.Lock()
		nInflight := len(st.inflight)
		cwnd := int(st.cwnd)
		if cwnd < 1 {
			cwnd = 1
		}
		st.mu.Unlock()
		perOK := nInflight < t.cfg.PerStreamInflight && nInflight < cwnd
		if perOK && s.inflightPackets.Load() < t.cfg.GlobalInflightPackets &&
			s.inflightBytes.Load() < t.cfg.GlobalInflightBytes {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		// Wake every 500ms even with no ACK activity so the predicates above
		// (and the session-state checks) get re-evaluated.
		timer := time.AfterFunc(500*time.Millisecond, func() { s.signalInflight() })
		s.inflightMu.Lock()
		s.inflightCond.Wait()
		s.inflightMu.Unlock()
		timer.Stop()
	}
}

// tcpReadLoop reads from the TCP socket and emits DATA frames.
// Phase 3 (A): the DATA payload now carries an 8-byte prefix
// [seq:4][sendMs:4] so the receiver can echo sendMs in its ACK and the
// sender can derive an RTT sample.
func (t *Tunnel) tcpReadLoop(s *Session, st *Stream) {
	buf := make([]byte, t.cfg.TCPReadSize)
	for {
		if st.isClosed() {
			return
		}
		if !t.waitInflightCapacity(s, st) {
			return
		}
		conn := st.getConn()
		if conn == nil {
			t.closeStream(s, st.id, true)
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if n > 0 {
			off := 0
			for off < n {
				if st.isClosed() {
					return
				}
				if !t.waitInflightCapacity(s, st) {
					return
				}
				chunkLen := minInt(t.cfg.MaxChunk, n-off)
				sendMs := nowMs()
				payload := make([]byte, 8+chunkLen)
				st.mu.Lock()
				seq := st.sendSeq
				st.sendSeq++
				binary.BigEndian.PutUint32(payload[0:], seq)
				binary.BigEndian.PutUint32(payload[4:], sendMs)
				copy(payload[8:], buf[off:off+chunkLen])
				inf := &Inflight{
					sess:    s,
					stream:  st,
					seq:     seq,
					payload: payload,
					sent:    time.Now(),
					rto:     st.computeRTO(t.cfg),
					bytes:   int64(len(payload)),
				}
				st.inflight[seq] = inf
				st.lastActivity = time.Now()
				st.mu.Unlock()
				s.inflightPackets.Add(1)
				s.inflightBytes.Add(int64(len(payload)))
				t.retx.Add(inf, time.Now().Add(inf.rto))
				t.queueFrame(s, st.id, pktData, payload, false)
				off += chunkLen
			}
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if errors.Is(err, io.EOF) {
				// Orderly shutdown by the local peer. closeStream discards
				// unacknowledged DATA and stops retransmitting it, and the
				// remote tears the stream down on STREAM_CLOSE, so any tail
				// chunk still in flight would be silently lost. Let the
				// retransmission machinery finish delivering it first.
				if !t.waitInflightDrained(s, st, t.streamDrainTimeout()) {
					t.metrics.StreamDrainTimeout.Add(1)
				}
			}
			t.closeStream(s, st.id, true)
			return
		}
	}
}

// streamDrainTimeout bounds how long a gracefully closing stream waits for
// its unacknowledged DATA. Retransmission never gives up on its own, so the
// bound reuses the stream idle timeout: a stream making no progress for that
// long is torn down by the idle sweep anyway.
func (t *Tunnel) streamDrainTimeout() time.Duration {
	if t.cfg.StreamIdleTimeout > 0 {
		return t.cfg.StreamIdleTimeout
	}
	return 30 * time.Second
}

// waitInflightDrained blocks until every DATA chunk sent on st has been
// acknowledged, and reports whether that happened. It returns false early if
// the stream or session is closed by other means, on shutdown, or once
// timeout elapses. ACK processing wakes the waiter via signalInflight; a
// periodic AfterFunc bounds the latency of a missed wakeup.
func (t *Tunnel) waitInflightDrained(s *Session, st *Stream, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		st.mu.Lock()
		pending := len(st.inflight)
		st.mu.Unlock()
		if pending == 0 {
			return true
		}
		if st.isClosed() || t.ctx.Err() != nil || s.state.Load() == stateExpired {
			return false
		}
		if !time.Now().Before(deadline) {
			return false
		}
		timer := time.AfterFunc(50*time.Millisecond, s.signalInflight)
		s.inflightMu.Lock()
		s.inflightCond.Wait()
		s.inflightMu.Unlock()
		timer.Stop()
	}
}

func (t *Tunnel) tcpWriteLoop(s *Session, st *Stream) {
	drainAndExit := func() {
		// Drain anything still in inQueue, writing it best-effort, then
		// finalize the close. This is reached when st.closed fires before
		// the nil sentinel — typically when gracefulClose's backstop timer
		// won the race with the queued sentinel push.
		conn := st.getConn()
		for {
			select {
			case data := <-st.inQueue:
				if data == nil || len(data) == 0 {
					continue
				}
				if conn != nil {
					_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_, _ = conn.Write(data)
				}
				st.inBytes.Add(-int64(len(data)))
			default:
				st.finishClose()
				return
			}
		}
	}
	for {
		// Always prefer to drain inQueue first so that data buffered before
		// closeStream pushes its nil sentinel still reaches the local peer.
		var data []byte
		select {
		case data = <-st.inQueue:
		default:
			select {
			case data = <-st.inQueue:
			case <-st.closed:
				drainAndExit()
				return
			case <-t.ctx.Done():
				return
			}
		}
		if data == nil {
			// closeStream's drain sentinel: flush is complete, finish close.
			st.finishClose()
			return
		}
		if len(data) == 0 {
			continue
		}
		conn := st.getConn()
		if conn == nil {
			st.inBytes.Add(-int64(len(data)))
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := conn.Write(data); err != nil {
			st.inBytes.Add(-int64(len(data)))
			t.closeStream(s, st.id, true)
			return
		}
		st.inBytes.Add(-int64(len(data)))
	}
}

// handleData buffers in-order data and queues a delayed ACK (Phase 3 C).
func (t *Tunnel) handleData(s *Session, sid uint16, payload []byte) {
	seq, sendMs, data, ok := decodeDataPayload(payload)
	if !ok {
		return
	}
	st := s.getStream(sid)
	if st == nil || st.isClosed() {
		return
	}
	dataCopy := append([]byte(nil), data...)

	st.mu.Lock()
	if seq < st.recvNext {
		// Duplicate; ack immediately (cheap and helps the sender un-stick).
		cum := st.recvNext - 1
		bm := st.recvBitmap
		echo := st.ackEchoMs
		st.mu.Unlock()
		t.queueFrame(s, sid, pktAck, encodeAck(cum, bm, echo), true)
		return
	}
	if seq > st.recvNext+uint32(t.cfg.RecvWindowPackets) {
		st.mu.Unlock()
		return
	}
	if seq == st.recvNext {
		if st.inBytes.Load()+int64(len(dataCopy)) > t.cfg.StreamInBytes {
			t.metrics.StreamInputOverflow.Add(1)
			st.mu.Unlock()
			t.closeStream(s, sid, true)
			return
		}
		select {
		case st.inQueue <- dataCopy:
			st.inBytes.Add(int64(len(dataCopy)))
			st.recvBitmap >>= 1
			st.recvNext++
			// Drain any in-order successors that were buffered earlier.
			for {
				next, ok := st.recvBuffer[st.recvNext]
				if !ok {
					break
				}
				delete(st.recvBuffer, st.recvNext)
				if st.inBytes.Load()+int64(len(next)) > t.cfg.StreamInBytes {
					t.metrics.StreamInputOverflow.Add(1)
					st.mu.Unlock()
					t.closeStream(s, sid, true)
					return
				}
				select {
				case st.inQueue <- next:
					st.inBytes.Add(int64(len(next)))
					st.recvBitmap >>= 1
					st.recvNext++
				default:
					t.metrics.StreamQueueFull.Add(1)
					st.mu.Unlock()
					t.closeStream(s, sid, true)
					return
				}
			}
		default:
			t.metrics.StreamQueueFull.Add(1)
			st.mu.Unlock()
			t.closeStream(s, sid, true)
			return
		}
	} else {
		if len(st.recvBuffer) < t.cfg.RecvWindowPackets {
			st.recvBuffer[seq] = dataCopy
			if seq > st.recvNext && seq < st.recvNext+64 {
				bit := seq - st.recvNext
				st.recvBitmap |= 1 << bit
			}
		}
	}

	st.lastActivity = time.Now()

	// Phase 3 (C): aggregate ACKs. Send immediately on every 2nd packet,
	// otherwise let ackFlushLoop fire it within DelayedAckMs.
	st.ackPacketCount++
	st.ackEchoMs = sendMs
	flushNow := st.ackPacketCount >= 2
	if !st.pendingAck {
		st.pendingAck = true
		st.ackDeadline = time.Now().Add(t.cfg.DelayedAckMs)
	}
	cum := st.recvNext - 1
	bm := st.recvBitmap
	echo := st.ackEchoMs
	if flushNow {
		st.pendingAck = false
		st.ackPacketCount = 0
	}
	st.mu.Unlock()

	if flushNow {
		t.queueFrame(s, sid, pktAck, encodeAck(cum, bm, echo), true)
	}
}

// handleAck processes cumulative + selective acknowledgments.
//   - Phase 3 (A): updates SRTT/RTTVAR using the echoed sendMs.
//   - Phase 3 (B): tracks duplicate ACKs and triggers a fast retransmit on the
//     configured threshold (default 3).
func (t *Tunnel) handleAck(s *Session, sid uint16, payload []byte) {
	cum, bm, echoMs, ok := decodeAck(payload)
	if !ok {
		return
	}
	st := s.getStream(sid)
	if st == nil {
		return
	}

	var removedPackets int64
	var removedBytes int64
	removedInflight := make([]*Inflight, 0, 8)
	var fastRetxInf *Inflight

	st.mu.Lock()

	// RTT sampling (Karn's algorithm: skip retransmitted packets).
	// Peek the retxCount for seq==cum before the removal loop below consumes
	// the entry. If cum is already gone from inflight (common case), fall back
	// to lastCumRetxCount which is updated each time cum is removed.
	if echoMs != 0 {
		now := nowMs()
		if now >= echoMs {
			sample := time.Duration(now-echoMs) * time.Millisecond
			var retxCount int
			if inf, ok := st.inflight[cum]; ok {
				retxCount = inf.retxCount
			} else {
				retxCount = st.lastCumRetxCount
			}
			if retxCount == 0 {
				st.updateRTT(sample)
				t.metrics.RTTUpdates.Add(1)
			}
		}
	}

	for seq, inf := range st.inflight {
		if seq <= cum {
			if seq == cum {
				st.lastCumRetxCount = inf.retxCount
			}
			inf.acked.Store(true)
			delete(st.inflight, seq)
			removedPackets++
			removedBytes += inf.bytes
			removedInflight = append(removedInflight, inf)
		}
	}
	base := cum + 1
	for i := 0; i < ackBitmapBits; i++ {
		if bm&(uint64(1)<<i) != 0 {
			seq := base + uint32(i)
			if inf, ok := st.inflight[seq]; ok {
				inf.acked.Store(true)
				delete(st.inflight, seq)
				removedPackets++
				removedBytes += inf.bytes
				removedInflight = append(removedInflight, inf)
			}
		}
	}

	// Duplicate-ACK detection: cum unchanged + bitmap unchanged-or-changed
	// both qualify as a dup ACK (we already removed any new bitmap-acked).
	advanced := cum > st.lastCum
	if cum == st.lastCum {
		st.dupAckCount++
		if st.dupAckCount >= t.cfg.FastRetxDupAck {
			if inf, ok := st.inflight[base]; ok && inf.retxCount == 0 {
				fastRetxInf = inf
			}
			st.dupAckCount = 0
		}
	} else {
		st.lastCum = cum
		st.dupAckCount = 0
	}

	// Phase 4 (E): grow the congestion window when the cumulative ACK
	// advances. Slow start (cwnd < ssthresh): +1 per ACK, doubling per RTT.
	// Congestion avoidance: +1/cwnd per ACK, ~+1 per RTT (AIMD).
	if advanced {
		// Phase 7 (T3): if the path is fast (SRTT < 50ms) and we're still in
		// slow start, lift ssthresh to a more aggressive value so a short
		// flight finishes near line rate instead of pacing through small
		// exponential steps. Only applied once, while the stream has not yet
		// suffered a loss (cwnd has not been clipped by ssthresh).
		if st.srtt > 0 && st.srtt < 50*time.Millisecond && st.cwnd < st.ssthresh {
			target := float64(t.cfg.PerStreamInflight)
			if target < 64 {
				target = 64
			}
			if target > st.ssthresh {
				st.ssthresh = target
			}
		}
		if st.cwnd < st.ssthresh {
			st.cwnd += 1.0
		} else {
			st.cwnd += 1.0 / st.cwnd
		}
		cap := float64(t.cfg.PerStreamInflight)
		if cap > 0 && st.cwnd > cap {
			st.cwnd = cap
		}
	}

	st.lastActivity = time.Now()
	st.mu.Unlock()

	if removedPackets > 0 {
		for _, inf := range removedInflight {
			if t.retx.Remove(inf) {
				t.metrics.RetxRemovedAck.Add(1)
			}
		}
		s.inflightPackets.Add(-removedPackets)
		s.inflightBytes.Add(-removedBytes)
		s.signalInflight()
	}

	if fastRetxInf != nil {
		t.fastRetransmit(s, fastRetxInf)
	}
}

// fastRetransmit re-queues a single inflight packet immediately and rearms
// its RTO timer. Karn's algorithm: mark retxCount so the corresponding ACK
// won't poison the RTT estimator.
func (t *Tunnel) fastRetransmit(s *Session, inf *Inflight) {
	inf.retxMu.Lock()
	if inf.acked.Load() {
		inf.retxMu.Unlock()
		return
	}
	inf.retxMu.Unlock()

	st := inf.stream
	st.mu.Lock()
	current, ok := st.inflight[inf.seq]
	if !ok || current != inf {
		st.mu.Unlock()
		return
	}
	// Phase 4 (E): fast recovery. ssthresh halves the congestion window,
	// then cwnd is set to ssthresh (TCP NewReno style; we don't inflate).
	st.ssthresh = st.cwnd / 2
	if st.ssthresh < 2 {
		st.ssthresh = 2
	}
	st.cwnd = st.ssthresh
	// Refresh send timestamp and bump retx counter.
	inf.retxCount++
	inf.sent = time.Now()
	binary.BigEndian.PutUint32(inf.payload[4:], nowMs())
	payload := append([]byte(nil), inf.payload...)
	streamID := st.id
	rto := st.computeRTO(t.cfg)
	inf.rto = rto
	st.mu.Unlock()

	t.metrics.FastRetx.Add(1)
	t.metrics.Retx.Add(1)
	if t.queueFrame(s, streamID, pktData, payload, false) {
		t.metrics.RetxRequeued.Add(1)
	}
	t.retx.Add(inf, time.Now().Add(rto))
}

// closeStream tears down a single stream and releases its inflight
// bookkeeping. Conn close is deferred to tcpWriteLoop so any data already
// queued for the local peer gets flushed first; a 30s backstop forces the
// close if the nil sentinel is not consumed in time.
func (t *Tunnel) closeStream(s *Session, sid uint16, notify bool) {
	st := s.getStream(sid)
	if st == nil {
		return
	}
	if !st.markClosing() {
		return
	}
	// STREAM_CLOSE must FIFO behind any DATA frames already queued for this
	// stream — sending it via the priority ctrlQ would let the close jump the
	// line, causing the peer to mark the stream closed and drop DATA that
	// arrives in subsequent packets. Route via dataQ so it follows last-DATA.
	if notify {
		t.queueFrame(s, sid, pktStreamClose, nil, false)
	}
	st.mu.Lock()
	removedPackets := int64(len(st.inflight))
	var removedBytes int64
	removedInflight := make([]*Inflight, 0, len(st.inflight))
	for _, inf := range st.inflight {
		inf.acked.Store(true)
		removedBytes += inf.bytes
		removedInflight = append(removedInflight, inf)
	}
	st.inflight = map[uint32]*Inflight{}
	st.mu.Unlock()
	if removedPackets > 0 {
		for _, inf := range removedInflight {
			if t.retx.Remove(inf) {
				t.metrics.RetxRemovedClose.Add(1)
			}
		}
		s.inflightPackets.Add(-removedPackets)
		s.inflightBytes.Add(-removedBytes)
		s.signalInflight()
	}
	s.removeStream(sid)
	t.metrics.StreamsClosed.Add(1)
	go t.gracefulClose(st)
}

// gracefulClose blocks until either (a) the nil sentinel reaches inQueue —
// after which tcpWriteLoop will drain the queue and run finishClose itself —
// or (b) a 30s backstop fires, at which point we force the close and rely on
// tcpWriteLoop's drainAndExit path to flush whatever remains.
//
// Streams that never reached OPEN have no tcpWriteLoop reader; calling
// finishClose immediately avoids a 30s goroutine hold per failed connect.
func (t *Tunnel) gracefulClose(st *Stream) {
	if !st.wasEverOpen.Load() {
		st.finishClose()
		return
	}
	const backstop = 30 * time.Second
	timer := time.NewTimer(backstop)
	defer timer.Stop()
	select {
	case st.inQueue <- nil:
	case <-st.closed:
	case <-timer.C:
		st.finishClose()
	case <-t.ctx.Done():
		st.finishClose()
	}
}

// closeSession terminates all streams and removes the session from the
// server's map. On the client side the reconnect loop will create a fresh one.
func (t *Tunnel) closeSession(s *Session) {
	s.state.Store(stateExpired)
	s.eachStream(func(st *Stream) { t.closeStream(s, st.id, false) })
	if t.isServer {
		t.sessions.delete(s.id)
	} else {
		// Wake the reconnect loop by clearing the active client session.
		t.sessionMu.Lock()
		if t.session == s {
			t.session = nil
		}
		t.sessionMu.Unlock()
	}
	s.signalInflight()
}

// retxLoop pops due retransmissions and re-queues them. Phase 3 (A) makes
// the rearm interval RTT-driven instead of a fixed exponential doubling.
func (t *Tunnel) retxLoop() {
	for {
		t.retx.mu.Lock()
		for !t.retx.closed && t.retx.h.Len() == 0 {
			t.retx.cond.Wait()
		}
		if t.retx.closed {
			t.retx.mu.Unlock()
			return
		}
		if hlen := uint64(t.retx.h.Len()); hlen > t.metrics.RetxHeapMax.Load() {
			t.metrics.RetxHeapMax.Store(hlen)
		}
		it := t.retx.h[0]
		now := time.Now()
		if it.due.After(now) {
			wait := it.due.Sub(now)
			t.retx.mu.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
				continue
			case <-t.ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				return
			}
		}
		heap.Pop(&t.retx.h)
		t.retx.mu.Unlock()
		inf := it.inf
		t.retx.DetachPopped(inf, it)

		t.metrics.RetxDue.Add(1)
		if inf.acked.Load() {
			t.metrics.RetxStaleAcked.Add(1)
			continue
		}
		st := inf.stream
		st.mu.Lock()
		if st.state == "CLOSING" || st.state == "CLOSED" {
			st.mu.Unlock()
			t.metrics.RetxStaleClosed.Add(1)
			continue
		}
		current := st.inflight[inf.seq]
		if current != inf {
			st.mu.Unlock()
			t.metrics.RetxStaleReplaced.Add(1)
			continue
		}
		// Phase 3: dynamic RTO via Jacobson, capped at RTOMax. We still
		// double on consecutive timeouts (classical exponential backoff)
		// but never below the SRTT-derived floor.
		dyn := st.computeRTO(t.cfg)
		newRTO := time.Duration(math.Min(float64(inf.rto*2), float64(t.cfg.RTOMax)))
		if newRTO < dyn {
			newRTO = dyn
		}
		inf.rto = newRTO
		inf.retxCount++
		inf.sent = time.Now()
		binary.BigEndian.PutUint32(inf.payload[4:], nowMs())
		payload := append([]byte(nil), inf.payload...)
		streamID := st.id
		// Phase 4 (E): RTO-triggered loss is a strong congestion signal.
		// Halve ssthresh and reset cwnd to 1 (slow-start restart).
		st.ssthresh = st.cwnd / 2
		if st.ssthresh < 2 {
			st.ssthresh = 2
		}
		st.cwnd = 1
		st.mu.Unlock()

		t.metrics.Retx.Add(1)
		s := inf.sess
		if s != nil {
			if t.queueFrame(s, streamID, pktData, payload, false) {
				t.metrics.RetxRequeued.Add(1)
			}
			t.retx.Add(inf, time.Now().Add(inf.rto))
		}
	}
}

// handleUDPDataServer processes a pktUDPData frame on the server. The payload
// format mirrors the SOCKS5 UDP header from ATYP onward: [ATYP:1][ADDR][PORT:2][DATA].
// It dials UDP to the target, sends the datagram, reads one response, and
// sends it back to the client as another pktUDPData frame with the same SID.
func (t *Tunnel) handleUDPDataServer(s *Session, sid uint16, payload []byte) {
	if len(payload) < 4 {
		return
	}
	atyp := payload[0]
	off := 1
	var host string
	switch atyp {
	case 1: // IPv4
		if len(payload) < 1+4+2 {
			return
		}
		host = net.IP(payload[1:5]).String()
		off = 5
	case 3: // domain name
		if len(payload) < 2 {
			return
		}
		l := int(payload[1])
		if len(payload) < 2+l+2 {
			return
		}
		host = string(payload[2 : 2+l])
		off = 2 + l
	case 4: // IPv6
		if len(payload) < 1+16+2 {
			return
		}
		host = net.IP(payload[1:17]).String()
		off = 17
	default:
		return
	}
	if len(payload) < off+2 {
		return
	}
	port := int(binary.BigEndian.Uint16(payload[off:]))
	off += 2
	data := payload[off:]

	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(data); err != nil {
		return
	}
	resp := make([]byte, 65535)
	n, err := conn.Read(resp)
	if err != nil {
		return
	}

	// Response payload: [ATYP:1][src IP][src PORT:2][data].
	// The connected UDP socket only receives from the dialled target, so we
	// report the target address as the source.
	raddr := conn.RemoteAddr().(*net.UDPAddr)
	var respPay []byte
	if v4 := raddr.IP.To4(); v4 != nil {
		respPay = append([]byte{1}, v4...)
	} else {
		respPay = append([]byte{4}, raddr.IP.To16()...)
	}
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(raddr.Port))
	respPay = append(respPay, portBuf...)
	respPay = append(respPay, resp[:n]...)

	t.queueFrame(s, sid, pktUDPData, respPay, true)
}
