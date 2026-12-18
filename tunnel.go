package main

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Phase 5 (S): packet buffer pool to reduce allocations and GC pressure.
var pktBufPool = sync.Pool{
	New: func() interface{} {
		b := make([]byte, 65536)
		return &b
	},
}

type Frame struct {
	sess    *Session
	sid     uint16
	typ     byte
	payload []byte
	bytes   int
}

type udpPacket struct {
	p    []byte
	addr *net.UDPAddr
}

type connectReq struct {
	sess *Session
	st   *Stream
}

type Tunnel struct {
	cfg           Config
	isServer      bool
	udp           atomic.Pointer[net.UDPConn]
	listenAddr    *net.UDPAddr // server-side listen address (for re-bind on UDP recovery)
	serverAddr    *net.UDPAddr // client-side remote
	psk           string
	bootstrapAEAD cipher.AEAD

	// Client side: a single session, swapped wholesale on reconnect.
	sessionMu sync.RWMutex
	session   *Session

	// Server side.
	sessions *shardedSessions

	ctrlQ      chan Frame
	queueBytes atomic.Int64
	metrics    Metrics
	ctx        context.Context
	cancel     context.CancelFunc
	connectQ   chan connectReq

	connectActive atomic.Int64
	retx          *RetxManager
	accepted      atomic.Int64
	udpWork       chan udpPacket

	// Phase 4 (F): weighted round-robin scheduler over per-stream send queues.
	// rrList is the registered set of streams; rrIdx is the next slot to poll;
	// workSignal is a buffered (cap 1) wake-up channel so sendLoop can park
	// when both ctrlQ and every per-stream sendCh are empty.
	rrMu       sync.Mutex
	rrList     []*Stream
	rrIdx      int
	workSignal chan struct{}

	// UDP ASSOCIATE relay: maps an ephemeral SID to the response channel of
	// the udpAssocRelay goroutine that allocated it.
	udpRespChans sync.Map // key: uint16, value: chan []byte
	udpSIDSeq    atomic.Uint32

	// Phase 7 (S1): bootstrap-frame replay cache. Keys are the 16-byte HELLO
	// nonces; values are the expiry deadline. Reject repeats inside the
	// window so a captured handshake cannot be replayed indefinitely to
	// force ECDH work on the server.
	bootstrapReplay sync.Map // key: [16]byte, value: time.Time

	// Phase 7 (T2): token-bucket pacer state. Only used when PacingPPS > 0.
	pacerMu       sync.Mutex
	pacerTokens   float64
	pacerLastFill time.Time
}

func NewTunnel(cfg Config, isServer bool) (*Tunnel, error) {
	bootstrapKey, err := deriveBootstrapKey(cfg.PSK)
	if err != nil {
		return nil, err
	}
	bootstrapAEAD, err := newAEAD(bootstrapKey)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Tunnel{
		cfg:           cfg,
		isServer:      isServer,
		psk:           cfg.PSK,
		bootstrapAEAD: bootstrapAEAD,
		sessions:      newShardedSessions(),
		ctrlQ:         make(chan Frame, cfg.ControlQueuePackets),
		ctx:           ctx,
		cancel:        cancel,
		connectQ:      make(chan connectReq, cfg.ConnectQueue),
		retx:          NewRetxManager(),
		udpWork:       make(chan udpPacket, envInt("DNSTURBO_UDP_WORK_QUEUE", 8192)),
		workSignal:    make(chan struct{}, 1),
	}
	return t, nil
}

func (t *Tunnel) signalWork() {
	select {
	case t.workSignal <- struct{}{}:
	default:
	}
}

// rrRegister adds st to the round-robin scheduler. Idempotent.
func (t *Tunnel) rrRegister(st *Stream) {
	t.rrMu.Lock()
	for _, s := range t.rrList {
		if s == st {
			t.rrMu.Unlock()
			return
		}
	}
	t.rrList = append(t.rrList, st)
	t.rrMu.Unlock()
}

// rrSweep evicts streams from rrList whose state is CLOSED and whose sendCh
// is empty. The sender already does this lazily in rrPullOne, but lazy reap
// only fires when sendLoop walks the list — under churn with low traffic
// rrList can grow unbounded. Returns the number of streams removed.
func (t *Tunnel) rrSweep() int {
	t.rrMu.Lock()
	defer t.rrMu.Unlock()
	if len(t.rrList) == 0 {
		return 0
	}
	keep := t.rrList[:0]
	removed := 0
	for _, st := range t.rrList {
		if st.isClosed() && len(st.sendCh) == 0 {
			removed++
			continue
		}
		keep = append(keep, st)
	}
	t.rrList = keep
	if len(t.rrList) == 0 {
		t.rrIdx = 0
	} else if t.rrIdx >= len(t.rrList) {
		t.rrIdx %= len(t.rrList)
	}
	return removed
}

// rrDeregister removes st from the round-robin scheduler. The caller is
// responsible for draining any leftover frames from st.sendCh.
func (t *Tunnel) rrDeregister(st *Stream) {
	t.rrMu.Lock()
	for i, s := range t.rrList {
		if s == st {
			t.rrList = append(t.rrList[:i], t.rrList[i+1:]...)
			if t.rrIdx > i {
				t.rrIdx--
			}
			if len(t.rrList) > 0 {
				t.rrIdx %= len(t.rrList)
			} else {
				t.rrIdx = 0
			}
			break
		}
	}
	t.rrMu.Unlock()
}

func (t *Tunnel) getClientSession() *Session {
	t.sessionMu.RLock()
	s := t.session
	t.sessionMu.RUnlock()
	return s
}

func (t *Tunnel) setClientSession(s *Session) {
	t.sessionMu.Lock()
	t.session = s
	t.sessionMu.Unlock()
}

// queueFrame enqueues a frame for the send loop. Drop on bound-overrun.
//
// Phase 4 (F): non-control frames go to the owning stream's sendCh instead
// of a single global dataQ, so a slow or backpressured stream can no longer
// head-of-line block other streams in the same session.
func (t *Tunnel) queueFrame(s *Session, sid uint16, typ byte, payload []byte, control bool) bool {
	if s == nil {
		return false
	}
	var cp []byte
	if len(payload) > 0 {
		cp = append([]byte(nil), payload...)
	}
	f := Frame{sess: s, sid: sid, typ: typ, payload: cp, bytes: 5 + len(cp)}
	if int64(f.bytes)+t.queueBytes.Load() > t.cfg.UDPQueueBytes {
		t.metrics.ByteDrop.Add(1)
		return false
	}
	if control {
		select {
		case t.ctrlQ <- f:
			t.queueBytes.Add(int64(f.bytes))
			t.signalWork()
			return true
		default:
			t.metrics.QueueDrop.Add(1)
			return false
		}
	}
	st := s.getStream(sid)
	if st == nil {
		// Stream gone while we were here (e.g. concurrent close). Don't
		// account against queueBytes since the frame will be discarded.
		t.metrics.QueueDrop.Add(1)
		return false
	}
	select {
	case st.sendCh <- f:
		t.queueBytes.Add(int64(f.bytes))
		t.signalWork()
		return true
	default:
		t.metrics.QueueDrop.Add(1)
		return false
	}
}

// sendLoop builds one outbound packet per iteration. Control frames have
// priority over data frames; within the data path, frames are pulled from
// per-stream sendCh slots in weighted round-robin order so that no single
// stream can starve the rest.
func (t *Tunnel) sendLoop() {
	for {
		select {
		case <-t.ctx.Done():
			return
		default:
		}
		first, ok := t.firstFrame()
		if !ok {
			select {
			case <-t.workSignal:
			case <-t.ctx.Done():
				return
			}
			continue
		}
		// HELLO frames use a different AEAD key — never coalesce.
		if isHelloFrame(first.typ) {
			t.sendOne([]Frame{first})
			continue
		}
		sess := first.sess
		frames := []Frame{first}
		total := 5 + len(first.payload)

		// Drain ctrlQ non-blocking, packing same-session control frames.
		drained := false
		for !drained && total < t.cfg.MaxPlaintext {
			select {
			case nf := <-t.ctrlQ:
				if isHelloFrame(nf.typ) {
					t.sendOne([]Frame{nf})
					continue
				}
				if nf.sess != sess || total+5+len(nf.payload) > t.cfg.MaxPlaintext {
					t.sendOne([]Frame{nf})
					continue
				}
				frames = append(frames, nf)
				total += 5 + len(nf.payload)
			default:
				drained = true
			}
		}

		// Pack data frames from streams via round-robin.
		if total < t.cfg.MaxPlaintext {
			t.packRR(&frames, &total, sess)
		}
		if len(frames) > 0 {
			t.sendOne(frames)
		}
	}
}

// firstFrame returns the next frame to emit. It prefers ctrlQ (which
// includes ACKs and STREAM_OPEN/READY) and falls back to a single RR pass
// over per-stream sendCh slots. Returns ok=false if everything is empty.
func (t *Tunnel) firstFrame() (Frame, bool) {
	select {
	case f := <-t.ctrlQ:
		return f, true
	default:
	}
	if f, ok := t.rrPullOne(); ok {
		return f, true
	}
	// One more priority check — a frame may have been queued just now.
	select {
	case f := <-t.ctrlQ:
		return f, true
	default:
	}
	if f, ok := t.rrPullOne(); ok {
		return f, true
	}
	return Frame{}, false
}

// rrPullOne advances rrIdx until it finds a stream with a queued frame and
// returns it. It also lazily evicts streams that are CLOSED with empty
// sendCh, keeping rrList from growing unbounded over the process lifetime.
func (t *Tunnel) rrPullOne() (Frame, bool) {
	t.rrMu.Lock()
	defer t.rrMu.Unlock()
	for tries := 0; tries < len(t.rrList)*2 && len(t.rrList) > 0; tries++ {
		if t.rrIdx >= len(t.rrList) {
			t.rrIdx = 0
		}
		st := t.rrList[t.rrIdx]
		select {
		case f := <-st.sendCh:
			t.rrIdx++
			if t.rrIdx >= len(t.rrList) {
				t.rrIdx = 0
			}
			return f, true
		default:
			// Empty. Lazily reap streams that are fully closed.
			if st.isClosed() && len(st.sendCh) == 0 {
				t.rrList = append(t.rrList[:t.rrIdx], t.rrList[t.rrIdx+1:]...)
				if len(t.rrList) > 0 {
					t.rrIdx %= len(t.rrList)
				} else {
					t.rrIdx = 0
				}
				continue
			}
			t.rrIdx++
		}
	}
	return Frame{}, false
}

// packRR fills the current packet with same-session frames pulled in RR
// order from per-stream sendCh queues, until either MaxPlaintext is reached
// or every queue is empty in this pass.
//
// Wrong-session or oversized frames are collected into a local slice and
// flushed after the lock is released, so sendOne is never called while
// holding rrMu (fixes the I/O-under-lock stall) and n is never stale
// after a lock drop (fixes the index-out-of-bounds panic).
func (t *Tunnel) packRR(frames *[]Frame, total *int, sess *Session) {
	var mismatch []Frame

	t.rrMu.Lock()
	n := len(t.rrList)
	if n == 0 {
		t.rrMu.Unlock()
		return
	}
	progress := true
	for progress && *total < t.cfg.MaxPlaintext {
		progress = false
		for i := 0; i < n; i++ {
			idx := (t.rrIdx + i) % n
			st := t.rrList[idx]
			select {
			case nf := <-st.sendCh:
				if nf.sess != sess || *total+5+len(nf.payload) > t.cfg.MaxPlaintext {
					// Wrong session or no room — defer to its own packet.
					mismatch = append(mismatch, nf)
					continue
				}
				*frames = append(*frames, nf)
				*total += 5 + len(nf.payload)
				progress = true
			default:
			}
			if *total >= t.cfg.MaxPlaintext {
				break
			}
		}
	}
	if progress {
		t.rrIdx = (t.rrIdx + 1) % n
	}
	t.rrMu.Unlock()

	for _, nf := range mismatch {
		t.sendOne([]Frame{nf})
	}
}

func isHelloFrame(typ byte) bool { return typ == pktHello || typ == pktHelloAck }

// bootstrapReplaySeen records nonce and reports whether it was seen inside
// the configured window. Returns true when the nonce should be rejected as
// a replay. Window <= 0 disables the check.
func (t *Tunnel) bootstrapReplaySeen(nonce [16]byte) bool {
	win := t.cfg.BootstrapReplayWindow
	if win <= 0 {
		return false
	}
	now := time.Now()
	if v, ok := t.bootstrapReplay.Load(nonce); ok {
		if exp, ok := v.(time.Time); ok && exp.After(now) {
			return true
		}
	}
	t.bootstrapReplay.Store(nonce, now.Add(win))
	// Opportunistic sweep: walk a few entries and drop expired ones so the
	// map cannot grow without bound under sustained replay attempts.
	swept := 0
	t.bootstrapReplay.Range(func(k, v any) bool {
		swept++
		if swept > 32 {
			return false
		}
		if exp, ok := v.(time.Time); ok && !exp.After(now) {
			t.bootstrapReplay.Delete(k)
		}
		return true
	})
	return false
}

// pacerWait blocks the caller until a token is available, when PacingPPS > 0.
// Implements a simple token bucket: tokens refill at PacingPPS per second up
// to a burst cap, and each outgoing packet consumes one token.
func (t *Tunnel) pacerWait() {
	if t.cfg.PacingPPS <= 0 {
		return
	}
	burst := float64(t.cfg.PacingBurst)
	if burst < 1 {
		burst = 1
	}
	rate := float64(t.cfg.PacingPPS)
	for {
		t.pacerMu.Lock()
		now := time.Now()
		if t.pacerLastFill.IsZero() {
			t.pacerLastFill = now
			t.pacerTokens = burst
		} else {
			elapsed := now.Sub(t.pacerLastFill).Seconds()
			t.pacerTokens += elapsed * rate
			if t.pacerTokens > burst {
				t.pacerTokens = burst
			}
			t.pacerLastFill = now
		}
		if t.pacerTokens >= 1 {
			t.pacerTokens -= 1
			t.pacerMu.Unlock()
			return
		}
		// Need to wait for the next token.
		need := 1 - t.pacerTokens
		wait := time.Duration(need / rate * float64(time.Second))
		t.pacerMu.Unlock()
		t.metrics.PacingWaits.Add(1)
		select {
		case <-time.After(wait):
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *Tunnel) sendOne(frames []Frame) {
	if len(frames) == 0 {
		return
	}
	s := frames[0].sess
	plainPtr := pktBufPool.Get().(*[]byte)
	defer pktBufPool.Put(plainPtr)
	plain := (*plainPtr)[:0]

	bytesOut := 0
	bootstrap := false
	for _, f := range frames {
		if isHelloFrame(f.typ) {
			bootstrap = true
		}
		plain = appendU16(plain, f.sid)
		plain = append(plain, f.typ)
		plain = appendU16(plain, uint16(len(f.payload)))
		plain = append(plain, f.payload...)
		bytesOut += f.bytes
	}
	t.queueBytes.Add(-int64(bytesOut))

	seq := s.nextSeq()

	// Phase 1 (J): force teardown well before the AES-GCM nonce wraps.
	if seq >= nonceWrapThreshold {
		if !s.nonceWrapped.Swap(true) {
			t.metrics.NonceWrap.Add(1)
			go t.closeSession(s)
		}
		return
	}

	dir := dirC2S
	resp := false
	var addr *net.UDPAddr
	if t.isServer {
		dir = dirS2C
		resp = true
		addr = s.getPeer()
	} else {
		addr = t.serverAddr
	}
	if addr == nil {
		return
	}

	var aead cipher.AEAD
	if bootstrap {
		aead = s.bootstrapAEAD
	} else {
		aead = s.aead
		if aead == nil {
			// Session not yet activated; drop non-handshake frames silently.
			return
		}
	}

	ct := encryptWith(aead, dir, s.id, seq, plain)
	dns := dnsWrap(ct, resp, t.cfg)
	wire := buildWire(s.id, seq, dns)
	udp := t.udp.Load()
	if udp == nil {
		return
	}
	// Phase 7 (T2): optional outgoing-packet pacer. Disabled when PacingPPS
	// is 0 (the default). Skip pacing for HELLO so handshakes are not
	// throttled by an aggressive bucket configuration.
	if !bootstrap {
		t.pacerWait()
	}
	n, err := udp.WriteToUDP(wire, addr)
	if err != nil {
		t.metrics.QueueDrop.Add(1)
		return
	}
	t.metrics.TxPackets.Add(1)
	t.metrics.TxBytes.Add(uint64(n))
}

func (t *Tunnel) udpReadLoop() {
	bufPtr := pktBufPool.Get().(*[]byte)
	defer pktBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		udp := t.udp.Load()
		if udp == nil {
			select {
			case <-t.ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
				continue
			}
		}
		_ = udp.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err := udp.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.ctx.Done():
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Phase 2 (W): permanent error — try to rebind the socket.
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if !t.tryRecoverUDP() {
				return
			}
			continue
		}
		// S5: drop runt packets before dispatch — wire header is 8 bytes,
		// the smallest legal frame adds the 5-byte inner header plus AEAD
		// overhead, so anything below 8 bytes can never decode.
		if n < 8 {
			t.metrics.ParseDrop.Add(1)
			continue
		}
		p := make([]byte, n)
		copy(p, buf[:n])
		t.metrics.RxPackets.Add(1)
		t.metrics.RxBytes.Add(uint64(n))
		select {
		case t.udpWork <- udpPacket{p: p, addr: addr}:
		default:
			t.metrics.QueueDrop.Add(1)
			t.metrics.UDPWorkDrop.Add(1)
		}
	}
}

func (t *Tunnel) udpWorker() {
	for {
		select {
		case pkt := <-t.udpWork:
			t.handleUDP(pkt.p, pkt.addr)
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *Tunnel) handleUDP(p []byte, addr *net.UDPAddr) {
	sid, seq, dns, ok := parseWire(p)
	if !ok {
		t.metrics.ParseDrop.Add(1)
		return
	}

	// The session ID is cleartext on the wire, so nothing below may allocate
	// server state or touch the session's return address until the packet has
	// been authenticated. On the server s stays nil for an unknown ID.
	var s *Session
	if t.isServer {
		s = t.sessions.get(sid)
	} else {
		s = t.getClientSession()
		if s == nil || sid != s.id {
			return
		}
	}

	ct, err := dnsUnwrap(dns)
	if err != nil {
		t.metrics.ParseDrop.Add(1)
		return
	}

	dir := dirS2C
	if t.isServer {
		dir = dirC2S
	}

	// Try the session AEAD first if we already have one; fall back to the
	// bootstrap AEAD so that delayed/duplicate HELLOs still decrypt.
	bootstrapAEAD := t.bootstrapAEAD
	var inner []byte
	usedBootstrap := false
	if s != nil && s.aead != nil {
		inner, err = decryptWith(s.aead, dir, sid, seq, ct)
	} else {
		err = errors.New("no session aead")
	}
	if err != nil {
		if s != nil {
			bootstrapAEAD = s.bootstrapAEAD
		}
		inner, err = decryptWith(bootstrapAEAD, dir, sid, seq, ct)
		if err == nil {
			usedBootstrap = true
		}
	}
	if err != nil {
		t.metrics.DecryptDrop.Add(1)
		return
	}

	// Phase 1 (L): replay window only protects post-handshake (session-key)
	// traffic. Bootstrap-keyed HELLOs are intentionally idempotent so the
	// peer can re-send them when an ACK is lost. A packet for an unknown
	// session can only have authenticated under the bootstrap key.
	if !usedBootstrap {
		if !s.replay.CheckAndMark(seq) {
			t.metrics.ReplayDrop.Add(1)
			return
		}
	}

	if t.isServer {
		if s == nil {
			// First packet for this ID that proved knowledge of the PSK.
			ns := newSession(sid, t.bootstrapAEAD)
			s, _ = t.sessions.loadOrStore(ns)
		}
		// Only a fresh session-key packet (authenticated and inside the
		// replay window) may migrate the return path, which keeps NAT
		// rebinding working. Bootstrap packets are replayable by design, so
		// they may set the peer of a new session but never move an existing
		// one.
		if !usedBootstrap || s.getPeer() == nil {
			s.setPeer(addr)
		}
	}

	s.touch()
	if s.state.Load() == stateSuspect {
		s.state.Store(stateActive)
		s.suspectSince.Store(0)
	}

	// Parse every inner frame first; dispatch DATA before control so that
	// DATA destined for the about-to-close stream isn't silently dropped if
	// a coalesced packet happens to be ordered [DATA, STREAM_CLOSE, DATA].
	type innerFrame struct {
		sid uint16
		typ byte
		pay []byte
	}
	var frames []innerFrame
	for len(inner) > 0 {
		if len(inner) < 5 {
			t.metrics.ParseDrop.Add(1)
			return
		}
		fsid, typ, pay, ok := parseInner(inner)
		if !ok {
			t.metrics.ParseDrop.Add(1)
			return
		}
		frames = append(frames, innerFrame{fsid, typ, pay})
		inner = inner[5+len(pay):]
	}
	for _, f := range frames {
		if f.typ == pktData {
			t.dispatch(s, f.sid, f.typ, f.pay)
		}
	}
	for _, f := range frames {
		if f.typ != pktData {
			t.dispatch(s, f.sid, f.typ, f.pay)
		}
	}
}

func (t *Tunnel) dispatch(s *Session, sid uint16, typ byte, payload []byte) {
	switch typ {
	case pktKeepalive:
		return
	case pktSessionClose:
		t.closeSession(s)
	case pktHello:
		if t.isServer {
			t.metrics.HelloRx.Add(1)
			t.handleHello(s, payload)
		}
	case pktHelloAck:
		if !t.isServer {
			t.metrics.HelloAckRx.Add(1)
			t.handleHelloAck(s, payload)
		}
	case pktStreamOpen:
		if t.isServer {
			t.handleStreamOpen(s, sid, string(payload))
		}
	case pktStreamReady:
		if !t.isServer {
			if st := s.getStream(sid); st != nil {
				st.setReady()
			}
			t.metrics.OpenOK.Add(1)
		}
	case pktStreamClose:
		t.closeStream(s, sid, false)
	case pktAck:
		t.handleAck(s, sid, payload)
	case pktData:
		t.handleData(s, sid, payload)
	case pktUDPData:
		if t.isServer {
			go t.handleUDPDataServer(s, sid, payload)
		} else {
			t.handleUDPDataClient(sid, payload)
		}
	}
}

// handleUDPDataClient routes an incoming pktUDPData frame to the
// udpAssocRelay goroutine that owns the SID.
func (t *Tunnel) handleUDPDataClient(sid uint16, payload []byte) {
	if ch, ok := t.udpRespChans.Load(sid); ok {
		cp := append([]byte(nil), payload...)
		select {
		case ch.(chan []byte) <- cp:
		default:
		}
	}
}

// startServer binds the UDP listener and spins up worker goroutines.
func (t *Tunnel) startServer() error {
	addr, err := net.ResolveUDPAddr("udp", t.cfg.Listen)
	if err != nil {
		return err
	}
	t.listenAddr = addr
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	t.udp.Store(udp)
	_ = setUDPBuffers(udp)

	go t.udpReadLoop()
	for i := 0; i < maxInt(1, t.cfg.UDPWorkers); i++ {
		go t.udpWorker()
	}
	for i := 0; i < maxInt(1, t.cfg.MaxConnects); i++ {
		go t.connectWorker()
	}
	go t.sendLoop()
	go t.retxLoop()
	go t.keepaliveLoop()
	go t.metricsLoop()
	go t.sessionSweepLoop()
	go t.ackFlushLoop()
	_ = t.startMetricsServer(t.cfg.MetricsAddr)

	fmt.Println("[SERVER v6.0] listening on", t.cfg.Listen)
	<-t.ctx.Done()
	return nil
}

// startClient performs the handshake, then accepts SOCKS5 connections in a
// loop with reconnect backoff (Phase 2 X).
func (t *Tunnel) startClient() error {
	raddr, err := net.ResolveUDPAddr("udp", t.cfg.Server)
	if err != nil {
		return err
	}
	t.serverAddr = raddr

	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	t.udp.Store(udp)
	_ = setUDPBuffers(udp)

	go t.udpReadLoop()
	for i := 0; i < maxInt(1, t.cfg.UDPWorkers); i++ {
		go t.udpWorker()
	}
	go t.sendLoop()
	go t.retxLoop()
	go t.keepaliveLoop()
	go t.metricsLoop()
	go t.sessionSweepLoop()
	go t.ackFlushLoop()
	go t.clientReconnectLoop()
	_ = t.startMetricsServer(t.cfg.MetricsAddr)

	if err := t.createClientSession(); err != nil {
		return err
	}

	ln, err := net.Listen("tcp", t.cfg.Socks)
	if err != nil {
		return err
	}
	fmt.Println("[CLIENT v6.0] SOCKS5 listening on", t.cfg.Socks, "remote", t.cfg.Server)
	go func() { <-t.ctx.Done(); _ = ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-t.ctx.Done():
				return nil
			default:
				continue
			}
		}
		t.metrics.TcpAccepted.Add(1)
		if t.accepted.Add(1) > int64(t.cfg.MaxAccepted) {
			t.accepted.Add(-1)
			_ = c.Close()
			continue
		}
		go t.handleSocks(c)
	}
}

// handleSocks accepts a SOCKS5 connection and (once a session is active)
// allocates a stream and starts the open dance with the server.
// Phase 6 (Z): success reply is delayed until STREAM_READY.
func (t *Tunnel) handleSocks(conn net.Conn) {
	defer t.accepted.Add(-1)
	target, cmd, err := socksNegotiate(conn)
	if err != nil {
		_ = socksSendFailure(conn, 7)
		_ = conn.Close()
		return
	}

	// Phase 6 (AA): handle UDP ASSOCIATE
	if cmd == 3 {
		go t.udpAssocRelay(conn)
		return
	}

	if cmd != 1 {
		_ = socksSendFailure(conn, 7)
		_ = conn.Close()
		return
	}

	// Wait briefly for a usable session if reconnect is in progress.
	s := t.waitForActiveSession(t.cfg.StreamOpenTimeout)
	if s == nil {
		_ = socksSendFailure(conn, 1)
		_ = conn.Close()
		return
	}
	sid := s.allocSID()
	if sid == 0 {
		_ = socksSendFailure(conn, 1)
		_ = conn.Close()
		return
	}
	st := newStream(sid, conn, target, t.cfg)
	if !s.addStream(st) {
		_ = socksSendFailure(conn, 1)
		_ = conn.Close()
		return
	}
	t.rrRegister(st)

	go t.openStreamClient(s, st)

	// Phase 6 (Z): wait for STREAM_READY before sending success
	select {
	case <-st.ready:
		_ = socksSendSuccess(conn)
	case <-st.closed:
		_ = socksSendFailure(conn, 1)
	case <-t.ctx.Done():
		return
	}
}

// startMetricsServer exposes metrics on an HTTP endpoint in Prometheus format.
// It uses a dedicated ServeMux (not http.DefaultServeMux) so multiple calls
// or other packages using the default mux don't cause conflicts. The server
// shuts down gracefully when the tunnel context is cancelled.
func (t *Tunnel) startMetricsServer(addr string) error {
	if addr == "" {
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "# HELP dnsturbo_tx_packets Total transmitted packets\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_tx_packets counter\n")
		fmt.Fprintf(w, "dnsturbo_tx_packets %d\n", t.metrics.TxPackets.Load())
		fmt.Fprintf(w, "# HELP dnsturbo_rx_packets Total received packets\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_rx_packets counter\n")
		fmt.Fprintf(w, "dnsturbo_rx_packets %d\n", t.metrics.RxPackets.Load())
		fmt.Fprintf(w, "# HELP dnsturbo_tx_bytes Total transmitted bytes\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_tx_bytes counter\n")
		fmt.Fprintf(w, "dnsturbo_tx_bytes %d\n", t.metrics.TxBytes.Load())
		fmt.Fprintf(w, "# HELP dnsturbo_rx_bytes Total received bytes\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_rx_bytes counter\n")
		fmt.Fprintf(w, "dnsturbo_rx_bytes %d\n", t.metrics.RxBytes.Load())
		fmt.Fprintf(w, "# HELP dnsturbo_retransmissions Retransmissions\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_retransmissions counter\n")
		fmt.Fprintf(w, "dnsturbo_retransmissions %d\n", t.metrics.Retx.Load())
		fmt.Fprintf(w, "# HELP dnsturbo_streams Total streams\n")
		fmt.Fprintf(w, "# TYPE dnsturbo_streams gauge\n")
		t.rrMu.Lock()
		numStreams := len(t.rrList)
		t.rrMu.Unlock()
		fmt.Fprintf(w, "dnsturbo_streams %d\n", numStreams)
	})
	srv := &http.Server{Addr: addr, Handler: mux}
	go func() { _ = srv.ListenAndServe() }()
	go func() {
		<-t.ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	return nil
}

// udpAssocRelay handles SOCKS5 UDP ASSOCIATE requests. It opens a local UDP
// socket, tells the client the relay address, then forwards each datagram
// through the tunnel as a pktUDPData frame (stripping the 3-byte SOCKS5
// UDP header prefix). Responses from the server are forwarded back with the
// prefix re-added.
func (t *Tunnel) udpAssocRelay(conn net.Conn) {
	defer conn.Close()

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0, IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_ = socksSendFailure(conn, 1)
		return
	}
	defer udpConn.Close()

	laddr := udpConn.LocalAddr().(*net.UDPAddr)
	sresp := make([]byte, 10)
	sresp[0] = 5
	sresp[1] = 0
	sresp[2] = 0
	sresp[3] = 1
	ip := laddr.IP.To4()
	if ip == nil {
		_ = socksSendFailure(conn, 1)
		return
	}
	copy(sresp[4:8], ip)
	binary.BigEndian.PutUint16(sresp[8:], uint16(laddr.Port))

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(sresp); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	s := t.waitForActiveSession(t.cfg.StreamOpenTimeout)
	if s == nil {
		return
	}
	// Allocate an ephemeral SID for routing responses back to this relay.
	sid := uint16(t.udpSIDSeq.Add(1) & 0xFFFF)
	if sid == 0 {
		sid = 1
	}

	respCh := make(chan []byte, 64)
	t.udpRespChans.Store(sid, respCh)
	defer t.udpRespChans.Delete(sid)

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()

	// Track the client's UDP source address so we can send replies to it.
	var clientAddr atomic.Pointer[net.UDPAddr]

	// Goroutine: forward tunnel responses back to the SOCKS5 client as
	// SOCKS5 UDP datagrams (RSV[2] + FRAG[1] + payload from server).
	go func() {
		for {
			select {
			case pay := <-respCh:
				ca := clientAddr.Load()
				if ca == nil || len(pay) < 3 {
					continue
				}
				out := make([]byte, 3+len(pay))
				copy(out[3:], pay)
				_ = udpConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = udpConn.WriteToUDP(out, ca)
			case <-ctx.Done():
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		_ = udpConn.SetReadDeadline(time.Now().Add(300 * time.Second))
		n, raddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		// SOCKS5 UDP header: RSV[0:2] FRAG[2] ATYP[3] ADDR PORT DATA
		if n < 4 || buf[2] != 0 { // ignore fragmented datagrams
			continue
		}
		clientAddr.Store(raddr)
		// Strip RSV+FRAG; tunnel the remainder (ATYP onward) as pktUDPData.
		t.queueFrame(s, sid, pktUDPData, append([]byte(nil), buf[3:n]...), true)
	}
}

// waitForActiveSession blocks (up to d) until a handshake-completed session
// is available, returning nil on timeout/cancellation.
func (t *Tunnel) waitForActiveSession(d time.Duration) *Session {
	deadline := time.Now().Add(d)
	for {
		s := t.getClientSession()
		if s != nil && s.handshakeDone.Load() && s.state.Load() != stateExpired {
			return s
		}
		if time.Now().After(deadline) {
			return nil
		}
		select {
		case <-t.ctx.Done():
			return nil
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// helper used by handleData / waitInflightCapacity
func nowMs() uint32 {
	return uint32(time.Now().UnixMilli())
}

// Helper used by tcpReadLoop while assembling the DATA payload.
func putBE32(b []byte, v uint32) {
	binary.BigEndian.PutUint32(b, v)
}
