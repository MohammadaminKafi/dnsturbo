package main

import (
	"crypto/cipher"
	"crypto/rand"
	"net"
	"testing"
)

// Regression tests for server-side handling of packets that have not (yet)
// been authenticated. The session ID travels in cleartext in the 8-byte wire
// header, so nothing about a packet may change server state until its AEAD
// tag has been verified and, for session-key traffic, it has passed the
// replay window.

var (
	testPeerA = &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 40000}
	testPeerB = &net.UDPAddr{IP: net.IPv4(203, 0, 113, 66), Port: 50000}
)

func newTestServerTunnel(t *testing.T) *Tunnel {
	t.Helper()
	tun, err := NewTunnel(testConfig(), true)
	if err != nil {
		t.Fatalf("NewTunnel: %v", err)
	}
	t.Cleanup(tun.cancel)
	return tun
}

// keepaliveInner is a single inner frame [sid:2][typ:1][len:2] with no payload.
func keepaliveInner() []byte {
	inner := appendU16(nil, 0)
	inner = append(inner, pktKeepalive)
	return appendU16(inner, 0)
}

// sealClientPacket builds a complete client->server wire packet.
func sealClientPacket(tun *Tunnel, aead cipher.AEAD, sid, seq uint32, inner []byte) []byte {
	ct := encryptWith(aead, dirC2S, sid, seq, inner)
	return buildWire(sid, seq, dnsWrap(ct, false, tun.cfg))
}

// forgedPacket is a well-formed DNS-wrapped packet whose ciphertext was not
// produced with any key the server holds.
func forgedPacket(t *testing.T, tun *Tunnel, sid, seq uint32) []byte {
	t.Helper()
	junk := make([]byte, 64)
	if _, err := rand.Read(junk); err != nil {
		t.Fatal(err)
	}
	return buildWire(sid, seq, dnsWrap(junk, false, tun.cfg))
}

// establishedServerSession installs an ACTIVE session whose peer is testPeerA.
func establishedServerSession(t *testing.T, tun *Tunnel, sid uint32) *Session {
	t.Helper()
	s := newSession(sid, tun.bootstrapAEAD)
	if err := s.activate(tun.psk, make([]byte, 32)); err != nil {
		t.Fatalf("activate: %v", err)
	}
	s.setPeer(testPeerA)
	if _, loaded := tun.sessions.loadOrStore(s); loaded {
		t.Fatal("session id already present")
	}
	return s
}

func assertPeer(t *testing.T, s *Session, want *net.UDPAddr) {
	t.Helper()
	got := s.getPeer()
	if got == nil || got.String() != want.String() {
		t.Fatalf("session peer = %v, want %v", got, want)
	}
}

func TestHandleUDP_UnauthenticatedPacketDoesNotAllocateSession(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x0BADF00D

	tun.handleUDP(forgedPacket(t, tun, sid, 1), testPeerB)

	if s := tun.sessions.get(sid); s != nil {
		t.Fatal("server allocated session state for a packet that failed authentication")
	}
	if got := tun.sessions.count(); got != 0 {
		t.Fatalf("session count = %d, want 0", got)
	}
	if got := tun.metrics.DecryptDrop.Load(); got != 1 {
		t.Fatalf("DecryptDrop = %d, want 1", got)
	}
}

func TestHandleUDP_ForgedPacketDoesNotRedirectSession(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x01020304
	s := establishedServerSession(t, tun, sid)

	tun.handleUDP(forgedPacket(t, tun, sid, 99), testPeerB)

	assertPeer(t, s, testPeerA)
}

func TestHandleUDP_ReplayedSessionPacketDoesNotRedirectSession(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x01020305
	s := establishedServerSession(t, tun, sid)
	pkt := sealClientPacket(tun, s.aead, sid, 7, keepaliveInner())

	tun.handleUDP(append([]byte(nil), pkt...), testPeerA)
	assertPeer(t, s, testPeerA)

	// An attacker who captured the packet re-sends it from their own address.
	tun.handleUDP(append([]byte(nil), pkt...), testPeerB)

	assertPeer(t, s, testPeerA)
	if got := tun.metrics.ReplayDrop.Load(); got != 1 {
		t.Fatalf("ReplayDrop = %d, want 1", got)
	}
}

func TestHandleUDP_ReplayedHelloDoesNotRedirectActiveSession(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x01020306
	s := establishedServerSession(t, tun, sid)

	// Bootstrap-keyed packets are deliberately exempt from the replay window
	// (HELLO must be re-sendable), so a captured HELLO stays decryptable for
	// the life of the session and must not be able to move the peer.
	var pub [32]byte
	var nonce [16]byte
	hello := appendU16(nil, 0)
	hello = append(hello, pktHello)
	payload := buildHelloPayload(pub, nonce)
	hello = appendU16(hello, uint16(len(payload)))
	hello = append(hello, payload...)
	pkt := sealClientPacket(tun, tun.bootstrapAEAD, sid, 1, hello)

	tun.handleUDP(pkt, testPeerB)

	assertPeer(t, s, testPeerA)
}

func TestHandleUDP_AuthenticatedPacketMigratesPeer(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x01020307
	s := establishedServerSession(t, tun, sid)

	// Legitimate NAT rebinding: a fresh, authenticated packet from a new
	// address must still update the return path.
	tun.handleUDP(sealClientPacket(tun, s.aead, sid, 1, keepaliveInner()), testPeerB)

	assertPeer(t, s, testPeerB)
}

func TestHandleUDP_ValidHelloCreatesSession(t *testing.T) {
	tun := newTestServerTunnel(t)
	const sid = 0x01020308

	_, clientPub, err := generateX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	cNonce, err := generateNonce16()
	if err != nil {
		t.Fatal(err)
	}
	payload := buildHelloPayload(clientPub, cNonce)
	hello := appendU16(nil, 0)
	hello = append(hello, pktHello)
	hello = appendU16(hello, uint16(len(payload)))
	hello = append(hello, payload...)

	tun.handleUDP(sealClientPacket(tun, tun.bootstrapAEAD, sid, 1, hello), testPeerA)

	s := tun.sessions.get(sid)
	if s == nil {
		t.Fatal("authenticated HELLO did not create a session")
	}
	if !s.handshakeDone.Load() {
		t.Fatal("server did not complete its half of the handshake")
	}
	assertPeer(t, s, testPeerA)
}
