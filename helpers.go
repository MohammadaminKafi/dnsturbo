package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"time"
)

func appendU16(p []byte, v uint16) []byte { return append(p, byte(v>>8), byte(v)) }
func appendU32(p []byte, v uint32) []byte {
	return append(p, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func randomU32NonZero() uint32 {
	var b [4]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return uint32(time.Now().UnixNano())
		}
		v := binary.BigEndian.Uint32(b[:])
		if v != 0 {
			return v
		}
	}
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	b := *a
	if a.IP != nil {
		b.IP = append(net.IP(nil), a.IP...)
	}
	return &b
}

// udpSocketBufferBytes is the kernel send/receive buffer size requested for
// the tunnel UDP socket. The OS may clamp it (e.g. net.core.rmem_max).
const udpSocketBufferBytes = 16 * 1024 * 1024

// setUDPBuffers enlarges the socket buffers using the portable net.UDPConn
// API so the binary builds on every platform Go supports (the previous raw
// syscall.SetsockoptInt(int(fd), ...) call did not compile on Windows, where
// socket handles are syscall.Handle rather than int).
func setUDPBuffers(c *net.UDPConn) error {
	rerr := c.SetReadBuffer(udpSocketBufferBytes)
	werr := c.SetWriteBuffer(udpSocketBufferBytes)
	return errors.Join(rerr, werr)
}
