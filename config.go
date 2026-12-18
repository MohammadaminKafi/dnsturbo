package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type Config struct {
	Listen string
	Server string
	Socks  string
	PSK    string

	DNSMinLen    int
	MaxPlaintext int
	MaxChunk     int

	UDPQueuePackets     int
	UDPQueueBytes       int64
	ControlQueuePackets int

	MaxStreams            int
	MaxAccepted           int
	MaxConnects           int
	ConnectQueue          int
	ConnectTimeout        time.Duration
	UDPWorkers            int
	PerStreamInflight     int
	GlobalInflightPackets int64
	GlobalInflightBytes   int64
	RecvWindowPackets     int
	StreamInQueue         int
	StreamInBytes         int64

	RTOInitial          time.Duration
	RTOMax              time.Duration
	Keepalive           time.Duration
	MetricsEvery        time.Duration
	OpenRetry           time.Duration
	StreamOpenTimeout   time.Duration
	StreamIdleTimeout   time.Duration
	SessionSuspectAfter time.Duration
	SessionExpireAfter  time.Duration
	TCPReadSize         int

	// Phase 2
	ReconnectMaxBackoff time.Duration
	UDPRecoverAttempts  int

	// Phase 3
	DelayedAckMs   time.Duration
	FastRetxDupAck int

	// Phase 5
	CDNDomains    []string
	DNSPadVariance int

	// Phase 6
	MetricsAddr string

	// Phase 7 (S1): bootstrap-frame replay window. HELLO/HELLO_ACK are
	// idempotent by design but a per-session nonce cache rejects replays of
	// captured handshakes outside this window so an attacker cannot keep
	// forcing ECDH work indefinitely.
	BootstrapReplayWindow time.Duration

	// Phase 7 (S4): if a client session has been SUSPECT for longer than this,
	// the reconnect loop tears it down and re-handshakes immediately rather
	// than waiting for the full SessionExpireAfter window.
	SuspectFastReconnect time.Duration

	// Phase 7 (T2): optional outgoing packet rate limit. 0 disables pacing.
	PacingPPS    int
	PacingBurst  int
}

func getenv(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}
func envMB(k string, d int) int64            { return int64(envInt(k, d)) * 1024 * 1024 }
func envDurMS(k string, d int) time.Duration { return time.Duration(envInt(k, d)) * time.Millisecond }

func loadConfig() Config {
	// defaultCDNs := []string{
	// 	"google.com", "cloudflare.com", "akamai.com", "amazon.com",
	// 	"microsoft.com", "apple.com", "youtube.com", "facebook.com",
	// 	"instagram.com", "twitter.com", "twitch.tv", "reddit.com",
	// 	"netflix.com", "spotify.com", "github.com", "stackoverflow.com",
	// 	"wikipedia.org", "wordpress.com", "shopify.com", "fastly.com",
	// }
	defaultCDNs := []string{
		"google.com",
	}
	cdnStr := getenv("DNSTURBO_CDN_DOMAINS", "")
	cdnDomains := defaultCDNs
	if cdnStr != "" {
		cdnDomains = strings.Split(cdnStr, ",")
		for i := range cdnDomains {
			cdnDomains[i] = strings.TrimSpace(cdnDomains[i])
		}
	}
	return Config{
		Listen:                getenv("DNSTURBO_LISTEN", "0.0.0.0:8555"),
		Server:                getenv("DNSTURBO_SERVER", "127.0.0.1:8555"),
		Socks:                 getenv("DNSTURBO_SOCKS", "127.0.0.1:1133"),
		PSK:                   getenv("DNSTURBO_MASTER_PSK", "my_very_secret_key_change_it"),
		DNSMinLen:             envInt("DNSTURBO_DNS_MIN_LEN", 1500),
		MaxPlaintext:          envInt("DNSTURBO_MAX_PLAINTEXT", 1200),
		MaxChunk:              envInt("DNSTURBO_MAX_CHUNK", 1024),
		UDPQueuePackets:       envInt("DNSTURBO_UDP_QUEUE_PACKETS", 32768),
		UDPQueueBytes:         envMB("DNSTURBO_UDP_QUEUE_MB", 64),
		ControlQueuePackets:   envInt("DNSTURBO_CONTROL_QUEUE_PACKETS", 8192),
		MaxStreams:            envInt("DNSTURBO_MAX_STREAMS", 2000),
		MaxAccepted:           envInt("DNSTURBO_MAX_ACCEPTED", 10000),
		MaxConnects:           envInt("DNSTURBO_MAX_CONNECTS", 64),
		ConnectQueue:          envInt("DNSTURBO_CONNECT_QUEUE", 512),
		ConnectTimeout:        envDurMS("DNSTURBO_CONNECT_TIMEOUT_MS", 8000),
		UDPWorkers:            envInt("DNSTURBO_UDP_WORKERS", maxInt(1, runtime.NumCPU())),
		PerStreamInflight:     envInt("DNSTURBO_PER_STREAM_INFLIGHT", 32),
		GlobalInflightPackets: int64(envInt("DNSTURBO_GLOBAL_INFLIGHT_PACKETS", 16000)),
		GlobalInflightBytes:   envMB("DNSTURBO_GLOBAL_INFLIGHT_MB", 96),
		RecvWindowPackets:     envInt("DNSTURBO_RECV_WINDOW_PACKETS", 64),
		StreamInQueue:         envInt("DNSTURBO_STREAM_IN_QUEUE", 128),
		StreamInBytes:         envMB("DNSTURBO_STREAM_IN_MB", 2),
		RTOInitial:            envDurMS("DNSTURBO_RTO_INITIAL_MS", 250),
		RTOMax:                envDurMS("DNSTURBO_RTO_MAX_MS", 2500),
		Keepalive:             envDurMS("DNSTURBO_KEEPALIVE_MS", 10000),
		MetricsEvery:          envDurMS("DNSTURBO_METRICS_MS", 10000),
		OpenRetry:             envDurMS("DNSTURBO_OPEN_RETRY_MS", 700),
		StreamOpenTimeout:     envDurMS("DNSTURBO_STREAM_OPEN_TIMEOUT_MS", 45000),
		StreamIdleTimeout:     envDurMS("DNSTURBO_STREAM_IDLE_TIMEOUT_MS", 180000),
		SessionSuspectAfter:   envDurMS("DNSTURBO_SESSION_SUSPECT_AFTER_MS", 20000),
		SessionExpireAfter:    envDurMS("DNSTURBO_SESSION_EXPIRE_AFTER_MS", 180000),
		TCPReadSize:           envInt("DNSTURBO_TCP_READ_SIZE", 32768),
		ReconnectMaxBackoff:   envDurMS("DNSTURBO_RECONNECT_MAX_BACKOFF_MS", 60000),
		UDPRecoverAttempts:    envInt("DNSTURBO_UDP_RECOVER_ATTEMPTS", 5),
		DelayedAckMs:          envDurMS("DNSTURBO_DELAYED_ACK_MS", 40),
		FastRetxDupAck:        envInt("DNSTURBO_FAST_RETX_DUP_ACK", 3),
		CDNDomains:            cdnDomains,
		DNSPadVariance:        envInt("DNSTURBO_DNS_PAD_VARIANCE", 0),
		MetricsAddr:           getenv("DNSTURBO_METRICS_ADDR", ""),
		BootstrapReplayWindow: envDurMS("DNSTURBO_BOOTSTRAP_REPLAY_WINDOW_MS", 60000),
		SuspectFastReconnect:  envDurMS("DNSTURBO_SUSPECT_FAST_RECONNECT_MS", 30000),
		PacingPPS:             envInt("DNSTURBO_PACING_PPS", 0),
		PacingBurst:           envInt("DNSTURBO_PACING_BURST", 64),
	}
}

type Metrics struct {
	TxPackets, RxPackets, TxBytes, RxBytes          atomic.Uint64
	Retx, OpenOK, OpenFail, ParseDrop, DecryptDrop  atomic.Uint64
	QueueDrop, ByteDrop, StreamsClosed, TcpAccepted atomic.Uint64
	RetxDue, RetxStaleAcked, RetxStaleClosed        atomic.Uint64
	RetxStaleReplaced, RetxRequeued                 atomic.Uint64
	RetxHeapMax, UDPWorkDrop, OpenTimeout           atomic.Uint64
	StreamInputOverflow, StreamQueueFull            atomic.Uint64
	RetxRemovedAck, RetxRemovedClose                atomic.Uint64
	OpenFailMaxStreams, OpenFailConnectQueueFull    atomic.Uint64
	OpenFailDialError, OpenFailConnectTimeout       atomic.Uint64
	OpenFailClosedBeforeConnect                     atomic.Uint64
	ConnectTotal, ConnectOK, ConnectFail            atomic.Uint64

	// Phase 1
	ReplayDrop, HelloRx, HelloAckRx                 atomic.Uint64
	HandshakeOK, HandshakeFail, NonceWrap           atomic.Uint64
	// Phase 2
	SessionSuspect, SessionExpired, ClientReconnect atomic.Uint64
	StreamIdleClosed, UDPRecover                    atomic.Uint64
	// Phase 3
	FastRetx, RTTUpdates, DelayedAcks               atomic.Uint64
	// Phase 7
	BootstrapReplayDrop, FastSuspectReconnect       atomic.Uint64
	RrSweepEvicted                                  atomic.Uint64
	PacingWaits, StreamDrainTimeout                 atomic.Uint64
}
