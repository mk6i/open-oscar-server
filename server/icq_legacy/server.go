package icq_legacy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"sync"
	"time"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/patrickmn/go-cache"
	"golang.org/x/time/rate"
)

const (
	// MaxPacketSize is the maximum UDP packet size we'll accept
	MaxPacketSize = 8192

	// ReadBufferSize is the UDP socket read buffer size
	ReadBufferSize = 65536
)

var (
	ErrServerClosed     = errors.New("server closed")
	ErrUnsupportedProto = errors.New("unsupported protocol version")

	// errPanic wraps a value recovered from a panic while handling a packet
	errPanic = errors.New("recovered from panic")
)

// panicError wraps a recovered panic value as an error annotated with the stack
// trace at the point of recovery.
func panicError(r any) error {
	return fmt.Errorf("%w: %v\n%s", errPanic, r, debug.Stack())
}

// LegacyServer handles legacy ICQ protocol connections over UDP
type LegacyServer struct {
	conn       *net.UDPConn
	config     config.ICQLegacyConfig
	sessions   *LegacySessionManager
	dispatcher *ProtocolDispatcher
	logger     *slog.Logger

	queue    *packetQueue
	stopChan chan struct{}
	wg       sync.WaitGroup
	mu       sync.RWMutex
	running  bool
	proxied  map[netip.AddrPort]func(packet []byte) error // clients of the SOCKS proxy
}

// NewLegacyServer creates a new legacy ICQ server
func NewLegacyServer(
	cfg config.ICQLegacyConfig,
	sessions *LegacySessionManager,
	dispatcher *ProtocolDispatcher,
	logger *slog.Logger,
) *LegacyServer {
	server := &LegacyServer{
		config:     cfg,
		sessions:   sessions,
		dispatcher: dispatcher,
		logger:     logger,
		stopChan:   make(chan struct{}),
		proxied:    make(map[netip.AddrPort]func(packet []byte) error),
	}
	server.queue = newPacketQueue(server.handlePacket)
	return server
}

// Start begins listening for legacy ICQ connections
func (s *LegacyServer) Start(ctx context.Context) error {
	if !s.config.Enabled {
		s.logger.Info("legacy ICQ server disabled")
		return nil
	}

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New("server already running")
	}
	s.running = true
	s.mu.Unlock()

	// Parse listen address
	addr, err := net.ResolveUDPAddr("udp4", s.config.UDPListener)
	if err != nil {
		return fmt.Errorf("invalid UDP listener address: %w", err)
	}

	// Create UDP socket
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on UDP: %w", err)
	}

	// Set socket options
	if err := conn.SetReadBuffer(ReadBufferSize); err != nil {
		s.logger.Warn("failed to set read buffer size", "err", err)
	}

	s.conn = conn

	s.logger.Info("legacy ICQ server started",
		"address", s.config.UDPListener,
		"versions", s.config.SupportedVersions,
	)

	// Start session cleanup routine
	s.wg.Go(func() {
		s.sessions.StartCleanupRoutine(s.config.SessionTimeout/2, s.stopChan)
	})

	// Start retransmission of unacknowledged packets
	s.wg.Go(func() {
		s.retransmitLoop()
	})

	// Start packet receive loop
	s.wg.Go(func() {
		s.receiveLoop(ctx)
	})

	return nil
}

// retransmitLoop checks every second for packets to send again.
func (s *LegacyServer) retransmitLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopChan:
			return
		case now := <-ticker.C:
			s.retransmit(now)
		}
	}
}

// retransmit sends unacknowledged packets again and ends the sessions whose
// client does not answer. A client that still runs then connects again.
func (s *LegacyServer) retransmit(now time.Time) {
	var dead []*LegacySession
	for _, session := range s.sessions.GetAllSessions() {
		due, alive := session.takeDue(now)
		if !alive {
			dead = append(dead, session)
			continue
		}
		for _, packet := range due {
			_ = s.SendPacket(session.Addr, packet)
		}
	}
	if len(dead) > 0 {
		s.sessions.expire(dead)
	}
	for _, session := range dead {
		s.dispatcher.sendSessionEnded(session)
	}
}

// Stop gracefully shuts down the server
func (s *LegacyServer) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.mu.Unlock()

	// Signal all goroutines to stop
	close(s.stopChan)

	// Close the UDP socket to unblock the receive loop
	if s.conn != nil {
		_ = s.conn.Close()
	}

	// Wait for all goroutines to finish
	s.wg.Wait()

	s.logger.Info("legacy ICQ server stopped")
	return nil
}

// receiveLoop handles incoming UDP packets
func (s *LegacyServer) receiveLoop(ctx context.Context) {
	buf := make([]byte, MaxPacketSize)

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopChan:
			return
		default:
		}

		// Set read deadline to allow periodic checking of stop signal
		_ = s.conn.SetReadDeadline(time.Now().Add(1 * time.Second))

		n, addr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			// Check if it's a timeout (expected)
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}

			// Check if server is stopping
			select {
			case <-s.stopChan:
				return
			default:
			}

			s.logger.Error("UDP read error", "err", err)
			continue
		}

		if n < 2 {
			s.logger.Debug("packet too short", "size", n, "addr", addr)
			continue
		}

		if s.proxyOf(addr) != nil {
			s.logger.Debug("dropping packet that bypasses the proxy", "addr", addr)
			continue
		}

		// Copy packet data to avoid buffer reuse issues
		packet := make([]byte, n)
		copy(packet, buf[:n])

		if !s.queue.add(addr, packet) {
			s.logger.Debug("too many packets waiting, dropping packet", "addr", addr)
		}
	}
}

// handlePacket processes a single incoming packet
func (s *LegacyServer) handlePacket(addr *net.UDPAddr, packet []byte) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("recovered from panic handling packet", "err", panicError(r), "addr", addr)
		}
	}()

	// Detect protocol version
	version, err := DetectProtocolVersion(packet)
	if err != nil {
		s.logger.Debug("failed to detect protocol version",
			"err", err,
			"addr", addr,
		)
		return
	}

	// Check if version is supported
	if !s.config.SupportsVersion(int(version)) {
		s.logger.Debug("unsupported protocol version",
			"version", version,
			"addr", addr,
			"size", len(packet),
			"hex", fmt.Sprintf("%X", packet),
		)
		return
	}

	// Get or create session
	session := s.sessions.GetSessionByAddr(addr)

	// Dispatch to appropriate handler
	if err := s.dispatcher.Dispatch(session, addr, packet); err != nil {
		s.logger.Debug("packet dispatch error",
			"err", err,
			"addr", addr,
			"version", version,
		)
	}
}

// SendPacket sends a packet to a specific address
func (s *LegacyServer) SendPacket(addr *net.UDPAddr, packet []byte) error {
	s.mu.RLock()
	if !s.running || s.conn == nil {
		s.mu.RUnlock()
		return ErrServerClosed
	}
	conn := s.conn
	s.mu.RUnlock()

	s.logger.Debug("sending packet",
		"to", addr.String(),
		"size", len(packet),
		"hex", fmt.Sprintf("%X", packet),
	)

	var err error
	if reply := s.proxyOf(addr); reply != nil {
		err = reply(packet)
	} else {
		_, err = conn.WriteToUDP(packet, addr)
	}
	if err != nil {
		s.logger.Debug("failed to send packet",
			"err", err,
			"addr", addr,
			"size", len(packet),
		)
		return err
	}

	return nil
}

// SendToSession sends a packet to a session
func (s *LegacyServer) SendToSession(session *LegacySession, packet []byte) error {
	if session == nil || session.Addr == nil {
		return errors.New("invalid session")
	}
	session.trackSent(packet, time.Now())
	return s.SendPacket(session.Addr, packet)
}

// ListenAndServe starts the server and blocks until it's stopped.
// This method matches the interface used by other servers in the project.
func (s *LegacyServer) ListenAndServe() error {
	ctx := context.Background()
	if err := s.Start(ctx); err != nil {
		return err
	}

	// Block until server is stopped
	<-s.stopChan
	return nil
}

// Shutdown gracefully shuts down the server.
// This method matches the interface used by other servers in the project.
func (s *LegacyServer) Shutdown(ctx context.Context) error {
	return s.Stop()
}

// IPRateLimiter limits events per IP address with a token bucket per IP.
type IPRateLimiter struct {
	mu    sync.Mutex
	cache *cache.Cache
	rate  rate.Limit
	burst int
	ttl   time.Duration
}

// NewIPRateLimiter returns an IPRateLimiter that allows each IP burst events,
// refilled at rate r.
func NewIPRateLimiter(r rate.Limit, burst int) *IPRateLimiter {
	// an IP's bucket is full again after ttl, so forgetting it loses nothing
	ttl := time.Duration(float64(burst) / float64(r) * float64(time.Second))
	return &IPRateLimiter{
		cache: cache.New(ttl, ttl),
		rate:  r,
		burst: burst,
		ttl:   ttl,
	}
}

// Allow reports whether ip may have another event now, and uses it up if so.
func (l *IPRateLimiter) Allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	limiter, found := l.cache.Get(ip)
	if !found {
		limiter = rate.NewLimiter(l.rate, l.burst)
	}
	l.cache.Set(ip, limiter, l.ttl)
	return limiter.(*rate.Limiter).Allow()
}
