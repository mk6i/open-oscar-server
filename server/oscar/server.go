package oscar

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// ErrServerClosed is returned by ServeConn once the server has begun shutting
// down.
var ErrServerClosed = errors.New("OSCAR server closed")

// errPanic wraps a value recovered from a panic while handling a connection.
var errPanic = errors.New("recovered from panic")

// handler serves a connection from one of the server's listeners.
type handler func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error

type Server struct {
	logger *slog.Logger

	listenerGroups []config.ListenerGroup
	listeners      []net.Listener

	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	connWg   sync.WaitGroup
	listenWg sync.WaitGroup

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	closed         chan struct{}

	handler handler
}

func NewServer(
	authService AuthService,
	buddyListRegistry BuddyListRegistry,
	chatSessionManager *state.InMemoryChatSessionManager,
	departureNotifier DepartureNotifier,
	logger *slog.Logger,
	onlineNotifier OnlineNotifier,
	snacHandler func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error,
	rateLimitUpdater RateLimitUpdater,
	limits wire.SNACRateLimits,
	limiter *IPRateLimiter,
	listenerGroups []config.ListenerGroup,
	recalcWarning func(ctx context.Context, instance *state.SessionInstance) error,
	lowerWarnLevel func(ctx context.Context, instance *state.SessionInstance),
	ars *ARSServer,
) *Server {
	oscar := oscarHandler{
		authService:        authService,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
		logger:             logger,
		onlineNotifier:     onlineNotifier,
		snacHandler:        snacHandler,
		rateLimitUpdater:   rateLimitUpdater,
		rateLimits:         limits,
		ipRateLimiter:      limiter,
		recalcWarning:      recalcWarning,
		lowerWarnLevel:     lowerWarnLevel,
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Server{
		closed:         make(chan struct{}),
		conns:          make(map[net.Conn]struct{}),
		handler:        ars.handler(oscar.handle),
		listenerGroups: listenerGroups,
		logger:         logger,
		shutdownCancel: cancel,
		shutdownCtx:    ctx,
	}
}

func (s *Server) ListenAndServe() error {
	for _, group := range s.listenerGroups {
		for _, endpoint := range group.Endpoints() {
			ln, err := net.Listen("tcp", endpoint.ListenAddress)
			if err != nil {
				s.cleanupListeners()
				s.shutdownCancel()
				return fmt.Errorf("failed to listen on %s: %w", endpoint.ListenAddress, err)
			}

			s.logger.Info("starting server",
				"listener", group.Name,
				"listen_address", endpoint.ListenAddress,
				"advertised_host", endpoint.AdvertisedHost(),
				"ssl", endpoint.IsSSL,
				"proxy_protocol", endpoint.ProxyProtocol)

			s.listeners = append(s.listeners, ln)
			s.listenWg.Add(1)
			go s.acceptLoop(ln, endpoint)
		}
	}

	<-s.closed // block until Shutdown is called
	return nil
}

// ServeConn serves conn, such as an in-memory connection from the TOC server, as
// if it had arrived on the first listener group's plain listener, but without a
// PROXY protocol header. It returns without waiting for the connection to end,
// or closes conn and returns ErrServerClosed if the server is shutting down.
func (s *Server) ServeConn(conn net.Conn) error {
	if !s.trackConn(conn) {
		_ = conn.Close()
		return ErrServerClosed
	}
	endpoint := s.listenerGroups[0].PlainEndpoint()
	endpoint.ProxyProtocol = false
	go s.handleConnection(s.shutdownCtx, conn, endpoint)
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Debug("Initiating graceful shutdown...")
	// connections are tracked under connMu, so none can start after this
	s.connMu.Lock()
	s.shutdownCancel()
	s.connMu.Unlock()
	s.cleanupListeners()

	// Wait for handlers to complete
	done := make(chan struct{})
	go func() {
		s.connWg.Wait()
		s.listenWg.Wait()
		close(done)
	}()

	select {
	case <-done:
		s.logger.Info("shutdown complete")
	case <-ctx.Done():
		s.logger.Info("shutdown complete, but connections didn't close cleanly")
	}

	close(s.closed)

	return nil
}

func (s *Server) acceptLoop(ln net.Listener, endpointCfg config.Endpoint) {
	defer s.listenWg.Done()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Error("accept error", "err", err.Error())
			continue
		}

		if !s.trackConn(conn) {
			_ = conn.Close()
			continue
		}
		go s.handleConnection(s.shutdownCtx, conn, endpointCfg)
	}
}

// trackConn registers conn so that Shutdown waits for it. It returns false
// if the server is shutting down.
func (s *Server) trackConn(conn net.Conn) bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.shutdownCtx.Err() != nil {
		return false
	}
	s.conns[conn] = struct{}{}
	s.connWg.Add(1)
	return true
}

func (s *Server) handleConnection(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.ErrorContext(ctx, "recovered from panic in connection handler", "err", panicError(r))
		}

		// untrack connections
		s.connMu.Lock()
		delete(s.conns, conn)
		s.connMu.Unlock()

		_ = conn.Close()
		s.connWg.Done()
	}()

	served := newBufferedConn(conn)
	if endpointCfg.ProxyProtocol {
		remote, err := acceptProxyHeader(ctx, s.logger, served, endpointCfg)
		if err != nil {
			return
		}
		served.remote = remote
	}
	ctx = middleware.WithIP(ctx, served.RemoteAddr().String())

	// rejectProxyHeader logs errUnexpectedProxyHeader itself
	if err := s.handler(ctx, served, endpointCfg); err != nil && !errors.Is(err, errUnexpectedProxyHeader) {
		s.logger.InfoContext(ctx, "user session failed", "err", err.Error())
	}
}

func (s *Server) cleanupListeners() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.listeners = nil
}

// bufferedConn is a connection read through br, the one buffer every
// connection gets, so that peeking at its bytes doesn't consume them. remote,
// when set, is the client address from a PROXY protocol header.
type bufferedConn struct {
	net.Conn
	br     *bufio.Reader
	remote net.Addr
}

func newBufferedConn(conn net.Conn) bufferedConn {
	return bufferedConn{Conn: conn, br: bufio.NewReader(conn)}
}

func (c bufferedConn) Read(b []byte) (int, error) {
	return c.br.Read(b)
}

func (c bufferedConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// panicError wraps a recovered panic value as an error annotated with the stack
// trace at the point of recovery.
func panicError(r any) error {
	return fmt.Errorf("%w: %v\n%s", errPanic, r, debug.Stack())
}
