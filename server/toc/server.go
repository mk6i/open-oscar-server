package toc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/patrickmn/go-cache"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/wire"
)

var (
	// errClientReq indicates that an error occurred while reading a client request
	errClientReq = errors.New("failed to read client request")

	// errServerWrite indicates that an error occurred while writing a server response
	errServerWrite = errors.New("failed to send server response")

	// errTOCProcessing indicates that an error occurred in the TOC handler
	errTOCProcessing = errors.New("failed to process TOC request")

	// errPanic wraps a value recovered from a panic while handling a connection
	errPanic = errors.New("recovered from panic")
)

// clientSignonTimeout bounds the wait for a new connection's first bytes, FLAP
// handshake and toc_signon command, so a connection that never signs on
// doesn't hold a goroutine and a file descriptor.
const clientSignonTimeout = 30 * time.Second

// maxConnsPerIP caps the connections one IP address can have open at once,
// TOC/FLAP and TOC/HTTP together.
const maxConnsPerIP = 100

// catchPanic recovers an in-flight panic into *err, joined with any error
// already there, so a panic while handling untrusted input drops the session
// rather than the whole process. Defer it directly (defer catchPanic(&err));
// wrapping it in another deferred closure stops recover from seeing the panic.
func catchPanic(err *error) {
	if r := recover(); r != nil {
		*err = errors.Join(*err, fmt.Errorf("%w: %v\n%s", errPanic, r, debug.Stack()))
	}
}

// bufferedConn is a wrapper around net.Conn that allows peeking into the
// incoming connection without consuming data. It is useful for multiplexing
// TOC/HTTP and TOC/FLAP connections.
//
// It embeds net.Conn, so all standard connection methods remain available.
type bufferedConn struct {
	r *bufio.Reader
	net.Conn
}

// newBufferedConn wraps a net.Conn with buffered reading capabilities.
func newBufferedConn(c net.Conn) bufferedConn {
	return bufferedConn{bufio.NewReader(c), c}
}

// Peek returns the next n bytes from the buffer without advancing the reader.
// If fewer than n bytes are available, it returns an error.
func (b bufferedConn) Peek(n int) ([]byte, error) {
	return b.r.Peek(n)
}

// Read reads data into p from the buffered connection.
// It prioritizes buffered data before reading from the underlying connection.
func (b bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// channelListener is an implementation of net.Listener that accepts connections
// from a channel instead of a network socket. It is useful for attaching an
// HTTP service to a connection on the fly.
type channelListener struct {
	ch  chan net.Conn // Channel used to receive connections.
	ctx context.Context
}

// Accept waits for and returns the next connection from the channel.
// If the channel is closed, it returns io.EOF to indicate no more connections.
func (l *channelListener) Accept() (net.Conn, error) {
	select {
	case <-l.ctx.Done():
		return nil, io.EOF
	case ch := <-l.ch:
		return ch, nil
	}
}

// Close closes the listener. Since channelListener does not manage an actual
// network connection, this is a no-op and always returns nil.
func (l *channelListener) Close() error {
	return nil
}

// Addr returns the network address of the listener.
// Since channelListener is not bound to a real network address, it returns nil.
func (l *channelListener) Addr() net.Addr {
	return nil
}

// IPRateLimiter provides per-IP rate limiting using a token bucket algorithm.
// An IP's limiter is dropped once its bucket would be full again, counted from
// the IP's last request, so dropping it never resets a limit early.
type IPRateLimiter struct {
	mu    sync.Mutex
	cache *cache.Cache // In-memory cache of rate limiters keyed by IP
	rate  rate.Limit   // Allowed request rate (events per second)
	burst int          // Maximum burst size
	ttl   time.Duration
}

// NewIPRateLimiter returns a new IPRateLimiter that allows each IP burst
// requests, refilled at rate r.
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

// Allow returns true if the request from the given IP is allowed under its rate limit.
// If no limiter exists for the IP, one is created and tracked in the cache.
func (l *IPRateLimiter) Allow(ip string) (allowed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	limiter, found := l.cache.Get(ip)
	if !found {
		limiter = rate.NewLimiter(l.rate, l.burst)
	}
	l.cache.Set(ip, limiter, l.ttl)
	return limiter.(*rate.Limiter).Allow()
}

// connLimiter counts open connections per IP address.
type connLimiter struct {
	mu    sync.Mutex
	conns map[string]int
	limit int
}

func newConnLimiter(limit int) *connLimiter {
	return &connLimiter{
		conns: make(map[string]int),
		limit: limit,
	}
}

// acquire takes a slot for ip. It returns false if ip already holds every
// slot it is allowed.
func (l *connLimiter) acquire(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns[ip] >= l.limit {
		return false
	}
	l.conns[ip]++
	return true
}

// release gives back a slot taken by acquire.
func (l *connLimiter) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conns[ip] <= 1 {
		delete(l.conns, ip)
		return
	}
	l.conns[ip]--
}

// limitedConn is a connection that holds a connLimiter slot until it is
// closed.
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func NewServer(
	endpointCfg []string,
	logger *slog.Logger,
	BOSProxy OSCARProxy,
) *Server {

	ctx, cancel := context.WithCancel(context.Background())

	s := &Server{
		bosProxy:            BOSProxy,
		clientSignonTimeout: clientSignonTimeout,
		connLimiter:         newConnLimiter(maxConnsPerIP),
		conns:               make(map[net.Conn]struct{}),
		endpointCfg:         endpointCfg,
		logger:              logger,
		servers:             make([]*http.Server, 0, len(endpointCfg)),
		shutdownCancel:      cancel,
		shutdownCtx:         ctx,
	}

	for range endpointCfg {
		s.servers = append(s.servers, &http.Server{
			Handler:           BOSProxy.NewServeMux(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
			BaseContext: func(net.Listener) context.Context {
				return s.shutdownCtx
			},
		})
	}

	return s
}

// Server implements a TOC protocol server that multiplexes TOC/HTTP and
// TOC/FLAP requests. It acts as a gateway, forwarding all TOC requests
// to the OSCAR server for processing.
type Server struct {
	bosProxy OSCARProxy
	logger   *slog.Logger

	endpointCfg []string
	listeners   []net.Listener
	servers     []*http.Server

	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	connLimiter *connLimiter

	// clientSignonTimeout is how long a new connection has to sign on.
	clientSignonTimeout time.Duration

	connWg   sync.WaitGroup
	listenWg sync.WaitGroup

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
}

func (s *Server) ListenAndServe() error {
	g, ctx := errgroup.WithContext(s.shutdownCtx)

	for i, cfg := range s.endpointCfg {
		ln, err := net.Listen("tcp", cfg)
		if err != nil {
			s.cleanupListeners()
			s.shutdownCancel()
			return fmt.Errorf("unable to start TOC server: %w", err)
		}

		s.logger.InfoContext(ctx, "starting server", "listen_host", cfg)

		s.listeners = append(s.listeners, ln)
		s.listenWg.Add(1)

		httpCh := make(chan net.Conn)

		g.Go(func() error {
			cl := &channelListener{
				ch:  httpCh,
				ctx: s.shutdownCtx,
			}
			if err := s.servers[i].Serve(cl); !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, io.EOF) {
				s.shutdownCancel()
				return err
			}
			return nil
		})

		g.Go(func() error {
			s.acceptLoop(ctx, ln, httpCh)
			return nil
		})
	}

	return g.Wait()
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.logger.Debug("Initiating graceful shutdown...")
	s.shutdownCancel()
	s.cleanupListeners()

	// Wait for handlers to complete
	done := make(chan struct{})
	go func() {
		s.connWg.Wait()
		s.listenWg.Wait()
		close(done)
	}()

	for _, srv := range s.servers {
		_ = srv.Shutdown(ctx)
	}

	select {
	case <-done:
		s.logger.Info("shutdown complete")
	case <-ctx.Done():
		s.logger.Info("shutdown complete, but connections didn't close cleanly")
	}

	return nil
}

func (s *Server) cleanupListeners() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.listeners = nil
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener, httpCh chan net.Conn) {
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

		ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			ip = conn.RemoteAddr().String()
		}
		if !s.connLimiter.acquire(ip) {
			s.logger.Debug("refused connection, too many open from its address", "ip", ip)
			_ = conn.Close()
			continue
		}
		conn = &limitedConn{
			Conn:    conn,
			release: func() { s.connLimiter.release(ip) },
		}

		go func() {
			ctx := middleware.WithIP(ctx, conn.RemoteAddr().String())
			if err := s.handleConnection(conn, ctx, httpCh); err != nil {
				if errors.Is(err, errPanic) {
					s.logger.ErrorContext(ctx, "recovered from panic in connection handler", "err", err.Error())
				} else {
					s.logger.InfoContext(ctx, "user session failed", "err", err.Error())
				}
			}
		}()
	}
}

// handleConnection inspects and routes an incoming connection. If the connection
// starts with "FLAP", handle as TOC/FLAP; otherwise, dispatch for HTTP
// processing. It closes the connection unless the HTTP server takes it.
func (s *Server) handleConnection(conn net.Conn, ctx context.Context, httpCh chan net.Conn) (err error) {
	defer catchPanic(&err)

	_ = conn.SetReadDeadline(time.Now().Add(s.clientSignonTimeout))

	bufCon := newBufferedConn(conn)

	doFlap := "FLAP"
	buf, err := bufCon.Peek(len(doFlap))
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("bufCon.Peek: %w", err)
	}

	// handle TOC/FLAP
	if string(buf) == doFlap {
		defer func() {
			// untrack connections
			s.connMu.Lock()
			delete(s.conns, conn)
			s.connMu.Unlock()

			_ = conn.Close()
			s.connWg.Done()
		}()

		// track connection
		s.connMu.Lock()
		s.conns[conn] = struct{}{}
		s.connMu.Unlock()

		s.connWg.Add(1)

		if err = s.dispatchFLAP(ctx, bufCon); err != nil {
			switch {
			case errors.Is(err, io.EOF):
			case errors.Is(err, net.ErrClosed):
			case errors.Is(err, syscall.ECONNRESET):
				return nil
			default:
				return fmt.Errorf("s.dispatchFLAP: %w", err)
			}
		}
		return nil
	}

	// handle TOC/HTTP; the HTTP server replaces the read deadline with its own
	select {
	case httpCh <- bufCon:
		return nil
	case <-ctx.Done():
		_ = conn.Close()
		return nil
	}
}

func (s *Server) dispatchFLAP(ctx context.Context, conn net.Conn) error {
	var once sync.Once

	closeConn := func() {
		once.Do(func() {
			_ = conn.Close()
		})
	}
	defer closeConn()

	clientFlap, err := s.initFLAP(ctx, conn)
	if err != nil {
		return err
	}

	// the group runs every goroutine of the TOC session, starting with the
	// BOS connection's reader during signon
	g, ctx := errgroup.WithContext(ctx)
	// launch f on g with a panic net, so a panic while handling untrusted input
	// drops the session rather than the whole process
	goAsync := func(f func(context.Context) error) {
		g.Go(func() (err error) {
			defer catchPanic(&err)
			return f(ctx)
		})
	}

	me, err := s.login(ctx, clientFlap, conn.RemoteAddr(), goAsync)
	if err != nil || me == nil {
		// a failed signon closes the BOS connection, which ends its reader
		_ = g.Wait()
		if err != nil {
			return fmt.Errorf("s.login: %w", err)
		}
		return nil // signon failed
	}

	// a signed-on session lasts until the client disconnects
	_ = conn.SetReadDeadline(time.Time{})

	ctx = middleware.WithScreenName(ctx, me.IdentScreenName())

	return s.handleTOCRequest(ctx, g, closeConn, me, clientFlap)
}

// handleTOCRequest processes incoming TOC requests and coordinates their handling.
// It reads client requests, processes TOC commands, and sends responses back to the client.
//
// Returns:
//   - errClientReq if an error occurs while reading the TOC request. wraps
//     io.EOF if the client disconnected.
//   - errTOCProcessing if an error occurs while processing the TOC command.
//   - errServerWrite if an error occurs while sending the TOC response.
func (s *Server) handleTOCRequest(
	ctx context.Context,
	g *errgroup.Group,
	closeConn func(),
	me *tocConn,
	clientFlap *wire.FlapClient,
) error {
	// TOC response queue
	msgCh := make(chan []string, 1)

	me.toCh = msgCh
	// launch f on g with a panic net, so a panic while handling untrusted input
	// drops the session rather than the whole process
	me.goAsync = func(f func(context.Context) error) {
		g.Go(func() (err error) {
			defer catchPanic(&err)
			return f(ctx)
		})
	}

	// Unblock runClientCommands when the session ends. The group cancels ctx
	// after it records the first error, so the read failure this causes can't
	// take that error's place.
	stop := context.AfterFunc(ctx, closeConn)
	defer stop()

	// process TOC client requests and enqueue TOC server responses
	me.goAsync(func(ctx context.Context) error {
		err := s.runClientCommands(ctx, me, clientFlap)
		if ctx.Err() != nil {
			return nil // the session already ended for another reason
		}
		return errors.Join(err, errClientReq)
	})

	// translate OSCAR server responses to TOC responses and enqueue them
	me.goAsync(func(ctx context.Context) error {
		err := s.bosProxy.RecvBOS(ctx, me)
		return errors.Join(err, errTOCProcessing)
	})

	// send TOC server responses to the client
	me.goAsync(func(ctx context.Context) error {
		err := s.sendToClient(ctx, msgCh, clientFlap)
		return errors.Join(err, errServerWrite)
	})

	return g.Wait()
}

func (s *Server) runClientCommands(ctx context.Context, me *tocConn, clientFlap *wire.FlapClient) error {
	for {
		clientFrame, err := clientFlap.ReceiveFLAP()
		if err != nil {
			return err
		}
		switch clientFrame.FrameType {
		case wire.FLAPFrameSignoff:
			return io.EOF // client disconnected
		case wire.FLAPFrameKeepAlive:
			// keep alive heartbeat, do nothing for now.
			// todo set connection deadline to future time
		case wire.FLAPFrameData:
			clientFrame.Payload = bytes.TrimRight(clientFrame.Payload, "\x00") // trim null terminator

			if len(clientFrame.Payload) == 0 {
				return errors.New("TOC command is empty")
			}
			if len(clientFrame.Payload) > 2048 {
				return errors.New("TOC command exceeds maximum length (2048)")
			}

			msg := s.bosProxy.RecvClientCmd(ctx, me, clientFrame.Payload)
			if len(msg) > 0 {
				select {
				case me.toCh <- msg:
				case <-ctx.Done():
					return nil
				}
			}
		default:
			return fmt.Errorf("unexpected clientFlap clientFrame type %d", clientFrame.FrameType)
		}
	}
}

func (s *Server) sendToClient(ctx context.Context, toClient <-chan []string, clientFlap *wire.FlapClient) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case msgs := <-toClient:
			for _, m := range msgs {
				if err := clientFlap.SendDataFrame([]byte(m)); err != nil {
					if errors.Is(err, wire.ErrFLAPPayloadTooBig) {
						s.logger.WarnContext(ctx, "dropping server response", "err", err)
						continue
					}
					return fmt.Errorf("clientFlap.SendDataFrame: %w", err)
				}
				if s.logger.Enabled(ctx, slog.LevelDebug) {
					s.logger.DebugContext(ctx, "server response", "command", m)
				} else {
					// just log the command, omit params
					idx := len(m)
					if col := bytes.IndexByte([]byte(m), ':'); col > -1 {
						idx = col
					}
					s.logger.InfoContext(ctx, "server response", "command", m[0:idx])
				}
			}
		}
	}
}

func (s *Server) login(ctx context.Context, clientFlap *wire.FlapClient, clientAddr net.Addr, goAsync func(f func(ctx context.Context) error)) (*tocConn, error) {
	clientFrame, err := clientFlap.ReceiveFLAP()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, fmt.Errorf("clientFlap.ReceiveFLAP: %w", err)
	}

	me, reply := s.bosProxy.Signon(ctx, clientFrame.Payload, clientAddr, goAsync)

	for _, m := range reply {
		if err := clientFlap.SendDataFrame([]byte(m)); err != nil {
			if me != nil {
				me.bos.Close()
			}
			return nil, fmt.Errorf("clientFlap.SendDataFrame: %w", err)
		}
	}

	return me, nil
}

// initFLAP sets up a new FLAP connection. It returns a flap client if the
// connection successfully initialized. It accepts either "FLAPON\n\n" or
// "FLAPON\r\n\r\n".
func (s *Server) initFLAP(ctx context.Context, rw io.ReadWriter) (*wire.FlapClient, error) {
	buf := make([]byte, 8)

	_, err := io.ReadFull(rw, buf)
	if err != nil {
		return nil, fmt.Errorf("io.ReadFull: %w", err)
	}
	if string(buf[:6]) != "FLAPON" {
		return nil, fmt.Errorf("expected FLAPON, got %s", buf)
	}
	if buf[6] == '\r' && buf[7] == '\n' {
		crlf := make([]byte, 2)
		_, err := io.ReadFull(rw, crlf)
		if err != nil {
			return nil, fmt.Errorf("io.ReadFull: %w", err)
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return nil, fmt.Errorf("expected \\r\\n after FLAPON\\r\\n, got %s", crlf)
		}
	} else if buf[6] != '\n' || buf[7] != '\n' {
		return nil, fmt.Errorf("expected FLAPON then \\n\\n or \\r\\n\\r\\n, got %s", buf)
	}

	clientFlap := wire.NewFlapClient(0, rw, rw)

	if err := clientFlap.SendSignonFrame(nil); err != nil {
		return nil, fmt.Errorf("clientFlap.SendSignonFrame: %w", err)
	}

	frame, err := clientFlap.ReceiveSignonFrame()
	if err != nil {
		return nil, fmt.Errorf("clientFlap.ReceiveSignonFrame: %w", err)
	}
	if sn, hasSn := frame.String(0x01); hasSn {
		s.logger.DebugContext(ctx, "new connection", "screen_name", sn)
	} else {
		s.logger.DebugContext(ctx, "new connection from unknown screen name")
	}

	return clientFlap, nil
}
