// Package relay carries Direct IM and file transfers through the server, for
// clients that can't reach each other directly.
package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pires/go-proxyproto"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const (
	// acceptTimeout bounds the wait for the recipient. Its user may be
	// looking at an accept prompt.
	acceptTimeout = 5 * time.Minute
	// acceptWait bounds the wait for the accept of a recipient that has
	// connected and sent its cookie. Pidgin sends both together.
	acceptWait = 10 * time.Second
	// cancelWait is how long a relay that a limit cuts short stays open after
	// both clients are sent a cancel, so each reads the cancel before its
	// connection drops.
	cancelWait = 2 * time.Second
	// offererTimeout bounds the wait for an offerer sent a counter-offer. It
	// dials without asking anyone.
	offererTimeout = 30 * time.Second
	// evenWriteWait bounds how long copyEven holds a byte back waiting for the
	// next one.
	evenWriteWait = 100 * time.Millisecond
	// headerWait bounds the wait for the frame header that carries a client's
	// cookie.
	headerWait = 500 * time.Millisecond
	// proxyHeaderWait bounds the wait for the PROXY protocol header, which a
	// proxy sends as soon as it connects.
	proxyHeaderWait = 10 * time.Second
	// copyBufferLen is the most a relay reads from a connection at once.
	copyBufferLen = 32 * 1024
)

var (
	errIdle          = errors.New("the relay carried nothing for its idle timeout")
	errStalled       = errors.New("a client stopped reading for the idle timeout")
	errNotRendezvous = errors.New("a client sent something other than Direct IM or file transfer frames")
	errDailyLimit    = errors.New("a user has reached the daily limit")
	// errHoldExpired means the sender paused while a byte was held back for
	// an even-sized write.
	errHoldExpired = errors.New("the held byte waited out evenWriteWait")
	// errUnexpectedProxyHeader names the fix for a proxy that sends PROXY
	// protocol headers to a listener that doesn't expect them.
	errUnexpectedProxyHeader = errors.New("the connection starts with a PROXY protocol header. Append ?client_addr=proxy_protocol to this listener's RELAY_LISTENERS entry")
)

// limits bounds what the relay does for its users.
type limits struct {
	// maxPending and maxPendingPerIP cap the offers that no side has
	// connected for yet, in all and per offerer address.
	maxPending      int
	maxPendingPerIP int
	// maxRelaysPerUser caps the relays a user is part of at one time.
	maxRelaysPerUser int
	// fileIdleTimeout ends a relay that has carried nothing either way for
	// that long. directIMIdleTimeout is its counterpart for Direct IM, which
	// is quiet between messages.
	fileIdleTimeout     time.Duration
	directIMIdleTimeout time.Duration
	// bytesPerSecond caps a relay's throughput, both directions together.
	bytesPerSecond int
	// uncountedBytes is how many bytes each side of a relay sends before its
	// bytes count against the daily quota. It covers the frames the receiver
	// of a file sends.
	uncountedBytes int64
}

var defaultLimits = limits{
	maxPending:          256,
	maxPendingPerIP:     8,
	maxRelaysPerUser:    3,
	fileIdleTimeout:     5 * time.Minute,
	directIMIdleTimeout: time.Hour,
	bytesPerSecond:      1024 * 1024, // 1 MiB/s
	uncountedBytes:      8 * 1024,    // 8 KiB
}

// NewServer creates a relay server that listens on listeners and writes
// advertisedIP and advertisedPort into the offers it relays. quota counts the
// bytes each user sends through it against the daily limit.
func NewServer(
	listeners []config.RelayListener,
	advertisedIP netip.Addr,
	advertisedPort uint16,
	logger *slog.Logger,
	sessionRetriever SessionRetriever,
	quota *state.TransferQuota,
) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		acceptTimeout:    acceptTimeout,
		acceptWait:       acceptWait,
		advertisedIP:     advertisedIP,
		advertisedPort:   advertisedPort,
		cancelWait:       cancelWait,
		closed:           make(chan struct{}),
		conns:            make(map[net.Conn]struct{}),
		headerWait:       headerWait,
		listenerCfg:      listeners,
		limits:           defaultLimits,
		logger:           logger,
		offererTimeout:   offererTimeout,
		proxyHeaderWait:  proxyHeaderWait,
		quota:            quota,
		registry:         newRegistry(),
		sessionRetriever: sessionRetriever,
		shutdownCancel:   cancel,
		shutdownCtx:      ctx,
	}
}

type Server struct {
	acceptTimeout  time.Duration
	acceptWait     time.Duration
	advertisedIP   netip.Addr
	advertisedPort uint16
	cancelWait     time.Duration
	headerWait     time.Duration
	limits         limits
	listenerCfg    []config.RelayListener
	logger         *slog.Logger
	offererTimeout time.Duration
	// proxyHeaderWait bounds the wait for a PROXY protocol header.
	proxyHeaderWait time.Duration
	// quota counts the bytes each user sends through relays against the
	// daily limit.
	quota            *state.TransferQuota
	registry         *registry
	sessionRetriever SessionRetriever

	listeners []net.Listener

	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	connWg   sync.WaitGroup
	listenWg sync.WaitGroup

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	closed         chan struct{}
}

func (s *Server) ListenAndServe() error {
	for _, listener := range s.listenerCfg {
		ln, err := net.Listen("tcp", listener.Address)
		if err != nil {
			s.cleanupListeners()
			s.shutdownCancel()
			return fmt.Errorf("failed to listen on %s: %w", listener.Address, err)
		}
		s.logger.Info("starting server",
			"listen_address", listener.Address,
			"proxy_protocol", listener.ProxyProtocol,
			"advertised_ip", s.advertisedIP.String(),
			"advertised_port", s.advertisedPort)
		s.listeners = append(s.listeners, ln)
		s.listenWg.Add(1)
		go s.acceptLoop(ln, listener.ProxyProtocol)
	}

	<-s.closed // block until Shutdown is called
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	s.connMu.Lock()
	s.shutdownCancel()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.connMu.Unlock()
	s.cleanupListeners()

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

func remoteIP(addr net.Addr) (netip.Addr, bool) {
	addrPort, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return addrPort.Addr().Unmap(), true
}

func (s *Server) cleanupListeners() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.listeners = nil
}

// acceptLoop serves the connections ln accepts. With proxyProtocol set, each
// starts with a PROXY protocol header carrying the client address.
func (s *Server) acceptLoop(ln net.Listener, proxyProtocol bool) {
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
		go s.handleConnection(conn, proxyProtocol)
	}
}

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

func (s *Server) handleConnection(conn net.Conn, proxyProtocol bool) {
	defer func() {
		s.connMu.Lock()
		delete(s.conns, conn)
		s.connMu.Unlock()

		_ = conn.Close()
		s.connWg.Done()
	}()

	peer := peerConn{Conn: conn, r: bufio.NewReader(conn)}
	logger := s.logger.With("remote", conn.RemoteAddr().String(), "local", conn.LocalAddr().String())
	if proxyProtocol {
		remote, err := s.readProxyHeader(peer)
		if err != nil {
			logger.Warn("dropped a connection without a valid PROXY protocol header. Turn on PROXY protocol in the proxy in front of this listener (proxy_protocol on in nginx), or remove ?client_addr=proxy_protocol from its RELAY_LISTENERS entry",
				"err", err.Error())
			return
		}
		peer.remote = remote
		logger = s.logger.With("remote", remote.String(), "proxy", conn.RemoteAddr().String(), "local", conn.LocalAddr().String())
	}
	logger.Info("relay connection opened")
	if err := s.serve(peer, proxyProtocol, logger); err != nil {
		logger.Info("relay connection ended", "err", err.Error())
	}
}

// readProxyHeader reads the PROXY protocol (v1 or v2) header the proxy
// prepends to conn, and returns the client address the header carries. A
// LOCAL header, or one without a TCP source address, gives the proxy's address.
func (s *Server) readProxyHeader(conn peerConn) (net.Addr, error) {
	_ = conn.SetReadDeadline(time.Now().Add(s.proxyHeaderWait))
	header, err := proxyproto.Read(conn.r)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	if src, _, ok := header.TCPAddrs(); ok && !header.Command.IsLocal() {
		return src, nil
	}
	return conn.Conn.RemoteAddr(), nil
}

// peerConn is a client's connection. Bytes it sends before the other side
// arrives stay buffered for the relay. remote, when set, is the client address
// from a PROXY protocol header.
type peerConn struct {
	net.Conn
	r      *bufio.Reader
	remote net.Addr
}

func (c peerConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func (c peerConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// isProxyHeader reports whether b starts like a PROXY protocol v1 or v2 header.
func isProxyHeader(b []byte) bool {
	const v1, v2 = "PROXY ", "\r\n\r\n\x00\r\nQUIT\n"
	return bytes.HasPrefix(b, []byte(v1)) || bytes.HasPrefix(b, []byte(v2))
}

// serve pairs a connection with the session ready for its address: the
// recipient's once its accept is held, the offerer's once the recipient has
// connected. If no session or more than one is ready, the cookie in its first
// frame header picks the session, and a recipient's connection waits for the
// accept. proxied reports that the listener took a PROXY protocol header off
// the connection already.
func (s *Server) serve(peer peerConn, proxied bool, logger *slog.Logger) error {
	ip, ok := remoteIP(peer.RemoteAddr())
	if !ok {
		return fmt.Errorf("unusable address %s", peer.RemoteAddr())
	}
	sess, n := s.registry.find(ip, true)
	if n != 1 {
		_ = peer.SetReadDeadline(time.Now().Add(s.headerWait))
		header, _ := peer.r.Peek(20)
		_ = peer.SetReadDeadline(time.Time{})
		if !proxied && isProxyHeader(header) {
			return errUnexpectedProxyHeader
		}
		if cookie, ok := frameCookie(header); ok {
			if sess, _ = s.registry.lookup(cookie); sess == nil || !sess.awaits(ip, false) {
				return errNoSession
			}
			if err := s.awaitAccept(sess, ip); err != nil {
				return err
			}
		} else if sess, _ = s.registry.find(ip, true); sess == nil {
			// AIM 4.1 connects for a Direct IM without sending an accept
			if only, pending := s.registry.find(ip, false); pending == 1 && only.capability == wire.CapDirectICBM {
				sess = only
			}
		}
	}
	if sess == nil {
		return errNoSession
	}
	logger = logger.With("cookie", fmt.Sprintf("%x", sess.cookie))
	logger.Info("client paired")
	return s.meet(sess, peer, ip, logger)
}

// awaitAccept holds a connection that named its session as the recipient's
// until the server holds the recipient's accept. Until then, anyone on the
// recipient's address could have sent the cookie.
func (s *Server) awaitAccept(sess *session, ip netip.Addr) error {
	if sess.awaits(ip, true) {
		return nil
	}
	timeout := time.NewTimer(s.acceptWait)
	defer timeout.Stop()
	select {
	case <-sess.acceptHeld:
		return nil
	case <-sess.cancelled:
		return errors.New("the rendezvous was cancelled")
	case <-timeout.C:
		return errors.New("the recipient never accepted")
	case <-s.shutdownCtx.Done():
		return s.shutdownCtx.Err()
	}
}

// frameCookie returns the cookie in a Direct IM or file transfer header. A
// zero cookie counts as none.
func frameCookie(header []byte) ([8]byte, bool) {
	var cookie [8]byte
	switch {
	case len(header) >= 20 && string(header[:4]) == "ODC2":
		copy(cookie[:], header[12:20])
	case len(header) >= 16 && string(header[:4]) == "OFT2":
		copy(cookie[:], header[8:16])
	}
	return cookie, cookie != [8]byte{}
}

// meet waits for the other side of the session, then relays until one side
// closes or a limit ends the relay. The recipient arrives first and waits; the
// offerer opens the pipe. The relay counts against its users' relays from the
// time the recipient arrives, and the session stays registered until the
// recipient's side ends.
func (s *Server) meet(sess *session, conn peerConn, ip netip.Addr, logger *slog.Logger) error {
	first, err := sess.claim(conn, ip)
	if err != nil {
		return err
	}
	if first {
		defer s.registry.remove(sess)
		if err := s.registry.startRelay(sess, s.limits.maxRelaysPerUser); err != nil {
			sess.abandon()
			return err
		}
		defer s.registry.endRelay(sess)
		s.counterOffer(sess, logger)
		return s.awaitPeer(sess, conn, logger)
	}

	<-sess.released
	defer close(sess.finished)
	logger.Info("relay open")
	started := time.Now()
	ab, ba, ended := s.newPipe(sess).splice(s.shutdownCtx, sess.first, conn)
	attrs := []any{"first_to_second", ab, "second_to_first", ba, "elapsed", time.Since(started).String()}
	// a side hanging up ends a relay; anything else cuts it short
	if ended != nil && !errors.Is(ended, io.EOF) {
		attrs = append(attrs, "reason", ended.Error())
	}
	logger.Info("relay closed", attrs...)
	return nil
}

// newPipe returns the pipe for sess's relay. Its first side is the
// recipient's connection, charged to the user it stands for, and its second
// the offerer's.
func (s *Server) newPipe(sess *session) *pipe {
	idleTimeout := s.limits.fileIdleTimeout
	if sess.capability == wire.CapDirectICBM {
		idleTimeout = s.limits.directIMIdleTimeout
	}
	first, offerer := sess.firstUser, sess.offerer.IdentScreenName()
	return &pipe{
		idleTimeout: idleTimeout,
		evenWrites:  sess.capability != wire.CapDirectICBM,
		limiter:     rate.NewLimiter(rate.Limit(s.limits.bytesPerSecond), copyBufferLen),
		chargeA:     func(n int) error { return s.charge(first, n) },
		chargeB:     func(n int) error { return s.charge(offerer, n) },
		uncounted:   s.limits.uncountedBytes,
		cancel:      func() { s.cancelRendezvous(sess) },
		cancelWait:  s.cancelWait,
	}
}

// charge counts n bytes user is about to send through a relay against the
// user's daily limit. It fails if the limit has no room for them.
func (s *Server) charge(user state.IdentScreenName, n int) error {
	if !s.quota.Charge(user, int64(n)) {
		return fmt.Errorf("%w: %s", errDailyLimit, user)
	}
	return nil
}

// awaitPeer holds the first side until the second arrives, the first side
// leaves, or time runs out.
func (s *Server) awaitPeer(sess *session, conn peerConn, logger *slog.Logger) error {
	left := make(chan struct{})
	stop := make(chan struct{})
	var stopOnce sync.Once
	defer stopOnce.Do(func() { close(stop) })
	go func() {
		defer close(left)
		// a client may speak now, and keeps its bytes
		if _, err := conn.r.Peek(1); err == nil {
			<-stop
		}
	}()

	timeout := time.NewTimer(s.offererTimeout)
	defer timeout.Stop()

	select {
	case <-sess.arrived:
		stopOnce.Do(func() { close(stop) })
		_ = conn.SetReadDeadline(time.Now())
		<-left
		_ = conn.SetReadDeadline(time.Time{})
		close(sess.released)
		<-sess.finished
		return nil
	case <-left:
		sess.abandon()
		return errors.New("client left before the other side arrived")
	case <-sess.cancelled:
		sess.abandon()
		return errors.New("the rendezvous was cancelled")
	case <-timeout.C:
		sess.abandon()
		return errors.New("the other side never arrived")
	case <-s.shutdownCtx.Done():
		sess.abandon()
		return s.shutdownCtx.Err()
	}
}

// pipe carries a relay's bytes within its limits.
type pipe struct {
	idleTimeout time.Duration
	// evenWrites has bytes go out in even-sized writes. AIM 5.1 gets a
	// received file's checksum wrong when its reads end on odd offsets, so a
	// byte left over waits for the next read, or for evenWriteWait if the
	// sender has paused.
	evenWrites bool
	// limiter caps the relay's throughput, both directions together.
	limiter *rate.Limiter
	// chargeA and chargeB count bytes that a and b are about to send against
	// the daily limit of a's user and of b's. The relay ends when one fails.
	// The first uncounted bytes each connection sends aren't charged.
	chargeA, chargeB func(n int) error
	uncounted        int64
	// cancel tells both clients the relay is over when a limit cuts it short.
	// The connections close cancelWait later.
	cancel     func()
	cancelWait time.Duration
	// active is when either connection last sent a byte, in Unix nanoseconds.
	active atomic.Int64
}

// splice copies between two connections until either side closes, the relay
// goes idle, a limit ends it or ctx ends, then closes both. A client can take
// a closed connection for a finished transfer, so the relay ending because of
// a limit cancels the rendezvous first. It carries only Direct IM and file
// transfer streams. It returns the bytes copied each way and what ended it.
func (p *pipe) splice(ctx context.Context, a, b net.Conn) (ab, ba int64, ended error) {
	p.active.Store(time.Now().UnixNano())

	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()
	var once sync.Once
	end := func(err error) {
		once.Do(func() {
			ended = err
			if errors.Is(err, errDailyLimit) || errors.Is(err, errIdle) || errors.Is(err, errStalled) {
				p.cancel()
				wait := time.NewTimer(p.cancelWait)
				defer wait.Stop()
				select {
				case <-wait.C:
				case <-ctx.Done():
				}
			}
		})
		_ = a.Close()
		_ = b.Close()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		var err error
		ab, err = p.copy(ctx, b, a, p.chargeA)
		end(err)
	}()
	go func() {
		defer wg.Done()
		var err error
		ba, err = p.copy(ctx, a, b, p.chargeB)
		end(err)
	}()
	wg.Wait()
	if ctx.Err() != nil {
		ended = ctx.Err()
	}
	return ab, ba, ended
}

// copy carries src's bytes to dst until one of them fails, charge fails or
// the relay goes idle. src has to open with a Direct IM or file transfer
// frame.
func (p *pipe) copy(ctx context.Context, dst, src net.Conn, charge func(n int) error) (int64, error) {
	buf := make([]byte, copyBufferLen)
	head := buf[:4]
	// A direction can stay silent while the other sends, so its wait for
	// these bytes follows the relay's shared idle clock, not a deadline of
	// its own.
	for have := 0; have < len(head); {
		n, err := p.read(src, head[have:], false)
		have += n
		if err != nil {
			return 0, err
		}
	}
	if magic := string(head); magic != "ODC2" && magic != "OFT2" {
		return 0, errNotRendezvous
	}
	var written int64
	send := func(b []byte) error {
		if len(b) == 0 {
			return nil
		}
		// src's user is charged for the bytes past the uncounted ones
		chunkLen := int64(len(b))
		if counted := min(chunkLen, written+chunkLen-p.uncounted); counted > 0 {
			if err := charge(int(counted)); err != nil {
				return err
			}
		}
		if err := p.write(ctx, dst, b); err != nil {
			return err
		}
		written += chunkLen
		return nil
	}
	if err := send(head); err != nil {
		return 0, err
	}
	// held is how many bytes at the start of buf wait for an even-sized write
	held := 0
	for {
		n, readErr := p.read(src, buf[held:], held > 0)
		n += held
		out := n
		if p.evenWrites {
			out = n &^ 1
		}
		if err := send(buf[:out]); err != nil {
			return written, err
		}
		held = n - out
		if held > 0 {
			buf[0] = buf[out]
		}
		if readErr == nil {
			continue
		}
		if held > 0 {
			if err := send(buf[:held]); err != nil {
				return written, err
			}
			held = 0
		}
		if !errors.Is(readErr, errHoldExpired) {
			return written, readErr
		}
	}
}

// read reads from src. It gives up with errIdle once neither connection has
// sent a byte for the idle timeout and, with holding set, with errHoldExpired
// once src has sent nothing for evenWriteWait.
func (p *pipe) read(src net.Conn, buf []byte, holding bool) (int, error) {
	for {
		deadline := time.Unix(0, p.active.Load()).Add(p.idleTimeout)
		if holdUntil := time.Now().Add(evenWriteWait); holding && holdUntil.Before(deadline) {
			deadline = holdUntil
		}
		_ = src.SetReadDeadline(deadline)
		n, err := src.Read(buf)
		if n > 0 {
			p.active.Store(time.Now().UnixNano())
			return n, nil
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, err
		}
		if time.Since(time.Unix(0, p.active.Load())) >= p.idleTimeout {
			return 0, errIdle
		}
		if holding {
			return 0, errHoldExpired
		}
	}
}

// write sends b to dst once the relay's throughput limit allows it. dst has
// the idle timeout to take it, or the write fails with errStalled.
func (p *pipe) write(ctx context.Context, dst net.Conn, b []byte) error {
	if err := p.limiter.WaitN(ctx, len(b)); err != nil {
		return err
	}
	_ = dst.SetWriteDeadline(time.Now().Add(p.idleTimeout))
	if _, err := dst.Write(b); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return errStalled
		}
		return err
	}
	return nil
}
