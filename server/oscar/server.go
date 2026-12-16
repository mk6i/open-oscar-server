package oscar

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
	"runtime/debug"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/patrickmn/go-cache"
	"github.com/pires/go-proxyproto"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func NewServer(
	authService AuthService,
	buddyListRegistry BuddyListRegistry,
	chatSessionManager *state.InMemoryChatSessionManager,
	departureNotifier DepartureNotifier,
	logger *slog.Logger,
	onlineNotifier OnlineNotifier,
	SNACHandler func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error,
	rateLimitUpdater RateLimitUpdater,
	limits wire.SNACRateLimits,
	limiter *IPRateLimiter,
	listenerGroups []config.ListenerGroup,
	recalcWarning func(ctx context.Context, instance *state.SessionInstance) error,
	lowerWarnLevel func(ctx context.Context, instance *state.SessionInstance),
) *Server {
	oscarSvc := oscarServer{
		authService:        authService,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
		logger:             logger,
		onlineNotifier:     onlineNotifier,
		snacHandler:        SNACHandler,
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
		handler:        oscarSvc.routeConnection,
		listenerGroups: listenerGroups,
		logger:         logger,
		shutdownCancel: cancel,
		shutdownCtx:    ctx,
	}
}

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

	handler func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error
}

// RouteFirstBytes offers plain-listener TCP connections to route, with up to
// four bytes they sent within wait, and hands them to the function it returns
// instead of OSCAR. A client_addr=proxy_protocol connection is offered with
// the client address from its header. The bytes are peeked, so whoever serves
// the connection still reads them; first is valid only during the call to
// route. OSCAR clients wait for the server's hello, so the hello is held back
// for up to wait. Call it before ListenAndServe.
func (s *Server) RouteFirstBytes(wait time.Duration, route func(first []byte, remote net.Addr) func(conn net.Conn)) {
	next := s.handler
	s.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
		bc := conn.(bufferedConn)
		if _, isTCP := bc.Conn.(*net.TCPConn); !isTCP || endpointCfg.IsSSL {
			return next(ctx, conn, endpointCfg)
		}

		started := time.Now()
		_ = conn.SetReadDeadline(started.Add(wait))
		first, err := bc.br.Peek(4)
		_ = conn.SetReadDeadline(time.Time{})
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			return err
		}

		if serve := route(first, conn.RemoteAddr()); serve != nil {
			s.logger.InfoContext(ctx, "routed connection by first bytes", "after", time.Since(started).String())
			serve(conn)
			return nil
		}
		return next(ctx, conn, endpointCfg)
	}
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

// BufferedReader returns the buffer the connection reads through, so a server
// it is handed to can peek without adding a buffer of its own.
func (c bufferedConn) BufferedReader() *bufio.Reader {
	return c.br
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

// ErrServerClosed is returned by ServeConn once the server has begun shutting
// down.
var ErrServerClosed = errors.New("OSCAR server closed")

// errPanic wraps a value recovered from a panic while handling a connection.
var errPanic = errors.New("recovered from panic")

// panicError wraps a recovered panic value as an error annotated with the stack
// trace at the point of recovery.
func panicError(r any) error {
	return fmt.Errorf("%w: %v\n%s", errPanic, r, debug.Stack())
}

// ServeConn serves a connection that didn't come from one of the server's
// listeners, such as an in-memory connection opened by the TOC server, as if
// it had arrived on the plain listener of the server's first listener group.
// No proxy stands in front of such a connection, so its own RemoteAddr is the
// client address even when that listener expects a PROXY protocol header. The
// server serves it on a goroutine of its own that Shutdown waits for, and
// ServeConn returns without waiting for the connection to end. Once the server
// has begun shutting down, ServeConn closes conn and returns ErrServerClosed.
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
		remote, err := readProxyHeader(served)
		if err != nil {
			s.logger.WarnContext(ctx, "dropped a connection without a valid PROXY protocol header. Turn on PROXY protocol in the proxy in front of this listener (proxy_protocol on in nginx), or remove ?client_addr=proxy_protocol from its "+endpointCfg.ListenerVar()+" entry",
				"listen_address", endpointCfg.ListenAddress, "remote_addr", conn.RemoteAddr().String(), "err", err.Error())
			return
		}
		served.remote = remote
	}

	ctx = middleware.WithIP(ctx, served.RemoteAddr().String())
	if err := s.handler(ctx, served, endpointCfg); err != nil {
		s.logger.InfoContext(ctx, "user session failed", "err", err.Error())
	}
}

// proxyHeaderTimeout bounds the wait for the PROXY protocol header, which a
// proxy sends as soon as it connects.
var proxyHeaderTimeout = 10 * time.Second

// signonFrameTimeout bounds the wait for the client's signon frame, so a
// connection that never signs on doesn't hold a goroutine or a proxy slot.
var signonFrameTimeout = 30 * time.Second

// readProxyHeader reads the PROXY protocol (v1 or v2) header the proxy
// prepends to conn, and returns the client address the header carries. A
// LOCAL header, or one without a TCP source address, gives the proxy's address.
func readProxyHeader(conn bufferedConn) (net.Addr, error) {
	_ = conn.SetReadDeadline(time.Now().Add(proxyHeaderTimeout))
	header, err := proxyproto.Read(conn.br)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, err
	}

	if src, _, ok := header.TCPAddrs(); ok && !header.Command.IsLocal() {
		return src, nil
	}
	return conn.Conn.RemoteAddr(), nil
}

func (s *Server) cleanupListeners() {
	for _, ln := range s.listeners {
		_ = ln.Close()
	}
	s.listeners = nil
}

type oscarServer struct {
	authService        AuthService
	buddyListRegistry  BuddyListRegistry
	chatSessionManager ChatSessionManager
	departureNotifier  DepartureNotifier
	logger             *slog.Logger
	onlineNotifier     OnlineNotifier
	snacHandler        func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error
	rateLimitUpdater   RateLimitUpdater
	rateLimits         wire.SNACRateLimits
	ipRateLimiter      *IPRateLimiter
	recalcWarning      func(ctx context.Context, instance *state.SessionInstance) error
	lowerWarnLevel     func(ctx context.Context, instance *state.SessionInstance)
}

func (s oscarServer) routeConnection(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
	ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		s.logger.Error("failed to parse remote address", "err", err.Error())
		return err
	}

	// flapc reads through the connection's buffer for the rest of the session
	br := conn.(bufferedConn).br
	flapc := wire.NewFlapClient(100, br, conn)

	if err := conn.SetDeadline(time.Now().Add(signonFrameTimeout)); err != nil {
		return fmt.Errorf("failed to set deadline: %w", err)
	}

	// send flap signon with server capabilities
	if err := flapc.SendSignonFrame(nil); err != nil {
		return err
	}

	// a PROXY protocol header here would otherwise be read as a FLAP frame
	// whose length never arrives
	if !endpointCfg.ProxyProtocol {
		if _, err := proxyproto.Read(br); err == nil {
			s.logger.WarnContext(ctx, "dropped a connection that starts with a PROXY protocol header. Append ?client_addr=proxy_protocol to this listener's "+endpointCfg.ListenerVar()+" entry",
				"listen_address", endpointCfg.ListenAddress)
			return nil
		} else if !errors.Is(err, proxyproto.ErrNoProxyProtocol) {
			return err
		}
	}

	flap, err := flapc.ReceiveSignonFrame()
	if err != nil {
		return err
	}

	if flap.HasTag(wire.OServiceTLVTagsLoginCookie) {
		// a service session lasts until the client disconnects
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return fmt.Errorf("failed to clear deadline: %w", err)
		}
		return s.connectToOSCARService(ctx, flap, flapc, conn, endpointCfg)
	}

	return s.authenticate(ctx, flap, ip, conn, flapc, endpointCfg)
}

func (s oscarServer) connectToOSCARService(
	ctx context.Context,
	flap wire.FLAPSignonFrame,
	flapc *wire.FlapClient,
	conn net.Conn,
	endpointCfg config.Endpoint,
) error {
	authCookie, ok := flap.Bytes(wire.OServiceTLVTagsLoginCookie)
	if !ok {
		return errors.New("unable to get session id from payload")
	}

	cookie, _, err := s.authService.CrackCookie(authCookie)
	if err != nil {
		return err
	}

	s.logger.Debug("connecting to service", "service", wire.FoodGroupName(cookie.Service))

	var instance *state.SessionInstance
	switch cookie.Service {
	case wire.BOS:

		sessCfg := func(sess *state.Session) {
			sess.OnSessionClose(func() {
				if !shuttingDown(ctx) {
					if err := s.departureNotifier.BroadcastBuddyDeparted(ctx, sess.IdentScreenName()); err != nil {
						s.logger.ErrorContext(ctx, "error sending buddy departure notifications", "err", err.Error())
					}
				}

				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()

				// buddy list must be cleared before session is closed, otherwise
				// there will be a race condition that could cause the buddy list
				// be prematurely deleted.
				if err := s.buddyListRegistry.UnregisterBuddyList(ctx, sess.IdentScreenName()); err != nil {
					s.logger.ErrorContext(ctx, "error removing buddy list entry", "err", err.Error())
				}
				s.chatSessionManager.RemoveUserFromAllChats(sess.IdentScreenName())
				s.authService.Signout(ctx, sess)
			})
		}

		instance, err = s.authService.RegisterBOSSession(ctx, cookie, sessCfg)
		if err != nil {
			if errors.Is(err, state.ErrMaxConcurrentSessionsReached) {
				s.logger.Debug("session registration failed", "err", err.Error())
				block := wire.TLVRestBlock{}
				// error code indicating the signon is blocked. i can't find a
				// more appropriate error code to indicate the maximum session limit is reached
				block.Append(wire.NewTLVBE(0x0008, uint8(0x18)))
				if err := flapc.NewSignoff(block); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
				return nil
			}
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
		defer func() {
			instance.CloseInstance()
		}()

		if err = instance.Session().RunOnce(func() error {
			// make buddy list visible to other users
			if err := s.buddyListRegistry.RegisterBuddyList(ctx, instance.IdentScreenName()); err != nil {
				return fmt.Errorf("unable to init buddy list: %w", err)
			}
			// restore warning level from last session
			if err := s.recalcWarning(ctx, instance); err != nil {
				return fmt.Errorf("failed to recalculate warning level: %w", err)
			}
			// periodically decay warning level
			go s.lowerWarnLevel(ctx, instance)
			// broadcast rate limit transitions to every instance on the account
			go s.rateLimitUpdater.MonitorRateLimits(ctx, instance.Session())
			return nil
		}); err != nil {
			return err
		}

		// Update user visibility when an instance closes, as the user's overall status may change.
		// Example: With 1 away and 1 non-away instance, the user appears available. If the non-away
		// instance closes, the user should appear away.
		instance.OnClose(func() {
			if shuttingDown(ctx) {
				return
			}
			if instance.Session().Invisible() {
				if err := s.departureNotifier.BroadcastBuddyDeparted(ctx, instance.IdentScreenName()); err != nil {
					s.logger.ErrorContext(ctx, "error sending buddy departure notifications", "err", err.Error())
				}
			} else {
				if err := s.departureNotifier.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), instance.Session().TLVUserInfo()); err != nil {
					s.logger.ErrorContext(ctx, "error sending buddy arrival notifications", "err", err.Error())
				}
			}
		})

		if remoteAddr, ok := middleware.IPFromContext(ctx); ok {
			ip, err := netip.ParseAddrPort(remoteAddr)
			if err != nil {
				return errors.New("unable to parse ip addr")
			}
			instance.SetRemoteAddr(&ip)
		}

		go s.receiveSessMessages(ctx, instance, flapc)
	case wire.Chat:
		sessCfg := func(sess *state.Session) {
			sess.OnSessionClose(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				s.authService.SignoutChat(ctx, sess)
			})
		}
		instance, err = s.authService.RegisterChatSession(ctx, cookie, sessCfg)
		if err != nil {
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
		defer func() {
			instance.CloseInstance()
		}()

		// A chat session is a Session of its own, with its own rate limit states
		// and subscriptions, so it needs its own monitor — the BOS session's
		// cannot see these states.
		if err := instance.Session().RunOnce(func() error {
			go s.rateLimitUpdater.MonitorRateLimits(ctx, instance.Session())
			return nil
		}); err != nil {
			return err
		}

		go s.receiveSessMessages(ctx, instance, flapc)
	default:
		instance, err = s.authService.RetrieveBOSSession(ctx, cookie)
		if err != nil {
			return err
		}
		if instance == nil {
			return errors.New("session not found")
		}
	}

	ctx = middleware.WithScreenName(ctx, instance.IdentScreenName())

	msg := s.onlineNotifier.HostOnline(cookie.Service)
	if err := flapc.SendSNAC(msg.Frame, msg.Body); err != nil {
		return err
	}

	return s.dispatchIncomingMessages(ctx, cookie.Service, instance, flapc, endpointCfg)
}

func shuttingDown(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		// server is shutting down, don't send buddy notifications
		return true
	default:
	}
	return false
}

func (s oscarServer) receiveSessMessages(ctx context.Context, instance *state.SessionInstance, flapc *wire.FlapClient) {
	for {
		select {
		case <-instance.Closed():
			return
		case <-ctx.Done():
			return
		case m := <-instance.ReceiveMessage():
			// forward a notification sent from another client to this client
			if err := flapc.SendSNAC(m.Frame, m.Body); err != nil {
				middleware.LogRequestError(ctx, s.logger, m.Frame, err)
			} else {
				middleware.LogRequest(ctx, s.logger, m.Frame, m.Body)
			}
		}
	}
}

func (s oscarServer) authenticate(ctx context.Context, flap wire.FLAPSignonFrame, ip string, conn net.Conn, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	if ok, isBUCP := s.ipRateLimiter.Allow(ip); !ok {
		s.logger.InfoContext(ctx, "user rate limited at login, dropping connection")
		tlv := wire.TLVRestBlock{
			TLVList: []wire.TLV{
				wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrRateLimitExceeded),
			},
		}
		// gives wrong response if you quickly switch between BUCP/FLAP clients
		if isBUCP {
			return flapc.SendSNAC(
				wire.SNACFrame{
					FoodGroup: wire.BUCP,
					SubGroup:  wire.BUCPLoginResponse,
				},
				wire.SNAC_0x17_0x03_BUCPLoginResponse{
					TLVRestBlock: tlv,
				},
			)
		} else {
			return flapc.NewSignoff(tlv)
		}
	}

	// auth must complete within the next 30 seconds
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return fmt.Errorf("failed to set deadline: %w", err)
	}

	// decide whether the client is using BUCP or FLAP authentication based on
	// the presence of the screen name TLV. this block used to check for the
	// presence of the roasted password TLV, however that proved an unreliable
	// indicator of FLAP-auth because older ICQ clients appear to omit the
	// roasted password TLV when the password is not stored client-side.
	if flap.HasTag(wire.LoginTLVTagsScreenName) {
		return s.processFLAPAuth(ctx, flap, flapc, endpointCfg)
	}

	s.ipRateLimiter.SetBUCP(ip)

	return s.processBUCPAuth(ctx, flapc, endpointCfg)
}

func (s oscarServer) processFLAPAuth(ctx context.Context, signonFrame wire.FLAPSignonFrame, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	tlv, err := s.authService.FLAPLogin(ctx, signonFrame, endpointCfg)
	if err != nil {
		return err
	}
	return flapc.NewSignoff(tlv)
}

func (s oscarServer) processBUCPAuth(ctx context.Context, flapc *wire.FlapClient, endpointCfg config.Endpoint) error {
	frames := 0
	awaitSignoff := false

	for {
		frame, err := flapc.ReceiveFLAP()
		if err != nil {
			if awaitSignoff || errors.Is(err, io.EOF) {
				s.logger.Debug("auth connection closed", "err", err.Error())
				return nil
			}
			return err
		}

		if frames > 10 {
			// a lot of frames received, the client is misbehaving
			return fmt.Errorf("too many auth flap packets received")
		}
		frames++

		switch frame.FrameType {
		case wire.FLAPFrameSignoff:
			s.logger.Debug("client signed off auth connection")
			return nil
		case wire.FLAPFrameKeepAlive:
			s.logger.Debug("received flap keepalive frame")
		case wire.FLAPFrameData:
			if awaitSignoff {
				s.logger.Debug("received data frame after login response")
				return nil
			}
			buf := bytes.NewReader(frame.Payload)
			fr := wire.SNACFrame{}
			if err := wire.UnmarshalBE(&fr, buf); err != nil {
				return err
			}
			switch {
			case fr.FoodGroup == wire.BUCP && fr.SubGroup == wire.BUCPChallengeRequest:
				challengeRequest := wire.SNAC_0x17_0x06_BUCPChallengeRequest{}
				if err := wire.UnmarshalBE(&challengeRequest, buf); err != nil {
					return err
				}
				outSNAC, err := s.authService.BUCPChallenge(ctx, challengeRequest, uuid.New)
				if err != nil {
					return err
				}
				outSNAC.Frame.RequestID = fr.RequestID
				if err := flapc.SendSNAC(outSNAC.Frame, outSNAC.Body); err != nil {
					return err
				}

				if outSNAC.Frame.SubGroup == wire.BUCPLoginResponse {
					screenName, _ := challengeRequest.String(wire.LoginTLVTagsScreenName)
					s.logger.Debug("failed BUCP challenge: user does not exist", "screen_name", screenName)
					return nil // account does not exist
				}
			case fr.FoodGroup == wire.BUCP && fr.SubGroup == wire.BUCPLoginRequest:
				loginRequest := wire.SNAC_0x17_0x02_BUCPLoginRequest{}
				if err := wire.UnmarshalBE(&loginRequest, buf); err != nil {
					return err
				}
				outSNAC, err := s.authService.BUCPLogin(ctx, loginRequest, endpointCfg)
				if err != nil {
					return err
				}
				outSNAC.Frame.RequestID = fr.RequestID

				// Clients expect login response as SNAC on FLAP
				// channel 2 followed by a FLAP signoff frame.
				if err := flapc.SendSNAC(outSNAC.Frame, outSNAC.Body); err != nil {
					return err
				}
				if err := flapc.NewSignoff(wire.TLVRestBlock{}); err != nil {
					return fmt.Errorf("failed to send signoff frame: %w", err)
				}
				awaitSignoff = true
			default:
				return fmt.Errorf("unexpected SNAC received during login: %s/%s",
					wire.FoodGroupName(fr.FoodGroup), wire.SubGroupName(fr.FoodGroup, fr.SubGroup))
			}
		default:
			return fmt.Errorf("unexpected frame type received during login: %d", frame.FrameType)
		}
	}
}

func sendInvalidSNACErr(frameIn wire.SNACFrame, rw ResponseWriter) error {
	return sendSNACErr(frameIn, wire.ErrorCodeInvalidSnac, rw)
}

// sendSNACErr replies to frameIn with a SNAC error.
func sendSNACErr(frameIn wire.SNACFrame, code uint16, rw ResponseWriter) error {
	frameOut := wire.SNACFrame{
		FoodGroup: frameIn.FoodGroup,
		SubGroup:  0x01, // error subgroup for all SNACs
		RequestID: frameIn.RequestID,
	}
	bodyOut := wire.SNACError{
		Code: code,
	}
	return rw.SendSNAC(frameOut, bodyOut)
}

// dispatchIncomingMessages receives incoming messages and sends them to the
// appropriate message handler. Messages from the client are sent to the
// router. Messages relayed from the user session are forwarded to the client.
// This function ensures that the same sequence number is incremented for both
// types of messages. The function terminates upon receiving a connection error
// or when the session closes.
func (s oscarServer) dispatchIncomingMessages(
	ctx context.Context,
	fg uint16,
	instance *state.SessionInstance,
	flapc *wire.FlapClient,
	endpointCfg config.Endpoint,
) error {
	defer func() {
		s.logger.InfoContext(ctx, "user disconnected")
	}()

	// buffered so that the go routine has room to exit
	msgCh := make(chan wire.FLAPFrame, 1)
	errCh := make(chan error, 1)

	// consume flap frames
	go func() {
		defer close(msgCh)
		defer close(errCh)
		defer func() {
			if r := recover(); r != nil {
				errCh <- panicError(r)
			}
		}()

		for {
			frame, err := flapc.ReceiveFLAP()
			if err != nil {
				errCh <- err
				return
			}
			msgCh <- frame
		}
	}()

	for {
		select {
		case flap, ok := <-msgCh:
			if !ok {
				return nil
			}
			switch flap.FrameType {
			case wire.FLAPFrameData:
				flapBuf := bytes.NewBuffer(flap.Payload)

				inFrame := wire.SNACFrame{}
				if err := wire.UnmarshalBE(&inFrame, flapBuf); err != nil {
					return err
				}

				rateClassID, ok := s.rateLimits.RateClassLookup(inFrame.FoodGroup, inFrame.SubGroup)
				if ok {
					if status := instance.Session().EvaluateRateLimit(time.Now(), rateClassID); status == wire.RateLimitStatusLimited {
						s.logger.DebugContext(ctx, "rate limit exceeded, dropping SNAC",
							"foodgroup", wire.FoodGroupName(inFrame.FoodGroup),
							"subgroup", wire.SubGroupName(inFrame.FoodGroup, inFrame.SubGroup))
						break
					}
				} else {
					s.logger.ErrorContext(ctx, "rate limit not found, allowing request through")
				}

				// route a client request to the appropriate service handler. the
				// handler may write a response to the client connection.
				if err := s.snacHandler(ctx, fg, instance, inFrame, flapBuf, flapc, endpointCfg); err != nil {
					middleware.LogRequestError(ctx, s.logger, inFrame, err)
					if errors.Is(err, ErrRouteNotFound) {
						if err1 := sendInvalidSNACErr(inFrame, flapc); err1 != nil {
							return errors.Join(err1, err)
						}
						break
					}
					if errors.Is(err, wire.ErrFLAPPayloadTooBig) || errors.Is(err, wire.ErrPrefixOverflow) {
						// the reply doesn't fit in a FLAP frame
						if err1 := sendSNACErr(inFrame, wire.ErrorCodeReplyTooBig, flapc); err1 != nil {
							return errors.Join(err1, err)
						}
						break
					}
					return err
				}
			case wire.FLAPFrameSignon:
				return fmt.Errorf("shouldn't get FLAPFrameSignon. flap: %v", flap)
			case wire.FLAPFrameError:
				return fmt.Errorf("got FLAPFrameError. flap: %v", flap)
			case wire.FLAPFrameSignoff:
				s.logger.InfoContext(ctx, "got FLAPFrameSignoff", "flap", flap)
				return nil
			case wire.FLAPFrameKeepAlive:
				s.logger.DebugContext(ctx, "keepalive heartbeat")
			default:
				return fmt.Errorf("got unknown FLAP frame type. flap: %v", flap)
			}
		case <-instance.Closed():
			// add logoff reason to clients that support multi-conn
			if instance.MultiConnFlag() == wire.MultiConnFlagsOldClient {
				if err := flapc.OldSignoff(); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			} else {
				block := wire.TLVRestBlock{}
				// error code indicating user signed in a different location
				block.Append(wire.NewTLVBE(0x0009, wire.OServiceDiscErrNewLogin))
				// "more info" button
				block.Append(wire.NewTLVBE(0x000b, "https://github.com/mk6i/open-oscar-server"))
				if err := flapc.NewSignoff(block); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			}
			return nil
		case <-ctx.Done():
			if instance.MultiConnFlag() == wire.MultiConnFlagsOldClient {
				if err := flapc.OldSignoff(); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			} else {
				if err := flapc.NewSignoff(wire.TLVRestBlock{}); err != nil {
					return fmt.Errorf("unable to gracefully disconnect user. %w", err)
				}
			}
			return nil
		case err := <-errCh:
			if !errors.Is(err, io.EOF) {
				s.logger.ErrorContext(ctx, "client disconnected with error", "err", err)
			}
			return nil
		}
	}
}

// IPRateLimiter enforces a per-IP rate limit using a token bucket algorithm.
// It caches individual rate limiters by IP address and supports tagging requests
// as originating from the BUCP or FLAP auth.
//
// An IP's limiter is dropped once its bucket would be full again, counted from
// the IP's last request, so dropping it never resets a limit early.
type IPRateLimiter struct {
	mu    sync.Mutex
	cache *cache.Cache // In-memory cache mapping IPs to rate limiters with optional BUCP tag
	rate  rate.Limit   // Requests allowed per second
	burst int          // Maximum burst size allowed
	ttl   time.Duration
}

type rateLimitEntry struct {
	isBUCP  bool
	limiter *rate.Limiter
}

// NewIPRateLimiter initializes a new IPRateLimiter that allows each IP burst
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

// entry returns ip's entry, creating it if needed, and keeps it for another
// ttl. The caller holds l.mu.
func (l *IPRateLimiter) entry(ip string) *rateLimitEntry {
	e, found := l.cache.Get(ip)
	if !found {
		e = &rateLimitEntry{limiter: rate.NewLimiter(l.rate, l.burst)}
	}
	l.cache.Set(ip, e, l.ttl)
	return e.(*rateLimitEntry)
}

// SetBUCP marks the rate limiter for the given IP as originating from BUCP auth
// (default FLAP auth).
func (l *IPRateLimiter) SetBUCP(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entry(ip).isBUCP = true
}

// Allow checks if a request from the given IP is allowed under its rate limit.
// It returns whether the request is allowed and whether the connection uses
// BUCP auth.
func (l *IPRateLimiter) Allow(ip string) (allowed bool, isBUCP bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entry(ip)
	return e.limiter.Allow(), e.isBUCP
}
