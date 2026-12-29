package oscar

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// freeAddr returns a loopback address with a port that is free right now.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func TestServer_ListenAndServeAndShutdown(t *testing.T) {
	var mu sync.Mutex
	var received []string

	var msgWg sync.WaitGroup

	// the second group terminates SSL, so it binds two ports, and a proxy
	// forwards to its SSL listener
	groups := []config.ListenerGroup{
		{
			BOSListenAddress:       freeAddr(t),
			BOSAdvertisedHostPlain: "localhost",
		},
		{
			BOSListenAddress:          freeAddr(t),
			BOSListenAddressSSL:       freeAddr(t),
			BOSAdvertisedHostPlain:    "localhost",
			BOSAdvertisedHostSSL:      "localhost",
			BOSListenProxyProtocolSSL: true,
		},
	}
	var endpoints []config.Endpoint
	for _, g := range groups {
		endpoints = append(endpoints, g.Endpoints()...)
	}
	responses := []string{"hello1", "hello2", "hello3"}

	server := NewServer(
		nil,
		nil,
		nil,
		nil,
		slog.Default(),
		nil,
		nil,
		nil,
		wire.DefaultSNACRateLimits(),
		nil,
		groups,
		func(ctx context.Context, instance *state.SessionInstance) error { return nil },
		func(ctx context.Context, instance *state.SessionInstance) {},
		NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), nil),
	)

	server.handler = func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
		go func() {
			<-ctx.Done()
			_ = conn.Close()
		}()
		for {
			r := bufio.NewReader(conn)
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			mu.Lock()
			received = append(received, strings.TrimSpace(line))
			mu.Unlock()
			msgWg.Done()
		}
		return nil
	}
	server.shutdownCtx, server.shutdownCancel = context.WithCancel(context.Background())

	shutdownCh := make(chan struct{})

	go func() {
		defer close(shutdownCh)
		assert.NoError(t, server.ListenAndServe())
	}()

	// Wait for server to be ready by checking if ports are listening
	for i := 0; i < len(endpoints); i++ {
		maxRetries := 10
		backoff := 5 * time.Millisecond

		for attempt := range maxRetries {
			conn, err := net.Dial("tcp", endpoints[i].ListenAddress)
			if err == nil {
				_ = conn.Close()
				break
			}
			if attempt == maxRetries-1 {
				t.Fatalf("Server not ready after %d attempts: %v", maxRetries, err)
			}
			time.Sleep(backoff)
			backoff *= 2
		}
	}

	for i := 0; i < len(endpoints); i++ {
		msgWg.Add(1)
		// Connect and send message
		conn, err := net.Dial("tcp", endpoints[i].ListenAddress)
		assert.NoError(t, err)

		if endpoints[i].ProxyProtocol {
			_, err = conn.Write([]byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"))
			assert.NoError(t, err)
		}
		_, err = conn.Write([]byte(responses[i] + "\n"))
		assert.NoError(t, err)
	}

	msgWg.Wait()

	// Shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := server.Shutdown(ctx)
	assert.NoError(t, err)

	<-shutdownCh

	// Check what was received
	mu.Lock()
	defer mu.Unlock()
	assert.ElementsMatch(t, received, responses)
}

func TestReadProxyHeader(t *testing.T) {
	peer := &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}
	src4 := &net.TCPAddr{IP: net.ParseIP("203.0.113.7").To4(), Port: 1234}
	dst4 := &net.TCPAddr{IP: net.ParseIP("10.0.0.1").To4(), Port: 5191}
	src6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 1234}
	dst6 := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 5191}

	format := func(h *proxyproto.Header) []byte {
		b, err := h.Format()
		assert.NoError(t, err)
		return b
	}

	tests := []struct {
		name       string
		header     []byte
		wantRemote string
		wantErr    error
	}{
		{
			name:       "v1 TCP4 header gives the client address",
			header:     []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"),
			wantRemote: "203.0.113.7:1234",
		},
		{
			name:       "v2 TCP6 header gives the client address",
			header:     format(proxyproto.HeaderProxyFromAddrs(2, src6, dst6)),
			wantRemote: "[2001:db8::7]:1234",
		},
		{
			name:       "v2 TCP4 header gives the client address",
			header:     format(proxyproto.HeaderProxyFromAddrs(2, src4, dst4)),
			wantRemote: "203.0.113.7:1234",
		},
		{
			name:       "v2 LOCAL header keeps the terminator address",
			header:     format(&proxyproto.Header{Version: 2, Command: proxyproto.LOCAL}),
			wantRemote: peer.String(),
		},
		{
			name:       "v1 UNKNOWN header keeps the terminator address",
			header:     []byte("PROXY UNKNOWN\r\n"),
			wantRemote: peer.String(),
		},
		{
			name:    "missing header is rejected",
			header:  []byte("*\x01\x00\x01"),
			wantErr: proxyproto.ErrNoProxyProtocol,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			defer func() { _ = serverConn.Close() }()

			payload := []byte("after the header")
			go func() {
				_, _ = clientConn.Write(append(append([]byte{}, tt.header...), payload...))
			}()

			conn := newBufferedConn(fakeConn{Conn: serverConn, remote: peer})
			remote, err := readProxyHeader(conn)
			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.wantRemote, remote.String())

			// bytes after the header reach the connection's reader intact
			got := make([]byte, len(payload))
			_, err = io.ReadFull(conn, got)
			assert.NoError(t, err)
			assert.Equal(t, payload, got)
		})
	}
}

func TestServer_handleConnection_ProxyHeader(t *testing.T) {
	peer := &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}
	header := []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n")
	group := config.ListenerGroup{
		BOSListenAddress:     ":5190",
		BOSListenAddressSSL:  ":5191",
		BOSAdvertisedHostSSL: "localhost:5193",
	}
	proxiedGroup := group
	proxiedGroup.BOSListenProxyProtocol = true
	proxiedGroup.BOSListenProxyProtocolSSL = true

	sslEndpoint, _ := group.SSLEndpoint()
	proxiedSSLEndpoint, _ := proxiedGroup.SSLEndpoint()

	tests := []struct {
		name        string
		endpoint    config.Endpoint
		sent        []byte
		wantHandled bool
		wantRemote  string
		wantRead    string
	}{
		{
			name:        "proxy_protocol SSL endpoint serves the client address from the header",
			endpoint:    proxiedSSLEndpoint,
			sent:        append(append([]byte{}, header...), "hello\n"...),
			wantHandled: true,
			wantRemote:  "203.0.113.7:1234",
			wantRead:    "hello\n",
		},
		{
			name:        "proxy_protocol plain endpoint serves the client address from the header",
			endpoint:    proxiedGroup.PlainEndpoint(),
			sent:        append(append([]byte{}, header...), "hello\n"...),
			wantHandled: true,
			wantRemote:  "203.0.113.7:1234",
			wantRead:    "hello\n",
		},
		{
			name:        "proxy_protocol endpoint drops a connection without a header",
			endpoint:    proxiedGroup.PlainEndpoint(),
			sent:        []byte("hello\n"),
			wantHandled: false,
		},
		{
			name:        "SSL endpoint without client_addr leaves a header unparsed",
			endpoint:    sslEndpoint,
			sent:        append(append([]byte{}, header...), "hello\n"...),
			wantHandled: true,
			wantRemote:  peer.String(),
			wantRead:    string(header),
		},
		{
			name:        "plain endpoint without client_addr leaves a header unparsed",
			endpoint:    group.PlainEndpoint(),
			sent:        append(append([]byte{}, header...), "hello\n"...),
			wantHandled: true,
			wantRemote:  peer.String(),
			wantRead:    string(header),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			server := NewServer(nil, nil, nil, nil, slog.Default(), nil, nil, nil,
				wire.DefaultSNACRateLimits(), nil, nil,
				func(ctx context.Context, instance *state.SessionInstance) error { return nil },
				func(ctx context.Context, instance *state.SessionInstance) {},
				NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), nil),
			)

			handled := false
			var gotRemote, gotCtxIP, gotRead string
			server.handler = func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
				handled = true
				gotRemote = conn.RemoteAddr().String()
				gotCtxIP, _ = middleware.IPFromContext(ctx)
				gotRead, _ = bufio.NewReader(conn).ReadString('\n')
				return nil
			}

			go func() {
				_, _ = clientConn.Write(tt.sent)
			}()

			conn := fakeConn{Conn: serverConn, remote: peer}
			assert.True(t, server.trackConn(conn))
			server.handleConnection(context.Background(), conn, tt.endpoint)

			assert.Equal(t, tt.wantHandled, handled)
			if tt.wantHandled {
				assert.Equal(t, tt.wantRemote, gotRemote)
				assert.Equal(t, tt.wantRemote, gotCtxIP)
				assert.Equal(t, tt.wantRead, gotRead)
			}
			// handleConnection closes the connection either way
			_, err := clientConn.Write([]byte("x"))
			assert.ErrorIs(t, err, io.ErrClosedPipe)
		})
	}
}

// ipLogHandler adds the client IP in a record's context to the record.
type ipLogHandler struct {
	slog.Handler
}

func (h ipLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if ip, ok := middleware.IPFromContext(ctx); ok {
		r.AddAttrs(slog.String("ip", ip))
	}
	return h.Handler.Handle(ctx, r)
}

// The logs for a failed connection carry the address from its PROXY header.
func TestServer_handleConnection_logsClientIP(t *testing.T) {
	tests := []struct {
		name    string
		handler handler
		wantLog string
	}{
		{
			name: "handler returns an error",
			handler: func(context.Context, bufferedConn, config.Endpoint) error {
				return io.ErrUnexpectedEOF
			},
			wantLog: "user session failed",
		},
		{
			name: "handler panics",
			handler: func(context.Context, bufferedConn, config.Endpoint) error {
				panic("handler failed")
			},
			wantLog: "recovered from panic in connection handler",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			logs := &bytes.Buffer{}
			server := newServeConnTestServer(config.ListenerGroup{Name: "LOCAL"})
			server.logger = slog.New(ipLogHandler{slog.NewTextHandler(logs, nil)})
			server.handler = tt.handler

			go func() {
				_, _ = clientConn.Write([]byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5190\r\n"))
			}()

			conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}}
			assert.True(t, server.trackConn(conn))
			server.handleConnection(context.Background(), conn, config.Endpoint{ListenAddress: ":5190", ProxyProtocol: true})

			assert.Contains(t, logs.String(), tt.wantLog)
			assert.Contains(t, logs.String(), "ip=203.0.113.7:1234")
		})
	}
}

// A connection dropped for an unexpected PROXY header is logged once, by the
// warning that says how to fix the listener.
func TestServer_handleConnection_unexpectedProxyHeaderLoggedOnce(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()

	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	server := newServeConnTestServer(config.ListenerGroup{Name: "LOCAL"})
	server.logger = logger
	server.handler = oscarHandler{logger: logger}.handle

	// > send the PROXY header on connect, as a proxy does
	go func() { _, _ = clientConn.Write([]byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5190\r\n")) }()
	// < receive the server's FLAP hello
	go func() { _ = wire.UnmarshalBE(&wire.FLAPFrame{}, clientConn) }()

	conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}}
	assert.True(t, server.trackConn(conn))
	server.handleConnection(context.Background(), conn, config.Endpoint{ListenAddress: ":5190"})

	assert.Equal(t, 1, strings.Count(logs.String(), "level="), logs.String())
	assert.Contains(t, logs.String(), "Append ?client_addr=proxy_protocol")
}

// A client_addr=proxy_protocol listener drops a connection that sends nothing
// once the PROXY header wait runs out, and says how to fix the listener. OSCAR
// clients send nothing until the server's hello, so this is what they see
// when no proxy adds a header.
func TestServer_handleConnection_silentProxyProtocolClient(t *testing.T) {
	defer func(timeout time.Duration) { proxyHeaderTimeout = timeout }(proxyHeaderTimeout)
	proxyHeaderTimeout = 50 * time.Millisecond

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()

	logs := &bytes.Buffer{}
	server := NewServer(nil, nil, nil, nil, slog.New(slog.NewTextHandler(logs, nil)), nil, nil, nil,
		wire.DefaultSNACRateLimits(), nil, nil,
		func(ctx context.Context, instance *state.SessionInstance) error { return nil },
		func(ctx context.Context, instance *state.SessionInstance) {},
		NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), nil),
	)
	handled := false
	server.handler = func(context.Context, bufferedConn, config.Endpoint) error {
		handled = true
		return nil
	}

	endpoint, _ := config.ListenerGroup{
		BOSListenAddressSSL:       ":5191",
		BOSAdvertisedHostSSL:      "localhost:5193",
		BOSListenProxyProtocolSSL: true,
	}.SSLEndpoint()
	conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}}
	assert.True(t, server.trackConn(conn))

	done := make(chan struct{})
	go func() {
		server.handleConnection(context.Background(), conn, endpoint)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handleConnection kept waiting for a PROXY protocol header")
	}

	assert.False(t, handled)
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "remove ?client_addr=proxy_protocol from its OSCAR_LISTENERS_SSL entry")
}

// A BOS connection on the SSL listener gets the client address from the PROXY
// protocol header as its session address.
func TestServer_handleConnection_ProxyHeaderSessionAddr(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		wantAddr netip.AddrPort
	}{
		{
			name:     "IPv4 client",
			header:   "PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n",
			wantAddr: netip.MustParseAddrPort("203.0.113.7:1234"),
		},
		{
			name:     "IPv6 client",
			header:   "PROXY TCP6 2001:db8::7 2001:db8::1 1234 5191\r\n",
			wantAddr: netip.MustParseAddrPort("[2001:db8::7]:1234"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			instance := state.NewSession().AddInstance()
			clientConn, serverConn := net.Pipe()

			go func() {
				_, err := clientConn.Write([]byte(tt.header))
				assert.NoError(t, err)

				// < receive FLAPSignonFrame
				flap := wire.FLAPFrame{}
				assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))

				// > send FLAPSignonFrame with a login cookie
				signon := wire.FLAPSignonFrame{FLAPVersion: 1}
				signon.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
				buf := &bytes.Buffer{}
				assert.NoError(t, wire.MarshalBE(signon, buf))
				flap = wire.FLAPFrame{StartMarker: 42, FrameType: wire.FLAPFrameSignon, Payload: buf.Bytes()}
				assert.NoError(t, wire.MarshalBE(flap, clientConn))

				flapc := wire.NewFlapClient(0, clientConn, clientConn)

				// < receive SNAC_0x01_0x03_OServiceHostOnline
				frame := wire.SNACFrame{}
				assert.NoError(t, flapc.ReceiveSNAC(&frame, &wire.SNAC_0x01_0x03_OServiceHostOnline{}))

				// > send a request so the session reaches the SNAC handler
				frame = wire.SNACFrame{FoodGroup: wire.OService, SubGroup: wire.OServiceClientOnline}
				assert.NoError(t, flapc.SendSNAC(frame, struct{}{}))
			}()

			authService := newMockAuthService(t)
			authService.EXPECT().
				CrackCookie(mock.Anything).
				Return(state.ServerCookie{Service: wire.BOS}, time.Now().Add(time.Minute), nil)
			authService.EXPECT().
				RegisterBOSSession(mock.Anything, state.ServerCookie{Service: wire.BOS}, mock.Anything).
				Run(func(ctx context.Context, cookie state.ServerCookie, conf func(*state.Session)) {
					if conf != nil {
						conf(instance.Session())
					}
				}).
				Return(instance, nil)
			authService.EXPECT().
				Signout(mock.Anything, instance.Session())

			onlineNotifier := newMockOnlineNotifier(t)
			onlineNotifier.EXPECT().
				HostOnline(mock.Anything).
				Return(wire.SNACMessage{
					Frame: wire.SNACFrame{FoodGroup: wire.OService, SubGroup: wire.OServiceHostOnline},
					Body:  wire.SNAC_0x01_0x03_OServiceHostOnline{},
				})

			buddyListRegistry := newMockBuddyListRegistry(t)
			buddyListRegistry.EXPECT().RegisterBuddyList(mock.Anything, mock.Anything).Return(nil)
			buddyListRegistry.EXPECT().UnregisterBuddyList(mock.Anything, mock.Anything).Return(nil)

			departureNotifier := newMockDepartureNotifier(t)
			departureNotifier.EXPECT().BroadcastBuddyDeparted(mock.Anything, mock.Anything).Return(nil)

			chatSessionManager := newMockChatSessionManager(t)
			chatSessionManager.EXPECT().RemoveUserFromAllChats(mock.Anything)

			var gotAddr *netip.AddrPort
			rt := oscarHandler{
				rateLimitUpdater:   noopRateLimitUpdater{},
				authService:        authService,
				logger:             slog.Default(),
				onlineNotifier:     onlineNotifier,
				buddyListRegistry:  buddyListRegistry,
				chatSessionManager: chatSessionManager,
				departureNotifier:  departureNotifier,
				snacHandler: func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error {
					gotAddr = instance.RemoteAddr()
					return clientConn.Close()
				},
				recalcWarning:  func(ctx context.Context, instance *state.SessionInstance) error { return nil },
				lowerWarnLevel: func(ctx context.Context, instance *state.SessionInstance) {},
			}

			server := NewServer(nil, nil, nil, nil, slog.Default(), nil, nil, nil,
				wire.DefaultSNACRateLimits(), nil, nil, nil, nil, NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), nil))
			server.handler = rt.handle

			sslEndpoint, _ := config.ListenerGroup{
				BOSListenAddressSSL:       ":5191",
				BOSAdvertisedHostSSL:      "localhost:5193",
				BOSListenProxyProtocolSSL: true,
			}.SSLEndpoint()
			conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}}
			assert.True(t, server.trackConn(conn))
			server.handleConnection(context.Background(), conn, sslEndpoint)

			if assert.NotNil(t, gotAddr) {
				assert.Equal(t, tt.wantAddr, *gotAddr)
			}
		})
	}
}

// newServeConnTestServer returns a server whose only listener group is
// group.
func newServeConnTestServer(group config.ListenerGroup) *Server {
	return NewServer(
		nil,
		nil,
		nil,
		nil,
		slog.Default(),
		nil,
		nil,
		nil,
		wire.DefaultSNACRateLimits(),
		nil,
		[]config.ListenerGroup{group},
		func(ctx context.Context, instance *state.SessionInstance) error { return nil },
		func(ctx context.Context, instance *state.SessionInstance) {},
		NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), nil),
	)
}

func TestServer_ServeConn(t *testing.T) {
	group := config.ListenerGroup{Name: "LOCAL", BOSListenAddress: ":5190", BOSAdvertisedHostPlain: "127.0.0.1:5190"}
	server := newServeConnTestServer(group)

	type served struct {
		endpoint config.Endpoint
		remote   net.Addr
	}
	servedCh := make(chan served, 1)
	release := make(chan struct{})
	server.handler = func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
		servedCh <- served{endpoint: endpointCfg, remote: conn.RemoteAddr()}
		<-release
		return nil
	}

	serverEnd, clientEnd := net.Pipe()
	clientAddr := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 4321}

	// ServeConn returns while the connection is still being served, as if it
	// had arrived on the first group's plain listener
	assert.NoError(t, server.ServeConn(fakeConn{Conn: serverEnd, remote: clientAddr}))
	got := <-servedCh
	assert.Equal(t, group.PlainEndpoint(), got.endpoint)
	assert.Equal(t, clientAddr, got.remote)

	// Shutdown waits for the connection's goroutine
	shutdownDone := make(chan struct{})
	go func() {
		assert.NoError(t, server.Shutdown(context.Background()))
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned while a connection was still being served")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-shutdownDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown didn't return after the connection ended")
	}

	// the connection is closed and untracked once served
	_, err := clientEnd.Read(make([]byte, 1))
	assert.Error(t, err)
	server.connMu.Lock()
	assert.Empty(t, server.conns)
	server.connMu.Unlock()
}

// An in-memory connection never carries a PROXY protocol header, so ServeConn
// serves it straight away with its own address even when the first group's
// plain listener expects one.
func TestServer_ServeConn_proxyProtocolListener(t *testing.T) {
	group := config.ListenerGroup{
		Name:                   "LOCAL",
		BOSListenAddress:       ":5190",
		BOSAdvertisedHostPlain: "127.0.0.1:5190",
		BOSListenProxyProtocol: true,
	}
	server := newServeConnTestServer(group)

	type served struct {
		endpoint config.Endpoint
		remote   net.Addr
	}
	servedCh := make(chan served, 1)
	server.handler = func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
		servedCh <- served{endpoint: endpointCfg, remote: conn.RemoteAddr()}
		return nil
	}

	serverEnd, clientEnd := net.Pipe()
	defer func() { _ = clientEnd.Close() }()
	clientAddr := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 4321}

	assert.NoError(t, server.ServeConn(fakeConn{Conn: serverEnd, remote: clientAddr}))
	select {
	case got := <-servedCh:
		assert.False(t, got.endpoint.ProxyProtocol)
		assert.Equal(t, group.BOSListenAddress, got.endpoint.ListenAddress)
		assert.Equal(t, clientAddr, got.remote)
	case <-time.After(time.Second):
		t.Fatal("ServeConn waited for a PROXY protocol header")
	}

	assert.NoError(t, server.Shutdown(context.Background()))
}

func TestServer_ServeConn_afterShutdown(t *testing.T) {
	server := newServeConnTestServer(config.ListenerGroup{Name: "LOCAL"})

	called := false
	server.handler = func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
		called = true
		return nil
	}
	assert.NoError(t, server.Shutdown(context.Background()))

	serverEnd, clientEnd := net.Pipe()
	assert.ErrorIs(t, server.ServeConn(serverEnd), ErrServerClosed)

	assert.False(t, called)
	_, err := clientEnd.Read(make([]byte, 1))
	assert.Error(t, err)
}
