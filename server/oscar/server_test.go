package oscar

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/server/oscar/middleware"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// noopRateLimitUpdater satisfies RateLimitUpdater without running the monitor.
type noopRateLimitUpdater struct{}

func (noopRateLimitUpdater) MonitorRateLimits(context.Context, *state.Session) {}

// recordingRateLimitUpdater reports which sessions the monitor was started for.
type recordingRateLimitUpdater struct {
	monitored chan *state.Session
}

func newRecordingRateLimitUpdater() recordingRateLimitUpdater {
	return recordingRateLimitUpdater{monitored: make(chan *state.Session, 1)}
}

func (r recordingRateLimitUpdater) MonitorRateLimits(_ context.Context, session *state.Session) {
	select {
	case r.monitored <- session:
	default:
	}
}

func TestServer_ListenAndServeAndShutdown(t *testing.T) {
	var mu sync.Mutex
	var received []string

	var msgWg sync.WaitGroup

	// the second group terminates SSL, so it binds :15001 and :15002, and a
	// proxy forwards to its SSL listener
	groups := []config.ListenerGroup{
		{
			BOSListenAddress:       ":15000",
			BOSAdvertisedHostPlain: "localhost",
		},
		{
			BOSListenAddress:          ":15001",
			BOSListenAddressSSL:       ":15002",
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
	)

	server.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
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

		for attempt := 0; attempt < maxRetries; attempt++ {
			conn, err := net.Dial("tcp", "localhost"+endpoints[i].ListenAddress)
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
		conn, err := net.Dial("tcp", "localhost"+endpoints[i].ListenAddress)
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
			)

			handled := false
			var gotRemote, gotCtxIP, gotRead string
			server.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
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
	)
	handled := false
	server.handler = func(context.Context, net.Conn, config.Endpoint) error {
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

func TestOscarServer_RouteConnection_SignonFrameTimeout(t *testing.T) {
	defer func(timeout time.Duration) { signonFrameTimeout = timeout }(signonFrameTimeout)
	signonFrameTimeout = 50 * time.Millisecond

	tests := []struct {
		name   string
		client func(t *testing.T, conn net.Conn)
	}{
		{
			name:   "client never reads the server's hello",
			client: func(t *testing.T, conn net.Conn) {},
		},
		{
			name: "client reads the hello and sends nothing",
			client: func(t *testing.T, conn net.Conn) {
				assert.NoError(t, wire.UnmarshalBE(&wire.FLAPFrame{}, conn))
			},
		},
		{
			name: "client sends part of a signon frame",
			client: func(t *testing.T, conn net.Conn) {
				assert.NoError(t, wire.UnmarshalBE(&wire.FLAPFrame{}, conn))
				_, err := conn.Write([]byte{0x2a, 0x01, 0x00})
				assert.NoError(t, err)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			go tt.client(t, clientConn)

			rt := oscarServer{logger: slog.Default()}
			conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1234}}

			done := make(chan error, 1)
			go func() {
				done <- rt.routeConnection(context.Background(), newBufferedConn(conn), config.Endpoint{})
			}()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
			case <-time.After(time.Second):
				t.Fatal("routeConnection kept waiting for a signon frame")
			}
		})
	}
}

type fakeConn struct {
	net.Conn // embed the real connection
	local    net.Addr
	remote   net.Addr
}

func (f fakeConn) RemoteAddr() net.Addr { return f.remote }

func TestOscarServer_RouteConnection_Auth_BUCP(t *testing.T) {
	tests := []struct {
		name string
		// afterLogin runs on the client after it receives the server's
		// signoff frame, before it closes the connection.
		afterLogin func(t *testing.T, flapc *wire.FlapClient)
	}{
		{
			name:       "client closes the connection",
			afterLogin: func(t *testing.T, flapc *wire.FlapClient) {},
		},
		{
			name: "client sends keepalive then signoff frame",
			afterLogin: func(t *testing.T, flapc *wire.FlapClient) {
				assert.NoError(t, flapc.SendKeepAliveFrame())
				assert.NoError(t, flapc.NewSignoff(wire.TLVRestBlock{}))
			},
		},
		{
			name: "client sends another login request",
			afterLogin: func(t *testing.T, flapc *wire.FlapClient) {
				frame := wire.SNACFrame{
					FoodGroup: wire.BUCP,
					SubGroup:  wire.BUCPLoginRequest,
					RequestID: 6,
				}
				assert.NoError(t, flapc.SendSNAC(frame, wire.SNAC_0x17_0x02_BUCPLoginRequest{}))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
			assert.NoError(t, err)

			clientFake := fakeConn{
				Conn:   serverConn,
				local:  addr,
				remote: addr,
			}

			clientDone := make(chan struct{})
			go func() {
				defer close(clientDone)
				defer func() {
					_ = clientConn.Close()
				}()

				// < receive FLAPSignonFrame
				flap := wire.FLAPFrame{}
				assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
				flapSignonFrame := wire.FLAPSignonFrame{}
				assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

				// > send FLAPSignonFrame
				flapSignonFrame = wire.FLAPSignonFrame{
					FLAPVersion: 1,
				}
				buf := &bytes.Buffer{}
				assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
				flap = wire.FLAPFrame{
					StartMarker: 42,
					FrameType:   wire.FLAPFrameSignon,
					Payload:     buf.Bytes(),
				}
				assert.NoError(t, wire.MarshalBE(flap, clientConn))

				// > send SNAC_0x17_0x06_BUCPChallengeRequest
				flapc := wire.NewFlapClient(0, clientConn, clientConn)
				frame := wire.SNACFrame{
					FoodGroup: wire.BUCP,
					SubGroup:  wire.BUCPChallengeRequest,
					RequestID: 4,
				}
				bodyIn := wire.SNAC_0x17_0x06_BUCPChallengeRequest{}
				assert.NoError(t, flapc.SendSNAC(frame, bodyIn))

				// < receive SNAC_0x17_0x07_BUCPChallengeResponse
				frame = wire.SNACFrame{}
				assert.NoError(t, flapc.ReceiveSNAC(&frame, &wire.SNAC_0x17_0x07_BUCPChallengeResponse{}))
				assert.Equal(t, wire.SNACFrame{FoodGroup: wire.BUCP, SubGroup: wire.BUCPChallengeResponse, RequestID: 4}, frame)

				// > send keep alive frame (like BSFlite does mid-login)
				assert.NoError(t, flapc.SendKeepAliveFrame())

				// > send SNAC_0x17_0x02_BUCPLoginRequest
				frame = wire.SNACFrame{
					FoodGroup: wire.BUCP,
					SubGroup:  wire.BUCPLoginRequest,
					RequestID: 5,
				}
				assert.NoError(t, flapc.SendSNAC(frame, wire.SNAC_0x17_0x02_BUCPLoginRequest{}))

				// < receive SNAC_0x17_0x03_BUCPLoginResponse
				frame = wire.SNACFrame{}
				assert.NoError(t, flapc.ReceiveSNAC(&frame, &wire.SNAC_0x17_0x03_BUCPLoginResponse{}))
				assert.Equal(t, wire.SNACFrame{FoodGroup: wire.BUCP, SubGroup: wire.BUCPLoginResponse, RequestID: 5}, frame)

				// < receive FLAPSignoffFrame (server sends this after SNAC for Kopete compatibility)
				flap = wire.FLAPFrame{}
				assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
				assert.Equal(t, wire.FLAPFrameSignoff, flap.FrameType)

				tt.afterLogin(t, flapc)
			}()

			authService := newMockAuthService(t)
			authService.EXPECT().
				BUCPChallenge(matchContext(), mock.Anything, mock.Anything).
				Return(wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BUCP,
						SubGroup:  wire.BUCPChallengeResponse,
					},
					Body: wire.SNAC_0x17_0x07_BUCPChallengeResponse{},
				}, nil).
				Once()
			authService.EXPECT().
				BUCPLogin(matchContext(), mock.Anything, config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}).
				Return(wire.SNACMessage{
					Frame: wire.SNACFrame{
						FoodGroup: wire.BUCP,
						SubGroup:  wire.BUCPLoginResponse,
					},
					Body: wire.SNAC_0x17_0x03_BUCPLoginResponse{},
				}, nil).
				Once()

			rt := oscarServer{
				rateLimitUpdater: noopRateLimitUpdater{},
				authService:      authService,
				logger:           slog.Default(),
				ipRateLimiter:    NewIPRateLimiter(rate.Every(1*time.Minute), 10),
			}
			assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}))

			_ = serverConn.Close()
			<-clientDone
		})
	}
}

func TestOscarServer_RouteConnection_Auth_FLAP(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		defer func() {
			_ = clientConn.Close()
		}()

		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame with screen name TLV (indicates FLAP auth)
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		// Add screen name TLV to indicate FLAP authentication
		flapSignonFrame.Append(wire.NewTLVBE(wire.LoginTLVTagsScreenName, "testuser"))
		// Add password hash TLV for authentication
		flapSignonFrame.Append(wire.NewTLVBE(wire.LoginTLVTagsPasswordHash, []byte("password_hash")))
		// Add client identity TLV
		flapSignonFrame.Append(wire.NewTLVBE(wire.LoginTLVTagsClientIdentity, "ICQ 2000b"))

		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		assert.NoError(t, wire.MarshalBE(flap, clientConn))

		// < receive FLAPSignoffFrame with authentication result
		flap = wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		assert.Equal(t, wire.FLAPFrameSignoff, flap.FrameType)

		// Parse the signoff frame payload to verify authentication response
		signoffTLVs := wire.TLVRestBlock{}
		assert.NoError(t, wire.UnmarshalBE(&signoffTLVs, bytes.NewBuffer(flap.Payload)))
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		FLAPLogin(matchContext(), mock.Anything, config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}).
		Return(wire.TLVRestBlock{
			TLVList: []wire.TLV{
				wire.NewTLVBE(wire.LoginTLVTagsScreenName, "testuser"),
				wire.NewTLVBE(wire.LoginTLVTagsReconnectHere, "localhost:5190"),
				wire.NewTLVBE(wire.LoginTLVTagsAuthorizationCookie, []byte("auth-cookie")),
			},
		}, nil)

	rt := oscarServer{
		rateLimitUpdater: noopRateLimitUpdater{},
		authService:      authService,
		logger:           slog.Default(),
		ipRateLimiter:    NewIPRateLimiter(rate.Every(1*time.Minute), 10),
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}))

	wg.Wait()
}

func TestOscarServer_RouteConnection_BOS(t *testing.T) {
	defer func(timeout time.Duration) { signonFrameTimeout = timeout }(signonFrameTimeout)
	signonFrameTimeout = 50 * time.Millisecond

	// the session must outlive the signon deadline
	t.Run("frames sent separately", func(t *testing.T) {
		testRouteConnectionBOS(t, false)
	})
	// the session must see a frame that arrived with the signon frame
	t.Run("signon and the next frame in one write", func(t *testing.T) {
		testRouteConnectionBOS(t, true)
	})
}

func testRouteConnectionBOS(t *testing.T, oneWrite bool) {
	instance := state.NewSession().AddInstance()

	clientConn, serverConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		flapSignonFrame.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		out := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flap, out))

		// the first request that should get relayed to BOSRouter.Handle
		clientOnline := wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceClientOnline,
		}
		if oneWrite {
			assert.NoError(t, wire.NewFlapClient(0, nil, out).SendSNAC(clientOnline, struct{}{}))
		}
		_, err := clientConn.Write(out.Bytes())
		assert.NoError(t, err)

		flapc := wire.NewFlapClient(0, clientConn, clientConn)

		// < receive SNAC_0x01_0x03_OServiceHostOnline
		frame := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		assert.NoError(t, flapc.ReceiveSNAC(&frame, &body))

		if !oneWrite {
			time.Sleep(2 * signonFrameTimeout)
			assert.NoError(t, flapc.SendSNAC(clientOnline, struct{}{}))
		}
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		RegisterBOSSession(mock.Anything, state.ServerCookie{Service: wire.BOS}, mock.Anything).
		Run(func(ctx context.Context, cookie state.ServerCookie, conf func(*state.Session)) {
			if conf != nil {
				conf(instance.Session())
			}
		}).
		Return(instance, nil)
	wg.Add(1)
	authService.EXPECT().
		Signout(mock.Anything, instance.Session()).
		Run(func(ctx context.Context, s *state.Session) {
			defer wg.Done()
		})

	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.BOS}, time.Now().Add(time.Minute), nil)

	onlineNotifier := newMockOnlineNotifier(t)
	onlineNotifier.EXPECT().
		HostOnline(mock.Anything).
		Return(wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostOnline,
			},
			Body: wire.SNAC_0x01_0x03_OServiceHostOnline{},
		})

	buddyListRegistry := newMockBuddyListRegistry(t)
	buddyListRegistry.EXPECT().
		RegisterBuddyList(mock.Anything, mock.Anything).
		Return(nil)
	buddyListRegistry.EXPECT().
		UnregisterBuddyList(mock.Anything, mock.Anything).
		Return(nil)

	departureNotifier := newMockDepartureNotifier(t)
	departureNotifier.EXPECT().
		BroadcastBuddyDeparted(mock.Anything, mock.Anything).
		Return(nil)

	chatSessionManager := newMockChatSessionManager(t)
	chatSessionManager.EXPECT().
		RemoveUserFromAllChats(mock.Anything)

	wg.Add(2)
	handler := func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error {
		defer wg.Done()
		assert.NoError(t, clientConn.Close())
		return nil
	}

	rt := oscarServer{
		rateLimitUpdater:   noopRateLimitUpdater{},
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
		recalcWarning: func(ctx context.Context, instance *state.SessionInstance) error {
			return nil
		},
		lowerWarnLevel: func(ctx context.Context, instance *state.SessionInstance) {
			defer wg.Done()
		},
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	handled := make(chan struct{})
	go func() {
		wg.Wait()
		close(handled)
	}()
	select {
	case <-handled:
	case <-time.After(5 * time.Second):
		t.Fatal("the session ended before handling the client's request")
	}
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
			rt := oscarServer{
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
				wire.DefaultSNACRateLimits(), nil, nil, nil, nil)
			server.handler = rt.routeConnection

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

// Set up a multi-instance session and connect as the second instance.
//   - Ensure that disconnecting second instance does not sign out the session.
func TestOscarServer_RouteConnection_BOS_MultiSessionSignoff(t *testing.T) {
	instance := state.NewSession().AddInstance()
	instance.Session().AddInstance()

	clientConn, serverConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		flapSignonFrame.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		assert.NoError(t, wire.MarshalBE(flap, clientConn))

		flapc := wire.NewFlapClient(0, clientConn, clientConn)

		// < receive SNAC_0x01_0x03_OServiceHostOnline
		frame := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		assert.NoError(t, flapc.ReceiveSNAC(&frame, &body))

		// send the first request that should get relayed to BOSRouter.Handle
		frame = wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceClientOnline,
		}
		assert.NoError(t, flapc.SendSNAC(frame, struct{}{}))
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		RegisterBOSSession(mock.Anything, state.ServerCookie{Service: wire.BOS}, mock.Anything).
		Return(instance, nil)

	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.BOS}, time.Now().Add(time.Minute), nil)

	onlineNotifier := newMockOnlineNotifier(t)
	onlineNotifier.EXPECT().
		HostOnline(mock.Anything).
		Return(wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostOnline,
			},
			Body: wire.SNAC_0x01_0x03_OServiceHostOnline{},
		})

	buddyListRegistry := newMockBuddyListRegistry(t)
	buddyListRegistry.EXPECT().
		RegisterBuddyList(mock.Anything, mock.Anything).
		Return(nil)

	departureNotifier := newMockDepartureNotifier(t)
	departureNotifier.EXPECT().
		BroadcastBuddyArrived(mock.Anything, mock.Anything, mock.Anything).
		Return(nil)

	chatSessionManager := newMockChatSessionManager(t)

	wg.Add(2)
	handler := func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error {
		defer wg.Done()
		assert.NoError(t, clientConn.Close())
		return nil
	}

	rt := oscarServer{
		rateLimitUpdater:   noopRateLimitUpdater{},
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
		recalcWarning: func(ctx context.Context, instance *state.SessionInstance) error {
			return nil
		},
		lowerWarnLevel: func(ctx context.Context, instance *state.SessionInstance) {
			defer wg.Done()
		},
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

// Ensure client disconnection if session hits max concurrent sessions limit.
func TestOscarServer_RouteConnection_BOS_MaxConcurrentSessionsReached(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		flapSignonFrame.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		assert.NoError(t, wire.MarshalBE(flap, clientConn))

		flapc := wire.NewFlapClient(0, clientConn, clientConn)

		// < receive SNAC_0x01_0x03_OServiceHostOnline
		flap, err = flapc.ReceiveFLAP()
		assert.NoError(t, err)

		assert.NoError(t, clientConn.Close())
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		RegisterBOSSession(mock.Anything, state.ServerCookie{Service: wire.BOS}, mock.Anything).
		Return(nil, state.ErrMaxConcurrentSessionsReached)

	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.BOS}, time.Now().Add(time.Minute), nil)

	rt := oscarServer{
		rateLimitUpdater: noopRateLimitUpdater{},
		authService:      authService,
		logger:           slog.Default(),
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

func TestOscarServer_RouteConnection_Chat(t *testing.T) {
	instance := state.NewSession().AddInstance()

	// Without a monitor of its own, a chat client that subscribes over this
	// connection is never told its rate limit status changed.
	rateLimitUpdater := newRecordingRateLimitUpdater()

	clientConn, serverConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		flapSignonFrame.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		assert.NoError(t, wire.MarshalBE(flap, clientConn))

		flapc := wire.NewFlapClient(0, clientConn, clientConn)

		// < receive SNAC_0x01_0x03_OServiceHostOnline
		frame := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		assert.NoError(t, flapc.ReceiveSNAC(&frame, &body))

		// send the first request that should get relayed to BOSRouter.Handle
		frame = wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceClientOnline,
		}
		assert.NoError(t, flapc.SendSNAC(frame, struct{}{}))
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		RegisterChatSession(mock.Anything, state.ServerCookie{Service: wire.Chat}, mock.Anything).
		Run(func(_ context.Context, _ state.ServerCookie, cfg func(*state.Session)) {
			if cfg != nil {
				cfg(instance.Session())
			}
		}).
		Return(instance, nil)
	wg.Add(1)
	authService.EXPECT().
		SignoutChat(mock.Anything, instance.Session()).
		Run(func(ctx context.Context, s *state.Session) {
			defer wg.Done()
		})

	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.Chat}, time.Now().Add(time.Minute), nil)

	onlineNotifier := newMockOnlineNotifier(t)
	onlineNotifier.EXPECT().
		HostOnline(mock.Anything).
		Return(wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostOnline,
			},
			Body: wire.SNAC_0x01_0x03_OServiceHostOnline{},
		})

	buddyListRegistry := newMockBuddyListRegistry(t)
	departureNotifier := newMockDepartureNotifier(t)
	chatSessionManager := newMockChatSessionManager(t)

	wg.Add(1)
	handler := func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error {
		defer wg.Done()
		assert.NoError(t, clientConn.Close())
		return nil
	}

	rt := oscarServer{
		rateLimitUpdater:   rateLimitUpdater,
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()

	select {
	case monitored := <-rateLimitUpdater.monitored:
		assert.Same(t, instance.Session(), monitored, "the monitor must run against the chat session")
	case <-time.After(2 * time.Second):
		t.Fatal("no rate limit monitor was started for the chat session")
	}
}

func TestOscarServer_RouteConnection_Admin(t *testing.T) {
	instance := state.NewSession().AddInstance()

	clientConn, serverConn := net.Pipe()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)

	clientFake := fakeConn{
		Conn:   serverConn,
		local:  addr,
		remote: addr,
	}

	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flap, clientConn))
		flapSignonFrame := wire.FLAPSignonFrame{}
		assert.NoError(t, wire.UnmarshalBE(&flapSignonFrame, bytes.NewBuffer(flap.Payload)))

		// > send FLAPSignonFrame
		flapSignonFrame = wire.FLAPSignonFrame{
			FLAPVersion: 1,
		}
		flapSignonFrame.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		assert.NoError(t, wire.MarshalBE(flapSignonFrame, buf))
		flap = wire.FLAPFrame{
			StartMarker: 42,
			FrameType:   wire.FLAPFrameSignon,
			Payload:     buf.Bytes(),
		}
		assert.NoError(t, wire.MarshalBE(flap, clientConn))

		flapc := wire.NewFlapClient(0, clientConn, clientConn)

		// < receive SNAC_0x01_0x03_OServiceHostOnline
		frame := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		assert.NoError(t, flapc.ReceiveSNAC(&frame, &body))

		// send the first request that should get relayed to BOSRouter.Handle
		frame = wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceClientOnline,
		}
		assert.NoError(t, flapc.SendSNAC(frame, struct{}{}))
	}()

	wg := &sync.WaitGroup{}

	authService := newMockAuthService(t)
	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.Admin}, time.Now().Add(time.Minute), nil)
	authService.EXPECT().
		RetrieveBOSSession(mock.Anything, state.ServerCookie{Service: wire.Admin}).
		Return(instance, nil)

	onlineNotifier := newMockOnlineNotifier(t)
	onlineNotifier.EXPECT().
		HostOnline(mock.Anything).
		Return(wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.OService,
				SubGroup:  wire.OServiceHostOnline,
			},
			Body: wire.SNAC_0x01_0x03_OServiceHostOnline{},
		})

	buddyListRegistry := newMockBuddyListRegistry(t)
	departureNotifier := newMockDepartureNotifier(t)
	chatSessionManager := newMockChatSessionManager(t)

	wg.Add(1)
	handler := func(ctx context.Context, serverType uint16, instance *state.SessionInstance, inFrame wire.SNACFrame, r io.Reader, rw ResponseWriter, endpointCfg config.Endpoint) error {
		defer wg.Done()
		assert.NoError(t, clientConn.Close())
		return nil
	}

	rt := oscarServer{
		rateLimitUpdater:   noopRateLimitUpdater{},
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
	}
	assert.NoError(t, rt.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

// Make sure the client receives signoff FLAP when the server shuts down via
// context cancellation.
func Test_oscarServer_dispatchIncomingMessages_shutdownSignoff(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarServer{
			rateLimitUpdater: noopRateLimitUpdater{},
			logger:           slog.Default(),
		}
		instance := state.NewSession().AddInstance()
		instance.SetMultiConnFlag(wire.MultiConnFlagsRecentClient)
		flapc := wire.NewFlapClient(0, serverConn, serverConn)
		err := srv.dispatchIncomingMessages(ctx, wire.BOS, instance, flapc, config.Endpoint{})
		assert.NoError(t, err)
	}()

	cancel()
	flapc := wire.NewFlapClient(0, clientConn, clientConn)
	frame, err := flapc.ReceiveFLAP()
	assert.NoError(t, err)
	assert.Equal(t, wire.FLAPFrameSignoff, frame.FrameType)

	wg.Wait()
}

// Make sure the client (which doesn't support multi-conn) receives
// disconnection signoff FLAP when the session gets logged off by a new session.
func Test_oscarServer_dispatchIncomingMessages_disconnect_old_client(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx := context.Background()
	instance := state.NewSession().AddInstance()
	instance.SetMultiConnFlag(wire.MultiConnFlagsOldClient)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarServer{
			rateLimitUpdater: noopRateLimitUpdater{},
			logger:           slog.Default(),
		}
		flapc := wire.NewFlapClient(0, serverConn, serverConn)
		err := srv.dispatchIncomingMessages(ctx, wire.BOS, instance, flapc, config.Endpoint{})
		assert.NoError(t, err)
	}()

	instance.CloseInstance()

	frame := wire.FLAPFrameDisconnect{}
	assert.NoError(t, wire.UnmarshalBE(&frame, clientConn))
	assert.Equal(t, wire.FLAPFrameSignoff, frame.FrameType)

	wg.Wait()
}

// Make sure the client (which supports multi-conn) receives disconnection
// signoff FLAP when the session gets logged off by a new session.
func Test_oscarServer_dispatchIncomingMessages_disconnect_new_client(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx := context.Background()
	instance := state.NewSession().AddInstance()
	instance.SetMultiConnFlag(wire.MultiConnFlagsRecentClient)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarServer{
			rateLimitUpdater: noopRateLimitUpdater{},
			logger:           slog.Default(),
		}
		flapc := wire.NewFlapClient(0, serverConn, serverConn)
		err := srv.dispatchIncomingMessages(ctx, wire.BOS, instance, flapc, config.Endpoint{})
		assert.NoError(t, err)
	}()

	instance.CloseInstance()

	flapc := wire.NewFlapClient(0, clientConn, clientConn)
	frame, err := flapc.ReceiveFLAP()
	assert.NoError(t, err)
	assert.Equal(t, wire.FLAPFrameSignoff, frame.FrameType)

	wg.Wait()
}

func Test_oscarServer_receiveSessMessages_BOS_integration(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	// Prepare session and mocks so we can exercise through routeConnection
	instance := state.NewSession().AddInstance()
	instance.SetSignonComplete()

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

	var signoutWG sync.WaitGroup
	signoutWG.Add(1)
	authService.EXPECT().
		Signout(mock.Anything, instance.Session()).
		Run(func(ctx context.Context, s *state.Session) { signoutWG.Done() })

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

	server := oscarServer{
		rateLimitUpdater:   noopRateLimitUpdater{},
		authService:        authService,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
		onlineNotifier:     onlineNotifier,
		logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		recalcWarning:      func(ctx context.Context, instance *state.SessionInstance) error { return nil },
		lowerWarnLevel:     func(ctx context.Context, instance *state.SessionInstance) {},
	}

	// Fake client connection with address
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)
	clientFake := fakeConn{Conn: serverConn, local: addr, remote: addr}

	// Coordinate when the server has finished login and sent HostOnline
	ready := make(chan struct{})

	// Client goroutine: perform handshake and then read forwarded messages
	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		_ = wire.UnmarshalBE(&flap, clientConn)
		flapSignon := wire.FLAPSignonFrame{}
		_ = wire.UnmarshalBE(&flapSignon, bytes.NewBuffer(flap.Payload))

		// > send FLAPSignonFrame with login cookie
		flapSignon = wire.FLAPSignonFrame{FLAPVersion: 1}
		flapSignon.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		_ = wire.MarshalBE(flapSignon, buf)
		_ = wire.MarshalBE(wire.FLAPFrame{StartMarker: 42, FrameType: wire.FLAPFrameSignon, Payload: buf.Bytes()}, clientConn)

		// Expect HostOnline
		flapcClient := wire.NewFlapClient(0, clientConn, clientConn)
		fr := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		_ = flapcClient.ReceiveSNAC(&fr, &body)
		close(ready)
	}()

	// Run the server handler in background so we can drive the session
	doneServer := make(chan error, 1)
	go func() {
		doneServer <- server.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{})
	}()

	// Wait for HostOnline to be received so session is ready
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not complete login in time")
	}

	// Now send messages via the session and verify client receives them
	messages := []wire.SNACMessage{
		{
			Frame: wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyArrived},
			Body:  wire.SNAC_0x03_0x0B_BuddyArrived{TLVUserInfo: wire.TLVUserInfo{ScreenName: "user1"}},
		},
		{
			Frame: wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDeparted},
			Body:  wire.SNAC_0x03_0x0C_BuddyDeparted{TLVUserInfo: wire.TLVUserInfo{ScreenName: "user2"}},
		},
		{
			Frame: wire.SNACFrame{FoodGroup: wire.ICBM, SubGroup: 0x07},
			Body:  wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{Cookie: 12345, ChannelID: 1, TLVUserInfo: wire.TLVUserInfo{ScreenName: "sender"}},
		},
	}

	for i, msg := range messages {
		status := instance.RelayMessageToInstance(msg)
		assert.Equal(t, state.SessSendOK, status, "Message %d should be sent successfully", i)
	}

	// Read and verify all messages from client side
	for i, expected := range messages {
		flapFrame := wire.FLAPFrame{}
		err := wire.UnmarshalBE(&flapFrame, clientConn)
		assert.NoError(t, err, "read FLAP frame %d", i)
		assert.Equal(t, uint8(42), flapFrame.StartMarker)
		assert.Equal(t, wire.FLAPFrameData, flapFrame.FrameType)

		snac := wire.SNACFrame{}
		buf := bytes.NewBuffer(flapFrame.Payload)
		err = wire.UnmarshalBE(&snac, buf)
		assert.NoError(t, err, "unmarshal SNAC %d", i)
		assert.Equal(t, expected.Frame.FoodGroup, snac.FoodGroup)
		assert.Equal(t, expected.Frame.SubGroup, snac.SubGroup)
	}

	// CloseSession client to let server exit cleanly
	_ = clientConn.Close()

	// Wait for server handler to return
	select {
	case err := <-doneServer:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("routeConnection did not exit in time")
	}

	// Ensure signout ran
	signoutWG.Wait()
}

func Test_oscarServer_receiveSessMessages_Chat_integration(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	// Prepare session and mocks so we can exercise through routeConnection
	instance := state.NewSession().AddInstance()
	instance.SetSignonComplete()

	authService := newMockAuthService(t)
	authService.EXPECT().
		CrackCookie(mock.Anything).
		Return(state.ServerCookie{Service: wire.Chat}, time.Now().Add(time.Minute), nil)
	authService.EXPECT().
		RegisterChatSession(mock.Anything, state.ServerCookie{Service: wire.Chat}, mock.Anything).
		Run(func(_ context.Context, _ state.ServerCookie, cfg func(*state.Session)) {
			if cfg != nil {
				cfg(instance.Session())
			}
		}).
		Return(instance, nil)

	var signoutWG sync.WaitGroup
	signoutWG.Add(1)
	authService.EXPECT().
		SignoutChat(mock.Anything, instance.Session()).
		Run(func(ctx context.Context, s *state.Session) { signoutWG.Done() })

	onlineNotifier := newMockOnlineNotifier(t)
	onlineNotifier.EXPECT().
		HostOnline(mock.Anything).
		Return(wire.SNACMessage{
			Frame: wire.SNACFrame{FoodGroup: wire.OService, SubGroup: wire.OServiceHostOnline},
			Body:  wire.SNAC_0x01_0x03_OServiceHostOnline{},
		})

	server := oscarServer{
		rateLimitUpdater: noopRateLimitUpdater{},
		authService:      authService,
		onlineNotifier:   onlineNotifier,
		logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	// Fake client connection with address
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:8080")
	assert.NoError(t, err)
	clientFake := fakeConn{Conn: serverConn, local: addr, remote: addr}

	ready := make(chan struct{})

	// Client goroutine: perform handshake and then read forwarded messages
	go func() {
		// < receive FLAPSignonFrame
		flap := wire.FLAPFrame{}
		_ = wire.UnmarshalBE(&flap, clientConn)
		flapSignon := wire.FLAPSignonFrame{}
		_ = wire.UnmarshalBE(&flapSignon, bytes.NewBuffer(flap.Payload))

		// > send FLAPSignonFrame with login cookie
		flapSignon = wire.FLAPSignonFrame{FLAPVersion: 1}
		flapSignon.Append(wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie")))
		buf := &bytes.Buffer{}
		_ = wire.MarshalBE(flapSignon, buf)
		_ = wire.MarshalBE(wire.FLAPFrame{StartMarker: 42, FrameType: wire.FLAPFrameSignon, Payload: buf.Bytes()}, clientConn)

		// Expect HostOnline
		flapcClient := wire.NewFlapClient(0, clientConn, clientConn)
		fr := wire.SNACFrame{}
		body := wire.SNAC_0x01_0x03_OServiceHostOnline{}
		_ = flapcClient.ReceiveSNAC(&fr, &body)
		close(ready)
	}()

	// Run the server handler in background so we can drive the session
	doneServer := make(chan error, 1)
	go func() {
		doneServer <- server.routeConnection(context.Background(), newBufferedConn(clientFake), config.Endpoint{})
	}()

	// Wait for HostOnline to be received so session is ready
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not complete login in time")
	}

	messages := []wire.SNACMessage{
		{
			Frame: wire.SNACFrame{FoodGroup: wire.Chat, SubGroup: wire.ChatUsersJoined},
			Body:  wire.SNAC_0x0E_0x03_ChatUsersJoined{Users: []wire.TLVUserInfo{{ScreenName: "user1"}}},
		},
		{
			Frame: wire.SNACFrame{FoodGroup: wire.Chat, SubGroup: wire.ChatUsersLeft},
			Body:  wire.SNAC_0x0E_0x04_ChatUsersLeft{Users: []wire.TLVUserInfo{{ScreenName: "user2"}}},
		},
		{
			Frame: wire.SNACFrame{FoodGroup: wire.Chat, SubGroup: wire.ChatChannelMsgToClient},
			Body: wire.SNAC_0x0E_0x06_ChatChannelMsgToClient{
				Cookie: 12345, Channel: 1,
				TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
					wire.NewTLVBE(wire.ChatTLVSenderInformation, wire.TLVUserInfo{ScreenName: "sender"}),
					wire.NewTLVBE(wire.ChatTLVMessageInfo, wire.TLVRestBlock{TLVList: wire.TLVList{
						wire.NewTLVBE(wire.ChatTLVMessageInfoText, "Hello chat!"),
					}}),
				}},
			},
		},
	}

	for i, msg := range messages {
		status := instance.RelayMessageToInstance(msg)
		assert.Equal(t, state.SessSendOK, status, "Message %d should be sent successfully", i)
	}

	for i, expected := range messages {
		flapFrame := wire.FLAPFrame{}
		err := wire.UnmarshalBE(&flapFrame, clientConn)
		assert.NoError(t, err, "read FLAP frame %d", i)
		assert.Equal(t, uint8(42), flapFrame.StartMarker)
		assert.Equal(t, wire.FLAPFrameData, flapFrame.FrameType)

		snac := wire.SNACFrame{}
		buf := bytes.NewBuffer(flapFrame.Payload)
		err = wire.UnmarshalBE(&snac, buf)
		assert.NoError(t, err, "unmarshal SNAC %d", i)
		assert.Equal(t, expected.Frame.FoodGroup, snac.FoodGroup)
		assert.Equal(t, expected.Frame.SubGroup, snac.SubGroup)
	}

	_ = clientConn.Close()

	select {
	case err := <-doneServer:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("routeConnection did not exit in time")
	}

	signoutWG.Wait()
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
	server.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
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
	server.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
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
	server.handler = func(ctx context.Context, conn net.Conn, endpointCfg config.Endpoint) error {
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

func TestServer_RouteFirstBytes(t *testing.T) {
	odc := []byte("ODC2\x00\x4c")
	flap := []byte{0x2a, 0x01, 0x00, 0x01, 0x00, 0x00}

	tests := []struct {
		name       string
		send       []byte
		proxyProto bool
		wantRoute  bool
		wantRemote string
	}{
		{name: "a client the route wants goes to it", send: odc, wantRoute: true},
		{name: "a client that waits goes to OSCAR"},
		{name: "a client that speaks something else goes to OSCAR", send: flap},
		{
			name:       "a PROXY protocol client the route wants goes to it with its own address",
			send:       odc,
			proxyProto: true,
			wantRoute:  true,
			wantRemote: "203.0.113.7:1234",
		},
		{name: "a PROXY protocol client that speaks something else goes to OSCAR", send: flap, proxyProto: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			routed := make(chan []byte, 1)
			oscared := make(chan []byte, 1)
			read := func(conn net.Conn, n int) []byte {
				b := make([]byte, n)
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = io.ReadFull(conn, b)
				return b
			}

			srv := &Server{
				logger: slog.Default(),
				handler: func(_ context.Context, conn net.Conn, _ config.Endpoint) error {
					oscared <- read(conn, len(tt.send))
					return nil
				},
			}
			var gotRemote string
			srv.RouteFirstBytes(20*time.Millisecond, func(first []byte, remote net.Addr) func(net.Conn) {
				gotRemote = remote.String()
				if string(first) != "ODC2" {
					return nil
				}
				return func(conn net.Conn) {
					routed <- read(conn, len(tt.send))
				}
			})

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			assert.NoError(t, err)
			defer func() { _ = ln.Close() }()
			client, err := net.Dial("tcp", ln.Addr().String())
			assert.NoError(t, err)
			defer func() { _ = client.Close() }()
			sent := tt.send
			if tt.proxyProto {
				sent = append([]byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5190\r\n"), tt.send...)
			}
			_, err = client.Write(sent)
			assert.NoError(t, err)

			conn, err := ln.Accept()
			assert.NoError(t, err)
			defer func() { _ = conn.Close() }()
			served := newBufferedConn(conn)
			if tt.proxyProto {
				served.remote, err = readProxyHeader(served)
				assert.NoError(t, err)
			}
			assert.NoError(t, srv.handler(context.Background(), served, config.Endpoint{ProxyProtocol: tt.proxyProto}))

			if tt.wantRoute {
				assert.Equal(t, tt.send, <-routed)
				assert.Empty(t, oscared)
				if tt.wantRemote != "" {
					assert.Equal(t, tt.wantRemote, gotRemote)
				}
				return
			}
			assert.Equal(t, append([]byte{}, tt.send...), append([]byte{}, <-oscared...))
			assert.Empty(t, routed)
		})
	}
}

// A client that sends fewer than four bytes before the wait runs out goes to
// OSCAR, which reads those bytes and the ones that follow.
func TestServer_RouteFirstBytes_partialFirstBytes(t *testing.T) {
	flap := []byte{0x2a, 0x01, 0x00, 0x01, 0x00, 0x00}

	oscared := make(chan []byte, 1)
	srv := &Server{
		logger: slog.Default(),
		handler: func(_ context.Context, conn net.Conn, _ config.Endpoint) error {
			b := make([]byte, len(flap))
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			_, err := io.ReadFull(conn, b)
			assert.NoError(t, err)
			oscared <- b
			return nil
		},
	}
	var gotFirst []byte
	srv.RouteFirstBytes(20*time.Millisecond, func(first []byte, _ net.Addr) func(net.Conn) {
		gotFirst = append([]byte{}, first...)
		return nil
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	assert.NoError(t, err)
	defer func() { _ = ln.Close() }()
	client, err := net.Dial("tcp", ln.Addr().String())
	assert.NoError(t, err)
	defer func() { _ = client.Close() }()

	_, err = client.Write(flap[:2])
	assert.NoError(t, err)
	// the rest arrives after the wait has run out
	time.AfterFunc(100*time.Millisecond, func() { _, _ = client.Write(flap[2:]) })

	conn, err := ln.Accept()
	assert.NoError(t, err)
	defer func() { _ = conn.Close() }()
	assert.NoError(t, srv.handler(context.Background(), newBufferedConn(conn), config.Endpoint{}))

	assert.Equal(t, flap[:2], gotFirst)
	assert.Equal(t, flap, <-oscared)
}

// A listener without client_addr=proxy_protocol drops a connection that starts
// with a PROXY protocol header, and logs the parameter to set, instead of
// reading the header as a FLAP frame and waiting for the rest of it.
func TestOscarServer_RouteConnection_UnexpectedProxyHeader(t *testing.T) {
	v2Header, err := proxyproto.HeaderProxyFromAddrs(2,
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1234},
		&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 5191}).Format()
	assert.NoError(t, err)

	tests := []struct {
		name         string
		header       []byte
		ssl          bool
		wantVariable string
		wantErr      bool
	}{
		{name: "v1 header on a plain listener", header: []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"), wantVariable: "OSCAR_LISTENERS entry"},
		{name: "v1 header on an SSL listener", header: []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"), ssl: true, wantVariable: "OSCAR_LISTENERS_SSL entry"},
		{name: "v2 header", header: v2Header, ssl: true, wantVariable: "OSCAR_LISTENERS_SSL entry"},
		// a header proxyproto can't parse fails the connection without the hint
		{name: "malformed v1 header", header: []byte("PROXY garbage\r\n"), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			addr := &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}

			go func() {
				// < receive the server's FLAP hello, then > send a PROXY header
				flap := wire.FLAPFrame{}
				_ = wire.UnmarshalBE(&flap, clientConn)
				_, _ = clientConn.Write(tt.header)
			}()

			logs := &bytes.Buffer{}
			rt := oscarServer{logger: slog.New(slog.NewTextHandler(logs, nil))}
			endpoint := config.Endpoint{ListenAddress: ":5191", IsSSL: tt.ssl}

			done := make(chan error, 1)
			go func() {
				done <- rt.routeConnection(context.Background(), newBufferedConn(fakeConn{Conn: serverConn, local: addr, remote: addr}), endpoint)
			}()
			select {
			case err := <-done:
				if tt.wantErr {
					assert.Error(t, err)
					return
				}
				assert.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("routeConnection waited on a PROXY protocol header")
			}
			assert.Contains(t, logs.String(), "level=WARN")
			assert.Contains(t, logs.String(), "Append ?client_addr=proxy_protocol to this listener's "+tt.wantVariable)
		})
	}
}

// The relay reuses the buffer of a connection routed to it through this method.
var _ interface{ BufferedReader() *bufio.Reader } = bufferedConn{}

func TestIPRateLimiter_Allow(t *testing.T) {
	tests := []struct {
		name       string
		bucp       string // IP marked as BUCP before the calls
		calls      []string
		wantAllow  []bool
		wantIsBUCP []bool
	}{
		{
			name:       "an IP gets its burst, then is refused",
			calls:      []string{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
			wantAllow:  []bool{true, true, false},
			wantIsBUCP: []bool{false, false, false},
		},
		{
			name:       "each IP has its own bucket",
			calls:      []string{"203.0.113.7", "203.0.113.7", "203.0.113.8", "203.0.113.7"},
			wantAllow:  []bool{true, true, true, false},
			wantIsBUCP: []bool{false, false, false, false},
		},
		{
			name:       "an IP marked as BUCP is reported as BUCP",
			bucp:       "203.0.113.7",
			calls:      []string{"203.0.113.7", "203.0.113.8"},
			wantAllow:  []bool{true, true},
			wantIsBUCP: []bool{true, false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewIPRateLimiter(rate.Every(time.Hour), 2)
			if tt.bucp != "" {
				l.SetBUCP(tt.bucp)
			}
			for i, ip := range tt.calls {
				allowed, isBUCP := l.Allow(ip)
				assert.Equal(t, tt.wantAllow[i], allowed, "call %d from %s", i, ip)
				assert.Equal(t, tt.wantIsBUCP[i], isBUCP, "call %d from %s", i, ip)
			}
		})
	}
}

// An IP's bucket is kept until it would be full again, counted from the IP's
// last request, so waiting out the entry never refills the bucket early.
func TestIPRateLimiter_entryLifetime(t *testing.T) {
	l := NewIPRateLimiter(rate.Every(time.Hour), 2)
	assert.Equal(t, 2*time.Hour, l.ttl)

	l.Allow("203.0.113.7")
	first := l.cache.Items()["203.0.113.7"].Expiration
	time.Sleep(5 * time.Millisecond)
	l.Allow("203.0.113.7")
	second := l.cache.Items()["203.0.113.7"].Expiration
	assert.Greater(t, second, first)
}

// Logins from one IP run on separate connections, so the limiter is used
// concurrently.
func TestIPRateLimiter_concurrentUse(t *testing.T) {
	l := NewIPRateLimiter(rate.Every(time.Hour), 2)
	wg := sync.WaitGroup{}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				l.Allow("203.0.113.7")
				l.SetBUCP("203.0.113.7")
			}
		}()
	}
	wg.Wait()
}
