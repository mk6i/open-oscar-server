package toc

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mk6i/open-oscar-server/server/oscarclient"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (server net.Conn, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	client, err = net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, client.SetDeadline(time.Now().Add(5*time.Second)))
	server, err = ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return server, client
}

// closeRecorder records whether the connection was closed.
type closeRecorder struct {
	net.Conn
	closed atomic.Bool
}

func (c *closeRecorder) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// startTestServer serves TOC on a loopback listener and returns its address.
// tweak, if set, adjusts the server before it starts.
func startTestServer(t *testing.T, tweak func(*Server)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	srv := NewServer([]string{ln.Addr().String()}, discardLogger(), OSCARProxy{
		Logger:            discardLogger(),
		HTTPIPRateLimiter: NewIPRateLimiter(rate.Every(time.Hour), 100),
	})
	if tweak != nil {
		tweak(srv)
	}

	httpCh := make(chan net.Conn)
	go func() {
		_ = srv.servers[0].Serve(&channelListener{ch: httpCh, ctx: srv.shutdownCtx})
	}()

	srv.listenWg.Add(1)
	go srv.acceptLoop(srv.shutdownCtx, ln, httpCh)

	t.Cleanup(func() {
		_ = ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return ln.Addr().String()
}

// dialTOC connects to addr. The connection is closed when the test ends.
func dialTOC(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// isOpen reports whether the server still holds conn open after wait.
func isOpen(conn net.Conn, wait time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	_, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// a connection that doesn't sign on is closed, whichever step it stops at
func TestServer_handleConnection_closesUnsignedConn(t *testing.T) {
	tests := []struct {
		name string
		// client plays the client's side of the connection
		client func(t *testing.T, conn net.Conn)
		// shutdown cancels the server's context before the connection arrives
		shutdown bool
	}{
		{
			name:   "client sends nothing",
			client: func(t *testing.T, conn net.Conn) {},
		},
		{
			name: "client stops before its first four bytes",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("FL"))
				assert.NoError(t, err)
			},
		},
		{
			name: "client disconnects before its first four bytes",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("FL"))
				assert.NoError(t, err)
				assert.NoError(t, conn.Close())
			},
		},
		{
			name: "client stops in the middle of FLAPON",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("FLAPO"))
				assert.NoError(t, err)
			},
		},
		{
			name: "client sends FLAPON and no signon frame",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("FLAPON\r\n\r\n"))
				assert.NoError(t, err)
			},
		},
		{
			name: "client completes the FLAP handshake and sends no signon command",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("FLAPON\r\n\r\n"))
				assert.NoError(t, err)
				fc := wire.NewFlapClient(0, conn, conn)
				_, err = fc.ReceiveSignonFrame()
				assert.NoError(t, err)
				assert.NoError(t, fc.SendSignonFrame(nil))
			},
		},
		{
			name: "server shuts down before the HTTP server takes the connection",
			client: func(t *testing.T, conn net.Conn) {
				_, err := conn.Write([]byte("GET /info HTTP/1.1\r\n\r\n"))
				assert.NoError(t, err)
			},
			shutdown: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, client := tcpPair(t)
			conn := &closeRecorder{Conn: server}

			sv := Server{
				bosProxy:            testOSCARProxy(t),
				clientSignonTimeout: 100 * time.Millisecond,
				conns:               make(map[net.Conn]struct{}),
				logger:              discardLogger(),
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.shutdown {
				cancel()
			}

			done := make(chan struct{})
			go func() {
				defer close(done)
				// nothing reads httpCh, as when the HTTP server is busy or gone
				_ = sv.handleConnection(conn, ctx, make(chan net.Conn))
			}()

			tt.client(t, client)

			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("handleConnection did not return")
			}
			assert.True(t, conn.closed.Load(), "connection was left open")
		})
	}
}

// a signed-on session isn't closed for staying silent past the signon timeout
func TestServer_handleConnection_keepsSignedOnSession(t *testing.T) {
	signonTimeout := 200 * time.Millisecond

	var gotAuth wire.FLAPSignonFrame
	bos := &fakeService{reply: func(frame wire.SNACFrame) []wire.SNACMessage {
		switch {
		case frame.FoodGroup == wire.OService && frame.SubGroup == wire.OServiceUserInfoQuery:
			return []wire.SNACMessage{newSNAC(wire.OService, wire.OServiceUserInfoUpdate, frame.RequestID,
				wire.SNAC_0x01_0x0F_OServiceUserInfoUpdate{
					UserInfo: []wire.TLVUserInfo{{ScreenName: "me"}},
				})}
		case frame.FoodGroup == wire.Feedbag && frame.SubGroup == wire.FeedbagQuery:
			return []wire.SNACMessage{newSNAC(wire.Feedbag, wire.FeedbagReply, frame.RequestID,
				wire.SNAC_0x13_0x06_FeedbagReply{})}
		}
		return nil
	}}
	oscarServer := &fakeOSCARServer{handlers: []func(conn net.Conn){
		fakeAuth(&gotAuth,
			wire.NewTLVBE(wire.LoginTLVTagsScreenName, "me"),
			wire.NewTLVBE(wire.OServiceTLVTagsLoginCookie, []byte("the-cookie"))),
		bos.handle,
	}}
	tocConfigStore := newMockTOCConfigStore(t)
	tocConfigStore.EXPECT().
		User(mock.Anything, state.NewIdentScreenName("me")).
		Return(&state.User{TOCConfig: "m 1\ng Buddies"}, nil)

	sv := Server{
		bosProxy: OSCARProxy{
			Logger:         discardLogger(),
			OSCARClient:    oscarclient.Client{Server: oscarServer, Logger: discardLogger()},
			TOCConfigStore: tocConfigStore,
		},
		clientSignonTimeout: signonTimeout,
		conns:               make(map[net.Conn]struct{}),
		logger:              discardLogger(),
	}

	server, client := tcpPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = sv.handleConnection(server, context.Background(), make(chan net.Conn))
	}()

	_, err := client.Write([]byte("FLAPON\r\n\r\n"))
	require.NoError(t, err)
	fc := wire.NewFlapClient(0, client, client)
	_, err = fc.ReceiveSignonFrame()
	require.NoError(t, err)
	require.NoError(t, fc.SendSignonFrame(nil))
	require.NoError(t, fc.SendDataFrame([]byte(`toc_signon localhost 9898 me 0x2408105c23001130 english "TIC:TOC"`)))

	frame, err := fc.ReceiveFLAP()
	require.NoError(t, err)
	require.Equal(t, "SIGN_ON:TOC1.0", string(frame.Payload))

	select {
	case <-done:
		t.Fatal("signed-on session was closed")
	case <-time.After(3 * signonTimeout):
	}

	// the session ends when the client leaves
	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleConnection did not return")
	}
}

func TestNewServer_httpTimeouts(t *testing.T) {
	srv := NewServer([]string{"127.0.0.1:0", "127.0.0.1:0"}, discardLogger(), testOSCARProxy(t))
	defer srv.shutdownCancel()

	assert.Len(t, srv.servers, 2)
	for _, httpSrv := range srv.servers {
		assert.Equal(t, 10*time.Second, httpSrv.ReadHeaderTimeout)
		assert.Equal(t, 30*time.Second, httpSrv.ReadTimeout)
		assert.Equal(t, 30*time.Second, httpSrv.WriteTimeout)
		assert.Equal(t, 60*time.Second, httpSrv.IdleTimeout)
	}
}

func TestServer_httpRequest(t *testing.T) {
	addr := startTestServer(t, nil)

	// a request without a cookie reaches the auth middleware
	resp, err := http.Get("http://" + addr + "/info")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

func TestServer_httpHeaderTimeout(t *testing.T) {
	addr := startTestServer(t, func(srv *Server) {
		srv.servers[0].ReadHeaderTimeout = 100 * time.Millisecond
	})

	conn := dialTOC(t, addr)
	_, err := conn.Write([]byte("GET /info HTTP/1.1\r\n"))
	require.NoError(t, err)

	// the server closes the connection without waiting for the rest
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = io.ReadAll(conn)
	assert.NoError(t, err)
}

func TestServer_acceptLoop_connsPerIP(t *testing.T) {
	addr := startTestServer(t, func(srv *Server) {
		srv.connLimiter = newConnLimiter(2)
	})

	first := dialTOC(t, addr)
	second := dialTOC(t, addr)
	assert.True(t, isOpen(first, 100*time.Millisecond))
	assert.True(t, isOpen(second, 100*time.Millisecond))

	// the address has used its two slots
	third := dialTOC(t, addr)
	assert.False(t, isOpen(third, time.Second))

	// closing a connection frees its slot
	require.NoError(t, first.Close())
	assert.Eventually(t, func() bool {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		return isOpen(conn, 100*time.Millisecond)
	}, 5*time.Second, 10*time.Millisecond)
}

func TestConnLimiter(t *testing.T) {
	type step struct {
		release bool
		ip      string
		want    bool
	}
	tests := []struct {
		name  string
		steps []step
	}{
		{
			name: "an IP gets its slots, then is refused",
			steps: []step{
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: false},
			},
		},
		{
			name: "each IP has its own slots",
			steps: []step{
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.8", want: true},
				{ip: "203.0.113.7", want: false},
			},
		},
		{
			name: "a released slot can be taken again",
			steps: []step{
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: true},
				{release: true, ip: "203.0.113.7"},
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: false},
			},
		},
		{
			name: "a refused connection takes no slot",
			steps: []step{
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: false},
				{release: true, ip: "203.0.113.7"},
				{ip: "203.0.113.7", want: true},
				{ip: "203.0.113.7", want: false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newConnLimiter(2)
			for i, s := range tt.steps {
				if s.release {
					l.release(s.ip)
					continue
				}
				assert.Equal(t, s.want, l.acquire(s.ip), "step %d from %s", i, s.ip)
			}
		})
	}
}

// an IP with no open connections is forgotten
func TestConnLimiter_forgetsIdleIPs(t *testing.T) {
	l := newConnLimiter(2)
	assert.True(t, l.acquire("203.0.113.7"))
	assert.True(t, l.acquire("203.0.113.7"))
	l.release("203.0.113.7")
	assert.Len(t, l.conns, 1)
	l.release("203.0.113.7")
	assert.Empty(t, l.conns)
}

// a connection gives its slot back once, however often it is closed
func TestLimitedConn_Close(t *testing.T) {
	server, _ := tcpPair(t)
	l := newConnLimiter(2)
	assert.True(t, l.acquire("203.0.113.7"))
	assert.True(t, l.acquire("203.0.113.7"))

	conn := &limitedConn{Conn: server, release: func() { l.release("203.0.113.7") }}
	_ = conn.Close()
	_ = conn.Close()
	assert.Equal(t, 1, l.conns["203.0.113.7"])
}

// ensure correct behavior during global context cancellation (server shutdown)
func TestServer_handleTOCRequest_serverShutdown(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(1)

	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		defer wg.Done()
		sv := Server{
			bosProxy: testOSCARProxy(t),
			logger:   slog.Default(),
		}

		serverReader, _ := io.Pipe()

		fc := wire.NewFlapClient(0, serverReader, nil)
		closeConn := func() {
			_ = serverReader.Close()
		}
		me, _ := newTestTOCConn(newTestSession("me"))
		g, gctx := errgroup.WithContext(ctx)
		err := sv.handleTOCRequest(gctx, g, closeConn, me, fc)
		assert.True(t, errors.Is(err, errTOCProcessing) || errors.Is(err, errServerWrite))
	}()

	// cancel context, simulating server shutdown
	cancel()

	// wait for handleTOCRequest to return
	wg.Wait()
}

// ensure correct behavior when client TCP connection disconnects
func TestServer_handleTOCRequest_clientReadDisconnect(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(1)

	serverReader, _ := io.Pipe()

	go func() {
		defer wg.Done()
		closeConn := func() {
			_ = serverReader.Close()
		}
		me, _ := newTestTOCConn(newTestSession("me"))
		fc := wire.NewFlapClient(0, serverReader, nil)

		sv := Server{
			bosProxy: testOSCARProxy(t),
			logger:   slog.Default(),
		}
		g, gctx := errgroup.WithContext(context.Background())
		err := sv.handleTOCRequest(gctx, g, closeConn, me, fc)
		assert.ErrorIs(t, err, errClientReq)
		assert.ErrorIs(t, err, io.ErrClosedPipe)
	}()

	// simulate a client TCP disconnect
	_ = serverReader.Close()

	// wait for handleTOCRequest to return
	wg.Wait()
}

// ensure correct behavior when session gets closed by another login
func TestServer_handleTOCRequest_sessClose(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(1)

	me, bos := newTestTOCConn(newTestSession("me"))

	go func() {
		defer wg.Done()

		serverReader, _ := io.Pipe()
		fc := wire.NewFlapClient(0, serverReader, nil)

		closeConn := func() {
			_ = serverReader.Close()
		}

		sv := Server{
			bosProxy: testOSCARProxy(t),
			logger:   slog.Default(),
		}
		g, gctx := errgroup.WithContext(context.Background())
		err := sv.handleTOCRequest(gctx, g, closeConn, me, fc)
		assert.ErrorIs(t, err, errTOCProcessing)
		assert.ErrorIs(t, err, errDisconnect)
	}()

	// close the BOS connection, simulating another client login kicking this
	// session
	bos.Close()

	// wait for handleTOCRequest to return
	wg.Wait()
}

// ensure correct behavior when writing server response fails
func TestServer_handleTOCRequest_replyFailure(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(1)

	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()

	go func() {
		defer wg.Done()
		closeConn := func() {
			_ = serverReader.Close()
		}
		me, _ := newTestTOCConn(newTestSession("me"))
		fc := wire.NewFlapClient(0, serverReader, serverWriter)

		sv := Server{
			bosProxy: testOSCARProxy(t),
			logger:   slog.Default(),
		}
		g, gctx := errgroup.WithContext(context.Background())
		err := sv.handleTOCRequest(gctx, g, closeConn, me, fc)
		assert.ErrorIs(t, err, errServerWrite)
		assert.ErrorIs(t, err, io.ErrClosedPipe)
	}()

	// simulate a failed TCP write
	_ = serverWriter.Close()

	// set up a TOC client
	fc := wire.NewFlapClient(0, clientReader, clientWriter)

	// send a TOC command
	err := fc.SendDataFrame([]byte(`toc_get_status`))
	assert.NoError(t, err)

	// wait for handleTOCRequest to return
	wg.Wait()
}

// ensure correct behavior when writing server response fails
func TestServer_handleTOCRequest_happyPath(t *testing.T) {
	wg := sync.WaitGroup{}
	wg.Add(1)

	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()

	go func() {
		defer wg.Done()
		closeConn := func() {
			_ = serverReader.Close()
		}
		fc := wire.NewFlapClient(0, serverReader, serverWriter)
		sv := Server{
			bosProxy: testOSCARProxy(t),
			logger:   slog.Default(),
		}
		me, _ := newTestTOCConn(newTestSession("me"))
		g, gctx := errgroup.WithContext(context.Background())
		err := sv.handleTOCRequest(gctx, g, closeConn, me, fc)
		assert.ErrorIs(t, err, errClientReq)
		assert.ErrorIs(t, err, io.ErrClosedPipe)
	}()

	// set up a TOC client
	fc := wire.NewFlapClient(0, clientReader, clientWriter)

	// send a malformed TOC command to the server
	err := fc.SendDataFrame([]byte(`toc_get_status`))
	assert.NoError(t, err)

	// wait for the TOC response from the server
	frame, err := fc.ReceiveFLAP()
	assert.NoError(t, err)

	// expecting an error from TOC because the command is malformed. this
	// demonstrates that a command was processed by the TOC handler.
	assert.Contains(t, string(frame.Payload), "internal server error")

	// cleanly disconnect
	_ = serverReader.Close()

	// wait for handleTOCRequest to return
	wg.Wait()
}

func TestIPRateLimiter_Allow(t *testing.T) {
	tests := []struct {
		name  string
		calls []string
		want  []bool
	}{
		{
			name:  "an IP gets its burst, then is refused",
			calls: []string{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
			want:  []bool{true, true, false},
		},
		{
			name:  "each IP has its own bucket",
			calls: []string{"203.0.113.7", "203.0.113.7", "203.0.113.8", "203.0.113.7"},
			want:  []bool{true, true, true, false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := NewIPRateLimiter(rate.Every(time.Hour), 2)
			for i, ip := range tt.calls {
				assert.Equal(t, tt.want[i], l.Allow(ip), "call %d from %s", i, ip)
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
