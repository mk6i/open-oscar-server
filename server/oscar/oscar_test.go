package oscar

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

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

func TestOscarHandler_Handle_SignonFrameTimeout(t *testing.T) {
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

			rt := oscarHandler{logger: slog.Default()}
			conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1234}}

			done := make(chan error, 1)
			go func() {
				done <- rt.handle(context.Background(), newBufferedConn(conn), config.Endpoint{})
			}()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
			case <-time.After(time.Second):
				t.Fatal("handle kept waiting for a signon frame")
			}
		})
	}
}

func TestOscarHandler_Handle_Auth_BUCP(t *testing.T) {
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

			rt := oscarHandler{
				rateLimitUpdater: noopRateLimitUpdater{},
				authService:      authService,
				logger:           slog.Default(),
				ipRateLimiter:    NewIPRateLimiter(rate.Every(1*time.Minute), 10),
			}
			assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}))

			_ = serverConn.Close()
			<-clientDone
		})
	}
}

func TestOscarHandler_Handle_Auth_FLAP(t *testing.T) {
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

	rt := oscarHandler{
		rateLimitUpdater: noopRateLimitUpdater{},
		authService:      authService,
		logger:           slog.Default(),
		ipRateLimiter:    NewIPRateLimiter(rate.Every(1*time.Minute), 10),
	}
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "localhost:5190"}}))

	wg.Wait()
}

func TestOscarHandler_Handle_BOS(t *testing.T) {
	defer func(timeout time.Duration) { signonFrameTimeout = timeout }(signonFrameTimeout)
	signonFrameTimeout = 50 * time.Millisecond

	// the session must outlive the signon deadline
	t.Run("frames sent separately", func(t *testing.T) {
		testHandleBOS(t, false)
	})
	// the session must see a frame that arrived with the signon frame
	t.Run("signon and the next frame in one write", func(t *testing.T) {
		testHandleBOS(t, true)
	})
}

func testHandleBOS(t *testing.T, oneWrite bool) {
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

	rt := oscarHandler{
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
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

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

// Set up a multi-instance session and connect as the second instance.
//   - Ensure that disconnecting second instance does not sign out the session.
func TestOscarHandler_Handle_BOS_MultiSessionSignoff(t *testing.T) {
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

	rt := oscarHandler{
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
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

// Ensure client disconnection if session hits max concurrent sessions limit.
func TestOscarHandler_Handle_BOS_MaxConcurrentSessionsReached(t *testing.T) {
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

	rt := oscarHandler{
		rateLimitUpdater: noopRateLimitUpdater{},
		authService:      authService,
		logger:           slog.Default(),
	}
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

func TestOscarHandler_Handle_Chat(t *testing.T) {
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

	rt := oscarHandler{
		rateLimitUpdater:   rateLimitUpdater,
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
	}
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()

	select {
	case monitored := <-rateLimitUpdater.monitored:
		assert.Same(t, instance.Session(), monitored, "the monitor must run against the chat session")
	case <-time.After(2 * time.Second):
		t.Fatal("no rate limit monitor was started for the chat session")
	}
}

func TestOscarHandler_Handle_Admin(t *testing.T) {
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

	rt := oscarHandler{
		rateLimitUpdater:   noopRateLimitUpdater{},
		authService:        authService,
		snacHandler:        handler,
		logger:             slog.Default(),
		onlineNotifier:     onlineNotifier,
		buddyListRegistry:  buddyListRegistry,
		chatSessionManager: chatSessionManager,
		departureNotifier:  departureNotifier,
	}
	assert.NoError(t, rt.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{}))

	wg.Wait()
}

// Make sure the client receives signoff FLAP when the server shuts down via
// context cancellation.
func Test_oscarHandler_dispatchIncomingMessages_shutdownSignoff(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarHandler{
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
func Test_oscarHandler_dispatchIncomingMessages_disconnect_old_client(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx := context.Background()
	instance := state.NewSession().AddInstance()
	instance.SetMultiConnFlag(wire.MultiConnFlagsOldClient)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarHandler{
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
func Test_oscarHandler_dispatchIncomingMessages_disconnect_new_client(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	ctx := context.Background()
	instance := state.NewSession().AddInstance()
	instance.SetMultiConnFlag(wire.MultiConnFlagsRecentClient)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		srv := oscarHandler{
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

func Test_oscarHandler_receiveSessMessages_BOS_integration(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	// Prepare session and mocks so we can exercise through handle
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

	server := oscarHandler{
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
		doneServer <- server.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{})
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
		t.Fatal("handle did not exit in time")
	}

	// Ensure signout ran
	signoutWG.Wait()
}

func Test_oscarHandler_receiveSessMessages_Chat_integration(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer func() { _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close() }()

	// Prepare session and mocks so we can exercise through handle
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

	server := oscarHandler{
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
		doneServer <- server.handle(context.Background(), newBufferedConn(clientFake), config.Endpoint{})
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
		t.Fatal("handle did not exit in time")
	}

	signoutWG.Wait()
}

// A listener without client_addr=proxy_protocol drops a connection that starts
// with a PROXY protocol header, and logs the parameter to set, instead of
// reading the header as a FLAP frame and waiting for the rest of it.
func TestOscarHandler_Handle_UnexpectedProxyHeader(t *testing.T) {
	v2Header, err := proxyproto.HeaderProxyFromAddrs(2,
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 1234},
		&net.TCPAddr{IP: net.ParseIP("10.0.0.1"), Port: 5191}).Format()
	assert.NoError(t, err)

	tests := []struct {
		name         string
		header       []byte
		ssl          bool
		wantVariable string
		wantErr      error
	}{
		{name: "v1 header on a plain listener", header: []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"), wantVariable: "OSCAR_LISTENERS entry", wantErr: errUnexpectedProxyHeader},
		{name: "v1 header on an SSL listener", header: []byte("PROXY TCP4 203.0.113.7 10.0.0.1 1234 5191\r\n"), ssl: true, wantVariable: "OSCAR_LISTENERS_SSL entry", wantErr: errUnexpectedProxyHeader},
		{name: "v2 header", header: v2Header, ssl: true, wantVariable: "OSCAR_LISTENERS_SSL entry", wantErr: errUnexpectedProxyHeader},
		// a header proxyproto can't parse fails the connection without the hint
		{name: "malformed v1 header", header: []byte("PROXY garbage\r\n"), wantErr: proxyproto.ErrCantReadAddressFamilyAndProtocol},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()
			addr := &net.TCPAddr{IP: net.ParseIP("172.18.0.3"), Port: 40000}

			// > send the PROXY header on connect, as a proxy does
			go func() { _, _ = clientConn.Write(tt.header) }()
			// < receive the server's FLAP hello
			go func() { _ = wire.UnmarshalBE(&wire.FLAPFrame{}, clientConn) }()

			logs := &bytes.Buffer{}
			rt := oscarHandler{logger: slog.New(slog.NewTextHandler(logs, nil))}
			endpoint := config.Endpoint{ListenAddress: ":5191", IsSSL: tt.ssl}

			done := make(chan error, 1)
			go func() {
				done <- rt.handle(context.Background(), newBufferedConn(fakeConn{Conn: serverConn, local: addr, remote: addr}), endpoint)
			}()
			select {
			case err := <-done:
				assert.ErrorIs(t, err, tt.wantErr)
			case <-time.After(time.Second):
				t.Fatal("handle waited on a PROXY protocol header")
			}
			if tt.wantVariable == "" {
				assert.Empty(t, logs.String())
				return
			}
			assert.Contains(t, logs.String(), "level=WARN")
			assert.Contains(t, logs.String(), "Append ?client_addr=proxy_protocol to this listener's "+tt.wantVariable)
		})
	}
}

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
