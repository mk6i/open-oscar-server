package oscar

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// testARSDetectTimeout is the ARS detection wait the server tests run with.
const testARSDetectTimeout = 500 * time.Millisecond

// unlimitedQuota returns a transfer quota with no daily limit.
func unlimitedQuota() *state.TransferQuota {
	return state.NewTransferQuota(0, time.Now)
}

func TestARSServer_routeConnection_detectTimeout(t *testing.T) {
	tests := []struct {
		name          string
		detectTimeout time.Duration
		send          []byte
		wantMin       time.Duration
		wantMax       time.Duration
	}{
		{
			name:          "silent client waits out a short timeout",
			detectTimeout: 20 * time.Millisecond,
			wantMin:       20 * time.Millisecond,
			wantMax:       400 * time.Millisecond,
		},
		{
			name:          "silent client waits out a longer timeout",
			detectTimeout: 600 * time.Millisecond,
			wantMin:       600 * time.Millisecond,
			wantMax:       2 * time.Second,
		},
		{
			name:          "FLAP frame with sequence number 0x044A goes on at once",
			detectTimeout: 5 * time.Second,
			send:          []byte{0x2A, 0x01, 0x04, 0x4A},
			wantMax:       2 * time.Second,
		},
		{
			name:          "client that speaks first goes on at once",
			detectTimeout: 5 * time.Second,
			send:          []byte{0x2A, 0x01, 0x00, 0x01},
			wantMax:       2 * time.Second,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()

			reached := make(chan time.Duration, 1)
			start := time.Now()
			next := func(ctx context.Context, conn bufferedConn, endpointCfg config.Endpoint) error {
				reached <- time.Since(start)
				return nil
			}
			h := NewARSServer(slog.Default(), true, tt.detectTimeout, unlimitedQuota(), nil).handler(next)
			done := make(chan error, 1)
			go func() { done <- h(context.Background(), newBufferedConn(server), config.Endpoint{}) }()
			if tt.send != nil {
				go func() { _, _ = client.Write(tt.send) }()
			}

			select {
			case elapsed := <-reached:
				assert.GreaterOrEqual(t, elapsed, tt.wantMin)
				assert.Less(t, elapsed, tt.wantMax)
			case <-time.After(tt.wantMax):
				t.Fatal("the connection never reached the OSCAR handler")
			}
			assert.NoError(t, <-done)
		})
	}
}

func TestARSServer_serve_requestTimeout(t *testing.T) {
	tests := []struct {
		name string
		send []byte
	}{
		{
			name: "client stops after the first bytes",
			send: []byte{0x00, 0x20, 0x04, 0x4A},
		},
		{
			name: "client stops partway through the payload",
			send: []byte{0x00, 0x20, 0x04, 0x4A, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer func() { _ = clientConn.Close() }()

			next := func(context.Context, bufferedConn, config.Endpoint) error {
				t.Error("an ARS connection reached the OSCAR handler")
				return nil
			}
			s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), nil)
			s.limits.requestTimeout = 50 * time.Millisecond
			h := s.handler(next)
			done := make(chan error, 1)
			go func() {
				done <- h(context.Background(), newBufferedConn(serverConn), config.Endpoint{})
				_ = serverConn.Close()
			}()

			_, err := clientConn.Write(tt.send)
			assert.NoError(t, err)

			_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			var frame wire.ARSFrameHeader
			assert.NoError(t, wire.UnmarshalBE(&frame, clientConn))
			assert.Equal(t, wire.ARSError, frame.Type)
			var event wire.ARSEventError
			assert.NoError(t, wire.UnmarshalBE(&event, clientConn))
			assert.Equal(t, wire.ARSErrInitialRequestTimeout, event.Code)

			select {
			case err := <-done:
				assert.NoError(t, err)
			case <-time.After(2 * time.Second):
				t.Fatal("the handler kept waiting for the client's frame")
			}
		})
	}
}

func TestSplice_ends(t *testing.T) {
	tests := []struct {
		name string
		// end ends the splice
		end func(cancel context.CancelFunc, peerA net.Conn)
	}{
		{
			name: "context ends",
			end:  func(cancel context.CancelFunc, peerA net.Conn) { cancel() },
		},
		{
			name: "one side hangs up",
			end:  func(cancel context.CancelFunc, peerA net.Conn) { _ = peerA.Close() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, peerA := net.Pipe()
			b, peerB := net.Pipe()
			defer func() { _ = peerA.Close() }()
			defer func() { _ = peerB.Close() }()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			go func() {
				_, _, _ = testARSPipe(time.Minute, 1<<20).splice(ctx, a, b)
				close(done)
			}()

			tt.end(cancel, peerA)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("splice kept running")
			}
			_, err := peerB.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestNewServer_arsEnabled(t *testing.T) {
	tests := []struct {
		name       string
		arsEnabled bool
		// wantReply reads and checks the server's first reply
		wantReply func(t *testing.T, r io.Reader)
	}{
		{
			name:       "enabled: the ARS handler answers an ARS frame",
			arsEnabled: true,
			wantReply: func(t *testing.T, r io.Reader) {
				var frame wire.ARSFrameHeader
				assert.NoError(t, wire.UnmarshalBE(&frame, r))
				assert.Equal(t, wire.ARS, frame.Version)
				assert.Equal(t, wire.ARSError, frame.Type)
				var event wire.ARSEventError
				assert.NoError(t, wire.UnmarshalBE(&event, r))
				assert.Equal(t, wire.ARSErrBadRequest, event.Code)
			},
		},
		{
			name:       "disabled: the OSCAR handler sends its hello",
			arsEnabled: false,
			wantReply: func(t *testing.T, r io.Reader) {
				var frame wire.FLAPFrame
				assert.NoError(t, wire.UnmarshalBE(&frame, r))
				assert.Equal(t, uint8(0x2A), frame.StartMarker)
				assert.Equal(t, wire.FLAPFrameSignon, frame.FrameType)
			},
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
				NewARSServer(slog.Default(), tt.arsEnabled, testARSDetectTimeout, unlimitedQuota(), nil),
			)
			conn := fakeConn{Conn: serverConn, remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000}}
			done := make(chan struct{})
			go func() {
				_ = server.handler(context.Background(), newBufferedConn(conn), config.Endpoint{})
				_ = serverConn.Close()
				close(done)
			}()

			// an ARS frame of a type the proxy doesn't serve
			go func() {
				_ = wire.MarshalBE(wire.ARSFrameHeader{
					Length:  wire.ARSFrameHeaderLen - 2,
					Version: wire.ARS,
					Type:    0x00FF,
				}, clientConn)
			}()

			_ = clientConn.SetReadDeadline(time.Now().Add(2 * time.Second))
			tt.wantReply(t, clientConn)

			_ = clientConn.Close()
			<-done
		})
	}
}

// arsTestIP is the proxy address the test server hands out in CREATED.
var arsTestIP = [4]byte{192, 0, 2, 7}

// arsSignIn signs name in from ip.
func arsSignIn(sessionRetriever *mockSessionRetriever, name, ip string) *state.SessionInstance {
	sess := state.NewSession()
	ident := state.NewIdentScreenName(name)
	sess.SetIdentScreenName(ident)
	sess.SetDisplayScreenName(state.DisplayScreenName(name))
	instance := sess.AddInstance()
	addr := netip.AddrPortFrom(netip.MustParseAddr(ip), 5190)
	instance.SetRemoteAddr(&addr)
	sessionRetriever.EXPECT().RetrieveSession(ident).Return(sess).Maybe()
	return instance
}

// arsRendezvousCancel reads the cancel for the rendezvous under cookie that
// the proxy sends instance, as from the user named from.
func arsRendezvousCancel(t *testing.T, instance *state.SessionInstance, from string, cookie [8]byte) {
	t.Helper()
	select {
	case msg := <-instance.ReceiveMessage():
		body := msg.Body.(wire.SNAC_0x04_0x07_ICBMChannelMsgToClient)
		assert.Equal(t, wire.ICBMChannelRendezvous, body.ChannelID)
		assert.Equal(t, from, body.ScreenName)
		data, _ := body.Bytes(wire.ICBMTLVData)
		frag := wire.ICBMCh2Fragment{}
		require.NoError(t, wire.UnmarshalBE(&frag, bytes.NewReader(data)))
		assert.Equal(t, wire.ICBMRdvMessageCancel, frag.Type)
		assert.Equal(t, cookie, frag.Cookie)
		assert.Equal(t, [16]byte(wire.CapFileTransfer), frag.Capability)
		reason, ok := frag.Uint16BE(wire.ICBMRdvTLVTagsCancelReason)
		assert.True(t, ok)
		assert.Equal(t, wire.ICBMRdvCancelReasonsUnknown, reason)
	case <-time.After(time.Second):
		t.Fatal("no cancel")
	}
}

// arsTestEndpoint is the listener the test server's connections arrive on.
var arsTestEndpoint = config.Endpoint{Group: config.ListenerGroup{BOSAdvertisedHostPlain: "aim.example.com:5190", ARSAdvertisedIP: netip.AddrFrom4(arsTestIP)}}

// arsDial connects to s from remote and returns the client's end.
func arsDial(t *testing.T, s *ARSServer, remote string) net.Conn {
	t.Helper()
	return arsDialContext(context.Background(), t, s, remote)
}

// arsDialContext connects to s from remote and returns the client's end. s
// serves the connection under ctx.
func arsDialContext(ctx context.Context, t *testing.T, s *ARSServer, remote string) net.Conn {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	conn := fakeConn{Conn: serverConn, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(remote))}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve(ctx, newBufferedConn(conn), arsTestEndpoint)
		_ = serverConn.Close()
	}()
	t.Cleanup(func() {
		_ = clientConn.Close()
		<-done
	})
	return clientConn
}

// arsRecv reads the proxy's next frame.
func arsRecv(t *testing.T, conn net.Conn) (wire.ARSFrameHeader, []byte) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	frame, payload, err := readARSFrame(conn)
	_ = conn.SetReadDeadline(time.Time{})
	require.NoError(t, err)
	return frame, payload
}

// arsRecvError reads the proxy's next frame, which must be an ERROR, and
// returns its code.
func arsRecvError(t *testing.T, conn net.Conn) uint16 {
	t.Helper()
	frame, payload := arsRecv(t, conn)
	require.Equal(t, wire.ARSError, frame.Type)
	var event wire.ARSEventError
	require.NoError(t, wire.UnmarshalBE(&event, bytes.NewReader(payload)))
	return event.Code
}

func arsCapabilityTLV() wire.TLV {
	return wire.NewTLVBE(wire.ARSTLVCapability, wire.CapFileTransfer[:])
}

// arsCreate sends CREATE as name and returns the PIN from CREATED.
func arsCreate(t *testing.T, conn net.Conn, name string, cookie [8]byte) uint16 {
	t.Helper()
	require.NoError(t, writeARSFrame(conn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: name, Cookie: cookie, Capability: arsCapabilityTLV()}))
	frame, payload := arsRecv(t, conn)
	require.Equal(t, wire.ARSCreated, frame.Type)
	var created wire.ARSEventCreated
	require.NoError(t, wire.UnmarshalBE(&created, bytes.NewReader(payload)))
	assert.Equal(t, arsTestIP, created.IP)
	return created.PIN
}

// arsProposal has the fields a client sends in a proposal that names a proxy
// session.
func arsProposal(cookie [8]byte, ip [4]byte, pin uint16) wire.ICBMCh2Fragment {
	frag := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessagePropose, Cookie: cookie, Capability: [16]byte(wire.CapFileTransfer)}
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRdvIP, ip[:]))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, ip[:]))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, pin))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsSeqNum, uint16(1)))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequestHostChk, []byte{}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsUseARS, []byte{}))
	return frag
}

// arsJoin sends JOIN as name from the address from. It returns the connection
// and the type of the proxy's answer.
func arsJoin(t *testing.T, s *ARSServer, name, from string, pin uint16, cookie [8]byte) (net.Conn, uint16) {
	t.Helper()
	conn := arsDial(t, s, from)
	require.NoError(t, writeARSFrame(conn, wire.ARSJoin, wire.ARSEventJoin{ScreenName: name, PIN: pin, Cookie: cookie, Capability: arsCapabilityTLV()}))
	frame, _ := arsRecv(t, conn)
	return conn, frame.Type
}

// arsOpenSplice has creator open a session and joiner join it, each from the
// address it is signed on at. It returns the creator's and joiner's ends.
func arsOpenSplice(t *testing.T, s *ARSServer, creator, joiner *state.SessionInstance, cookie [8]byte) (net.Conn, net.Conn) {
	t.Helper()
	from := func(instance *state.SessionInstance) string {
		return netip.AddrPortFrom(instance.RemoteAddr().Addr(), 40000).String()
	}
	creatorConn := arsDial(t, s, from(creator))
	pin := arsCreate(t, creatorConn, creator.IdentScreenName().String(), cookie)
	require.True(t, s.LinkARSRecipient(creator, joiner.IdentScreenName(), arsProposal(cookie, arsTestIP, pin)))
	joinerConn, answer := arsJoin(t, s, joiner.IdentScreenName().String(), from(joiner), pin, cookie)
	require.Equal(t, wire.ARSReady, answer)
	frame, _ := arsRecv(t, creatorConn)
	require.Equal(t, wire.ARSReady, frame.Type)
	return creatorConn, joinerConn
}

func TestARSServer_create(t *testing.T) {
	tests := []struct {
		name string
		// screenName is the name in the CREATE
		screenName string
		// from is the address the CREATE comes from
		from        string
		wantCreated bool
	}{
		{
			name:        "user signed on from the connection's address",
			screenName:  "alice",
			from:        "198.51.100.1:40000",
			wantCreated: true,
		},
		{
			name:        "screen name as the user typed it",
			screenName:  "Al Ice",
			from:        "198.51.100.1:40000",
			wantCreated: true,
		},
		{
			name:       "user signed on from another address",
			screenName: "alice",
			from:       "198.51.100.66:40000",
		},
		{
			name:       "user not signed on",
			screenName: "ghost",
			from:       "198.51.100.1:40000",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			arsSignIn(sessionRetriever, "alice", "198.51.100.1")
			sessionRetriever.EXPECT().RetrieveSession(state.NewIdentScreenName("ghost")).Return(nil).Maybe()
			s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)

			conn := arsDial(t, s, tt.from)
			cookie := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
			if tt.wantCreated {
				assert.NotZero(t, arsCreate(t, conn, tt.screenName, cookie))
				return
			}
			require.NoError(t, writeARSFrame(conn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: tt.screenName, Cookie: cookie, Capability: arsCapabilityTLV()}))
			assert.Equal(t, wire.ARSErrBadRequest, arsRecvError(t, conn))
		})
	}
}

func TestARSServer_LinkARSRecipient(t *testing.T) {
	cookie := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	tests := []struct {
		name string
		// proposal builds the proposal for the session alice created with pin
		proposal func(pin uint16) wire.ICBMCh2Fragment
		// sender is who sends the proposal
		sender string
		want   bool
	}{
		{
			name:     "creator's proposal",
			proposal: func(pin uint16) wire.ICBMCh2Fragment { return arsProposal(cookie, arsTestIP, pin) },
			sender:   "alice",
			want:     true,
		},
		{
			name: "requester IP is the creator's own, as Kopete sends it",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, []byte{10, 0, 0, 5}))
				return frag
			},
			sender: "alice",
			want:   true,
		},
		{
			name:     "PIN of no session",
			proposal: func(pin uint16) wire.ICBMCh2Fragment { return arsProposal(cookie, arsTestIP, pin+1) },
			sender:   "alice",
		},
		{
			name: "no PIN",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Remove(wire.ICBMRdvTLVTagsPort)
				return frag
			},
			sender: "alice",
		},
		{
			name: "a second PIN",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, pin+1))
				return frag
			},
			sender: "alice",
		},
		{
			name: "the session's PIN twice",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, pin))
				return frag
			},
			sender: "alice",
		},
		{
			name: "PIN followed by another byte",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, []byte{byte(pin >> 8), byte(pin), 0}))
				return frag
			},
			sender: "alice",
		},
		{
			name: "one-byte PIN",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, []byte{byte(pin)}))
				return frag
			},
			sender: "alice",
		},
		{
			name: "another cookie",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				return arsProposal([8]byte{9, 9, 9, 9, 9, 9, 9, 9}, arsTestIP, pin)
			},
			sender: "alice",
		},
		{
			name:     "sender didn't create the session",
			proposal: func(pin uint16) wire.ICBMCh2Fragment { return arsProposal(cookie, arsTestIP, pin) },
			sender:   "carol",
		},
		{
			name: "proxy address isn't the server's",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				return arsProposal(cookie, [4]byte{203, 0, 113, 5}, pin)
			},
			sender: "alice",
		},
		{
			name: "a second proxy address that isn't the server's",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRdvIP, []byte{203, 0, 113, 5}))
				return frag
			},
			sender: "alice",
		},
		{
			name: "the server's proxy address twice",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRdvIP, arsTestIP[:]))
				return frag
			},
			sender: "alice",
		},
		{
			name: "no proxy address",
			proposal: func(pin uint16) wire.ICBMCh2Fragment {
				frag := arsProposal(cookie, arsTestIP, pin)
				frag.Remove(wire.ICBMRdvTLVTagsRdvIP)
				return frag
			},
			sender: "alice",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			senders := map[string]*state.SessionInstance{
				"alice": arsSignIn(sessionRetriever, "alice", "198.51.100.1"),
				"carol": arsSignIn(sessionRetriever, "carol", "198.51.100.3"),
			}
			s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
			pin := arsCreate(t, arsDial(t, s, "198.51.100.1:40000"), "alice", cookie)

			got := s.LinkARSRecipient(senders[tt.sender], state.NewIdentScreenName("bob"), tt.proposal(pin))
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("disabled proxy links no recipient", func(t *testing.T) {
		sessionRetriever := newMockSessionRetriever(t)
		alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
		s := NewARSServer(slog.Default(), false, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)

		assert.False(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("bob"), arsProposal(cookie, arsTestIP, 4321)))
	})

	t.Run("session stays with the first user it was proposed to", func(t *testing.T) {
		sessionRetriever := newMockSessionRetriever(t)
		alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
		s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
		pin := arsCreate(t, arsDial(t, s, "198.51.100.1:40000"), "alice", cookie)
		frag := arsProposal(cookie, arsTestIP, pin)

		assert.True(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("bob"), frag))
		assert.False(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("carol"), frag))
		assert.True(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("bob"), frag))
	})
}

func TestARSServer_join(t *testing.T) {
	cookie := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	tests := []struct {
		name string
		// proposed is whether alice proposes her session to bob
		proposed bool
		// joinAs, joinFrom and joinCookie describe the JOIN
		joinAs     string
		joinFrom   string
		joinCookie [8]byte
		wantJoined bool
	}{
		{
			name:       "the user the session was proposed to",
			proposed:   true,
			joinAs:     "Bob",
			joinFrom:   "198.51.100.2:40000",
			joinCookie: cookie,
			wantJoined: true,
		},
		{
			name:       "session not proposed to anyone",
			joinAs:     "bob",
			joinFrom:   "198.51.100.2:40000",
			joinCookie: cookie,
		},
		{
			name:       "another signed-on user",
			proposed:   true,
			joinAs:     "carol",
			joinFrom:   "198.51.100.3:40000",
			joinCookie: cookie,
		},
		{
			name:       "the recipient's name from another address",
			proposed:   true,
			joinAs:     "bob",
			joinFrom:   "198.51.100.3:40000",
			joinCookie: cookie,
		},
		{
			name:       "another cookie",
			proposed:   true,
			joinAs:     "bob",
			joinFrom:   "198.51.100.2:40000",
			joinCookie: [8]byte{9, 9, 9, 9, 9, 9, 9, 9},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
			arsSignIn(sessionRetriever, "bob", "198.51.100.2")
			arsSignIn(sessionRetriever, "carol", "198.51.100.3")
			s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)

			creator := arsDial(t, s, "198.51.100.1:40000")
			pin := arsCreate(t, creator, "alice", cookie)
			if tt.proposed {
				require.True(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("bob"), arsProposal(cookie, arsTestIP, pin)))
			}

			joiner, answer := arsJoin(t, s, tt.joinAs, tt.joinFrom, pin, tt.joinCookie)
			if !tt.wantJoined {
				assert.Equal(t, wire.ARSError, answer)
				if !tt.proposed {
					return
				}
				// a refused JOIN leaves the session for its recipient
				joiner, answer = arsJoin(t, s, "bob", "198.51.100.2:40000", pin, cookie)
			}
			require.Equal(t, wire.ARSReady, answer)
			frame, _ := arsRecv(t, creator)
			require.Equal(t, wire.ARSReady, frame.Type)

			for _, dir := range []struct{ from, to net.Conn }{{creator, joiner}, {joiner, creator}} {
				sent := []byte("OFT2 file data")
				_, err := dir.from.Write(sent)
				require.NoError(t, err)
				got := make([]byte, len(sent))
				_ = dir.to.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, err = io.ReadFull(dir.to, got)
				require.NoError(t, err)
				assert.Equal(t, sent, got)
			}
		})
	}
}

func TestARSServer_proposalTimeout(t *testing.T) {
	const proposalTimeout = 100 * time.Millisecond
	cookie := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}

	t.Run("session without a proposal ends", func(t *testing.T) {
		sessionRetriever := newMockSessionRetriever(t)
		arsSignIn(sessionRetriever, "alice", "198.51.100.1")
		s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
		s.limits.proposalTimeout = proposalTimeout

		creator := arsDial(t, s, "198.51.100.1:40000")
		arsCreate(t, creator, "alice", cookie)

		assert.Equal(t, wire.ARSErrAcceptPeriodTimeout, arsRecvError(t, creator))
		s.mu.Lock()
		defer s.mu.Unlock()
		assert.Empty(t, s.sessions)
	})

	t.Run("proposed session waits for its joiner", func(t *testing.T) {
		sessionRetriever := newMockSessionRetriever(t)
		alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
		s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
		s.limits.proposalTimeout = proposalTimeout

		creator := arsDial(t, s, "198.51.100.1:40000")
		pin := arsCreate(t, creator, "alice", cookie)
		require.True(t, s.LinkARSRecipient(alice, state.NewIdentScreenName("bob"), arsProposal(cookie, arsTestIP, pin)))

		_ = creator.SetReadDeadline(time.Now().Add(3 * proposalTimeout))
		_, err := creator.Read(make([]byte, 1))
		assert.ErrorIs(t, err, os.ErrDeadlineExceeded)
		s.mu.Lock()
		defer s.mu.Unlock()
		assert.Len(t, s.sessions, 1)
	})
}

func TestARSServer_serve_frameTooLong(t *testing.T) {
	s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), nil)
	conn := arsDial(t, s, "198.51.100.1:40000")

	require.NoError(t, wire.MarshalBE(wire.ARSFrameHeader{
		Length:  arsMaxFrameLength + 1,
		Version: wire.ARS,
		Type:    wire.ARSCreate,
	}, conn))

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := conn.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}

func TestARSServer_pendingLimits(t *testing.T) {
	type create struct {
		screenName  string
		from        string
		wantCreated bool
	}
	tests := []struct {
		name string
		// maxPending and maxPendingPerIP are the server's limits
		maxPending      int
		maxPendingPerIP int
		// creates are sent in order, and each session stays pending
		creates []create
	}{
		{
			name:            "sessions from one address",
			maxPending:      10,
			maxPendingPerIP: 2,
			creates: []create{
				{screenName: "alice", from: "198.51.100.1:40000", wantCreated: true},
				{screenName: "alice", from: "198.51.100.1:40001", wantCreated: true},
				{screenName: "alice", from: "198.51.100.1:40002"},
				{screenName: "bob", from: "198.51.100.2:40000", wantCreated: true},
			},
		},
		{
			name:            "sessions in all",
			maxPending:      2,
			maxPendingPerIP: 10,
			creates: []create{
				{screenName: "alice", from: "198.51.100.1:40000", wantCreated: true},
				{screenName: "bob", from: "198.51.100.2:40000", wantCreated: true},
				{screenName: "carol", from: "198.51.100.3:40000"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			arsSignIn(sessionRetriever, "alice", "198.51.100.1")
			arsSignIn(sessionRetriever, "bob", "198.51.100.2")
			arsSignIn(sessionRetriever, "carol", "198.51.100.3")
			s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
			s.limits.maxPending = tt.maxPending
			s.limits.maxPendingPerIP = tt.maxPendingPerIP

			for i, c := range tt.creates {
				conn := arsDial(t, s, c.from)
				cookie := [8]byte{byte(i)}
				if c.wantCreated {
					arsCreate(t, conn, c.screenName, cookie)
					continue
				}
				require.NoError(t, writeARSFrame(conn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: c.screenName, Cookie: cookie, Capability: arsCapabilityTLV()}))
				assert.Equal(t, wire.ARSErrBadRequest, arsRecvError(t, conn), "create %d", i)
			}
		})
	}
}

func TestARSServer_splicesPerUser(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
	bob := arsSignIn(sessionRetriever, "bob", "198.51.100.2")
	carol := arsSignIn(sessionRetriever, "carol", "198.51.100.3")
	s := NewARSServer(slog.Default(), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
	s.limits.maxSplicesPerUser = 1

	creator, _ := arsOpenSplice(t, s, alice, bob, [8]byte{1})

	// alice can't open another session
	conn := arsDial(t, s, "198.51.100.1:40001")
	require.NoError(t, writeARSFrame(conn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: "alice", Cookie: [8]byte{2}, Capability: arsCapabilityTLV()}))
	assert.Equal(t, wire.ARSErrBadRequest, arsRecvError(t, conn))

	// bob can't join another
	cookie := [8]byte{3}
	carolConn := arsDial(t, s, "198.51.100.3:40000")
	pin := arsCreate(t, carolConn, "carol", cookie)
	require.True(t, s.LinkARSRecipient(carol, bob.IdentScreenName(), arsProposal(cookie, arsTestIP, pin)))
	_, answer := arsJoin(t, s, "bob", "198.51.100.2:40001", pin, cookie)
	assert.Equal(t, wire.ARSError, answer)

	// the splice ending frees both users
	_ = creator.Close()
	assert.Eventually(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.splicesPerUser) == 0
	}, 2*time.Second, 10*time.Millisecond)
	_, answer = arsJoin(t, s, "bob", "198.51.100.2:40002", pin, cookie)
	assert.Equal(t, wire.ARSReady, answer)
	frame, _ := arsRecv(t, carolConn)
	assert.Equal(t, wire.ARSReady, frame.Type)
}

func TestSplice_limits(t *testing.T) {
	tests := []struct {
		name           string
		idleTimeout    time.Duration
		bytesPerSecond int
		// drive plays the two clients. done closes when the splice ends.
		drive     func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{})
		wantEnded error
		// wantCancel is whether the clients are sent a cancel.
		wantCancel bool
	}{
		{
			name:           "stream that isn't Direct IM or a file transfer",
			idleTimeout:    time.Minute,
			bytesPerSecond: 1 << 20,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				go func() { _, _ = peerA.Write([]byte("GET / HTTP/1.1\r\n")) }()
				_ = peerB.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := peerB.Read(make([]byte, 16))
				assert.Zero(t, n)
				assert.ErrorIs(t, err, io.EOF)
			},
			wantEnded: errARSNotRendezvous,
		},
		{
			name:           "neither client sends for the idle timeout",
			idleTimeout:    100 * time.Millisecond,
			bytesPerSecond: 1 << 20,
			drive:          func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {},
			wantEnded:      errARSIdle,
			wantCancel:     true,
		},
		{
			name:           "one client sending keeps the splice open",
			idleTimeout:    200 * time.Millisecond,
			bytesPerSecond: 1 << 20,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				go func() { _, _ = io.Copy(io.Discard, peerB) }()
				// peerB stays silent for three idle timeouts
				for range 12 {
					_, err := peerA.Write([]byte("OFT2"))
					require.NoError(t, err)
					time.Sleep(50 * time.Millisecond)
				}
				select {
				case <-done:
					t.Error("the splice ended while a client was sending")
				default:
				}
			},
			wantEnded:  errARSIdle,
			wantCancel: true,
		},
		{
			name:           "throughput stays at the limit",
			idleTimeout:    time.Minute,
			bytesPerSecond: 256 * 1024,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				// the first arsCopyBufferLen bytes pass at once, and the
				// 128 KB after them take half a second
				sent := append([]byte("OFT2"), make([]byte, arsCopyBufferLen+128*1024-4)...)
				start := time.Now()
				go func() { _, _ = peerA.Write(sent) }()
				got := make([]byte, len(sent))
				_ = peerB.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, err := io.ReadFull(peerB, got)
				require.NoError(t, err)
				assert.Equal(t, sent, got)
				assert.GreaterOrEqual(t, time.Since(start), 400*time.Millisecond)
				_ = peerA.Close()
			},
			wantEnded: io.EOF,
		},
		{
			name:           "a client stops reading while the other sends",
			idleTimeout:    200 * time.Millisecond,
			bytesPerSecond: 1 << 20,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				go func() { _, _ = io.Copy(io.Discard, peerA) }()
				go func() { _, _ = peerA.Write([]byte("OFT2")) }()
				// peerB keeps sending, but never reads what peerA sent
				for {
					if _, err := peerB.Write([]byte("ODC2")); err != nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			},
			wantEnded:  errARSStalled,
			wantCancel: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, peerA := net.Pipe()
			b, peerB := net.Pipe()
			defer func() { _ = peerA.Close() }()
			defer func() { _ = peerB.Close() }()

			var ended error
			var cancelled atomic.Bool
			p := testARSPipe(tt.idleTimeout, tt.bytesPerSecond)
			p.cancel = func() { cancelled.Store(true) }
			done := make(chan struct{})
			go func() {
				_, _, ended = p.splice(context.Background(), a, b)
				close(done)
			}()

			tt.drive(t, peerA, peerB, done)
			select {
			case <-done:
				assert.ErrorIs(t, ended, tt.wantEnded)
				assert.Equal(t, tt.wantCancel, cancelled.Load())
			case <-time.After(2 * time.Second):
				t.Fatal("splice kept running")
			}
		})
	}
}

// testARSPipe returns a pipe with no daily limit.
func testARSPipe(idleTimeout time.Duration, bytesPerSecond int) *arsPipe {
	return &arsPipe{
		idleTimeout: idleTimeout,
		limiter:     rate.NewLimiter(rate.Limit(bytesPerSecond), arsCopyBufferLen),
		chargeA:     func(int) error { return nil },
		chargeB:     func(int) error { return nil },
		cancel:      func() {},
	}
}

func TestARSServer_dailyLimit(t *testing.T) {
	const limit = 100 * 1024

	// send has from write size bytes and to read them, and reports whether
	// they arrived
	send := func(from, to net.Conn, size int) bool {
		sent := append([]byte("OFT2"), make([]byte, size-4)...)
		go func() { _, _ = from.Write(sent) }()
		_ = to.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := io.ReadFull(to, make([]byte, size))
		return err == nil
	}
	// newServer returns a proxy with four users signed on and a daily limit
	// of limit bytes, with days read from now.
	newServer := func(t *testing.T, limit, uncounted int64, now func() time.Time) (s *ARSServer, alice, bob, carol, dave *state.SessionInstance) {
		sessionRetriever := newMockSessionRetriever(t)
		alice = arsSignIn(sessionRetriever, "alice", "198.51.100.1")
		bob = arsSignIn(sessionRetriever, "bob", "198.51.100.2")
		carol = arsSignIn(sessionRetriever, "carol", "198.51.100.3")
		dave = arsSignIn(sessionRetriever, "dave", "198.51.100.4")
		s = NewARSServer(slog.Default(), true, testARSDetectTimeout, state.NewTransferQuota(limit, now), sessionRetriever)
		s.limits.uncountedBytes = uncounted
		s.cancelWait = 0
		return s, alice, bob, carol, dave
	}

	t.Run("a splice ends when its bytes take the sender over the limit", func(t *testing.T) {
		s, alice, bob, _, _ := newServer(t, limit, 0, time.Now)

		creator, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
		assert.True(t, send(creator, joiner, 60*1024))
		assert.True(t, send(joiner, creator, 60*1024), "what alice sent doesn't count against bob")
		assert.False(t, send(joiner, creator, 60*1024))
	})

	t.Run("bytes count across the sender's splices", func(t *testing.T) {
		s, alice, bob, carol, _ := newServer(t, limit, 0, time.Now)

		// alice sends 60 KB to bob, then can't send 60 KB more to carol,
		// whichever of them opened the session
		creator, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
		assert.True(t, send(creator, joiner, 60*1024))
		creator, joiner = arsOpenSplice(t, s, carol, alice, [8]byte{2})
		assert.False(t, send(joiner, creator, 60*1024))

		// bob, who received alice's 60 KB, has the whole limit left
		creator, joiner = arsOpenSplice(t, s, bob, carol, [8]byte{3})
		assert.True(t, send(creator, joiner, 60*1024))
	})

	t.Run("a user at the limit receives, and sends the uncounted bytes of each splice", func(t *testing.T) {
		s, alice, _, _, dave := newServer(t, limit, 1024, time.Now)
		require.True(t, s.quota.Charge(alice.IdentScreenName(), limit))

		// alice joins a session and opens one
		for i, users := range [][2]*state.SessionInstance{{dave, alice}, {alice, dave}} {
			creator, joiner := arsOpenSplice(t, s, users[0], users[1], [8]byte{byte(i + 1)})
			aliceConn, daveConn := joiner, creator
			if users[0] == alice {
				aliceConn, daveConn = creator, joiner
			}
			assert.True(t, send(daveConn, aliceConn, 40*1024))
			assert.True(t, send(aliceConn, daveConn, 512))
			assert.True(t, send(aliceConn, daveConn, 512))
			assert.False(t, send(aliceConn, daveConn, 512))
		}
	})

	t.Run("the limit starts over the next day", func(t *testing.T) {
		var day atomic.Int64
		s, alice, bob, _, _ := newServer(t, limit, 0, func() time.Time {
			return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).AddDate(0, 0, int(day.Load()))
		})

		creator, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
		assert.True(t, send(creator, joiner, 60*1024))
		assert.False(t, send(creator, joiner, 60*1024))

		day.Store(1)
		creator, joiner = arsOpenSplice(t, s, alice, bob, [8]byte{2})
		assert.True(t, send(creator, joiner, 60*1024))
	})

	t.Run("0 means no limit", func(t *testing.T) {
		s, alice, bob, _, _ := newServer(t, 0, 0, time.Now)

		creator, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
		for range 4 {
			assert.True(t, send(creator, joiner, 60*1024))
		}
	})
}

// A splice that a limit cuts short sends both clients a cancel, and stays
// open until the cancel has had cancelWait to arrive.
func TestARSServer_cancelOnLimit(t *testing.T) {
	tests := []struct {
		name  string
		tweak func(s *ARSServer)
		// send has the creator send on its connection.
		send func(creator net.Conn)
	}{
		{
			name: "daily limit",
			tweak: func(s *ARSServer) {
				s.quota = state.NewTransferQuota(16*1024, time.Now)
				s.limits.uncountedBytes = 0
			},
			send: func(creator net.Conn) {
				go func() { _, _ = creator.Write(append([]byte("OFT2"), make([]byte, 64*1024)...)) }()
			},
		},
		{
			name:  "idle",
			tweak: func(s *ARSServer) { s.limits.fileIdleTimeout = 50 * time.Millisecond },
			send:  func(creator net.Conn) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
			bob := arsSignIn(sessionRetriever, "bob", "198.51.100.2")
			s := NewARSServer(slog.New(slog.DiscardHandler), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
			s.cancelWait = 300 * time.Millisecond
			tt.tweak(s)
			cookie := [8]byte{1}
			creator, joiner := arsOpenSplice(t, s, alice, bob, cookie)
			go func() { _, _ = io.Copy(io.Discard, joiner) }()
			tt.send(creator)

			arsRendezvousCancel(t, alice, "bob", cookie)
			arsRendezvousCancel(t, bob, "alice", cookie)
			require.NoError(t, creator.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
			_, err := creator.Read(make([]byte, 1))
			assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "the splice stays open after the cancel")
			require.NoError(t, creator.SetReadDeadline(time.Now().Add(2*time.Second)))
			_, err = creator.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF, "the splice closes after the cancel")
		})
	}
}

// TestARSServer_sessionCleanup ends sessions every way they can end and
// checks that each leaves no session, splice or goroutine behind.
func TestARSServer_sessionCleanup(t *testing.T) {
	const aliceAddr, bobAddr = "198.51.100.1:40000", "198.51.100.2:40000"
	join := wire.ARSEventJoin{ScreenName: "bob", Capability: arsCapabilityTLV()}
	// propose opens a session as alice and proposes it to bob.
	propose := func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance, cookie [8]byte) (net.Conn, uint16) {
		conn := arsDial(t, s, aliceAddr)
		pin := arsCreate(t, conn, "alice", cookie)
		require.True(t, s.LinkARSRecipient(alice, bob.IdentScreenName(), arsProposal(cookie, arsTestIP, pin)))
		return conn, pin
	}

	tests := []struct {
		name string
		// tweak sets the limits s runs with.
		tweak  func(s *ARSServer)
		rounds int
		// run ends sessions on s. The proxy has to clean up after it without
		// the connections run leaves open being closed.
		run func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance)
	}{
		{
			name:   "creator hangs up before its proposal",
			rounds: 50,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				conn := arsDial(t, s, aliceAddr)
				arsCreate(t, conn, "alice", [8]byte{1})
				_ = conn.Close()
			},
		},
		{
			name:   "creator hangs up without reading CREATED",
			rounds: 50,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				conn := arsDial(t, s, aliceAddr)
				require.NoError(t, writeARSFrame(conn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: "alice", Cookie: [8]byte{1}, Capability: arsCapabilityTLV()}))
				_ = conn.Close()
			},
		},
		{
			name:   "creator hangs up after its proposal",
			rounds: 50,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				conn, _ := propose(t, s, alice, bob, [8]byte{1})
				_ = conn.Close()
			},
		},
		{
			name:   "no proposal arrives",
			tweak:  func(s *ARSServer) { s.limits.proposalTimeout = 50 * time.Millisecond },
			rounds: 4,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				conn := arsDial(t, s, aliceAddr)
				arsCreate(t, conn, "alice", [8]byte{1})
				assert.Equal(t, wire.ARSErrAcceptPeriodTimeout, arsRecvError(t, conn))
			},
		},
		{
			name:   "join refused, then the creator hangs up",
			rounds: 20,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				cookie := [8]byte{1}
				conn, pin := propose(t, s, alice, bob, cookie)
				_, answer := arsJoin(t, s, "bob", bobAddr, pin, [8]byte{9})
				assert.Equal(t, wire.ARSError, answer)
				_, answer = arsJoin(t, s, "alice", aliceAddr, pin, cookie)
				assert.Equal(t, wire.ARSError, answer)
				_ = conn.Close()
			},
		},
		{
			name:   "creator closes the splice",
			rounds: 50,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				creator, _ := arsOpenSplice(t, s, alice, bob, [8]byte{1})
				_ = creator.Close()
			},
		},
		{
			name:   "joiner closes the splice",
			rounds: 50,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				_, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
				_ = joiner.Close()
			},
		},
		{
			name:   "a user splices with itself",
			rounds: 20,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				_, joiner := arsOpenSplice(t, s, alice, alice, [8]byte{1})
				_ = joiner.Close()
			},
		},
		{
			name:   "three splices at once",
			rounds: 10,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				var creators []net.Conn
				for i := range 3 {
					creator, _ := arsOpenSplice(t, s, alice, bob, [8]byte{1, byte(i)})
					creators = append(creators, creator)
				}
				s.mu.Lock()
				assert.Equal(t, 3, s.splicesPerUser[alice.IdentScreenName()])
				assert.Equal(t, 3, s.splicesPerUser[bob.IdentScreenName()])
				s.mu.Unlock()
				for _, creator := range creators {
					_ = creator.Close()
				}
			},
		},
		{
			name:   "splice carries something other than rendezvous frames",
			rounds: 20,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				creator, _ := arsOpenSplice(t, s, alice, bob, [8]byte{1})
				_, err := creator.Write([]byte("JUNK"))
				require.NoError(t, err)
			},
		},
		{
			name:   "splice goes idle",
			tweak:  func(s *ARSServer) { s.limits.fileIdleTimeout = 50 * time.Millisecond },
			rounds: 4,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				arsOpenSplice(t, s, alice, bob, [8]byte{1})
				arsRendezvousCancel(t, alice, "bob", [8]byte{1})
				arsRendezvousCancel(t, bob, "alice", [8]byte{1})
			},
		},
		{
			name:   "joiner stops reading",
			tweak:  func(s *ARSServer) { s.limits.fileIdleTimeout = 100 * time.Millisecond },
			rounds: 4,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				creator, _ := arsOpenSplice(t, s, alice, bob, [8]byte{1})
				go func() { _, _ = creator.Write(append([]byte("OFT2"), make([]byte, 64*1024)...)) }()
				arsRendezvousCancel(t, alice, "bob", [8]byte{1})
				arsRendezvousCancel(t, bob, "alice", [8]byte{1})
			},
		},
		{
			name:   "sender reaches the daily limit",
			tweak:  func(s *ARSServer) { s.quota = state.NewTransferQuota(16*1024, time.Now) },
			rounds: 4,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				creator, joiner := arsOpenSplice(t, s, alice, bob, [8]byte{1})
				go func() { _, _ = creator.Write(append([]byte("OFT2"), make([]byte, 256*1024)...)) }()
				go func() { _, _ = io.Copy(io.Discard, joiner) }()
				arsRendezvousCancel(t, alice, "bob", [8]byte{1})
				arsRendezvousCancel(t, bob, "alice", [8]byte{1})
			},
		},
		{
			name:   "server shuts down",
			rounds: 4,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				create := func(cookie [8]byte) (net.Conn, uint16) {
					conn := arsDialContext(ctx, t, s, aliceAddr)
					return conn, arsCreate(t, conn, "alice", cookie)
				}
				// a session without a proposal, one with, and a splice
				create([8]byte{1})
				_, pin := create([8]byte{2})
				require.True(t, s.LinkARSRecipient(alice, bob.IdentScreenName(), arsProposal([8]byte{2}, arsTestIP, pin)))
				creator, pin := create([8]byte{3})
				require.True(t, s.LinkARSRecipient(alice, bob.IdentScreenName(), arsProposal([8]byte{3}, arsTestIP, pin)))
				joiner := arsDialContext(ctx, t, s, bobAddr)
				join := join
				join.PIN, join.Cookie = pin, [8]byte{3}
				require.NoError(t, writeARSFrame(joiner, wire.ARSJoin, join))
				for _, conn := range []net.Conn{joiner, creator} {
					frame, _ := arsRecv(t, conn)
					require.Equal(t, wire.ARSReady, frame.Type)
				}
			},
		},
		{
			name:   "join races the creator hanging up",
			rounds: 300,
			run: func(t *testing.T, s *ARSServer, alice, bob *state.SessionInstance) {
				cookie := [8]byte{1}
				creator, pin := propose(t, s, alice, bob, cookie)
				joiner := arsDial(t, s, bobAddr)
				join := join
				join.PIN, join.Cookie = pin, cookie
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_ = writeARSFrame(joiner, wire.ARSJoin, join)
				}()
				go func() {
					defer wg.Done()
					_ = creator.Close()
				}()
				wg.Wait()
				// the proxy answers the JOIN either way, then hangs up
				_ = joiner.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, err := io.Copy(io.Discard, joiner)
				assert.NoError(t, err)
			},
		},
	}

	goroutines := runtime.NumGoroutine()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			alice := arsSignIn(sessionRetriever, "alice", "198.51.100.1")
			bob := arsSignIn(sessionRetriever, "bob", "198.51.100.2")
			s := NewARSServer(slog.New(slog.DiscardHandler), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)
			s.cancelWait = 0
			if tt.tweak != nil {
				tt.tweak(s)
			}
			for range tt.rounds {
				tt.run(t, s, alice, bob)
				require.Eventually(t, func() bool {
					s.mu.Lock()
					defer s.mu.Unlock()
					return len(s.sessions) == 0 && len(s.splicesPerUser) == 0
				}, 5*time.Second, 2*time.Millisecond, "sessions or splices left behind")
			}
		})
	}

	// assert.Eventually would add goroutines of its own to the count
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > goroutines && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), goroutines, "goroutines left behind")
}

// arsPanicConn is a connection whose Write panics.
type arsPanicConn struct {
	net.Conn
}

func (arsPanicConn) Write([]byte) (int, error) {
	panic("write failed")
}

func TestARSServer_serveCreator_panic(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	arsSignIn(sessionRetriever, "alice", "198.51.100.1")
	s := NewARSServer(slog.New(slog.DiscardHandler), true, testARSDetectTimeout, unlimitedQuota(), sessionRetriever)

	clientConn, serverConn := net.Pipe()
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()
	conn := fakeConn{Conn: arsPanicConn{Conn: serverConn}, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.1:40000"))}
	go func() {
		_ = writeARSFrame(clientConn, wire.ARSCreate, wire.ARSEventCreate{ScreenName: "alice", Cookie: [8]byte{1}, Capability: arsCapabilityTLV()})
	}()

	// the proxy panics as it sends CREATED, with the session in its table
	assert.Panics(t, func() { s.serve(context.Background(), newBufferedConn(conn), arsTestEndpoint) })
	assert.Empty(t, s.sessions)
}
