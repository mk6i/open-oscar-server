package relay

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func startServer(t *testing.T, sessionRetriever SessionRetriever, tweak func(*Server)) (string, *Server) {
	t.Helper()
	return startListener(t, sessionRetriever, false, tweak)
}

// startListener starts a server on a listener that, with proxyProtocol set,
// expects a PROXY protocol header on each connection.
func startListener(t *testing.T, sessionRetriever SessionRetriever, proxyProtocol bool, tweak func(*Server)) (string, *Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := newTestServer(sessionRetriever, discardLogger())
	if tweak != nil {
		tweak(srv)
	}
	srv.listenWg.Add(1)
	go srv.acceptLoop(ln, proxyProtocol)
	t.Cleanup(func() {
		_ = ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return ln.Addr().String(), srv
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func counterOffer(t *testing.T, instance *state.SessionInstance) wire.ICBMCh2Fragment {
	t.Helper()
	select {
	case msg := <-instance.ReceiveMessage():
		body := msg.Body.(wire.SNAC_0x04_0x07_ICBMChannelMsgToClient)
		assert.Equal(t, wire.ICBMChannelRendezvous, body.ChannelID)
		data, _ := body.Bytes(wire.ICBMTLVData)
		frag := wire.ICBMCh2Fragment{}
		require.NoError(t, wire.UnmarshalBE(&frag, bytes.NewReader(data)))
		assert.Equal(t, wire.ICBMRdvMessagePropose, frag.Type)
		seq, _ := frag.Uint16BE(wire.ICBMRdvTLVTagsSeqNum)
		require.Equal(t, uint16(2), seq)
		return frag
	case <-time.After(time.Second):
		t.Fatal("no counter-offer")
	}
	return wire.ICBMCh2Fragment{}
}

// rendezvousCancel reads the cancel for the rendezvous under cookie that the
// relay sends instance, as from the user named from.
func rendezvousCancel(t *testing.T, instance *state.SessionInstance, from string, cookie [8]byte) {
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

func expectBytes(t *testing.T, conn net.Conn, want string) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	b := make([]byte, len(want))
	_, err := io.ReadFull(conn, b)
	require.NoError(t, err)
	assert.Equal(t, want, string(b))
}

// expectClosed checks that the server closes conn without writing to it.
func expectClosed(t *testing.T, conn net.Conn) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	n, err := conn.Read(make([]byte, 1))
	assert.Zero(t, n)
	var netErr net.Error
	if assert.Error(t, err) {
		assert.False(t, errors.As(err, &netErr) && netErr.Timeout(), "still open")
	}
}

// hold has recipient accept the offer with cookie, as clients other than
// AIM 4.1 do.
func hold(t *testing.T, srv *Server, recipient, offerer *state.SessionInstance, cookie [8]byte) {
	t.Helper()
	accept := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie}
	require.True(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept))
}

func odcHeader(cookie [8]byte) []byte {
	b := make([]byte, 20)
	copy(b, "ODC2")
	copy(b[12:], cookie[:])
	return b
}

func oftHeader(cookie [8]byte) []byte {
	b := make([]byte, 256)
	copy(b, "OFT2")
	copy(b[8:], cookie[:])
	return b
}

func exchange(t *testing.T, a, b net.Conn) {
	t.Helper()
	_, err := a.Write([]byte("ODC2"))
	require.NoError(t, err)
	expectBytes(t, b, "ODC2")
	_, err = b.Write([]byte("OFT2"))
	require.NoError(t, err)
	expectBytes(t, a, "OFT2")
}

func TestServer_serve(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	cookie := [8]byte{1}

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	recipient := dial(t, addr)
	counter := counterOffer(t, offerer)
	assert.Equal(t, cookie, counter.Cookie)
	assertServerAddress(t, counter)

	sender := dial(t, addr)
	exchange(t, recipient, sender)

	// one side closing ends the other
	require.NoError(t, sender.Close())
	_, err := recipient.Read(make([]byte, 1))
	assert.Error(t, err)
}

func TestServer_serve_earlyBytes(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	accepter := signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{2}, wire.CapFileTransfer))
	require.True(t, ok)
	hold(t, srv, accepter, offerer, [8]byte{2})

	recipient := dial(t, addr)
	counterOffer(t, offerer)
	_, err := recipient.Write([]byte("OFT2"))
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)

	sender := dial(t, addr)
	expectBytes(t, sender, "OFT2")
}

func TestServer_serve_unknownAddress(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	signIn(sessionRetriever, "recipient", "203.0.113.2")
	addr, srv := startServer(t, sessionRetriever, nil)
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{3}, wire.CapDirectICBM))
	require.True(t, ok)

	conn := dial(t, addr)
	_, err := conn.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	assert.Empty(t, offerer.ReceiveMessage())
}

func TestServer_serve_firstSideLeaves(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	cookie := [8]byte{4}
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	recipient := dial(t, addr)
	counterOffer(t, offerer)
	require.NoError(t, recipient.Close())

	require.Eventually(t, func() bool {
		_, err := srv.registry.lookup(cookie)
		return err != nil
	}, time.Second, 5*time.Millisecond)
}

func TestServer_serve_offererTimeout(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, func(s *Server) { s.offererTimeout = 20 * time.Millisecond })
	cookie := [8]byte{5}
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	recipient := dial(t, addr)
	counterOffer(t, offerer)
	_, err := recipient.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	_, err = srv.registry.lookup(cookie)
	assert.ErrorIs(t, err, errNoSession)
}

func TestServer_serve_cancel(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	cookie := [8]byte{6}
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	recipient := dial(t, addr)
	counterOffer(t, offerer)
	cancel := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageCancel, Cookie: cookie, Capability: wire.CapDirectICBM}
	srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), cancel)
	_, err := recipient.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
}

func TestServer_serve_recipientInstances(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
	moved := recipient.Session().AddInstance()
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 5190)
	moved.SetRemoteAddr(&addr)
	relayAddr, srv := startServer(t, sessionRetriever, nil)

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{7}, wire.CapDirectICBM))
	require.True(t, ok)

	dial(t, relayAddr)
	counterOffer(t, offerer)
}

func TestServer_serve_offererInstance(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	elsewhere := signIn(sessionRetriever, "offerer", "203.0.113.2")
	offerer := elsewhere.Session().AddInstance()
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 5190)
	offerer.SetRemoteAddr(&addr)
	signIn(sessionRetriever, "recipient", "127.0.0.1")
	relayAddr, srv := startServer(t, sessionRetriever, nil)

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{8}, wire.CapDirectICBM))
	require.True(t, ok)
	recipient := dial(t, relayAddr)
	counterOffer(t, offerer)
	assert.Empty(t, elsewhere.ReceiveMessage())

	sender := dial(t, relayAddr)
	exchange(t, recipient, sender)
}

func TestServer_serve_cookie(t *testing.T) {
	tests := []struct {
		name       string
		capability [16]byte
		header     func([8]byte) []byte
	}{
		{name: "Direct IM", capability: wire.CapDirectICBM, header: odcHeader},
		{name: "Send File", capability: wire.CapFileTransfer, header: oftHeader},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			older := signIn(sessionRetriever, "older", "127.0.0.1")
			offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
			accepter := signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(older, state.NewIdentScreenName("recipient"), directOffer([8]byte{1}, tt.capability))
			require.True(t, ok)
			cookie := [8]byte{2}
			_, ok = srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, tt.capability))
			require.True(t, ok)

			// the recipient sends its cookie, then accepts, as Pidgin does
			recipient := dial(t, addr)
			_, err := recipient.Write(tt.header(cookie))
			require.NoError(t, err)
			hold(t, srv, accepter, offerer, cookie)
			counterOffer(t, offerer)
			assert.Empty(t, older.ReceiveMessage(), "the cookie names the session, not the address")

			sender := dial(t, addr)
			expectBytes(t, sender, string(tt.header(cookie)))
		})
	}
}

// A recipient that sends its cookie waits for its accept to reach the server.
func TestServer_serve_cookieBeforeAccept(t *testing.T) {
	cookie := [8]byte{1}
	tests := []struct {
		name string
		// acceptWait, if set, replaces the server's.
		acceptWait time.Duration
		// then follows the cookie. other is the recipient's instance on
		// another address.
		then       func(srv *Server, offerer, recipient, other *state.SessionInstance)
		wantPaired bool
	}{
		{
			name: "the accept follows",
			then: func(srv *Server, offerer, recipient, other *state.SessionInstance) {
				require.True(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie}))
			},
			wantPaired: true,
		},
		{
			name:       "no accept",
			acceptWait: 50 * time.Millisecond,
			then:       func(srv *Server, offerer, recipient, other *state.SessionInstance) {},
		},
		{
			name: "the offer is cancelled",
			then: func(srv *Server, offerer, recipient, other *state.SessionInstance) {
				srv.RefuseRendezvous(binary.BigEndian.Uint64(cookie[:]))
			},
		},
		{
			name: "another instance accepts",
			then: func(srv *Server, offerer, recipient, other *state.SessionInstance) {
				require.True(t, srv.HoldRendezvous(other, offerer.IdentScreenName(), wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie}))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
			other := recipient.Session().AddInstance()
			otherAddr := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.2"), 5190)
			other.SetRemoteAddr(&otherAddr)
			addr, srv := startServer(t, sessionRetriever, func(s *Server) {
				if tt.acceptWait > 0 {
					s.acceptWait = tt.acceptWait
				}
			})
			_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
			require.True(t, ok)

			conn := dial(t, addr)
			_, err := conn.Write(oftHeader(cookie))
			require.NoError(t, err)
			time.Sleep(20 * time.Millisecond)
			assert.Empty(t, offerer.ReceiveMessage(), "no counter-offer before the accept")
			tt.then(srv, offerer, recipient, other)

			if tt.wantPaired {
				counterOffer(t, offerer)
				return
			}
			expectClosed(t, conn)
			assert.Empty(t, offerer.ReceiveMessage())
		})
	}
}

func TestServer_serve_cookieRefused(t *testing.T) {
	tests := []struct {
		name        string
		offererIP   string
		recipientIP string
		header      []byte
	}{
		{
			name:        "unknown cookie",
			offererIP:   "127.0.0.1",
			recipientIP: "127.0.0.1",
			header:      odcHeader([8]byte{4}),
		},
		{
			name:        "address the session doesn't expect",
			offererIP:   "203.0.113.1",
			recipientIP: "203.0.113.2",
			header:      oftHeader([8]byte{3}),
		},
		{
			name:        "offerer's address before the recipient arrives",
			offererIP:   "127.0.0.1",
			recipientIP: "203.0.113.2",
			header:      odcHeader([8]byte{3}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", tt.offererIP)
			signIn(sessionRetriever, "recipient", tt.recipientIP)
			addr, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{3}, wire.CapDirectICBM))
			require.True(t, ok)

			conn := dial(t, addr)
			_, err := conn.Write(tt.header)
			require.NoError(t, err)
			expectClosed(t, conn)
			assert.Empty(t, offerer.ReceiveMessage())
		})
	}
}

// A silent client takes the offer it accepted, not another waiting for its
// address.
func TestServer_serve_accepted(t *testing.T) {
	tests := []struct {
		name        string
		other       [16]byte
		capability  [16]byte
		acceptFirst bool
	}{
		{name: "Direct IM", other: wire.CapDirectICBM, capability: wire.CapDirectICBM, acceptFirst: true},
		{name: "Send File", other: wire.CapFileTransfer, capability: wire.CapFileTransfer, acceptFirst: true},
		{name: "Get File beside a Direct IM", other: wire.CapDirectICBM, capability: wire.CapFileSharing, acceptFirst: true},
		{name: "accept just after the dial", other: wire.CapDirectICBM, capability: wire.CapDirectICBM},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			stranger := signIn(sessionRetriever, "stranger", "203.0.113.66")
			friend := signIn(sessionRetriever, "friend", "203.0.113.1")
			recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(stranger, state.NewIdentScreenName("recipient"), directOffer([8]byte{1}, tt.other))
			require.True(t, ok)
			_, ok = srv.BrokerRendezvous(friend, state.NewIdentScreenName("recipient"), directOffer([8]byte{2}, tt.capability))
			require.True(t, ok)

			if tt.acceptFirst {
				hold(t, srv, recipient, friend, [8]byte{2})
			}
			dial(t, addr)
			if !tt.acceptFirst {
				time.Sleep(20 * time.Millisecond)
				hold(t, srv, recipient, friend, [8]byte{2})
			}
			counterOffer(t, friend)
			assert.Empty(t, stranger.ReceiveMessage())
		})
	}
}

// With more than one offer ready at its address, a client's cookie picks.
func TestServer_serve_cookieTwoReady(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	older := signIn(sessionRetriever, "older", "203.0.113.1")
	newer := signIn(sessionRetriever, "newer", "203.0.113.2")
	recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	for i, offerer := range []*state.SessionInstance{older, newer} {
		cookie := [8]byte{byte(i + 1)}
		_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
		require.True(t, ok)
		hold(t, srv, recipient, offerer, cookie)
	}

	conn := dial(t, addr)
	_, err := conn.Write(odcHeader([8]byte{2}))
	require.NoError(t, err)
	counterOffer(t, newer)
	assert.Empty(t, older.ReceiveMessage())
}

// AIM 4.1 dials for a Direct IM without sending an accept.
func TestServer_serve_silentDial(t *testing.T) {
	tests := []struct {
		name   string
		offers [][16]byte
		first  []byte
		paired bool
	}{
		{name: "one Direct IM", offers: [][16]byte{wire.CapDirectICBM}, paired: true},
		{name: "one Direct IM, zero cookie", offers: [][16]byte{wire.CapDirectICBM}, first: odcHeader([8]byte{}), paired: true},
		{name: "two Direct IMs", offers: [][16]byte{wire.CapDirectICBM, wire.CapDirectICBM}},
		{name: "a Direct IM and a file", offers: [][16]byte{wire.CapDirectICBM, wire.CapFileTransfer}},
		{name: "one Send File", offers: [][16]byte{wire.CapFileTransfer}},
		{name: "one Get File", offers: [][16]byte{wire.CapFileSharing}},
		{name: "one Send File, zero cookie", offers: [][16]byte{wire.CapFileTransfer}, first: oftHeader([8]byte{})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, nil)
			for i, capability := range tt.offers {
				_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{byte(i + 1)}, capability))
				require.True(t, ok)
			}

			conn := dial(t, addr)
			if tt.first != nil {
				_, err := conn.Write(tt.first)
				require.NoError(t, err)
			}
			if tt.paired {
				counterOffer(t, offerer)
				return
			}
			expectClosed(t, conn)
			assert.Empty(t, offerer.ReceiveMessage())
		})
	}
}

// Bytes that open neither a Direct IM nor a file transfer, such as a client
// signing on to the wrong session, end the relay before they reach the other
// side.
func TestServer_serve_firstBytes(t *testing.T) {
	flap := []byte{0x2a, 0x01, 0x00, 0x04, 0x00, 0x00}
	tests := []struct {
		name        string
		firstSpeaks bool
	}{
		{name: "first side", firstSpeaks: true},
		{name: "second side"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
			accepter := signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{1}, wire.CapDirectICBM))
			require.True(t, ok)
			hold(t, srv, accepter, offerer, [8]byte{1})

			recipient := dial(t, addr)
			counterOffer(t, offerer)
			var speaker, listener net.Conn
			if tt.firstSpeaks {
				speaker = recipient
				_, err := speaker.Write(flap)
				require.NoError(t, err)
				time.Sleep(20 * time.Millisecond)
				listener = dial(t, addr)
			} else {
				listener = recipient
				speaker = dial(t, addr)
				_, err := speaker.Write(flap)
				require.NoError(t, err)
			}
			expectClosed(t, listener)
			expectClosed(t, speaker)
		})
	}
}

// writeSizes records the size of each write.
type writeSizes struct {
	net.Conn
	mu    sync.Mutex
	sizes []int
	data  bytes.Buffer
}

func (w *writeSizes) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(b) > 0 {
		w.sizes = append(w.sizes, len(b))
	}
	return w.data.Write(b)
}

func (w *writeSizes) SetWriteDeadline(time.Time) error {
	return nil
}

// testPipe returns a pipe with no daily limit.
func testPipe(idleTimeout time.Duration, bytesPerSecond int, evenWrites bool) *pipe {
	return &pipe{
		idleTimeout: idleTimeout,
		evenWrites:  evenWrites,
		limiter:     rate.NewLimiter(rate.Limit(bytesPerSecond), copyBufferLen),
		chargeA:     func(int) error { return nil },
		chargeB:     func(int) error { return nil },
		cancel:      func() {},
	}
}

func Test_pipe_evenWrites(t *testing.T) {
	src, feed := net.Pipe()
	defer func() { _ = src.Close() }()
	dst := &writeSizes{}
	p := testPipe(time.Minute, 1<<20, true)
	p.active.Store(time.Now().UnixNano())
	done := make(chan int64)
	go func() {
		n, _ := p.copy(context.Background(), dst, src, p.chargeA)
		done <- n
	}()

	for _, chunk := range []string{"OFT2", "abc", "de", "f", "ghi"} {
		_, err := feed.Write([]byte(chunk))
		require.NoError(t, err)
	}
	time.Sleep(2 * evenWriteWait) // a pause gives up the wait for the next byte
	dst.mu.Lock()
	beforePause := len(dst.sizes)
	dst.mu.Unlock()
	_, err := feed.Write([]byte("jk"))
	require.NoError(t, err)
	require.NoError(t, feed.Close())

	assert.Equal(t, int64(15), <-done)
	assert.Equal(t, "OFT2abcdefghijk", dst.data.String())
	require.GreaterOrEqual(t, beforePause, 2)
	for _, size := range dst.sizes[:beforePause-1] {
		assert.Zero(t, size%2, "sizes %v", dst.sizes)
	}
}

// tcpPair returns both ends of a loopback connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	client := dial(t, ln.Addr().String())
	conn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn, client
}

func Test_pipe_splice(t *testing.T) {
	tests := []struct {
		name    string
		files   bool
		sent    string
		relayed bool
	}{
		{name: "Direct IM", sent: "ODC2hello", relayed: true},
		{name: "file", files: true, sent: "OFT2hello", relayed: true},
		{name: "FLAP", sent: "*\x01\x00\x04hello"},
		{name: "FLAP to a file holder", files: true, sent: "*\x01\x00\x04hello"},
		{name: "file frame in a Direct IM", sent: "OFT2hello", relayed: true},
		{name: "too short", sent: "OD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, aPeer := tcpPair(t)
			b, bPeer := tcpPair(t)
			done := make(chan [2]int64)
			go func() {
				ab, ba, _ := testPipe(time.Minute, 1<<20, tt.files).splice(context.Background(), a, b)
				done <- [2]int64{ab, ba}
			}()

			go func() {
				_, _ = aPeer.Write([]byte(tt.sent))
				if len(tt.sent) < 4 {
					_ = aPeer.Close()
				}
			}()
			if tt.relayed {
				expectBytes(t, bPeer, tt.sent)
				require.NoError(t, aPeer.Close())
				assert.Equal(t, [2]int64{int64(len(tt.sent)), 0}, <-done)
				return
			}
			expectClosed(t, bPeer)
			assert.Equal(t, [2]int64{0, 0}, <-done)
		})
	}
}

func TestServer_serve_evenFileWrites(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
	accepter := signIn(sessionRetriever, "recipient", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{10}, wire.CapFileTransfer))
	require.True(t, ok)
	hold(t, srv, accepter, offerer, [8]byte{10})

	recipient := dial(t, addr)
	counterOffer(t, offerer)
	sender := dial(t, addr)

	_, err := sender.Write([]byte("OFT2odd"))
	require.NoError(t, err)
	expectBytes(t, recipient, "OFT2odd") // the last byte gets through once the wait ends
	exchange(t, sender, recipient)
}

// A recipient arriving for a relay that would take a user over its relays is
// turned away before the offerer is asked to dial.
func TestServer_serve_relaysPerUser(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	// the offerer isn't on loopback, so only recipients connect
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	carol := signIn(sessionRetriever, "carol", "127.0.0.1")
	dave := signIn(sessionRetriever, "dave", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, func(s *Server) { s.limits.maxRelaysPerUser = 1 })
	// connect has recipient dial and accept the offer under cookie
	connect := func(recipient *state.SessionInstance, cookie [8]byte) net.Conn {
		conn := dial(t, addr)
		_, err := conn.Write(odcHeader(cookie))
		require.NoError(t, err)
		hold(t, srv, recipient, offerer, cookie)
		return conn
	}
	for i, name := range []string{"carol", "dave"} {
		_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName(name), directOffer([8]byte{byte(i + 1)}, wire.CapDirectICBM))
		require.True(t, ok)
	}

	connect(carol, [8]byte{1})
	counterOffer(t, offerer)

	expectClosed(t, connect(dave, [8]byte{2}))
	assert.Empty(t, offerer.ReceiveMessage())

	// ending carol's relay frees the offerer's place
	carolCookie := [8]byte{1}
	srv.RefuseRendezvous(binary.BigEndian.Uint64(carolCookie[:]))
	require.Eventually(t, func() bool {
		srv.registry.mu.Lock()
		defer srv.registry.mu.Unlock()
		return len(srv.registry.relays) == 0
	}, time.Second, 5*time.Millisecond)
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("dave"), directOffer([8]byte{3}, wire.CapDirectICBM))
	require.True(t, ok)
	connect(dave, [8]byte{3})
	counterOffer(t, offerer)
}

// An offerer signed on from its recipient's address can dial as the recipient
// too, but can't charge the recipient or count against its relays.
func TestServer_serve_sharedAddress(t *testing.T) {
	const limit = 100 * 1024
	newServer := func(t *testing.T) (srv *Server, addr string, attacker, victim *state.SessionInstance) {
		sessionRetriever := newMockSessionRetriever(t)
		attacker = signIn(sessionRetriever, "attacker", "127.0.0.1")
		victim = signIn(sessionRetriever, "victim", "127.0.0.1")
		addr, srv = startServer(t, sessionRetriever, func(s *Server) {
			s.acceptWait = 50 * time.Millisecond
			s.quota = state.NewTransferQuota(limit, time.Now)
			s.limits.uncountedBytes = 0
		})
		return srv, addr, attacker, victim
	}
	cookie := [8]byte{1}

	t.Run("cookies the victim didn't accept pair nothing", func(t *testing.T) {
		srv, addr, attacker, victim := newServer(t)
		_, ok := srv.BrokerRendezvous(attacker, victim.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
		require.True(t, ok)

		asVictim, asAttacker := dial(t, addr), dial(t, addr)
		go func() { _, _ = asVictim.Write(oftHeader(cookie)) }()
		go func() { _, _ = asAttacker.Write(oftHeader(cookie)) }()
		expectClosed(t, asVictim)
		expectClosed(t, asAttacker)
		assert.Empty(t, attacker.ReceiveMessage())
	})

	t.Run("a Direct IM dialed without an accept counts against the offerer", func(t *testing.T) {
		srv, addr, attacker, victim := newServer(t)
		_, ok := srv.BrokerRendezvous(attacker, victim.IdentScreenName(), directOffer(cookie, wire.CapDirectICBM))
		require.True(t, ok)

		asVictim := dial(t, addr)
		counterOffer(t, attacker)
		srv.registry.mu.Lock()
		assert.Equal(t, map[state.IdentScreenName]int{attacker.IdentScreenName(): 1}, srv.registry.relays)
		srv.registry.mu.Unlock()

		asAttacker := dial(t, addr)
		go func() { _, _ = asVictim.Write(append([]byte("ODC2"), make([]byte, 2*limit)...)) }()
		_, _ = io.Copy(io.Discard, asAttacker)
		assert.True(t, srv.quota.Exhausted(attacker.IdentScreenName()))
		assert.False(t, srv.quota.Exhausted(victim.IdentScreenName()))
	})
}

// dialProxied dials addr as a proxy would for a client at clientIP, sending
// the PROXY protocol header first.
func dialProxied(t *testing.T, addr, clientIP string, version byte) net.Conn {
	t.Helper()
	conn := dial(t, addr)
	src := &net.TCPAddr{IP: net.ParseIP(clientIP), Port: 50000}
	dst := conn.RemoteAddr().(*net.TCPAddr)
	_, err := proxyproto.HeaderProxyFromAddrs(version, src, dst).WriteTo(conn)
	require.NoError(t, err)
	return conn
}

// Behind a proxy, both sides dial from the proxy's address, and the PROXY
// protocol headers give the addresses the sessions were signed on from.
func TestServer_serve_proxyProtocol(t *testing.T) {
	for _, version := range []byte{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			accepter := signIn(sessionRetriever, "recipient", "203.0.113.2")
			addr, srv := startListener(t, sessionRetriever, true, nil)
			cookie := [8]byte{1}
			_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapFileTransfer))
			require.True(t, ok)
			hold(t, srv, accepter, offerer, cookie)

			recipient := dialProxied(t, addr, "203.0.113.2", version)
			assert.Equal(t, cookie, counterOffer(t, offerer).Cookie)
			sender := dialProxied(t, addr, "203.0.113.1", version)
			exchange(t, recipient, sender)
		})
	}
}

func TestServer_serve_proxyProtocolMismatch(t *testing.T) {
	cookie := [8]byte{1}
	newServer := func(t *testing.T, proxyProtocol bool) (string, *Server, *state.SessionInstance) {
		sessionRetriever := newMockSessionRetriever(t)
		offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
		accepter := signIn(sessionRetriever, "recipient", "203.0.113.2")
		addr, srv := startListener(t, sessionRetriever, proxyProtocol, nil)
		_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapFileTransfer))
		require.True(t, ok)
		hold(t, srv, accepter, offerer, cookie)
		return addr, srv, offerer
	}

	t.Run("a connection without a header is dropped", func(t *testing.T) {
		addr, _, offerer := newServer(t, true)
		conn := dial(t, addr)
		_, err := conn.Write(oftHeader(cookie))
		require.NoError(t, err)
		expectClosed(t, conn)
		assert.Empty(t, offerer.ReceiveMessage())

		// the session still waits for the recipient
		dialProxied(t, addr, "203.0.113.2", 2)
		counterOffer(t, offerer)
	})

	t.Run("a header on a listener that doesn't expect one is refused", func(t *testing.T) {
		_, srv, offerer := newServer(t, false)
		conn, client := tcpPair(t)
		_, err := proxyproto.HeaderProxyFromAddrs(1,
			&net.TCPAddr{IP: net.ParseIP("203.0.113.2"), Port: 50000}, client.RemoteAddr()).WriteTo(client)
		require.NoError(t, err)
		err = srv.serve(peerConn{Conn: conn, r: bufio.NewReader(conn)}, false, discardLogger())
		assert.ErrorIs(t, err, errUnexpectedProxyHeader)
		assert.Empty(t, offerer.ReceiveMessage())
	})
}

// The recipient dials twice, and its second connection gets past serve's check
// while its first claims the session. The second can't fill the offerer's side
// and leaves the session waiting for the offerer.
func TestServer_meet_recipientDialsTwice(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	// the offerer isn't on loopback, so only the recipient connects
	alice := signIn(sessionRetriever, "alice", "203.0.113.1")
	bob := signIn(sessionRetriever, "bob", "127.0.0.1")
	addr, srv := startServer(t, sessionRetriever, nil)
	cookie := [8]byte{1}
	_, ok := srv.BrokerRendezvous(alice, bob.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
	require.True(t, ok)
	hold(t, srv, bob, alice, cookie)
	bobConn := dial(t, addr)
	counterOffer(t, alice)
	sess, err := srv.registry.lookup(cookie)
	require.NoError(t, err)

	conn, _ := net.Pipe()
	met := make(chan error, 1)
	go func() {
		met <- srv.meet(sess, peerConn{Conn: conn, r: bufio.NewReader(conn)}, netip.MustParseAddr("127.0.0.1"), discardLogger())
	}()
	select {
	case err := <-met:
		assert.ErrorIs(t, err, errOtherSide)
	case <-time.After(time.Second):
		t.Fatal("the recipient's second connection took the offerer's side")
	}
	assert.True(t, sess.awaits(netip.MustParseAddr("203.0.113.1"), true), "the session awaits the offerer")

	// the session is still registered, so refusing it ends bob's wait
	srv.RefuseRendezvous(binary.BigEndian.Uint64(cookie[:]))
	expectClosed(t, bobConn)
}

func TestPipe_ends(t *testing.T) {
	tests := []struct {
		name string
		// end ends the relay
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
				_, _, _ = testPipe(time.Minute, 1<<20, true).splice(ctx, a, b)
				close(done)
			}()

			tt.end(cancel, peerA)
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("relay kept running")
			}
			_, err := peerB.Read(make([]byte, 1))
			assert.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestPipe_limits(t *testing.T) {
	tests := []struct {
		name           string
		idleTimeout    time.Duration
		bytesPerSecond int
		evenWrites     bool
		// drive plays the two clients. done closes when the relay ends.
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
			wantEnded: errNotRendezvous,
		},
		{
			name:           "neither client sends for the idle timeout",
			idleTimeout:    100 * time.Millisecond,
			bytesPerSecond: 1 << 20,
			drive:          func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {},
			wantEnded:      errIdle,
			wantCancel:     true,
		},
		{
			name:           "one client sending keeps the relay open",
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
					t.Error("the relay ended while a client was sending")
				default:
				}
			},
			wantEnded:  errIdle,
			wantCancel: true,
		},
		{
			name:           "a byte held for an even write goes out, then the relay goes idle",
			idleTimeout:    300 * time.Millisecond,
			bytesPerSecond: 1 << 20,
			evenWrites:     true,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				go func() { _, _ = peerA.Write([]byte("OFT2odd")) }()
				expectBytes(t, peerB, "OFT2odd")
				select {
				case <-done:
					t.Error("the relay ended before its idle timeout")
				default:
				}
			},
			wantEnded:  errIdle,
			wantCancel: true,
		},
		{
			name:           "throughput stays at the limit",
			idleTimeout:    time.Minute,
			bytesPerSecond: 256 * 1024,
			drive: func(t *testing.T, peerA, peerB net.Conn, done <-chan struct{}) {
				// the first copyBufferLen bytes pass at once, and the 128 KB
				// after them take half a second
				sent := append([]byte("OFT2"), make([]byte, copyBufferLen+128*1024-4)...)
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
			wantEnded:  errStalled,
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
			p := testPipe(tt.idleTimeout, tt.bytesPerSecond, tt.evenWrites)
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
				t.Fatal("relay kept running")
			}
		})
	}
}

// openRelay relays a file offer from offerer to recipient through srv and
// returns the recipient's connection and the offerer's.
func openRelay(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance, cookie [8]byte) (net.Conn, net.Conn) {
	t.Helper()
	_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
	require.True(t, ok)
	hold(t, srv, recipient, offerer, cookie)
	recipientConn := dial(t, addr)
	counterOffer(t, offerer)
	return recipientConn, dial(t, addr)
}

func TestServer_dailyLimit(t *testing.T) {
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
	// newServer returns a relay with four users signed on, the daily limit
	// set and uncounted bytes per side.
	newServer := func(t *testing.T, uncounted int64) (srv *Server, addr string, alice, bob, carol, dave *state.SessionInstance) {
		sessionRetriever := newMockSessionRetriever(t)
		alice = signIn(sessionRetriever, "alice", "127.0.0.1")
		bob = signIn(sessionRetriever, "bob", "127.0.0.1")
		carol = signIn(sessionRetriever, "carol", "127.0.0.1")
		dave = signIn(sessionRetriever, "dave", "127.0.0.1")
		addr, srv = startServer(t, sessionRetriever, func(s *Server) {
			s.quota = state.NewTransferQuota(limit, time.Now)
			s.limits.uncountedBytes = uncounted
		})
		return srv, addr, alice, bob, carol, dave
	}

	t.Run("a relay ends when its bytes take the sender over the limit", func(t *testing.T) {
		srv, addr, alice, bob, _, _ := newServer(t, 0)

		bobConn, aliceConn := openRelay(t, srv, addr, alice, bob, [8]byte{1})
		assert.True(t, send(aliceConn, bobConn, 60*1024))
		assert.True(t, send(bobConn, aliceConn, 60*1024), "what alice sent doesn't count against bob")
		assert.False(t, send(aliceConn, bobConn, 60*1024))
	})

	t.Run("bytes count across the sender's relays", func(t *testing.T) {
		srv, addr, alice, bob, carol, _ := newServer(t, 0)

		// alice sends 60 KB to bob, then can't send 60 KB more to carol as
		// the recipient of carol's offer
		bobConn, aliceConn := openRelay(t, srv, addr, alice, bob, [8]byte{1})
		assert.True(t, send(aliceConn, bobConn, 60*1024))
		aliceConn, carolConn := openRelay(t, srv, addr, carol, alice, [8]byte{2})
		assert.False(t, send(aliceConn, carolConn, 60*1024))

		// bob, who received alice's 60 KB, has the whole limit left
		carolConn, bobConn = openRelay(t, srv, addr, bob, carol, [8]byte{3})
		assert.True(t, send(bobConn, carolConn, 60*1024))
	})

	t.Run("bytes charged elsewhere count", func(t *testing.T) {
		srv, addr, alice, bob, _, _ := newServer(t, 0)
		require.True(t, srv.quota.Charge(alice.IdentScreenName(), 50*1024))

		bobConn, aliceConn := openRelay(t, srv, addr, alice, bob, [8]byte{1})
		assert.False(t, send(aliceConn, bobConn, 60*1024))
	})

	t.Run("a user at the limit receives, and sends the uncounted bytes", func(t *testing.T) {
		srv, addr, alice, _, _, dave := newServer(t, 1024)
		require.True(t, srv.quota.Charge(alice.IdentScreenName(), limit))

		aliceConn, daveConn := openRelay(t, srv, addr, dave, alice, [8]byte{1})
		assert.True(t, send(daveConn, aliceConn, 40*1024))
		assert.True(t, send(aliceConn, daveConn, 512))
		assert.True(t, send(aliceConn, daveConn, 512))
		assert.False(t, send(aliceConn, daveConn, 512))
	})
}

// A relay that a limit cuts short sends both clients a cancel, and stays open
// until the cancel has had cancelWait to arrive.
func TestServer_cancelOnLimit(t *testing.T) {
	tests := []struct {
		name  string
		tweak func(s *Server)
		// send has the offerer send on its connection.
		send func(offererConn net.Conn)
	}{
		{
			name: "daily limit",
			tweak: func(s *Server) {
				s.quota = state.NewTransferQuota(16*1024, time.Now)
				s.limits.uncountedBytes = 0
			},
			send: func(offererConn net.Conn) {
				go func() { _, _ = offererConn.Write(append([]byte("OFT2"), make([]byte, 64*1024)...)) }()
			},
		},
		{
			name:  "idle",
			tweak: func(s *Server) { s.limits.fileIdleTimeout = 50 * time.Millisecond },
			send:  func(offererConn net.Conn) {},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
			recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, func(s *Server) {
				s.cancelWait = 300 * time.Millisecond
				tt.tweak(s)
			})
			cookie := [8]byte{1}
			recipientConn, offererConn := openRelay(t, srv, addr, offerer, recipient, cookie)
			go func() { _, _ = io.Copy(io.Discard, recipientConn) }()
			tt.send(offererConn)

			rendezvousCancel(t, offerer, "recipient", cookie)
			rendezvousCancel(t, recipient, "offerer", cookie)
			require.NoError(t, offererConn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
			_, err := offererConn.Read(make([]byte, 1))
			var netErr net.Error
			assert.True(t, errors.As(err, &netErr) && netErr.Timeout(), "the relay stays open after the cancel")
			expectClosed(t, offererConn)
		})
	}
}

// TestServer_sessionCleanup ends sessions every way they can end and checks
// that each leaves no session, relay count or goroutine behind.
func TestServer_sessionCleanup(t *testing.T) {
	cookie := [8]byte{1}
	tests := []struct {
		name string
		// tweak sets the limits srv runs with.
		tweak  func(srv *Server)
		rounds int
		// run ends a session on srv. The server has to clean up after it
		// without the connections run leaves open being closed.
		run func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance)
	}{
		{
			name:   "offer expires unanswered",
			tweak:  func(srv *Server) { srv.acceptTimeout = 10 * time.Millisecond },
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
			},
		},
		{
			name:   "offer cancelled before anyone connects",
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
				srv.RefuseRendezvous(binary.BigEndian.Uint64(cookie[:]))
			},
		},
		{
			name:   "recipient hangs up before the offerer arrives",
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
				hold(t, srv, recipient, offerer, cookie)
				conn := dial(t, addr)
				counterOffer(t, offerer)
				_ = conn.Close()
			},
		},
		{
			name: "recipient sends its cookie and never accepts",
			tweak: func(srv *Server) {
				srv.acceptTimeout = 20 * time.Millisecond
				srv.acceptWait = 10 * time.Millisecond
			},
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
				_, err := dial(t, addr).Write(oftHeader(cookie))
				require.NoError(t, err)
			},
		},
		{
			name:   "offerer never arrives",
			tweak:  func(srv *Server) { srv.offererTimeout = 20 * time.Millisecond },
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
				hold(t, srv, recipient, offerer, cookie)
				dial(t, addr)
				counterOffer(t, offerer)
			},
		},
		{
			name:   "offer cancelled while the recipient waits",
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				_, ok := srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), directOffer(cookie, wire.CapFileTransfer))
				require.True(t, ok)
				hold(t, srv, recipient, offerer, cookie)
				dial(t, addr)
				counterOffer(t, offerer)
				cancel := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageCancel, Cookie: cookie}
				srv.BrokerRendezvous(offerer, recipient.IdentScreenName(), cancel)
			},
		},
		{
			name:   "a side hangs up",
			rounds: 20,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				recipientConn, offererConn := openRelay(t, srv, addr, offerer, recipient, cookie)
				exchange(t, recipientConn, offererConn)
				_ = offererConn.Close()
			},
		},
		{
			name:   "relay goes idle",
			tweak:  func(srv *Server) { srv.limits.fileIdleTimeout = 50 * time.Millisecond },
			rounds: 4,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				recipientConn, offererConn := openRelay(t, srv, addr, offerer, recipient, cookie)
				exchange(t, recipientConn, offererConn)
				rendezvousCancel(t, offerer, "recipient", cookie)
				rendezvousCancel(t, recipient, "offerer", cookie)
			},
		},
		{
			name: "sender reaches the daily limit",
			tweak: func(srv *Server) {
				srv.quota = state.NewTransferQuota(1<<40, time.Now)
				srv.limits.uncountedBytes = 0
			},
			rounds: 4,
			run: func(t *testing.T, srv *Server, addr string, offerer, recipient *state.SessionInstance) {
				// each round's quota has room for 16 KB
				srv.quota = state.NewTransferQuota(16*1024, time.Now)
				recipientConn, offererConn := openRelay(t, srv, addr, offerer, recipient, cookie)
				go func() { _, _ = offererConn.Write(append([]byte("OFT2"), make([]byte, 256*1024)...)) }()
				go func() { _, _ = io.Copy(io.Discard, recipientConn) }()
				rendezvousCancel(t, offerer, "recipient", cookie)
				rendezvousCancel(t, recipient, "offerer", cookie)
			},
		},
	}

	goroutines := runtime.NumGoroutine()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "127.0.0.1")
			recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, func(s *Server) {
				s.logger = slog.New(slog.DiscardHandler)
				if tt.tweak != nil {
					tt.tweak(s)
				}
			})
			for range tt.rounds {
				tt.run(t, srv, addr, offerer, recipient)
				require.Eventually(t, func() bool {
					srv.registry.mu.Lock()
					defer srv.registry.mu.Unlock()
					return len(srv.registry.sessions) == 0 && len(srv.registry.relays) == 0
				}, 5*time.Second, 2*time.Millisecond, "sessions or relay counts left behind")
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
