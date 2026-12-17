package relay

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func startServer(t *testing.T, sessionRetriever SessionRetriever, tweak func(*Server)) (string, *Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := newTestServer(sessionRetriever, discardLogger())
	if tweak != nil {
		tweak(srv)
	}
	srv.listenWg.Add(1)
	go srv.acceptLoop(ln)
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

// routeConn hands the server's end of a new connection to Route after its
// first bytes, as the OSCAR server does. It reports whether the relay took it.
func routeConn(t *testing.T, srv *Server, first []byte) (net.Conn, bool) {
	t.Helper()
	conn, client := tcpPair(t)
	_, err := client.Write(first)
	require.NoError(t, err)
	br := bufio.NewReader(conn)
	peeked, err := br.Peek(len(first))
	require.NoError(t, err)
	serve := srv.Route(peeked, conn.RemoteAddr())
	if serve == nil {
		return client, false
	}
	go serve(bufferedTestConn{Conn: conn, br: br})
	return client, true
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
			signIn(sessionRetriever, "recipient", "127.0.0.1")
			addr, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(older, state.NewIdentScreenName("recipient"), directOffer([8]byte{1}, tt.capability))
			require.True(t, ok)
			cookie := [8]byte{2}
			_, ok = srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, tt.capability))
			require.True(t, ok)

			recipient := dial(t, addr)
			_, err := recipient.Write(tt.header(cookie))
			require.NoError(t, err)
			counterOffer(t, offerer)
			assert.Empty(t, older.ReceiveMessage(), "the cookie names the session, not the address")

			sender := dial(t, addr)
			expectBytes(t, sender, string(tt.header(cookie)))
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

// The OSCAR port routes a client by its first bytes, and only a cookie or an
// accept pairs it.
func TestServer_Route_serve(t *testing.T) {
	tests := []struct {
		name     string
		accepted bool
		first    []byte
		routed   bool
		paired   bool
	}{
		{name: "silent, accepted", accepted: true, routed: true, paired: true},
		{name: "silent, not accepted"},
		{name: "cookie, not accepted", first: oftHeader([8]byte{1}), routed: true, paired: true},
		{name: "zero cookie, accepted", accepted: true, first: oftHeader([8]byte{}), routed: true, paired: true},
		{name: "zero cookie, not accepted", first: oftHeader([8]byte{}), routed: true},
		{name: "unknown cookie, accepted", accepted: true, first: oftHeader([8]byte{2}), routed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			recipient := signIn(sessionRetriever, "recipient", "127.0.0.1")
			_, srv := startServer(t, sessionRetriever, nil)
			_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{1}, wire.CapDirectICBM))
			require.True(t, ok)
			if tt.accepted {
				hold(t, srv, recipient, offerer, [8]byte{1})
			}

			conn, routed := routeConn(t, srv, tt.first)
			require.Equal(t, tt.routed, routed)
			switch {
			case tt.paired:
				counterOffer(t, offerer)
			case tt.routed:
				expectClosed(t, conn)
				fallthrough
			default:
				assert.Empty(t, offerer.ReceiveMessage())
			}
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

func TestServer_Route(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
	srv := newTestServer(sessionRetriever, discardLogger())
	expected := &net.TCPAddr{IP: net.ParseIP("203.0.113.2"), Port: 4000}
	other := &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4000}
	flap := []byte{0x2a, 0x01, 0x00, 0x01}
	cookie := [8]byte{9}

	assert.Nil(t, srv.Route(nil, expected), "no session")
	assert.Nil(t, srv.Route([]byte("OFT2"), expected), "no session")

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapFileTransfer))
	require.True(t, ok)
	assert.Nil(t, srv.Route(nil, expected), "silent client, not yet accepted, could be OSCAR")
	assert.NotNil(t, srv.Route([]byte("OFT2"), expected), "a file holder can speak before its accept lands")
	assert.Nil(t, srv.Route(flap, expected), "FLAP is OSCAR even before the accept")

	require.True(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie}))
	assert.NotNil(t, srv.Route(nil, expected))
	assert.NotNil(t, srv.Route([]byte("OFT2"), expected))
	assert.Nil(t, srv.Route(flap, expected), "FLAP is OSCAR")
	assert.Nil(t, srv.Route(nil, other), "wrong address")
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

func Test_copyEven(t *testing.T) {
	src, feed := net.Pipe()
	defer func() { _ = src.Close() }()
	dst := &writeSizes{}
	done := make(chan int64)
	go func() {
		n, _ := copyEven(dst, src)
		done <- n
	}()

	for _, chunk := range []string{"abc", "de", "f", "ghi"} {
		_, err := feed.Write([]byte(chunk))
		require.NoError(t, err)
	}
	time.Sleep(2 * evenWriteWait) // a pause gives up the wait for the next byte
	_, err := feed.Write([]byte("jk"))
	require.NoError(t, err)
	require.NoError(t, feed.Close())

	assert.Equal(t, int64(11), <-done)
	assert.Equal(t, "abcdefghijk", dst.data.String())
	for _, size := range dst.sizes[:2] {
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

func Test_relay(t *testing.T) {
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
				ab, ba := relay(a, b, tt.files)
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

// bufferedTestConn stands in for a connection the OSCAR server routes to the
// relay, which already reads through a buffer.
type bufferedTestConn struct {
	net.Conn
	br *bufio.Reader
}

func (c bufferedTestConn) BufferedReader() *bufio.Reader { return c.br }

func TestNewPeerConn(t *testing.T) {
	serverEnd, clientEnd := net.Pipe()
	defer func() { _ = serverEnd.Close() }()
	defer func() { _ = clientEnd.Close() }()

	t.Run("reuses the buffer of a routed connection", func(t *testing.T) {
		br := bufio.NewReader(serverEnd)
		assert.Same(t, br, newPeerConn(bufferedTestConn{Conn: serverEnd, br: br}).r)
	})
	t.Run("adds a buffer to a connection from its own listener", func(t *testing.T) {
		assert.NotNil(t, newPeerConn(serverEnd).r)
	})
}
