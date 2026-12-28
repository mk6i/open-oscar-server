package icq_legacy

import (
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
)

func TestLegacyServer_Proxy(t *testing.T) {
	cfg := config.DefaultICQLegacyConfig()
	cfg.UDPListener = "127.0.0.1:0"
	cfg.SupportedVersions = []int{1, 5}
	sessions := NewLegacySessionManager(nil, cfg, slog.New(slog.DiscardHandler))
	var expired []uint32
	sessions.SetOnSessionExpired(func(session *LegacySession) { expired = append(expired, session.UIN) })
	server := NewLegacyServer(cfg, sessions, nil, slog.New(slog.DiscardHandler))
	handled := make(chan string, 4)
	server.queue = newPacketQueue(func(addr *net.UDPAddr, packet []byte) { handled <- addr.String() + " " + string(packet) })
	require.NoError(t, server.Start(t.Context()))
	defer func() { assert.NoError(t, server.Stop()) }()

	client, err := net.DialUDP("udp4", nil, server.conn.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	address := client.LocalAddr().(*net.UDPAddr).AddrPort()
	expect := func(want string) {
		t.Helper()
		select {
		case got := <-handled:
			assert.Equal(t, want, got)
		case <-time.After(5 * time.Second):
			t.Fatal("packet not handled: " + want)
		}
	}

	var replies []string
	reply := func(packet []byte) error {
		replies = append(replies, string(packet))
		return nil
	}
	asHost := func(session *LegacySession) { session.v5.family = v5FamilyListHost }
	require.True(t, server.Attach(address, reply))
	assert.False(t, server.Attach(address, reply))

	server.Receive(address, []byte("x"))
	server.Receive(address, []byte("proxied"))
	expect(address.String() + " proxied")
	require.NoError(t, server.SendPacket(net.UDPAddrFromAddrPort(address), []byte("reply")))
	assert.Equal(t, []string{"reply"}, replies)

	_, err = client.Write([]byte("forged"))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	assert.Empty(t, handled)

	session := sessions.createListHost(100020, 100001, net.UDPAddrFromAddrPort(address), asHost)
	require.Same(t, session, sessions.GetSessionByAddr(net.UDPAddrFromAddrPort(address)))
	server.Detach(address)
	assert.Equal(t, []uint32{100020}, expired)
	assert.Nil(t, sessions.GetSessionByAddr(net.UDPAddrFromAddrPort(address)))

	_, err = client.Write([]byte("direct"))
	require.NoError(t, err)
	expect(address.String() + " direct")
	require.NoError(t, server.SendPacket(net.UDPAddrFromAddrPort(address), []byte("answer")))
	buf := make([]byte, 16)
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	n, err := client.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "answer", string(buf[:n]))

	sessions.createListHost(100021, 100001, net.UDPAddrFromAddrPort(address), asHost)
	assert.False(t, server.Attach(address, reply), "address of a client without the proxy")
	assert.True(t, server.Attach(netip.MustParseAddrPort("127.0.0.1:1"), reply))
}

func TestLegacyServer_ProxyConnect(t *testing.T) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, 3, 4, charmap.Windows1251)
	listener := e.user(petro, 3, 4, charmap.Windows1251)
	port := uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port)
	server := NewLegacyServer(config.ICQLegacyConfig{}, e.sessions, nil, slog.New(slog.DiscardHandler))
	address := e.relay.address

	assert.Nil(t, server.Connect(netip.AddrPortFrom(address, listenerPort(listener))), "port of a client")
	assert.Nil(t, server.Connect(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)), "other address")
	assert.Nil(t, server.Connect(netip.AddrPortFrom(netip.Addr{}, port)), "no address")
	serve := server.Connect(netip.AddrPortFrom(address, port))
	require.NotNil(t, serve)

	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = proxy.Close() }()
	client := e.dial(listenerPort(proxy))
	conn, err := proxy.Accept()
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		serve(conn)
	}()
	require.NoError(t, client.writeFrame(testHello(olena, 3, 0)))
	peer := e.accept(listener)
	hello, err := peer.readFrame()
	require.NoError(t, err)
	assert.True(t, isPeerHello(hello))
	text, _ := frameTextOf(t, e.pass(client, peer, testFrame(olena, 3, peerRequest, 1, "Hi", []byte{1, 2, 3, 4})))
	assert.Equal(t, "Hi", text)
	require.NoError(t, client.Close())
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection was not closed")
	}

	e.sessions.relay = nil
	assert.Nil(t, server.Connect(netip.AddrPortFrom(address, port)), "without a relay")
}
