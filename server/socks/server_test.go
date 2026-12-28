package socks

import (
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// echoService answers every packet with the same packet.
type echoService struct {
	replies  map[netip.AddrPort]func(packet []byte) error
	attached chan netip.AddrPort
	detached chan netip.AddrPort
}

func (e *echoService) Attach(client netip.AddrPort, reply func(packet []byte) error) bool {
	e.replies[client] = reply
	e.attached <- client
	return true
}

func (e *echoService) Receive(client netip.AddrPort, packet []byte) {
	_ = e.replies[client](packet)
}

// Connect allows connections to port 80 and answers with one byte.
func (e *echoService) Connect(target netip.AddrPort) func(conn net.Conn) {
	if target != netip.MustParseAddrPort("1.2.3.4:80") {
		return nil
	}
	return func(conn net.Conn) { _, _ = conn.Write([]byte{0xAA}) }
}

func (e *echoService) Detach(client netip.AddrPort) { e.detached <- client }

func newTestServer(t *testing.T) (*Server, *echoService, string) {
	t.Helper()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	address := probe.Addr().String()
	require.NoError(t, probe.Close())
	service := &echoService{
		replies:  make(map[netip.AddrPort]func(packet []byte) error),
		attached: make(chan netip.AddrPort, 4), detached: make(chan netip.AddrPort, 4),
	}
	server := NewServer(Config{
		Listener: address, AdvertisedIP: netip.MustParseAddr("127.0.0.1"), FirstPort: 42100, LastPort: 42199,
	}, service, slog.New(slog.NewTextHandler(io.Discard, nil)))
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, server.Shutdown(ctx))
		assert.NoError(t, <-stopped)
	})
	require.Eventually(t, func() bool {
		conn, err := net.Dial("tcp4", address)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	return server, service, address
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.ReplaceAll(text, " ", ""))
	require.NoError(t, err)
	return data
}

// exchange sends each request and expects the reply behind it.
func exchange(t *testing.T, address string, steps ...string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp4", address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	for i := 0; i < len(steps); i += 2 {
		_, err := conn.Write(unhex(t, steps[i]))
		require.NoError(t, err)
		want := unhex(t, steps[i+1])
		got := make([]byte, len(want))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
	return conn
}

func TestServer_Handshake(t *testing.T) {
	_, _, address := newTestServer(t)
	const greeting, accepted = "05 01 00", "05 00"
	tests := []struct {
		name   string
		steps  []string
		closes bool
	}{
		{name: "both methods", steps: []string{"05 02 00 02", "05 00"}},
		{name: "password", steps: []string{"05 01 02", "05 02", "01 03 62 6f 62 02 70 77", "01 00"}},
		{name: "empty password", steps: []string{"05 01 02", "05 02", "01 00 00", "01 00"}},
		{name: "other method", steps: []string{"05 01 01", "05 ff"}, closes: true},
		{name: "SOCKS4", steps: []string{"04 01 00 50 01 02 03 04 00", ""}, closes: true},
		{
			name: "connection", closes: true,
			steps: []string{greeting, accepted, "05 01 00 01 01 02 03 04 00 50", "05 00 00 01 01 02 03 04 00 50 aa"},
		},
		{
			name: "connection to another port", closes: true,
			steps: []string{greeting, accepted, "05 01 00 01 01 02 03 04 00 51", "05 02 00 01 00 00 00 00 00 00"},
		},
		{
			name: "listener", closes: true,
			steps: []string{greeting, accepted, "05 02 00 01 cd bc 93 2e 00 50", "05 07 00 01 00 00 00 00 00 00"},
		},
		{
			name: "connection by name", closes: true,
			steps: []string{greeting, accepted, "05 01 00 03 01 61 00 50", "05 02 00 01 00 00 00 00 00 00"},
		},
		{
			name: "unknown address type", closes: true,
			steps: []string{greeting, accepted, "05 03 00 09", "05 08 00 01 00 00 00 00 00 00"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := exchange(t, address, tt.steps...)
			if tt.closes {
				_, err := conn.Read(make([]byte, 1))
				assert.Error(t, err)
				assert.NotErrorIs(t, err, context.DeadlineExceeded)
			}
		})
	}
}

func TestServer_Associate(t *testing.T) {
	_, service, address := newTestServer(t)
	conn := exchange(t, address, "05 01 00", "05 00", "05 03 00 01 00 00 00 00 12 34", "05 00 00 01 7f 00 00 01")
	var port [2]byte
	_, err := io.ReadFull(conn, port[:])
	require.NoError(t, err)
	proxy := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port[0])<<8 | int(port[1])}

	dial := func() *net.UDPConn {
		socket, err := net.DialUDP("udp4", nil, proxy)
		require.NoError(t, err)
		t.Cleanup(func() { _ = socket.Close() })
		return socket
	}
	client, stranger := dial(), dial()
	send := func(socket *net.UDPConn, datagram string) string {
		_, err := socket.Write(unhex(t, datagram))
		require.NoError(t, err)
		require.NoError(t, socket.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		buf := make([]byte, 100)
		n, err := socket.Read(buf)
		if err != nil {
			return ""
		}
		return hex.EncodeToString(buf[:n])
	}
	const header = "00000001" + "7f000001" + "0000"

	assert.Empty(t, send(client, "00 00 01 01 01 02 03 04 0f a0 aa"), "fragment")
	assert.Empty(t, send(client, "00 00 00 01 01 02 03 04 0f a0"), "no content")
	assert.Empty(t, send(client, "00 00 00 03 ff 61"), "short name")
	assert.Equal(t, header+"aabb", send(client, "00 00 00 01 01 02 03 04 0f a0 aa bb"))
	assert.Equal(t, header+"cc", send(client, "00 00 00 03 03 69 63 71 0f a0 cc"))
	assert.Empty(t, send(stranger, "00 00 00 01 01 02 03 04 0f a0 aa bb"), "other port")

	want := client.LocalAddr().(*net.UDPAddr).AddrPort()
	assert.Equal(t, want, <-service.attached)
	assert.Empty(t, service.detached)
	require.NoError(t, conn.Close())
	select {
	case got := <-service.detached:
		assert.Equal(t, want, got)
	case <-time.After(5 * time.Second):
		t.Fatal("the client was not detached")
	}
}
