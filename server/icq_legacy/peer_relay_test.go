package icq_legacy

import (
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
)

// relayEnv is a relay with two users on the loopback address.
type relayEnv struct {
	t          *testing.T
	relay      *PeerRelay
	sessions   *LegacySessionManager
	dispatcher *mockMessageDispatcher
}

func newRelayEnv(t *testing.T) *relayEnv {
	sessions := &LegacySessionManager{sessions: map[uint32]*LegacySession{}, logger: slog.Default()}
	dispatcher := newMockMessageDispatcher(t)
	cfg := config.ICQLegacyConfig{UDPListener: "127.0.0.1:0", RelayAdvertisedIP: "127.0.0.1", RelayPorts: "42000-49999"}
	relay, err := NewPeerRelay(cfg, sessions, dispatcher, charmap.Windows1251, slog.Default())
	require.NoError(t, err)
	relay.next = 42000 + uint16(rand.IntN(7000))
	sessions.SetPeerRelay(relay)
	t.Cleanup(relay.close)
	return &relayEnv{t: t, relay: relay, sessions: sessions, dispatcher: dispatcher}
}

// user logs a user in and returns the listener of the main connection.
func (e *relayEnv) user(uin uint32, version uint16, mode uint8, charset encoding.Encoding) net.Listener {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(e.t, err)
	e.t.Cleanup(func() { _ = listener.Close() })
	session := newTestLegacySession(uin)
	session.Addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(uin)}
	session.Version, session.DCVersion, session.DCType = ICQLegacyVersionV3, version, mode
	session.TCPPort, session.charset = uint32(listenerPort(listener)), charset
	e.sessions.sessions[uin] = session
	return listener
}

func listenerPort(listener net.Listener) uint16 {
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func (e *relayEnv) dial(port uint16) *relayConn {
	conn, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(int(port)))
	require.NoError(e.t, err)
	return e.client(conn)
}

func (e *relayEnv) accept(listener net.Listener) *relayConn {
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	require.NoError(e.t, err)
	return e.client(conn)
}

func (e *relayEnv) client(conn net.Conn) *relayConn {
	e.t.Cleanup(func() { _ = conn.Close() })
	require.NoError(e.t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	return &relayConn{Conn: conn}
}

// pass sends a frame and returns what the other client receives.
func (e *relayEnv) pass(from, to *relayConn, frame []byte) []byte {
	require.NoError(e.t, from.writeFrame(frame))
	got, err := to.readFrame()
	require.NoError(e.t, err)
	return got
}

func testHello(uin uint32, version, session uint16) []byte {
	out := binary.LittleEndian.AppendUint32([]byte{0xFF, byte(version), 0, 0, 0}, uint32(session))
	out = binary.LittleEndian.AppendUint32(out, uin)
	return append(out, 10, 0, 0, 5, 10, 0, 0, 5, 1, 0x88, 0x13, 0, 0)
}

func testFrame(uin uint32, version, command, msgType uint16, text string, fields []byte) []byte {
	out := binary.LittleEndian.AppendUint32(nil, uin)
	out = binary.LittleEndian.AppendUint16(out, version)
	out = binary.LittleEndian.AppendUint16(out, command)
	out = binary.LittleEndian.AppendUint32(append(out, 0, 0), uin)
	out = appendString(binary.LittleEndian.AppendUint16(out, msgType), text)
	out = append(out, 10, 0, 0, 5, 10, 0, 0, 5, 0x88, 0x13, 0, 0, 1, 0, 0, 0, 0)
	return append(out, fields...)
}

func frameTextOf(t *testing.T, frame []byte) (string, []byte) {
	text, end, ok := peerString(frame, peerTextOffset)
	require.True(t, ok)
	return text, frame[end:]
}

func TestPeerRelay_Main(t *testing.T) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, 3, 4, charmap.Windows1251)
	listener := e.user(petro, 3, 4, charmap.Windows1252)
	endpoint := e.sessions.endpointOf(e.sessions.GetSession(petro))
	assert.Equal(t, peerDirectMode, endpoint.mode)
	assert.NotEqual(t, listenerPort(listener), uint16(endpoint.port))

	a := e.dial(uint16(endpoint.port))
	require.NoError(t, a.writeFrame(testHello(olena, 3, 0)))
	b := e.accept(listener)
	hello, err := b.readFrame()
	require.NoError(t, err)
	assert.Equal(t, []byte{127, 0, 0, 1, 127, 0, 0, 1, 4}, hello[13:22])
	assert.Equal(t, e.sessions.endpointOf(e.sessions.GetSession(olena)).port, binary.LittleEndian.Uint32(hello[22:]))

	id := []byte{1, 2, 3, 4}
	got := e.pass(a, b, testFrame(olena, 3, peerRequest, 1, inCharset(t, charmap.Windows1251, "Юля"), id))
	text, rest := frameTextOf(t, got)
	assert.Equal(t, "Yulia", text)
	assert.Equal(t, []byte{127, 0, 0, 1, 127, 0, 0, 1}, rest[:8])
	assert.Equal(t, id, rest[peerBodyLength:])
	text, _ = frameTextOf(t, e.pass(b, a, testFrame(petro, 3, peerReply, 1, inCharset(t, charmap.Windows1252, "né"), id)))
	assert.Equal(t, "ne", text)

	plain := testFrame(olena, 4, peerRequest, 1, "Hi", id)
	sealed := peerCipher4.encrypt(append(append(append([]byte{}, plain[:6]...), 0, 0, 0, 0), plain[6:]...))
	opened, ok := peerCipher4.decrypt(e.pass(a, b, sealed))
	assert.True(t, ok)
	assert.Equal(t, plain[6:18], opened[10:22])

	require.NoError(t, a.writeFrame(testFrame(petro, 3, peerRequest, 1, "in the name of another user", id)))
	_, err = b.readFrame()
	assert.ErrorIs(t, err, io.EOF)
}

func TestPeerRelay_Refused(t *testing.T) {
	const olena, petro, stranger = 100001, 100002, 100003
	e := newRelayEnv(t)
	e.user(olena, 3, 4, nil)
	e.user(petro, 3, 4, nil)
	e.sessions.sessions[petro].SetStatus(ICQLegacyStatusInvisible)
	elsewhere := e.user(stranger, 3, 4, nil)
	require.NoError(t, elsewhere.Close())
	e.sessions.sessions[stranger].Addr.IP = net.IPv4(192, 0, 2, 7)
	port := uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port)
	for name, first := range map[string][]byte{
		"user at another address": testHello(stranger, 3, 0),
		"unknown user":            testHello(100009, 3, 0),
		"the owner":               testHello(petro, 3, 0),
		"invisible to the user":   testHello(olena, 3, 0),
		"no frame of a client":    []byte("GET / HTTP/1.0"),
	} {
		t.Run(name, func(t *testing.T) {
			a := e.dial(port)
			require.NoError(t, a.writeFrame(first))
			_, err := a.readFrame()
			assert.Error(t, err)
			var timeout net.Error
			assert.False(t, errorsAsTimeout(err, &timeout), "the relay must close the connection")
		})
	}
	assert.Zero(t, e.relay.open(peerPortFile, 100009, olena, 80))
	for i := range peerMaxPorts {
		e.relay.open(peerPortFile, olena, petro, uint16(i+1))
	}
	assert.Zero(t, e.relay.open(peerPortFile, olena, petro, 999))
	e.relay.closeIdle(time.Now().Add(peerPortIdle + time.Minute))
	assert.Len(t, e.relay.byPort, 1) // the main port of a user who is logged in
	assert.NotZero(t, e.relay.open(peerPortFile, olena, petro, 999))
}

func errorsAsTimeout(err error, target *net.Error) bool {
	timeout, ok := err.(net.Error)
	*target = timeout
	return ok && timeout.Timeout()
}

func TestPeerRelay_Firewall(t *testing.T) {
	for _, version := range []uint16{1, 3, 6} {
		t.Run(fmt.Sprintf("version 1 to %d", version), func(t *testing.T) { testReverse(t, version) })
	}
}

func testReverse(t *testing.T, version uint16) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, 1, 4, nil)
	e.user(petro, version, 1, nil)
	asked := make(chan PeerRequest, 1)
	e.dispatcher.EXPECT().SendPeerRequest(e.sessions.sessions[petro], mock.Anything).
		Run(func(_ *LegacySession, request PeerRequest) { asked <- request }).Return(nil)
	a := e.dial(uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port))
	message := testFrame(olena, 1, peerRequest, 1, "Hi", []byte("pass"))
	require.NoError(t, a.writeFrame(message))

	request := <-asked
	assert.EqualValues(t, olena, request.FromUIN)
	assert.EqualValues(t, 0x0100007F, request.IP)
	b := e.dial(uint16(request.Port))
	reverse := binary.LittleEndian.AppendUint32(binary.LittleEndian.AppendUint32(nil, petro), 0x07E40000|uint32(version))
	require.NoError(t, b.writeFrame(append(append(reverse, 0, 0), make([]byte, 8)...)))
	got, err := b.readFrame()
	require.NoError(t, err)
	text, rest := frameTextOf(t, got)
	assert.Equal(t, "Hi", text)
	assert.Equal(t, make([]byte, 4), rest[peerBodyLength:])
	text, _ = frameTextOf(t, e.pass(b, a, testFrame(petro, 1, peerReply, 1, "Hello", make([]byte, 4))))
	assert.Equal(t, "Hello", text)
}

func TestPeerRelay_FirewallNewVersions(t *testing.T) {
	t.Run("version 6", func(t *testing.T) { testFirewall(t, 6, peerHelloLength6, 0) })
	t.Run("version 7", func(t *testing.T) { testFirewall(t, 7, peerHelloLength7, 1) })
}

func testFirewall(t *testing.T, version uint16, length int, identifier byte) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, version, 4, nil)
	listener := e.user(petro, version, 1, nil)
	asked := make(chan PeerRequest, 1)
	e.dispatcher.EXPECT().SendPeerRequest(e.sessions.sessions[petro], mock.Anything).
		Run(func(_ *LegacySession, request PeerRequest) { asked <- request }).Return(nil)
	hello := func(uin uint32) []byte {
		out := make([]byte, length)
		out[0], out[1], out[3] = 0xFF, byte(version), byte(length-5)
		binary.LittleEndian.PutUint32(out[15:], uin)
		return out
	}
	a := e.dial(uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port))
	require.NoError(t, a.writeFrame(hello(olena)))
	request := <-asked
	if version == 7 {
		assert.Equal(t, []byte{identifier, 0, 0, 0}, request.Extra)
		assert.EqualValues(t, listenerPort(listener), request.TargetPort)
		assert.Equal(t, request.Port, request.OwnPort)
	}
	b := e.dial(uint16(request.Port))
	answer := hello(petro)
	if version == 7 {
		answer[peerHelloLength6] = identifier
	}
	require.NoError(t, b.writeFrame(answer))
	for _, tt := range []struct {
		client *relayConn
		other  uint32
	}{{a, petro}, {b, olena}} {
		got, err := tt.client.readFrame()
		require.NoError(t, err)
		assert.Equal(t, peerAccepted, got)
		got, err = tt.client.readFrame()
		require.NoError(t, err)
		assert.Equal(t, tt.other, peerHelloUIN(got))
		assert.Equal(t, make([]byte, length-peerHelloLength6), got[peerHelloLength6:])
		require.NoError(t, tt.client.writeFrame(peerAccepted))
	}
	message := append(append([]byte{0, 0, 0, 0, 0xEE, 0x07, 14, 0, 9, 0}, make([]byte, 12)...), 1, 0, 0, 0, 0, 0, 3, 0, 'H', 'i', 0)
	message = append(message, make([]byte, 8)...)
	var prefix []byte
	if version == 7 {
		service := append([]byte{peerFrame7Service, 10, 0, 0, 0, peerMessageService}, make([]byte, 27)...)
		assert.Equal(t, service, e.pass(a, b, service))
		prefix = []byte{peerFrame7Data}
	}
	got := e.pass(a, b, append(prefix, peerCipher6.encrypt(message)...))
	got, ok := peerCipher6.decrypt(got[len(prefix):])
	assert.True(t, ok)
	assert.Equal(t, message[4:], got[4:])
}

func TestPeerRelay_Version7(t *testing.T) {
	const olena, petro = 100018, 100019
	e := newRelayEnv(t)
	e.user(olena, 7, 4, nil)
	listener := e.user(petro, 7, 4, nil)
	a := e.dial(uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port))
	hello := v3Bytes(t, "ff07002b00b3860100000036050000b2860100ac1c0027ac1c0027043605000001199b30500000000300000000000000")
	require.NoError(t, a.writeFrame(hello))
	b := e.accept(listener)
	got, err := b.readFrame()
	require.NoError(t, err)
	assert.EqualValues(t, 7, got[1])
	assert.EqualValues(t, olena, peerHelloUIN(got))
	assert.Equal(t, []byte{127, 0, 0, 1, 127, 0, 0, 1}, got[19:27])
	binary.LittleEndian.PutUint32(hello[15:], petro)
	assert.Equal(t, peerAccepted, e.pass(b, a, peerAccepted))
	assert.EqualValues(t, petro, peerHelloUIN(e.pass(b, a, hello)))
	assert.Equal(t, peerAccepted, e.pass(a, b, peerAccepted))

	service := v3Bytes(t, "030a00000001000000000000000000000000000000000000000000000001000000")
	assert.Equal(t, service, e.pass(a, b, service))
	accepted := v3Bytes(t, "030a00000001000000010000000000000000000000010000000000000000000000")
	assert.Equal(t, accepted, e.pass(b, a, accepted))
	message := v3Bytes(t, "0283ebf1f522d652c0272e5cc0d3d15cc000000000000001000000010"+"00b00726576657273652076370000000000ffffff00")
	got = e.pass(a, b, message)
	assert.EqualValues(t, peerFrame7Data, got[0])
	want, ok := peerCipher6.decrypt(append([]byte{}, message[1:]...))
	require.True(t, ok)
	plain, ok := peerCipher6.decrypt(got[1:])
	require.True(t, ok)
	assert.Equal(t, want[4:], plain[4:])

	require.NoError(t, a.writeFrame([]byte{peerFrame7Users, 0, 0, 0, 0}))
	assert.Equal(t, []byte{0}, e.pass(a, b, []byte{0}), "a list of users is not passed on")
}

func TestPeerRelay_Requested(t *testing.T) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	listener := e.user(olena, 3, 4, nil)
	e.user(petro, 3, 4, nil)
	e.sessions.sessions[olena].SetStatus(ICQLegacyStatusInvisible)
	target := e.sessions.sessions[petro]

	request := e.sessions.relayedRequest(target, PeerRequest{FromUIN: olena, IP: 5, Port: 6, Mode: 1, TargetPort: 7, Version: 3})
	assert.Equal(t, PeerRequest{
		FromUIN: olena, IP: 0x0100007F, Port: e.sessions.endpointOf(e.sessions.sessions[olena]).port, Mode: 4, TargetPort: 7, Version: 3,
	}, request)
	require.NoError(t, e.dial(uint16(request.Port)).writeFrame(testHello(petro, 3, 0)))
	_, err := e.accept(listener).readFrame()
	assert.NoError(t, err, "a user may connect to an invisible user who asked for it")

	named := e.sessions.sessions[olena].TCPPort
	request = e.sessions.relayedRequest(target, PeerRequest{FromUIN: olena, Port: named, TargetPort: 9, OwnPort: named, Version: 7})
	assert.Equal(t, e.sessions.endpointOf(e.sessions.sessions[olena]).port, request.Port)
	assert.Equal(t, target.TCPPort, request.TargetPort)

	chat := e.relay.open(peerPortChat, petro, olena, 6000)
	request = e.sessions.relayedRequest(target, PeerRequest{FromUIN: olena, Port: 7000, TargetPort: uint32(chat), OwnPort: 7000})
	assert.EqualValues(t, 6000, request.TargetPort)
	assert.EqualValues(t, 7000, request.OwnPort)
	opened := e.relay.byPort[uint16(request.Port)]
	assert.Equal(t, relayTarget{kind: peerPortChat, owner: olena, port: 7000}, opened.relayTarget)

	request = e.sessions.relayedRequest(target, PeerRequest{FromUIN: olena, Port: 7000, TargetPort: 6000, OwnPort: 7000})
	assert.Zero(t, request.Port)
}

func TestPeerRelay_Version1ToVersion6(t *testing.T) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, 1, 4, nil)
	listener := e.user(petro, 6, 4, nil)
	a := e.dial(uint16(e.sessions.endpointOf(e.sessions.GetSession(petro)).port))
	require.NoError(t, a.writeFrame(testFrame(olena, 1, peerRequest, 1, "Hi", make([]byte, 4))))
	b := e.accept(listener)
	hello, err := b.readFrame()
	require.NoError(t, err)
	assert.True(t, isPeerHello(hello))
	assert.EqualValues(t, olena, peerHelloUIN(hello))
	require.NoError(t, b.writeFrame(peerAccepted))
	got, err := b.readFrame()
	require.NoError(t, err)
	text, _ := frameTextOf(t, got)
	assert.Equal(t, "Hi", text)
	text, _ = frameTextOf(t, e.pass(b, a, testFrame(petro, 1, peerReply, 1, "Hello", make([]byte, 4))))
	assert.Equal(t, "Hello", text)
}

func testChatExtension(version, port uint16) []byte {
	out := binary.LittleEndian.AppendUint32([]byte{byte(version), 0, 0, 0}, uint32(port))
	out = append(out, 10, 0, 0, 5, 10, 0, 0, 5, 1)
	out = binary.LittleEndian.AppendUint16(out, 5000)
	out = appendString(append(out, make([]byte, 8)...), "Arial")
	return append(out, 0xCC, 0)
}

func TestPeerRelay_Chat(t *testing.T) {
	const olena, petro = 100001, 100002
	cyrillic, western := charmap.Windows1251, charmap.Windows1252
	e := newRelayEnv(t)
	e.user(olena, 3, 4, cyrillic)
	e.user(petro, 3, 4, western)
	chat, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = chat.Close() }()
	a := e.dial(e.relay.open(peerPortChat, petro, olena, listenerPort(chat)))

	require.NoError(t, a.writeFrame(testHello(olena, 3, 7000)))
	b := e.accept(chat)
	hello, err := b.readFrame()
	require.NoError(t, err)
	olenaChat := uint16(binary.LittleEndian.Uint32(hello[5:]))
	assert.Equal(t, uint16(7000), e.relay.byPort[olenaChat].port)

	first := binary.LittleEndian.AppendUint32([]byte{0x64, 0, 0, 0, 0xFD, 0xFF, 0xFF, 0xFF}, olena)
	first = appendString(first, inCharset(t, cyrillic, "Олена"))
	first = append(binary.BigEndian.AppendUint16(first, 7000), make([]byte, 9)...)
	got := e.pass(a, b, first)
	nick, end, _ := peerString(got, 12)
	assert.Equal(t, "Olena", nick)
	assert.Equal(t, olenaChat, binary.BigEndian.Uint16(got[end:]))

	answer := appendString(binary.LittleEndian.AppendUint32([]byte{0x64, 0, 0, 0}, petro), "Petro")
	answer = append(append(answer, make([]byte, 8)...), testChatExtension(3, listenerPort(chat))...)
	stranger := make([]byte, peerChatMemberLength)
	copy(stranger[12:], []byte{10, 0, 0, 9, 10, 0, 0, 9, 1, 0x39, 0x30})
	got = e.pass(b, a, append(append(answer, 1), stranger...))
	assert.Equal(t, make([]byte, 8), got[len(got)-17:len(got)-9], "the address of a member outside the relay")
	assert.NotContains(t, string(got), "\x0a\x00\x00\x05")

	e.pass(a, b, testChatExtension(3, 7000))
	stream := func(from, to *relayConn, text, want string) {
		require.NoError(t, from.write([]byte(text)))
		buffer := make([]byte, len(want))
		_, err := io.ReadFull(to, buffer)
		require.NoError(t, err)
		assert.Equal(t, want, string(buffer))
	}
	stream(a, b, inCharset(t, cyrillic, "щастя")+"\x08\r", "shchastia\x08\x08\r")
	stream(b, a, inCharset(t, western, "café\r"), "cafe\r")
}

func TestPeerRelay_File(t *testing.T) {
	const olena, petro = 100001, 100002
	e := newRelayEnv(t)
	e.user(olena, 1, 4, charmap.Windows1251)
	e.user(petro, 1, 4, charmap.Windows1252)
	files, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = files.Close() }()
	a := e.dial(e.relay.open(peerPortFile, petro, olena, listenerPort(files)))
	require.NoError(t, a.writeFrame(appendString(make([]byte, 17), inCharset(t, charmap.Windows1251, "Олена"))))
	b := e.accept(files)
	got, err := b.readFrame()
	require.NoError(t, err)
	nick, _, _ := peerString(got, 17)
	assert.Equal(t, "Olena", nick)
	got = e.pass(a, b, append(appendString(appendString([]byte{2, 0}, inCharset(t, charmap.Windows1251, "звіт.txt")), ""), make([]byte, 12)...))
	name, _, _ := peerString(got, 2)
	assert.Equal(t, "zvit.txt", name)
	assert.Equal(t, []byte("\x06\xe4\xe0"), e.pass(a, b, []byte("\x06\xe4\xe0")))
}

func TestContactsAsText(t *testing.T) {
	contacts := testFrame(1, 1, peerRequest, ICQLegacyMsgContacts, "1\xfe100003\xfeLesia\xfe", []byte{1, 2, 3, 4})
	var c contactsAsText
	got := c.request(contacts, peerUser{version: 2})
	text, _ := frameTextOf(t, got)
	assert.Equal(t, "Contacts:\r\nLesia (100003)", text)
	reply := c.reply(testFrame(2, 2, peerReply, ICQLegacyMsgText, "", []byte{1, 2, 3, 4}), 2)
	assert.Equal(t, ICQLegacyMsgContacts, binary.LittleEndian.Uint16(reply[peerTypeOffset:]))
	assert.Equal(t, contacts, c.request(contacts, peerUser{version: 3}))

	c = contactsAsText{}
	for _, frame := range [][]byte{testFrame(1, 1, peerRequest, ICQLegacyMsgText, "Hi", make([]byte, 4)), contacts} {
		c.request(frame, peerUser{version: 1})
	}
	for _, want := range []uint16{ICQLegacyMsgText, ICQLegacyMsgContacts, ICQLegacyMsgText} {
		reply = c.reply(testFrame(2, 1, peerReply, ICQLegacyMsgText, "", make([]byte, 4)), 1)
		assert.Equal(t, want, binary.LittleEndian.Uint16(reply[peerTypeOffset:]))
	}
}

// floodFilter is the filter of a client, which counts in whole seconds.
type floodFilter struct{ last, total, count, zeros int }

func (f *floodFilter) blocks(at time.Duration) bool {
	interval := int(at/time.Second) - f.last
	f.last += interval
	if interval >= 11 {
		return false
	}
	f.zeros++
	if interval > 0 {
		f.zeros = 0
	}
	f.total += interval
	f.count++
	return f.count >= 6 && f.total/f.count <= 5 || f.zeros == 5
}

func TestFloodGuard(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	session := &LegacySession{}
	for run := range 500 {
		random := rand.New(rand.NewPCG(uint64(run), 1))
		guard, filter := &floodGuard{strict: run%2 == 1}, floodFilter{}
		at := time.Duration(1000+random.IntN(1000)) * time.Millisecond
		guard.reserve(start.Add(at), session)
		filter.last = int(at / time.Second)
		mean := []float64{0.2, 1, 3, 6, 9, 12}[run%6]
		for range 100 {
			at += time.Duration(random.ExpFloat64() * mean * float64(time.Second))
			at += guard.reserve(start.Add(at), session)
			require.False(t, filter.blocks(at+time.Duration(random.IntN(20))*time.Millisecond), "run %d", run)
			require.False(t, guard.strict && filter.zeros > 0, "run %d", run)
		}
	}
	for _, tt := range []struct {
		version, peerVersion, subversion uint16
		build                            uint32
		guard, strict                    bool
	}{
		{3, 3, 0, 0, false, false}, {3, 3, 0x0101, 0, true, true}, {4, 3, 0, 152, false, false},
		{4, 4, 0, 156, true, false}, {4, 4, 0, 159, false, false}, {5, 4, 0, 128, false, false}, {5, 6, 0, 319, false, false},
	} {
		guard, strict := needsFloodGuard(&LegacySession{
			Version: tt.version, DCVersion: tt.peerVersion, DCSubversion: tt.subversion, ClientBuild: tt.build,
		})
		assert.Equal(t, tt.guard, guard, "%+v", tt)
		assert.Equal(t, tt.strict, strict, "%+v", tt)
	}
}
