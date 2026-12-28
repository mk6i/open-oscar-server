package icq_legacy

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
)

const (
	testV5Session uint32 = 0x5981B400
	testV5Petro   uint32 = 100220
	testV5Olena   uint32 = 100219
)

var testV5ClientAddr = &net.UDPAddr{IP: net.IPv4(172, 28, 0, 45), Port: 46069}

// v5Env is a V5 handler whose sent packets are recorded per address without
// their checkcodes.
type v5Env struct {
	t        *testing.T
	v5       *V5Handler
	service  *mockLegacyService
	sessions *LegacySessionManager
	sent     map[string][]string
	catalog  testCatalog
}

func newV5Env(t *testing.T) *v5Env {
	sender := newMockPacketSender(t)
	e := &v5Env{t: t, service: newMockLegacyService(t), sent: map[string][]string{}}
	expectCatalog(e.service, &e.catalog)
	e.service.EXPECT().ActiveList(mock.Anything, mock.Anything).Return(nil, nil).Maybe()
	e.sessions = NewLegacySessionManager(noopSessionRegistry{},
		config.ICQLegacyConfig{DirectConnections: []int{5}}, slog.Default())
	record := func(addr *net.UDPAddr, packet []byte) {
		assert.True(t, validCheckcode(packet, v5ServerCheckOffset, v5CheckTable))
		packet = append([]byte(nil), packet...)
		clear(packet[v5ServerCheckOffset:v5ServerHeaderLen])
		e.sent[addr.String()] = append(e.sent[addr.String()], hex.EncodeToString(packet))
	}
	sender.EXPECT().SendPacket(mock.Anything, mock.Anything).Run(record).Return(nil).Maybe()
	sender.EXPECT().SendToSession(mock.Anything, mock.Anything).
		Run(func(session *LegacySession, packet []byte) { record(session.Addr, packet) }).Return(nil).Maybe()

	e.v5 = NewV5Handler(e.sessions, e.service, sender, charmap.Windows1251, slog.Default())
	e.v5.SetDispatcher(NewProtocolDispatcher(nil, nil, nil, nil, nil, e.v5, config.ICQLegacyConfig{}, slog.Default()))
	return e
}

// v5Hex returns a server packet in hex with a checkcode of zeros.
func v5Hex(command, seqNum, requestID uint16, uin uint32, body string) string {
	data, _ := hex.DecodeString(strings.ReplaceAll(body, " ", ""))
	packet := buildV5Packet(testV5Session, command, seqNum, requestID, uin, data)
	clear(packet[v5ServerCheckOffset:v5ServerHeaderLen])
	return hex.EncodeToString(packet)
}

// online creates a session for a user of a client at an address of its own.
func (e *v5Env) online(uin uint32, family v5Family) *LegacySession {
	addr := &net.UDPAddr{IP: net.IPv4(172, 28, 1, byte(uin)), Port: 40000}
	session, err := e.sessions.CreateSession(uin, addr, ICQLegacyVersionV5, testAuthSuccessInstance())
	require.NoError(e.t, err)
	session.SessionID, session.v5.family = testV5Session, family
	return session
}

// receive handles a packet from a session, or from testV5ClientAddr without one.
func (e *v5Env) receive(session *LegacySession, command, seqNum, requestID uint16, uin uint32, body string) {
	e.t.Helper()
	addr := testV5ClientAddr
	if session != nil {
		addr = session.Addr
	}
	packet := clientV5Packet(testV5Session, command, seqNum, requestID, uin, v3Bytes(e.t, body))
	require.NoError(e.t, e.v5.Handle(e.sessions.GetSessionByAddr(addr), addr, packet))
}

// request handles a packet of a logged-in user with sequence number 9 and
// request id 7, and checks the packets sent after the acknowledgment.
func (e *v5Env) request(session *LegacySession, command uint16, body string, want ...string) {
	e.t.Helper()
	delete(e.sent, session.Addr.String())
	session.SeqNumServer = 0
	session.seen = nil
	e.receive(session, command, 9, 7, session.UIN, body)
	e.assertSent(session.Addr, append([]string{v5Hex(ICQLegacySrvAck, 9, 7, session.UIN, "")}, want...)...)
}

func (e *v5Env) assertSent(addr *net.UDPAddr, want ...string) {
	e.t.Helper()
	assert.Equal(e.t, want, e.sent[addr.String()])
}

// v5LoginBody returns a login with the build number and the bytes after the
// common fields.
func v5LoginBody(build string, status string, extra string) string {
	return "01 02 03 04 d2 73 00 00 09 00 6e 65 77 73 31 32 33 34 00" + build + "02 00 ac 1c 00 2e 04" + status +
		"06 00 00 00 00 00 00 00 00 00 00 00" + extra
}

func TestV5Handler_Login(t *testing.T) {
	const (
		extra99b = "50 00 00 00 03 00 00 00 00 00 00 00"
		reply98a = "ac 1c 00 2d 00 00 00 00 00 00 00 00 78 00 00 00 2d 00 05 00 0a 00 05 00 00 00"
		reply99b = "3c 00 00 00 2d 00 05 00 0a 00 05 00 ac 1c 00 2d 00 00 00 00 04 00 00 08"
	)
	tests := []struct {
		name, body, want string
	}{
		{"98a", v5LoginBody("a0 00", "00 00 01 00", ""), reply98a},
		{"Palm OS", v5LoginBody("e9 03", "00 00 01 00", ""), reply98a},
		{"99a", v5LoginBody("f1 00", "00 00 01 00", extra99b), reply99b},
		{"99b", v5LoginBody("3f 01", "00 00 01 00", extra99b), reply99b},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			e.service.EXPECT().AuthenticateUser(mock.Anything, testV5ClientAddr, AuthRequest{
				UIN: testV5Petro, Password: "news1234", Status: ICQLegacyStatusFlagWebAware, TCPPort: 0x73d2, Version: 5,
			}).Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
			e.service.EXPECT().NotifyUserOnline(mock.Anything, testV5Petro, ICQLegacyStatusFlagWebAware).Return(nil).Once()

			e.receive(nil, ICQLegacyCmdLogin, 5000, 1, testV5Petro, tt.body)
			e.receive(nil, ICQLegacyCmdLogin, 5000, 1, testV5Petro, tt.body)

			ack := v5Hex(ICQLegacySrvAck, 5000, 1, testV5Petro, "")
			e.assertSent(testV5ClientAddr, ack, v5Hex(ICQLegacySrvHello, 0, 1, testV5Petro, tt.want), ack)
			assert.Equal(t, testV5Session, e.sessions.GetSession(testV5Petro).SessionID)
		})
	}

	t.Run("new connection from the same address", func(t *testing.T) {
		e := newV5Env(t)
		e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).
			Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Twice()
		e.service.EXPECT().NotifyUserOnline(mock.Anything, mock.Anything, mock.Anything).Return(nil).Twice()
		body := v5LoginBody("3f 01", "00 00 01 00", extra99b)
		e.receive(nil, ICQLegacyCmdLogin, 5000, 1, testV5Petro, body)
		first := e.sessions.GetSession(testV5Petro)
		e.receive(nil, ICQLegacyCmdLogin, 600, 1, testV5Petro, body)
		assert.NotSame(t, first, e.sessions.GetSession(testV5Petro))
		hello := v5Hex(ICQLegacySrvHello, 0, 1, testV5Petro, reply99b)
		e.assertSent(testV5ClientAddr, v5Hex(ICQLegacySrvAck, 5000, 1, testV5Petro, ""), hello,
			v5Hex(ICQLegacySrvAck, 600, 1, testV5Petro, ""), hello)
	})
	t.Run("presence is held until the invisible list arrives", func(t *testing.T) {
		e := newV5Env(t)
		e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).
			Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
		e.service.EXPECT().NotifyUserOnline(mock.Anything, testV5Petro,
			ICQLegacyStatusFlagWebAware|ICQLegacyStatusInvisible).Return(nil).Once()
		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV5Petro, v5LoginBody("3f 01", "00 00 11 00", extra99b))
		session := e.sessions.GetSession(testV5Petro)
		assert.True(t, session.isPresenceHeld())

		e.service.EXPECT().NotifyUserOnline(mock.Anything, testV5Petro, ICQLegacyStatusFlagWebAware).Return(nil).Once()
		e.service.EXPECT().ProcessVisibilityLists(mock.Anything, mock.Anything).Return(nil).Once()
		e.receive(nil, ICQLegacyCmdInvisibleList, 7, 7, testV5Petro, "01 7b 87 01 00")
		assert.False(t, session.isPresenceHeld())
		assert.False(t, e.sessions.isVisibleTo(session, testV5Olena))
		assert.True(t, e.sessions.isVisibleTo(session, 100210))
	})
	t.Run("refused", func(t *testing.T) {
		e := newV5Env(t)
		e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).Return(&AuthResult{}, nil).Once()
		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV5Petro, v5LoginBody("3f 01", "00 00 01 00", extra99b))
		e.assertSent(testV5ClientAddr, v5Hex(ICQLegacySrvAck, 1, 1, testV5Petro, ""),
			v5Hex(ICQLegacySrvWrongPasswd, 0, 1, testV5Petro, ""))
	})
}

func TestV5Handler_BeforeLogin(t *testing.T) {
	const password = "09 00 74 61 72 61 73 34 35 36 00"
	e := newV5Env(t)
	e.service.EXPECT().RegisterNewUser(mock.Anything, "", "", "", "", "taras456").Return(testV5Petro, nil).Once()
	e.service.EXPECT().ValidateCredentials(mock.Anything, testV5ClientAddr, testV5Petro, "taras456").Return(true, nil).Once()

	e.receive(nil, ICQLegacyCmdFirstLogin, 1, 1, 0, "")
	e.receive(nil, ICQLegacyCmdRegNewUser, 2, 2, 0, password+"a0 00 00 00")
	e.receive(nil, ICQLegacyCmdRegNewUser, 3, 2, 0, password+"a0 00 00 00")
	e.receive(nil, ICQLegacyCmdGetDeps, 4, 3, 0, "7c 87 01 00"+password+"a0 00 00 00")
	e.receive(nil, ICQLegacyCmdKeepAlive, 5, 0, testV5Petro, "")
	e.v5.palm.setPalmUser(testV5Petro, true)
	e.receive(nil, ICQLegacyCmdKeepAlive, 6, 0, testV5Petro, "")

	newUIN := v5Hex(ICQLegacySrvNewUIN, 0xFFFF, 2, testV5Petro, "")
	e.assertSent(testV5ClientAddr,
		v5Hex(ICQLegacySrvAck, 1, 1, 0, ""),
		v5Hex(ICQLegacySrvAck, 2, 2, 0, ""), newUIN,
		v5Hex(ICQLegacySrvAck, 3, 2, 0, ""), newUIN,
		v5Hex(ICQLegacySrvAck, 4, 3, 0, ""), v5Hex(ICQLegacySrvUserDepsList, 0xFFFF, 3, testV5Petro, ""),
		v5Hex(ICQLegacySrvNotConnected, 0, 0, 0, ""),
	)
}

func TestV5Handler_OtherSessionID(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family99b)
	petro.SessionID = testV5Session + 1
	e.receive(petro, ICQLegacyCmdKeepAlive, 1, 1, testV5Petro, "")
	e.assertSent(petro.Addr, v5Hex(ICQLegacySrvNotConnected, 0, 0, 0, ""))
	assert.Same(t, petro, e.sessions.GetSession(testV5Petro))
}

func TestV5Handler_ContactList(t *testing.T) {
	const (
		online  = "7b 87 01 00 ac 1c 01 7b fa 7c 00 00 ac 1c 00 2d 04 00 00 01 00 06 00 00 00"
		message = "7b 87 01 00 ea 07 0c 17 08 1d 01 00 05 00 6e 6f 6f 6e 00"
	)
	tests := []struct {
		name   string
		family v5Family
		online func(key string) string
		push   bool
	}{
		{"98a", v5Family98a, func(string) string { return online }, false},
		{"Palm OS", v5FamilyPalm, func(string) string { return online }, false},
		{"99b", v5Family99b, func(key string) string {
			return online + key + "50 00 00 00 03 00 00 00 05 00 00 00"
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro, olena := e.online(testV5Petro, tt.family), e.online(testV5Olena, v5Family99b)
			olena.SetDirectConnectionInfo(0x7cfa, 0x2d001cac, 6, 4)
			olena.v5.webPort, olena.v5.features, olena.v5.infoTime = 80, 3, 5
			e.service.EXPECT().ProcessContactList(mock.Anything, petro.Instance, ContactListRequest{
				UIN: testV5Petro, Contacts: []uint32{testV5Olena, 100210},
			}).Return(&ContactListResult{OnlineContacts: []ContactStatus{
				{UIN: testV5Olena, Online: true, Status: ICQLegacyStatusFlagWebAware},
				{UIN: 100210, AuthRequired: true},
			}}, nil).Once()
			want := []string{
				v5Hex(ICQLegacySrvUserOnline, 0, 0, testV5Petro,
					tt.online(hex.EncodeToString(v5UINBody(e.v5.peerKey(testV5Petro, testV5Olena))))),
				v5Hex(ICQLegacySrvAuthNeeded, 1, 0, testV5Petro, "72 87 01 00"),
				v5Hex(ICQLegacySrvUserListDone, 2, 0, testV5Petro, ""),
			}
			stored := []LegacyOfflineMessage{{FromUIN: testV5Olena, MsgType: 1, Message: "noon",
				Timestamp: time.Date(2026, 12, 23, 8, 29, 0, 0, time.UTC)}}
			switch {
			case tt.push:
				e.service.EXPECT().GetOfflineMessages(mock.Anything, testV5Petro).Return(stored, nil).Once()
				want = append(want, v5Hex(ICQLegacySrvSysMsgOffline, 3, 0, testV5Petro, message),
					v5Hex(ICQLegacySrvSysMsgDone, 4, 0, testV5Petro, ""))
			case tt.family == v5Family98a:
				e.service.EXPECT().GetOfflineMessages(mock.Anything, testV5Petro).Return(stored, nil).Once()
				e.service.EXPECT().AckOfflineMessages(mock.Anything, testV5Petro).Return(nil).Once()
				want = append(want, v5Hex(ICQLegacySrvSysMsgDated, 3, 0, testV5Petro, message))
			}
			e.request(petro, ICQLegacyCmdContactList, "02 7b 87 01 00 72 87 01 00", want...)
			e.request(petro, ICQLegacyCmdKeepAlive, "")
		})
	}
}

func TestV5Handler_KeepAlive(t *testing.T) {
	tests := []struct {
		name     string
		family   v5Family
		contacts []uint32
		push     bool
	}{
		{"99b in its wizard", v5Family99b, nil, false},
		{"99b with full packets only", v5Family99b, []uint32{testV5Olena}, true},
		{"2000a Alpha", v5Family2000a, nil, true},
		{"98a", v5Family98a, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro := e.online(testV5Petro, tt.family)
			petro.AddContacts(tt.contacts)
			if !tt.push {
				e.request(petro, ICQLegacyCmdKeepAlive, "")
				return
			}
			e.service.EXPECT().GetOfflineMessages(mock.Anything, testV5Petro).Return(nil, nil).Once()
			e.request(petro, ICQLegacyCmdKeepAlive, "", v5Hex(ICQLegacySrvSysMsgDone, 0, 0, testV5Petro, ""))
			e.request(petro, ICQLegacyCmdKeepAlive, "")
		})
	}
}

func TestV5Handler_PeerKey(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family99b)
	key := e.v5.peerKey(testV5Olena, testV5Petro)
	assert.Equal(t, key, e.v5.peerKey(testV5Petro, testV5Olena))
	assert.NotEqual(t, key, e.v5.peerKey(testV5Petro, 100210))
	e.request(petro, ICQLegacyCmdPeerKey, "7b 87 01 00",
		v5Hex(ICQLegacySrvPeerKey, 0, 0, testV5Petro, "7b 87 01 00"+hex.EncodeToString(v5UINBody(key))))
}

func TestV5Handler_Presence(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family98a)
	const olena = "7b 87 01 00"
	require.NoError(t, e.v5.sendUserStatus(petro, testV5Olena, ICQLegacyStatusDND|ICQLegacyStatusInvisible))
	require.NoError(t, e.v5.sendUserStatus(petro, testV5Olena, ICQLegacyStatusAway))
	require.NoError(t, e.v5.sendUserOffline(petro, testV5Olena))
	require.NoError(t, e.v5.sendKick(petro))
	petro.v5.family = v5FamilyPalm
	require.NoError(t, e.v5.sendKick(petro))
	require.NoError(t, e.v5.sendSessionEnded(petro))
	e.assertSent(petro.Addr,
		v5Hex(ICQLegacySrvUserOnline, 0, 0, testV5Petro, olena+"00 00 00 00 00 00 00 00 00 00 00 00 06 13 00 00 00 03 00 00 00"),
		v5Hex(ICQLegacySrvUserStatus, 1, 0, testV5Petro, olena+"01 00 00 00"),
		v5Hex(ICQLegacySrvUserOffline, 2, 0, testV5Petro, olena),
		v5Hex(ICQLegacySrvSetOffline, 0xFFFF, 0, testV5Petro, ""),
		v5Hex(ICQLegacySrvBusy, 0xFFFF, 0, testV5Petro, ""))
}

func TestV5Handler_UnknownCommand(t *testing.T) {
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family99b)
	e.request(petro, 0x0999, "", v5Hex(ICQLegacySrvBounce, 0, 7, testV5Petro, ""))
	e.request(petro, ICQLegacyCmdMetaUser, "99 09", v5Hex(ICQLegacySrvBounce, 0, 7, testV5Petro, ""))
	petro.v5.family = v5Family98a
	e.request(petro, 0x0999, "")
}

// v5Card is a greeting card after the text of the message: the plugin block and
// the texts of the card.
const v5Card = "2a 00 01 e5 3b 48 2a e4 d1 11 b6 79 00 60 97 e1 e2 94 00 00 0d 00 00 00 47 72 65 65 74 69 6e 67 " +
	"20 43 61 72 64 00 00 00 00 00 01 00 6a 00 00 00 03 00 00 00 31 2e 30 0a 00 00 00 46 72 69 65 6e 64 73 68 " +
	"69 70 0e 00 00 00 4a 6f 69 6e 20 74 68 65 20 43 6c 75 62 2c 03 00 00 00 32 32 36 0e 00 00 00 4a 6f 69 6e " +
	"20 74 68 65 20 43 6c 75 62 2c 05 00 00 00 4f 6c 65 6e 61 10 00 00 00 47 6f 6f 64 20 74 6f 20 6b 6e 6f 77 " +
	"20 79 6f 75 05 00 00 00 50 65 74 72 6f 01 00 00 00"

func TestV5Handler_Message(t *testing.T) {
	card := pluginSeparator + string(v3Bytes(t, v5Card))
	tests := []struct {
		name    string
		family  v5Family
		body    string
		msgType uint16
		text    string
	}{
		{"text", v5Family99b, "01 00 03 00 48 69 00", 1, "Hi"},
		{"greeting card", v5Family99b, "1a 00 01 00 00" + v5Card, ICQLegacyMsgPlugin, card},
		{"from a list", v5Family99b, "f1 03 03 00 48 69 00 04 00 01 00 00 00", 4, "Hi"},
		{"Macintosh code page", v5FamilyMac, "04 00 06 00 88 fe 27 27 41 00", 4, "\xc8\xfe'A"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro := e.online(testV5Petro, tt.family)
			e.service.EXPECT().ProcessMessage(mock.Anything, petro, MessageRequest{
				FromUIN: testV5Petro, ToUIN: testV5Olena, MsgType: tt.msgType, Message: tt.text,
			}).Return(nil).Once()
			e.request(petro, ICQLegacyCmdThruServer, "7b 87 01 00"+tt.body)
		})
	}

	t.Run("greeting card is passed on unchanged", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family99b)
		require.NoError(t, e.v5.sendOnlineMessage(petro, testV5Olena, ICQLegacyMsgPlugin, card))
		e.assertSent(petro.Addr, v5Hex(ICQLegacySrvSysMsgOnline, 0, 0, testV5Petro, "7b 87 01 00 1a 00 01 00 00"+v5Card))
	})
}

func TestV5Handler_PalmAuthorization(t *testing.T) {
	const first, second = uint32(100210), uint32(100211)
	e := newV5Env(t)
	palm := e.online(testV5Petro, v5FamilyPalm)
	palm.v5.build = v5PalmBuild
	request := func(uin uint32, reason string) {
		text := strings.Join([]string{"Nick", "First", "Last", "a@example.com", "1", reason}, fieldSeparator)
		require.NoError(t, e.v5.sendOnlineMessage(palm, uin, ICQLegacyMsgAuthReq, text))
	}
	request(first, "hello")
	request(second, "")
	message := func(seqNum uint16, uin uint32, msgType uint16, text string) string {
		return v5Hex(ICQLegacySrvSysMsgOnline, seqNum, 0, testV5Petro,
			hex.EncodeToString(appendV5Message(v5UINBody(uin), v5Message{msgType: msgType, text: text})))
	}
	e.assertSent(palm.Addr, message(0, first, 6, "Nick 100210: hello"),
		message(1, second, 1, "Nick 100211 asks for authorization\r"))

	e.service.EXPECT().ProcessMessage(mock.Anything, palm, MessageRequest{
		FromUIN: testV5Petro, ToUIN: first, MsgType: ICQLegacyMsgAuthGrant,
	}).Return(nil).Once()
	e.request(palm, ICQLegacyCmdAuthorize, "00 00 00 00 08 00 01 00 00", message(0, second, 6, "Nick 100211"))
	e.service.EXPECT().ProcessMessage(mock.Anything, palm, MessageRequest{
		FromUIN: testV5Petro, ToUIN: second, MsgType: ICQLegacyMsgAuthDeny, Message: "no",
	}).Return(nil).Once()
	e.request(palm, ICQLegacyCmdAuthorize, "00 00 00 00 07 00 03 00 6e 6f 00")
	e.request(palm, ICQLegacyCmdAuthorize, "00 00 00 00 08 00 01 00 00")
}

func TestV5Messages(t *testing.T) {
	const sep = fieldSeparator
	card := pluginSeparator + string(v3Bytes(t, v5Card))
	cardText := "Greeting Card\r\nJoin the Club,\r\nGood to know you\r\nPetro"
	tests := []struct {
		name    string
		family  v5Family
		msgType uint16
		text    string
		want    []v5Message
	}{
		{"card for 98a", v5Family98a, 26, card, []v5Message{{msgType: 1, text: cardText}}},
		{"card for Palm OS", v5FamilyPalm, 26, card, []v5Message{{msgType: 1, text: cardText + "\r"}}},
		{"damaged card", v5Family98a, 26, "Hi" + pluginSeparator + "\x2a", []v5Message{{msgType: 1, text: "Hi"}}},
		{"flag is kept", v5Family99a, 0x8001, "Hi", []v5Message{{msgType: 0x8001, text: "Hi"}}},
		{"flag for Macintosh", v5FamilyMac, 0x8001, "Hi", []v5Message{{msgType: 1, text: "Hi"}}},
		{"URL for Palm OS", v5FamilyPalm, 4, "Page" + sep + "http://a", []v5Message{{msgType: 4, text: "Page\r\nhttp://a\r"}}},
		{"chat request", v5Family99b, 2, "", nil},
		{"file request", v5FamilyPalm, 3, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, v5Messages(tt.family, tt.msgType, tt.text))
		})
	}
	long := v5Messages(v5Family99b, 1, strings.Repeat("a", 1200))
	require.Len(t, long, 3)
	assert.Len(t, long[0].text, v5MaxText)
}

func TestV5Handler_messagesFor_systemMessage(t *testing.T) {
	e := newV5Env(t)
	system := strings.Join([]string{"Iryna", "", "", "", "0", "Noon"}, fieldSeparator)
	for family, want := range map[v5Family]v5Message{
		v5Family98a:   {msgType: 9, text: system},
		v5Family99b:   {msgType: 9, text: system},
		v5Family2000a: {msgType: 1, text: "Noon"},
		v5FamilyPalm:  {msgType: 1, text: "Noon\r"},
	} {
		session := e.online(testV5Petro, family)
		_, messages := e.v5.messagesFor(session, testIryna, 9, system)
		assert.Equal(t, []v5Message{want}, messages)
		e.sessions.expire([]*LegacySession{session})
	}
}

func TestV5SystemText(t *testing.T) {
	fields := func(parts ...string) string { return strings.Join(parts, fieldSeparator) }
	system := fields("Iryna", "", "", "", "0", "Noon\r\nSoup")
	for _, tc := range []struct {
		name     string
		fromUIN  uint32
		msgType  uint16
		text     string
		wantType uint16
		wantText string
	}{
		{"broadcast", testIryna, 23, fields("Iryna", "", "", "", "0", "Noon", "Soup", "http://a", "Menu"), 1, "Noon\r\nSoup\r\nhttp://a"},
		{"system message", testIryna, 0x8009, system, 0x8001, "Noon\r\nSoup"},
		{"from the administrator", 1, 9, system, 9, system},
		{"other type", testIryna, 12, system, 12, system},
		{"without text", testIryna, 9, "Iryna", 9, "Iryna"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msgType, text := v5SystemText(tc.fromUIN, tc.msgType, tc.text)
			assert.Equal(t, tc.wantType, msgType)
			assert.Equal(t, tc.wantText, text)
		})
	}
}

func TestV5Handler_ReverseConnect(t *testing.T) {
	const ports = "93 10 00 00 92 10 00 00"
	request := "7b 87 01 00 ac 1c 00 2d d2 73 00 00 04 92 10 00 00 93 10 00 00 06 00"
	forwarded := "7c 87 01 00 ac 1c 00 2d d2 73 00 00 04 92 10 00 00 93 10 00 00 06 00"
	t.Run("passed on", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family99b), e.online(testV5Olena, v5Family98a)
		olena.SetDirectConnectionInfo(1, 1, 4, 4)
		e.request(petro, ICQLegacyCmdReconnect, request)
		e.assertSent(olena.Addr, v5Hex(ICQLegacySrvReconnect, 0, 0, testV5Olena, forwarded))
	})
	t.Run("client that opens none", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family99b), e.online(testV5Olena, v5FamilyMac)
		olena.SetDirectConnectionInfo(1, 1, 4, 4)
		e.request(petro, ICQLegacyCmdReconnect, request,
			v5Hex(ICQLegacySrvReconnectFail, 0, 0, testV5Petro, "7b 87 01 00"+ports))
	})
	t.Run("2000a Alpha to an older client", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family2000a), e.online(testV5Olena, v5Family99b)
		olena.SetDirectConnectionInfo(1, 1, 6, 4)
		e.request(petro, ICQLegacyCmdReconnect, request+"05 00 00 00",
			v5Hex(ICQLegacySrvReconnectFail, 0, 0, testV5Petro, "7b 87 01 00"+ports+"06 00 05 00 00 00"))
		e.assertSent(olena.Addr)
	})
	t.Run("between two 2000a Alpha", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family2000a), e.online(testV5Olena, v5Family2000a)
		for _, session := range []*LegacySession{petro, olena} {
			session.SetDirectConnectionInfo(1, 1, 7, 4)
		}
		e.request(petro, ICQLegacyCmdReconnect, request+"05 00 00 00")
		e.assertSent(olena.Addr, v5Hex(ICQLegacySrvReconnect, 0, 0, testV5Olena, forwarded+"05 00 00 00"))
		delete(e.sent, petro.Addr.String())
		petro.SeqNumServer = 0
		e.request(olena, ICQLegacyCmdReconnectFail, "7c 87 01 00"+ports+"07 00 05 00 00 00")
		e.assertSent(petro.Addr,
			v5Hex(ICQLegacySrvReconnectFail, 0, 0, testV5Petro, "7b 87 01 00"+ports+"07 00 05 00 00 00"))
	})
}

func TestV5Handler_Details2000a(t *testing.T) {
	// a list of the information plugins without entries, as the client sends it
	const details = "02 f8 a2 31 6b 01 00 f0 02 bf 71 43 71 d3 11 8d d2 00 10 4b 06 46 2e 00 00 f8 a2 31 6b 00"
	e := newV5Env(t)
	petro := e.online(testV5Petro, v5Family2000a)
	olena, older := e.online(testV5Olena, v5Family2000a), e.online(100210, v5Family99b)
	petro.SetStatus(0x30000)
	petro.SetDirectConnectionInfo(1, 1, 7, 4)
	for _, session := range []*LegacySession{olena, older} {
		session.AddContacts([]uint32{testV5Petro})
	}
	e.request(petro, ICQLegacyCmdSetStatus, "00 00 03 00"+details)
	e.assertSent(older.Addr)
	e.assertSent(olena.Addr, v5Hex(ICQLegacySrvUserStatus, 0, 0, testV5Olena, "7c 87 01 00 00 00 03 00"+details))

	address := e.v5.peerAddress(testV5Petro)
	assert.Equal(t, uint32(0x6b31a2f8), address.moreInfoTime)
	online := v5UserOnlineBody(v5Family2000a, testV5Petro, 0, address, 1)
	assert.Equal(t, v3Bytes(t, "f8 a2 31 6b 00 00 00 00"), online[len(online)-8:])
	assert.Len(t, v5UserOnlineBody(v5Family99b, testV5Petro, 0, address, 1), len(online)-8)
}

func TestV5Handler_Commands98a(t *testing.T) {
	names := v3SolomiaNames
	tests := []struct {
		name    string
		command uint16
		want    []string
	}{
		{"basic info", ICQLegacyCmdInfoReq, []string{
			v5Hex(ICQLegacySrvInfoReply, 0, 7, testV5Petro, "7b 87 01 00"+names+"01 01")}},
		{"search", ICQLegacyCmdSearchUIN, []string{
			v5Hex(ICQLegacySrvSearchFound, 0, 7, testV5Petro, "7b 87 01 00"+names+"01"),
			v5Hex(ICQLegacySrvSearchDone, 1, 7, testV5Petro, "00")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro := e.online(testV5Petro, v5Family98a)
			e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Olena).Return(v3TestUser(), nil).Once()
			e.request(petro, tt.command, "7b 87 01 00", tt.want...)
		})
	}

	t.Run("privacy of the Palm client", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5FamilyPalm)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV5Petro, testV5Petro).Return(&state.User{}, nil).Once()
		e.service.EXPECT().UpdatePermissions(mock.Anything, testV5Petro,
			state.ICQPermissions{AuthRequired: true, WebAware: true}).Return(nil).Once()
		e.request(petro, ICQLegacyCmdSetAuth, "00 00", v5Hex(ICQLegacySrvAuthSet, 0, 7, testV5Petro, ""))
	})
	t.Run("password refused", func(t *testing.T) {
		e := newV5Env(t)
		petro := e.online(testV5Petro, v5Family98a)
		e.service.EXPECT().SetPassword(mock.Anything, testV5Petro, "", "new").Return(errors.New("too short")).Once()
		e.request(petro, ICQLegacyCmdSetPassword, "04 00 6e 65 77 00",
			v5Hex(ICQLegacySrvSetBasicFail, 0, 7, testV5Petro, ""))
	})
}
