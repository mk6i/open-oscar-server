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
	testV1Alice = uint32(100001)
	testV1Bob   = uint32(100002)
	testV1Carol = uint32(100003)
)

var testV1Addr = &net.UDPAddr{IP: net.IPv4(172, 28, 0, 21), Port: 49838}

// Captured V1 client packets, as hexadecimal bytes.
const (
	v1RegisterPacket = "01 00 fc 03 01 00 09 00 61 6c 69 63 65 31 32 33 00 69 00 00 00 67 0d 00 00"
	v1LoginPacket    = "01 00 e8 03 02 00 a1 86 01 00 6d 83 00 00 09 00 61 6c 69 63 65 31 32 33 00 " +
		"69 00 00 00 ac 1c 00 15 04 00 00 00 00"
	v1LogoffPacket = "01 00 38 04 00 00 a1 86 01 00 14 00 42 5f 55 53 45 52 5f 44 49 53 43 4f 4e 4e 45 43 54 45 44 00"
	v1CheckPacket  = "01 00 f2 03 01 00 a1 86 01 00 09 00 61 6c 69 63 65 31 32 33 00 69 00 00 00"
)

func v1Bytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	require.NoError(t, err)
	return b
}

// v1Env is a V1 handler whose sent packets are recorded per address.
type v1Env struct {
	t        *testing.T
	handler  *V1Handler
	service  *mockLegacyService
	sessions *LegacySessionManager
	sent     map[string][]string
	catalog  testCatalog
}

func newV1Env(t *testing.T) *v1Env {
	sender := newMockPacketSender(t)
	e := &v1Env{t: t, service: newMockLegacyService(t), sent: map[string][]string{}}
	expectCatalog(e.service, &e.catalog)
	e.sessions = NewLegacySessionManager(newTestLegacySessionManager().sessionMgr,
		config.ICQLegacyConfig{DirectConnections: []int{1}}, slog.Default())
	record := func(addr *net.UDPAddr, packet []byte) {
		e.sent[addr.String()] = append(e.sent[addr.String()], hex.EncodeToString(packet))
	}
	sender.EXPECT().SendPacket(mock.Anything, mock.Anything).
		Run(record).Return(nil).Maybe()
	sender.EXPECT().SendToSession(mock.Anything, mock.Anything).
		Run(func(session *LegacySession, packet []byte) { record(session.Addr, packet) }).Return(nil).Maybe()
	e.handler = NewV1Handler(e.sessions, e.service, sender, charmap.Windows1251, slog.Default())
	e.handler.passwordOKRepeats = nil
	return e
}

// online creates a session for a user at an address of its own.
func (e *v1Env) online(uin uint32, nextSeqNum uint16) *LegacySession {
	addr := &net.UDPAddr{IP: net.IPv4(172, 28, 0, byte(uin-100001+21)), Port: 40000}
	session, err := e.sessions.CreateSession(uin, addr, ICQLegacyVersionV1, testAuthSuccessInstance())
	require.NoError(e.t, err)
	session.SeqNumServer = nextSeqNum
	return session
}

// receive handles a packet from a session, or from testV1Addr without one.
func (e *v1Env) receive(session *LegacySession, packet string) {
	addr := testV1Addr
	if session != nil {
		addr = session.Addr
	}
	require.NoError(e.t, e.handler.Handle(e.sessions.GetSessionByAddr(addr), addr, v1Bytes(e.t, packet)))
}

func (e *v1Env) assertSent(addr *net.UDPAddr, packets ...string) {
	e.t.Helper()
	var want []string
	for _, packet := range packets {
		want = append(want, strings.ReplaceAll(packet, " ", ""))
	}
	assert.Equal(e.t, want, e.sent[addr.String()])
}

func TestV1Handler_Register(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "account created", want: "01 00 46 00 00 00 a1 86 01 00"},
		{name: "registration refused", err: errRegistrationDisabled, want: "01 00 50 00 00 00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			e.service.EXPECT().RegisterNewUser(mock.Anything, "", "", "", "", "alice123").
				Return(testV1Alice, tt.err).Once()

			e.receive(nil, v1RegisterPacket)
			e.receive(nil, v1RegisterPacket)

			ack := "01 00 0a 00 01 00"
			e.assertSent(testV1Addr, ack, tt.want, ack, tt.want)
		})
	}
}

func TestV1Handler_PasswordCheck(t *testing.T) {
	tests := []struct {
		name  string
		valid bool
		want  string
	}{
		{name: "correct", valid: true, want: "01 00 32 00 00 00 a1 86 01 00"},
		{name: "wrong", valid: false, want: "01 00 3c 00 00 00 a1 86 01 00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			e.service.EXPECT().ValidateCredentials(mock.Anything, testV1Addr, testV1Alice, "alice123").
				Return(tt.valid, nil).Once()

			e.receive(nil, v1CheckPacket)

			e.assertSent(testV1Addr, "01 00 0a 00 01 00", tt.want)
			assert.Nil(t, e.sessions.GetSession(testV1Alice))
		})
	}
}

func TestV1Handler_PasswordCheck_repeatsConfirmation(t *testing.T) {
	sender := newMockPacketSender(t)
	service := newMockLegacyService(t)
	service.EXPECT().ValidateCredentials(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(true, nil)
	confirmed := make(chan struct{}, 3)
	sender.EXPECT().SendPacket(testV1Addr, mock.Anything).Run(func(_ *net.UDPAddr, packet []byte) {
		if packet[2] == 0x32 {
			confirmed <- struct{}{}
		}
	}).Return(nil)
	h := NewV1Handler(newTestLegacySessionManager(), service, sender, charmap.Windows1251, slog.Default())
	h.passwordOKRepeats = []time.Duration{time.Millisecond, 2 * time.Millisecond}

	require.NoError(t, h.Handle(nil, testV1Addr, v1Bytes(t, v1CheckPacket)))

	for range 3 {
		select {
		case <-confirmed:
		case <-time.After(5 * time.Second):
			t.Fatal("confirmation not repeated")
		}
	}
}

func TestV1Handler_Login(t *testing.T) {
	e := newV1Env(t)
	e.service.EXPECT().AuthenticateUser(mock.Anything, testV1Addr, AuthRequest{
		UIN: testV1Alice, Password: "alice123", TCPPort: 33645, Version: ICQLegacyVersionV1,
	}).Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
	e.service.EXPECT().NotifyUserOnline(mock.Anything, testV1Alice, uint32(0)).Return(nil).Once()

	e.receive(nil, v1LoginPacket)
	e.receive(nil, v1LoginPacket)

	ack := "01 00 0a 00 02 00"
	e.assertSent(testV1Addr, ack, "01 00 5a 00 00 00 a1 86 01 00 ac 1c 00 15", ack)
}

func TestV1Handler_Login_refused(t *testing.T) {
	tests := []struct {
		name   string
		result *AuthResult
		err    error
	}{
		{name: "wrong password", result: &AuthResult{}},
		{name: "service error", err: errors.New("no database")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).Return(tt.result, tt.err).Once()

			e.receive(nil, v1LoginPacket)
			e.receive(nil, v1LogoffPacket)

			e.assertSent(testV1Addr, "01 00 0a 00 02 00", "01 00 64 00 00 00")
			assert.Nil(t, e.sessions.GetSession(testV1Alice))
		})
	}
}

func TestV1Handler_WithoutSession(t *testing.T) {
	e := newV1Env(t)
	e.receive(nil, "01 00 2e 04 06 00 a1 86 01 00")
	e.receive(nil, "01 00 6a 04 06 00 a2 86 01 00 a1 86 01 00")
	e.assertSent(testV1Addr, "01 00 f0 00 00 00", "01 00 f0 00 00 00")
}

func TestV1Handler_Logoff(t *testing.T) {
	e := newV1Env(t)
	alice := e.online(testV1Alice, 0)
	var ended []uint32
	e.sessions.SetOnSessionExpired(func(session *LegacySession) { ended = append(ended, session.UIN) })

	e.receive(alice, v1LogoffPacket)

	assert.Equal(t, []uint32{testV1Alice}, ended)
	assert.Nil(t, e.sessions.GetSession(testV1Alice))
	assert.Empty(t, e.sent)
}

func TestV1Handler_ContactList(t *testing.T) {
	e := newV1Env(t)
	alice, bob := e.online(testV1Alice, 1), e.online(testV1Bob, 0)
	bob.SetDirectConnectionInfo(42219, 0x16001cac, ICQLegacyVersionV1, 4)
	alice.AddContacts([]uint32{testV1Carol})
	e.service.EXPECT().ProcessContactList(mock.Anything, alice.Instance, ContactListRequest{
		UIN: testV1Alice, Contacts: []uint32{testV1Bob},
	}).Return(&ContactListResult{OnlineContacts: []ContactStatus{{UIN: testV1Bob, Online: true}}}, nil).Once()

	e.receive(alice, "01 00 06 04 03 00 a1 86 01 00 01 a2 86 01 00")

	e.assertSent(alice.Addr, "01 00 0a 00 03 00",
		"01 00 6e 00 01 00 a2 86 01 00 ac 1c 00 16 eb a4 00 00 ac 1c 00 16 04 00 00 00 00")
	assert.Equal(t, []uint32{testV1Carol, testV1Bob}, alice.GetContactList())
}

func TestV1Handler_UserOnline_withoutPeerAddress(t *testing.T) {
	e := newV1Env(t)
	alice := e.online(testV1Alice, 0)
	require.NoError(t, e.handler.sendUserOnline(alice, testV1Bob, 0x05))
	e.assertSent(alice.Addr, "01 00 6e 00 00 00 a2 86 01 00 00 00 00 00 00 00 00 00 00 00 00 00 03 01 00 00 00")
}

func TestV1Handler_RepeatedRequest(t *testing.T) {
	e := newV1Env(t)
	alice := e.online(testV1Alice, 0)
	e.service.EXPECT().ProcessMessage(mock.Anything, alice, mock.Anything).Return(nil).Once()
	message := "01 00 0e 01 09 00 a1 86 01 00 a2 86 01 00 01 00 15 00 " +
		"4f 66 66 6c 69 6e 65 20 6e 6f 74 65 20 66 6f 72 20 42 6f 62 00"

	e.receive(alice, message)
	e.receive(alice, message)

	e.assertSent(alice.Addr, "01 00 0a 00 09 00", "01 00 0a 00 09 00")
}

func TestV1Handler_OfflineMessages(t *testing.T) {
	const request = "01 00 4c 04 02 00 a2 86 01 00"
	t.Run("stored message", func(t *testing.T) {
		e := newV1Env(t)
		bob := e.online(testV1Bob, 1)
		e.service.EXPECT().GetOfflineMessages(mock.Anything, testV1Bob).Return([]LegacyOfflineMessage{{
			FromUIN: testV1Alice, MsgType: 1, Message: "Offline note for Bob",
			Timestamp: time.Date(2026, 12, 5, 23, 35, 0, 0, time.UTC),
		}}, nil).Once()

		e.receive(bob, request)

		e.assertSent(bob.Addr, "01 00 0a 00 02 00",
			"01 00 dc 00 01 00 a1 86 01 00 ea 07 0c 05 17 23 01 00 15 00 "+
				"4f 66 66 6c 69 6e 65 20 6e 6f 74 65 20 66 6f 72 20 42 6f 62 00",
			"01 00 e6 00 02 00")
	})
	t.Run("nothing stored", func(t *testing.T) {
		e := newV1Env(t)
		bob := e.online(testV1Bob, 1)
		e.service.EXPECT().GetOfflineMessages(mock.Anything, testV1Bob).Return(nil, nil).Once()
		e.receive(bob, request)
		e.assertSent(bob.Addr, "01 00 0a 00 02 00")
	})
}

// v1TestUser returns the user of the captured search and info packets.
func v1TestUser(nick, first, last, email string, authRequired bool) *state.User {
	user := &state.User{}
	user.ICQInfo.Basic = state.ICQBasicInfo{Nickname: nick, FirstName: first, LastName: last, EmailAddress: email}
	user.ICQInfo.Permissions.AuthRequired = authRequired
	return user
}

func TestV1Handler_Search(t *testing.T) {
	bobUser := v1TestUser("Bobby", "Bob", "Brown", "bob@test.lan", true)
	const found = "a2 86 01 00 06 00 42 6f 62 62 79 00 04 00 42 6f 62 00 06 00 42 72 6f 77 6e 00 " +
		"0d 00 62 6f 62 40 74 65 73 74 2e 6c 61 6e 00 00"

	t.Run("by email", func(t *testing.T) {
		e := newV1Env(t)
		alice := e.online(testV1Alice, 1)
		e.service.EXPECT().SearchByName(mock.Anything, testV1Alice, "", "", "", "bob@test.lan").
			Return([]LegacyUserSearchResult{{UIN: testV1Bob}}, nil).Once()
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV1Alice, testV1Bob).Return(bobUser, nil).Once()

		e.receive(alice, "01 00 24 04 04 00 a1 86 01 00 05 00 01 00 00 01 00 00 01 00 00 0d 00 62 6f 62 40 74 65 73 74 2e 6c 61 6e 00")

		e.assertSent(alice.Addr, "01 00 0a 00 04 00", "01 00 8c 00 01 00 05 00 "+found, "01 00 a0 00 02 00 05 00")
	})
	t.Run("by UIN, not found", func(t *testing.T) {
		e := newV1Env(t)
		carol := e.online(testV1Carol, 0)
		e.service.EXPECT().GetFullUserInfo(mock.Anything, testV1Carol, testV1Alice).Return(nil, state.ErrNoUser).Once()

		e.receive(carol, "01 00 1a 04 06 00 a3 86 01 00 07 00 a1 86 01 00")

		e.assertSent(carol.Addr, "01 00 0a 00 06 00", "01 00 a0 00 00 00 07 00")
	})
}

func TestV1Handler_UserInfo(t *testing.T) {
	const basicRequest = "01 00 60 04 05 00 a2 86 01 00 a1 86 01 00"
	const detailRequest = "01 00 6a 04 06 00 a2 86 01 00 a1 86 01 00"
	user := v1TestUser("Alice", "Alice", "Anderson", "alice@test.lan", false)
	user.ICQInfo.Basic.City, user.ICQInfo.Basic.State = "Tel", "TA"
	user.ICQInfo.Basic.Phone = "555-1234"
	user.ICQInfo.More.HomePageAddr = "http://alice.lan"

	tests := []struct {
		name    string
		request string
		user    *state.User
		err     error
		ack     string
		want    string
	}{
		{
			name: "basic", request: basicRequest, user: user, ack: "01 00 0a 00 05 00",
			want: "01 00 18 01 05 00 a1 86 01 00 06 00 41 6c 69 63 65 00 06 00 41 6c 69 63 65 00 " +
				"09 00 41 6e 64 65 72 73 6f 6e 00 0f 00 61 6c 69 63 65 40 74 65 73 74 2e 6c 61 6e 00 01",
		},
		{
			name: "basic, no such user", request: basicRequest, err: state.ErrNoUser, ack: "01 00 0a 00 05 00",
			want: "01 00 2c 01 05 00 a1 86 01 00",
		},
		{
			name: "details", request: detailRequest, user: user, ack: "01 00 0a 00 06 00",
			want: "01 00 22 01 05 00 a1 86 01 00 04 00 54 65 6c 00 ff ff 9c 03 00 54 41 00 ff ff 00 " +
				"09 00 35 35 35 2d 31 32 33 34 00 11 00 68 74 74 70 3a 2f 2f 61 6c 69 63 65 2e 6c 61 6e 00 01 00 00",
		},
		{
			name: "details, no such user", request: detailRequest, err: state.ErrNoUser, ack: "01 00 0a 00 06 00",
			want: "01 00 36 01 05 00 a1 86 01 00",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			bob := e.online(testV1Bob, 5)
			e.service.EXPECT().GetFullUserInfo(mock.Anything, testV1Bob, testV1Alice).Return(tt.user, tt.err).Once()
			e.receive(bob, tt.request)
			e.assertSent(bob.Addr, tt.ack, tt.want)
		})
	}
}

func TestV1Handler_UpdateInfo(t *testing.T) {
	uin := v1UINBody(testV1Alice)
	field := func(body []byte, values ...string) []byte {
		for _, v := range values {
			body = appendString(body, v)
		}
		return body
	}
	// "Оля" in windows-1251
	basic := append(field(append(uin[:4:4], 0, 0), "\xce\xeb\xff", "Olha", "Koval", "o@test.lan"), 0)
	detail := append(field(uin[:4:4], "Kyiv"), 0x7c, 0x01, 0xfc)
	detail = append(field(detail, ""), 0x1e, 0x00, 0x01)
	detail = field(detail, "555", "http://o.lan", "about")

	tests := []struct {
		name    string
		command uint16
		body    []byte
		setup   func(*mockLegacyService)
		want    string
	}{
		{
			name: "basic", command: ICQLegacyCmdUpdateBasic, body: basic, want: "01 00 b4 00 00 00",
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV1Alice, state.ICQBasicInfo{
					Nickname: "Оля", FirstName: "Olha", LastName: "Koval", EmailAddress: "o@test.lan", City: "Lviv",
					PublishEmail: true,
				}).Return(nil).Once()
				s.EXPECT().SetAuthMode(mock.Anything, testV1Alice, true).Return(nil).Once()
			},
		},
		{name: "basic, cut off", command: ICQLegacyCmdUpdateBasic, body: basic[:12], want: "01 00 be 00 00 00"},
		{
			name: "details", command: ICQLegacyCmdUpdateDetail, body: detail, want: "01 00 c8 00 00 00",
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV1Alice, state.ICQBasicInfo{
					City: "Kyiv", CountryCode: 380, GMTOffset: 0xfc, Phone: "555",
				}).Return(nil).Once()
				s.EXPECT().UpdateMoreInfo(mock.Anything, testV1Alice, state.ICQMoreInfo{
					BirthYear: uint16(time.Now().UTC().Year()) - 30,
					Gender:    1, HomePageAddr: "http://o.lan",
				}).Return(nil).Once()
				s.EXPECT().SetNotes(mock.Anything, testV1Alice, "about").Return(nil).Once()
			},
		},
		{name: "details, cut off", command: ICQLegacyCmdUpdateDetail, body: detail[:12], want: "01 00 d2 00 00 00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			alice := e.online(testV1Alice, 0)
			user := &state.User{}
			user.ICQInfo.Basic.City = "Lviv"
			if tt.setup != nil {
				e.service.EXPECT().GetFullUserInfo(mock.Anything, testV1Alice, testV1Alice).Return(user, nil).Once()
				tt.setup(e.service)
			}
			e.receive(alice, hex.EncodeToString(buildV1Packet(tt.command, 9, tt.body)))
			e.assertSent(alice.Addr, "01 00 0a 00 09 00", tt.want)
		})
	}
}

func TestV1Handler_SetPassword(t *testing.T) {
	const request = "01 00 9c 04 11 00 a3 86 01 00 09 00 50 77 33 34 35 36 37 38 00"
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "changed", want: "01 00 40 01 04 00"},
		{name: "refused", err: errors.New("refused"), want: "01 00 1e 00 04 00 " + request},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV1Env(t)
			carol := e.online(testV1Carol, 4)
			e.service.EXPECT().SetPassword(mock.Anything, testV1Carol, "", "Pw345678").Return(tt.err).Once()
			e.receive(carol, request)
			e.assertSent(carol.Addr, "01 00 0a 00 11 00", tt.want)
		})
	}
}

func TestV1Handler_ReverseConnect(t *testing.T) {
	const request = "01 00 5e 01 1f 00 a1 86 01 00 a2 86 01 00 ac 1c 00 15 77 93 00 00 04 00 00 00 01 00 00"
	const refused = "01 00 68 01 00 00 a2 86 01 00"
	want := PeerRequest{FromUIN: testV1Alice, IP: 0x15001cac, Port: 0x9377, Mode: 4, Version: 1}
	t.Run("passed on", func(t *testing.T) {
		e := newV1Env(t)
		alice, bob := e.online(testV1Alice, 0), e.online(testV1Bob, 2)
		bob.SetDirectConnectionInfo(42219, 0x16001cac, 1, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequest(bob, want).Return(nil).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(alice, request)
		e.assertSent(alice.Addr, "01 00 0a 00 1f 00")
	})
	t.Run("target does not support it", func(t *testing.T) {
		e := newV1Env(t)
		alice, bob := e.online(testV1Alice, 0), e.online(testV1Bob, 2)
		bob.SetDirectConnectionInfo(42219, 0x16001cac, 1, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequest(bob, want).Return(errNoPeerRequests).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(alice, request)
		e.assertSent(alice.Addr, "01 00 0a 00 1f 00", refused)
	})
	t.Run("target offline", func(t *testing.T) {
		e := newV1Env(t)
		alice := e.online(testV1Alice, 0)
		e.receive(alice, request)
		e.assertSent(alice.Addr, "01 00 0a 00 1f 00", refused)
	})
	t.Run("failure passed on", func(t *testing.T) {
		e := newV1Env(t)
		bob, carol := e.online(testV1Bob, 4), e.online(testV1Carol, 0)
		bob.SetDirectConnectionInfo(42219, 0x16001cac, 1, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequestFailed(bob, testV1Carol, uint32(0), uint32(0)).Return(nil).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(carol, "01 00 68 01 11 00 a3 86 01 00 a2 86 01 00 01 00 00")
	})
}

func TestV1Messages(t *testing.T) {
	long := strings.Repeat("a", 511) + "b"
	tests := []struct {
		name    string
		msgType uint16
		text    string
		want    []legacyMessage
	}{
		{name: "text", msgType: 1, text: "hi", want: []legacyMessage{{1, "hi"}}},
		{name: "several recipients", msgType: 0x8001, text: "hi", want: []legacyMessage{{1, "hi"}}},
		{name: "long text is split", msgType: 1, text: long, want: []legacyMessage{{1, long[:511]}, {1, "b"}}},
		{name: "long URL is cut", msgType: 4, text: long, want: []legacyMessage{{4, long[:511]}}},
		{name: "contacts", msgType: 19, text: "2\xFE100\xFEOlha\xFE200\xFEIvan\xFE", want: []legacyMessage{{1, "Contacts:\r\nOlha (100)\r\nIvan (200)"}}},
		{name: "pager", msgType: 13, text: "Olha\xFE\xFE\xFEo@test.lan\xFE3\xFEhello", want: []legacyMessage{{1, "Olha o@test.lan\r\nhello"}}},
		{name: "broadcast", msgType: 23, text: "n\xFEf\xFEl\xFEe\xFE0\xFEsubject\xFEtext\xFEurl\xFElabel", want: []legacyMessage{{9, "n\xFEf\xFEl\xFEe\xFE0\xFEsubject\r\ntext\r\nurl"}}},
		{name: "unknown type", msgType: 26, text: "a\xFE\xFEb", want: []legacyMessage{{1, "a\r\nb"}}},
		{name: "chat request", msgType: 2, text: "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, v1Messages(tt.msgType, tt.text))
		})
	}
}

func TestBaseHandler_storeBasicInfo_hiddenEmail(t *testing.T) {
	tests := []struct {
		name, email string
		want        bool
	}{
		{"same address stays hidden", "a@test.lan", false},
		{"new address is public", "b@test.lan", true},
		{"removed address", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := newMockLegacyService(t)
			service.EXPECT().GetFullUserInfo(mock.Anything, testV1Alice, testV1Alice).
				Return(v1TestUser("Alice", "", "", "a@test.lan", false), nil)
			service.EXPECT().UpdateBasicInfo(mock.Anything, testV1Alice, state.ICQBasicInfo{
				Nickname: "Alice", EmailAddress: tt.email, PublishEmail: tt.want,
			}).Return(nil)

			h := &BaseHandler{service: service}
			assert.NoError(t, h.storeBasicInfo(testV1Alice, LegacyUserInfo{Nickname: "Alice", Email: tt.email}))
		})
	}
}

func TestBaseHandler_storeExtInfo_age(t *testing.T) {
	year := uint16(time.Now().UTC().Year())
	birthday := state.ICQMoreInfo{BirthYear: year - 30, BirthMonth: 1, BirthDay: 1}
	tests := []struct {
		name string
		age  uint16
		want state.ICQMoreInfo
	}{
		{"same age keeps the birthday", 30, birthday},
		{"new age", 35, state.ICQMoreInfo{BirthYear: year - 35}},
		{"no age", profileNotEntered, state.ICQMoreInfo{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user := &state.User{}
			user.ICQInfo.More = birthday
			service := newMockLegacyService(t)
			service.EXPECT().GetFullUserInfo(mock.Anything, testV1Alice, testV1Alice).Return(user, nil)
			service.EXPECT().UpdateBasicInfo(mock.Anything, testV1Alice, mock.Anything).Return(nil)
			service.EXPECT().UpdateMoreInfo(mock.Anything, testV1Alice, tt.want).Return(nil)
			service.EXPECT().SetNotes(mock.Anything, testV1Alice, "").Return(nil)

			h := &BaseHandler{service: service}
			assert.NoError(t, h.storeExtInfo(testV1Alice, LegacyUserInfo{Age: tt.age}))
		})
	}
}
