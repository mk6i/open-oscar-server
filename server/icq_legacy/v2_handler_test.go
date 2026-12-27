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
	testV2Dave = uint32(100005)
	testV2Eve  = uint32(100006)
)

var testV2Addr = &net.UDPAddr{IP: net.IPv4(172, 28, 0, 24), Port: 49838}

// Captured V2 client packets, as hexadecimal bytes.
const (
	v2RegisterPacket = "02 00 fc 03 02 00 03 00 09 00 64 61 76 65 31 32 33 34 00 73 00 00 00 c3 20 00 00"
	v2LoginPacket    = "02 00 e8 03 03 00 a5 86 01 00 f1 84 00 00 09 00 64 61 76 65 31 32 33 34 00 73 00 03 00 " +
		"ac 1c 00 18 04 00 00 00 00 02 00 00 00 04 00 00 00 00 00 11 00 73 00"
	v2CheckPacket = "02 00 f2 03 02 00 06 01 6b 87 01 00 09 00 63 6c 65 6f 31 32 33 34 00 73 00 00 00"
	v2DaveNames   = "06 00 44 61 76 65 32 00 06 00 44 61 76 69 64 00 06 00 44 61 76 69 73 00 " +
		"0e 00 64 61 76 65 40 74 65 73 74 2e 6c 61 6e 00"
	v2DaveDetails = "0a 00 54 65 73 74 76 69 6c 6c 65 00 5d 00 00 03 00 43 41 00 21 00 02 " +
		"09 00 35 35 35 2d 30 31 30 35 00 16 00 68 74 74 70 3a 2f 2f 64 61 76 65 2e 74 65 73 74 2e 6c 61 6e 2f 00 " +
		"16 00 44 61 76 65 20 66 72 6f 6d 20 74 68 65 20 76 32 20 6c 61 62 2e 00"
)

// v2Env is a V2 handler whose sent packets are recorded per address.
type v2Env struct {
	t        *testing.T
	handler  *V2Handler
	service  *mockLegacyService
	sessions *LegacySessionManager
	sent     map[string][]string
	catalog  testCatalog
}

func newV2Env(t *testing.T) *v2Env {
	sender := newMockPacketSender(t)
	e := &v2Env{t: t, service: newMockLegacyService(t), sent: map[string][]string{}}
	expectCatalog(e.service, &e.catalog)
	e.sessions = NewLegacySessionManager(newTestLegacySessionManager().sessionMgr,
		config.ICQLegacyConfig{DirectConnections: []int{2}}, slog.Default())
	record := func(addr *net.UDPAddr, packet []byte) {
		e.sent[addr.String()] = append(e.sent[addr.String()], hex.EncodeToString(packet))
	}
	sender.EXPECT().SendPacket(mock.Anything, mock.Anything).
		Run(record).Return(nil).Maybe()
	sender.EXPECT().SendToSession(mock.Anything, mock.Anything).
		Run(func(session *LegacySession, packet []byte) { record(session.Addr, packet) }).Return(nil).Maybe()
	e.handler = NewV2Handler(e.sessions, e.service, sender, charmap.Windows1251, slog.Default())
	return e
}

// online creates a session for a user at an address of its own.
func (e *v2Env) online(uin uint32, nextSeqNum uint16) *LegacySession {
	addr := &net.UDPAddr{IP: net.IPv4(172, 28, 0, byte(uin-testV2Dave+24)), Port: 40000}
	session, err := e.sessions.CreateSession(uin, addr, ICQLegacyVersionV2, testAuthSuccessInstance())
	require.NoError(e.t, err)
	session.SeqNumServer = nextSeqNum
	return session
}

// receive handles a packet from a session, or from testV2Addr without one.
func (e *v2Env) receive(session *LegacySession, packet string) {
	addr := testV2Addr
	if session != nil {
		addr = session.Addr
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(packet, " ", ""))
	require.NoError(e.t, err)
	require.NoError(e.t, e.handler.Handle(e.sessions.GetSessionByAddr(addr), addr, raw))
}

func (e *v2Env) assertSent(addr *net.UDPAddr, packets ...string) {
	e.t.Helper()
	var want []string
	for _, packet := range packets {
		want = append(want, strings.ReplaceAll(packet, " ", ""))
	}
	assert.Equal(e.t, want, e.sent[addr.String()])
}

func TestV2Handler_Probe(t *testing.T) {
	e := newV2Env(t)
	e.receive(nil, "02 00 ec 04 01 00")
	e.assertSent(testV2Addr, "02 00 0a 00 01 00")
}

func TestV2Handler_Register(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "account created", want: "02 00 46 00 00 00 03 00 a5 86 01 00"},
		{name: "registration refused", err: errRegistrationDisabled, want: "02 00 50 00 00 00 03 00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			e.service.EXPECT().RegisterNewUser(mock.Anything, "", "", "", "", "dave1234").
				Return(testV2Dave, tt.err).Once()

			e.receive(nil, v2RegisterPacket)
			e.receive(nil, v2RegisterPacket)

			ack := "02 00 0a 00 02 00"
			e.assertSent(testV2Addr, ack, tt.want, ack, tt.want)
		})
	}
}

func TestV2Handler_PasswordCheck(t *testing.T) {
	tests := []struct {
		name   string
		packet string
		valid  bool
		want   string
	}{
		{name: "correct", packet: v2CheckPacket, valid: true, want: "02 00 32 00 00 00 06 01 6b 87 01 00"},
		{name: "wrong", packet: v2CheckPacket, want: "02 00 3c 00 00 00 06 01 6b 87 01 00"},
		{
			name:   "Macintosh client without a build number",
			packet: strings.TrimSuffix(v2CheckPacket, " 73 00 00 00"), valid: true,
			want: "02 00 32 00 00 00 06 01 6b 87 01 00",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			e.service.EXPECT().ValidateCredentials(mock.Anything, testV2Addr, uint32(100203), "cleo1234").
				Return(tt.valid, nil).Once()
			e.receive(nil, tt.packet)
			e.assertSent(testV2Addr, "02 00 0a 00 02 00", tt.want)
		})
	}
}

func TestV2Handler_Login(t *testing.T) {
	e := newV2Env(t)
	eve := e.online(testV2Eve, 0)
	eve.AddContacts([]uint32{testV2Dave})
	dispatcher := newMockMessageDispatcher(t)
	e.handler.SetDispatcher(dispatcher)
	dispatcher.EXPECT().SendUserOnline(eve, testV2Dave, uint32(0)).Return(nil).Once()
	e.service.EXPECT().AuthenticateUser(mock.Anything, testV2Addr, AuthRequest{
		UIN: testV2Dave, Password: "dave1234", TCPPort: 34033, Version: ICQLegacyVersionV2,
	}).Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
	e.service.EXPECT().NotifyUserOnline(mock.Anything, testV2Dave, uint32(0)).Return(nil).Once()

	e.receive(nil, v2LoginPacket)
	e.receive(nil, v2LoginPacket)

	ack := "02 00 0a 00 03 00"
	e.assertSent(testV2Addr, ack, "02 00 5a 00 00 00 a5 86 01 00 ac 1c 00 18 04 00 "+
		"00 00 00 00 00 00 00 00 3c 00 00 00 2d 00 05 00 0a 00 05 00", ack)
	session := e.sessions.GetSession(testV2Dave)
	require.NotNil(t, session)
	assert.Equal(t, uint32(0x00030073), session.ClientBuild)
	assert.Equal(t, uint16(2), session.DCVersion)
}

func TestV2Handler_Login_refused(t *testing.T) {
	e := newV2Env(t)
	e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).Return(&AuthResult{}, nil).Once()
	e.receive(nil, v2LoginPacket)
	e.receive(nil, "02 00 38 04 00 00 a5 86 01 00 14 00 42 5f 55 53 45 52 5f 44 49 53 43 4f 4e 4e 45 43 54 45 44 00 05 00")
	e.assertSent(testV2Addr, "02 00 0a 00 03 00", "02 00 64 00 00 00 04 00")
	assert.Nil(t, e.sessions.GetSession(testV2Dave))
}

func TestV2LoginStatus(t *testing.T) {
	java := uint32(v2BuildJava) << 16
	assert.Equal(t, uint32(0x13), v2LoginStatus(v2Login{status: 0x02, flags: java}))
	assert.Equal(t, uint32(0x05), v2LoginStatus(v2Login{status: 0x04, flags: java}))
	assert.Equal(t, uint32(0x11), v2LoginStatus(v2Login{status: 0x10, flags: java}))
	assert.Equal(t, uint32(0x10), v2LoginStatus(v2Login{status: 0x10, flags: 0x00730011}))
}

func TestV2Handler_WithoutSession(t *testing.T) {
	e := newV2Env(t)
	e.receive(nil, "02 00 2e 04 09 00 a5 86 01 00")
	e.assertSent(testV2Addr, "02 00 f0 00 00 00")
}

func TestV2Handler_OtherUIN(t *testing.T) {
	e := newV2Env(t)
	dave := e.online(testV2Dave, 0)
	e.receive(dave, "02 00 2e 04 09 00 a6 86 01 00")
	assert.Empty(t, e.sent)
}

func TestV2Handler_AcknowledgedOnly(t *testing.T) {
	for _, tt := range []struct{ name, packet string }{
		{"keepalive", "02 00 2e 04 09 00 a5 86 01 00"},
		{"firewall keepalive", "02 00 1e 05 09 00 a5 86 01 00"},
		{"unknown command", "02 00 99 09 09 00 a5 86 01 00"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			dave := e.online(testV2Dave, 0)
			e.receive(dave, tt.packet)
			e.assertSent(dave.Addr, "02 00 0a 00 09 00")
		})
	}
}

func TestV2Handler_Logoff(t *testing.T) {
	e := newV2Env(t)
	dave := e.online(testV2Dave, 0)
	var ended []uint32
	e.sessions.SetOnSessionExpired(func(session *LegacySession) { ended = append(ended, session.UIN) })
	e.receive(dave, "02 00 38 04 00 00 a5 86 01 00 14 00 42 5f 55 53 45 52 5f 44 49 53 43 4f 4e 4e 45 43 54 45 44 00 05 00")
	assert.Equal(t, []uint32{testV2Dave}, ended)
	assert.Nil(t, e.sessions.GetSession(testV2Dave))
	assert.Empty(t, e.sent)
}

func TestV2Handler_ContactList(t *testing.T) {
	const eveOnline = "a6 86 01 00 ac 1c 00 19 b7 aa 00 00 ac 1c 00 19 04 00 00 00 00 02 00 00 00"
	t.Run("list", func(t *testing.T) {
		e := newV2Env(t)
		dave, eve := e.online(testV2Dave, 5), e.online(testV2Eve, 0)
		eve.SetDirectConnectionInfo(43703, 0x19001cac, 2, 4)
		e.service.EXPECT().ProcessContactList(mock.Anything, dave.Instance, ContactListRequest{
			UIN: testV2Dave, Contacts: []uint32{testV2Eve},
		}).Return(&ContactListResult{OnlineContacts: []ContactStatus{{UIN: testV2Eve, Online: true}}}, nil).Once()
		e.receive(dave, "02 00 06 04 05 00 a5 86 01 00 01 a6 86 01 00")
		e.assertSent(dave.Addr, "02 00 0a 00 05 00", "02 00 6e 00 05 00 "+eveOnline, "02 00 1c 02 06 00 a5 86 01 00")
	})
	t.Run("empty list", func(t *testing.T) {
		e := newV2Env(t)
		dave := e.online(testV2Dave, 2)
		e.service.EXPECT().ProcessContactList(mock.Anything, dave.Instance, mock.Anything).Return(&ContactListResult{}, nil).Once()
		e.receive(dave, "02 00 06 04 06 00 a5 86 01 00 00")
		e.assertSent(dave.Addr, "02 00 0a 00 06 00", "02 00 1c 02 02 00 a5 86 01 00")
	})
	t.Run("one contact added", func(t *testing.T) {
		e := newV2Env(t)
		dave, eve := e.online(testV2Dave, 7), e.online(testV2Eve, 0)
		eve.SetDirectConnectionInfo(43703, 0x19001cac, 2, 4)
		e.service.EXPECT().ProcessUserAdd(mock.Anything, dave.Instance, UserAddRequest{
			FromUIN: testV2Dave, TargetUIN: testV2Eve,
		}).Return(&UserAddResult{TargetOnline: true}, nil).Once()
		e.receive(dave, "02 00 3c 05 16 00 a5 86 01 00 a6 86 01 00")
		e.assertSent(dave.Addr, "02 00 0a 00 16 00", "02 00 6e 00 07 00 "+eveOnline)
		assert.True(t, dave.IsContact(testV2Eve))
	})
}

func TestV2Handler_Presence(t *testing.T) {
	e := newV2Env(t)
	dave := e.online(testV2Dave, 0)
	other := uint32(200000)

	require.NoError(t, e.handler.sendUserStatus(dave, other, ICQLegacyStatusAway))
	require.NoError(t, e.handler.sendUserStatus(dave, other, ICQLegacyStatusDND|ICQLegacyStatusFlagWebAware))
	require.NoError(t, e.handler.sendUserOffline(dave, other))
	require.NoError(t, e.handler.sendUserStatus(dave, other, ICQLegacyStatusInvisible))

	const uin = "40 0d 03 00"
	const noAddress = " 00 00 00 00 00 00 00 00 00 00 00 00 01 "
	e.assertSent(dave.Addr,
		"02 00 6e 00 00 00 "+uin+noAddress+"01 00 00 00 02 00 00 00",
		"02 00 a4 01 01 00 "+uin+" 11 00 00 00",
		"02 00 78 00 02 00 "+uin,
		"02 00 6e 00 03 00 "+uin+noAddress+"00 00 00 00 02 00 00 00")
}

func TestV2Handler_SetStatus(t *testing.T) {
	const away, invisible, online = "01 00 00 00", "00 01 00 00", "00 00 00 00"
	e := newV2Env(t)
	dave, eve, zoe := e.online(testV2Dave, 0), e.online(testV2Eve, 0), e.online(testV2Eve+1, 0)
	eve.AddContacts([]uint32{testV2Dave})
	dave.AddContacts([]uint32{zoe.UIN})
	dispatcher := newMockMessageDispatcher(t)
	e.handler.SetDispatcher(dispatcher)
	e.service.EXPECT().ProcessStatusChange(mock.Anything, mock.Anything).Return(&StatusChangeResult{}, nil).Times(3)
	dispatcher.EXPECT().SendStatusChange(eve, testV2Dave, ICQLegacyStatusAway).Return(nil).Once()
	dispatcher.EXPECT().SendUserOffline(eve, testV2Dave).Return(nil).Once()
	dispatcher.EXPECT().SendStatusChange(eve, testV2Dave, ICQLegacyStatusOnline).Return(nil).Once()

	e.receive(dave, "02 00 d8 04 09 00 a5 86 01 00 "+away)
	e.receive(dave, "02 00 d8 04 0a 00 a5 86 01 00 "+invisible)
	assert.Equal(t, ICQLegacyStatusInvisible, dave.GetStatus())
	e.receive(dave, "02 00 d8 04 0b 00 a5 86 01 00 "+online)
}

func TestV2Handler_Message(t *testing.T) {
	message := func(msgType uint16, text string) string {
		body := []byte{0xa5, 0x86, 1, 0, 0xa6, 0x86, 1, 0, byte(msgType), byte(msgType >> 8)}
		return hex.EncodeToString(buildV2Packet(ICQLegacyCmdThruServer, 9, appendString(body, text)))
	}
	tests := []struct {
		name    string
		build   uint32
		msgType uint16
		text    string
		want    string
	}{
		{name: "text", msgType: 1, text: "it''s", want: "it''s"},
		{name: "URL from the Macintosh client", build: 0x0007008f, msgType: 4, text: "it''s\xFEurl", want: "it's\xFEurl"},
		{name: "read away message", msgType: 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			dave := e.online(testV2Dave, 0)
			dave.ClientBuild = tt.build
			if tt.want != "" {
				e.service.EXPECT().ProcessMessage(mock.Anything, dave, MessageRequest{
					FromUIN: testV2Dave, ToUIN: testV2Eve, MsgType: tt.msgType, Message: tt.want,
				}).Return(nil).Once()
			}
			e.receive(dave, message(tt.msgType, tt.text))
			e.receive(dave, message(tt.msgType, tt.text))
			e.assertSent(dave.Addr, "02 00 0a 00 09 00", "02 00 0a 00 09 00")
		})
	}
}

func TestV2Handler_OfflineMessages(t *testing.T) {
	e := newV2Env(t)
	dave := e.online(testV2Dave, 1)
	sent := time.Date(2026, 12, 6, 11, 41, 0, 0, time.UTC)
	e.service.EXPECT().GetOfflineMessages(mock.Anything, testV2Dave).Return([]LegacyOfflineMessage{
		{FromUIN: testV2Eve, MsgType: 1, Message: "offline one", Timestamp: sent},
		{FromUIN: testV2Eve, MsgType: 1, Message: "offline two", Timestamp: sent},
	}, nil).Once()
	e.service.EXPECT().AckOfflineMessages(mock.Anything, testV2Dave).Return(nil).Once()

	e.receive(dave, "02 00 4c 04 02 00 a5 86 01 00")
	e.receive(dave, "02 00 42 04 03 00 a5 86 01 00")

	e.assertSent(dave.Addr, "02 00 0a 00 02 00",
		"02 00 dc 00 01 00 a6 86 01 00 ea 07 0c 06 0b 29 01 00 0c 00 6f 66 66 6c 69 6e 65 20 6f 6e 65 00",
		"02 00 dc 00 02 00 a6 86 01 00 ea 07 0c 06 0b 29 01 00 0c 00 6f 66 66 6c 69 6e 65 20 74 77 6f 00",
		"02 00 e6 00 03 00", "02 00 0a 00 03 00")
}

// v2TestUser returns the user of the captured info packets.
func v2TestUser() *state.User {
	user := &state.User{}
	user.ICQInfo.Basic = state.ICQBasicInfo{
		Nickname: "Dave2", FirstName: "David", LastName: "Davis", EmailAddress: "dave@test.lan",
		City: "Testville", CountryCode: 93, State: "CA", Phone: "555-0105",
	}
	user.ICQInfo.More = state.ICQMoreInfo{Gender: 2, HomePageAddr: "http://dave.test.lan/"}
	user.ICQInfo.Notes.Notes = "Dave from the v2 lab."
	user.ICQInfo.Permissions.AuthRequired = true
	return user
}

func TestV2Handler_UserInfo(t *testing.T) {
	const eveRequest = "a6 86 01 00 06 00 a5 86 01 00"
	details := strings.Replace(v2DaveDetails, "21 00 02", "ff ff 02", 1) // no date of birth
	tests := []struct {
		name  string
		cmd   string
		found bool
		want  []string
	}{
		{name: "basic", cmd: "60 04", found: true, want: []string{"02 00 18 01 04 00 06 00 a5 86 01 00 " + v2DaveNames + " 00"}},
		{name: "basic, no such user", cmd: "60 04", want: []string{"02 00 2c 01 04 00 06 00"}},
		{name: "details", cmd: "6a 04", found: true, want: []string{"02 00 22 01 04 00 06 00 a5 86 01 00 " + details}},
		{name: "details, no such user", cmd: "6a 04", want: []string{"02 00 36 01 04 00 06 00"}},
		{name: "search", cmd: "1a 04", found: true, want: []string{
			"02 00 8c 00 04 00 06 00 a5 86 01 00 " + v2DaveNames + " 00", "02 00 a0 00 05 00 06 00 00",
		}},
		{name: "search, no such user", cmd: "1a 04", want: []string{"02 00 a0 00 04 00 06 00 00"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			eve := e.online(testV2Eve, 4)
			call := e.service.EXPECT().GetFullUserInfo(mock.Anything, testV2Eve, testV2Dave)
			if tt.found {
				call.Return(v2TestUser(), nil).Once()
			} else {
				call.Return(nil, state.ErrNoUser).Once()
			}
			e.receive(eve, "02 00 "+tt.cmd+" 09 00 "+eveRequest)
			e.assertSent(eve.Addr, append([]string{"02 00 0a 00 09 00"}, tt.want...)...)
		})
	}
}

func TestV2Handler_SearchByName_tooMany(t *testing.T) {
	e := newV2Env(t)
	eve := e.online(testV2Eve, 0)
	e.service.EXPECT().SearchByName(mock.Anything, testV2Eve, "Dave2", "", "", "").
		Return(make([]LegacyUserSearchResult, v2MaxSearchResults+1), nil).Once()
	e.service.EXPECT().GetFullUserInfo(mock.Anything, testV2Eve, uint32(0)).
		Return(v2TestUser(), nil).Times(v2MaxSearchResults)
	e.receive(eve, "02 00 24 04 09 00 a6 86 01 00 34 00 06 00 44 61 76 65 32 00 01 00 00 01 00 00 01 00 00")
	sent := e.sent[eve.Addr.String()]
	require.Len(t, sent, v2MaxSearchResults+2)
	assert.Equal(t, "0200a0002800340001", sent[len(sent)-1])
}

func TestV2Handler_UpdateInfo(t *testing.T) {
	errStore := errors.New("no database")
	basic := v2TestUser().ICQInfo.Basic
	names := state.ICQBasicInfo{
		Nickname: basic.Nickname, FirstName: basic.FirstName, LastName: basic.LastName, EmailAddress: basic.EmailAddress,
		PublishEmail: true,
	}
	location := state.ICQBasicInfo{City: basic.City, CountryCode: basic.CountryCode, State: basic.State, Phone: basic.Phone}
	more := v2TestUser().ICQInfo.More
	more.BirthYear = uint16(time.Now().UTC().Year()) - 33
	setBasic := "02 00 0a 05 26 00 a5 86 01 00 14 00 " + v2DaveNames
	tests := []struct {
		name   string
		packet string
		setup  func(*mockLegacyService)
		want   string
	}{
		{
			name: "registration", packet: "02 00 a6 04 26 00 a5 86 01 00 14 00 " + v2DaveNames + " 01",
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV2Dave, names).Return(nil).Once()
				s.EXPECT().SetAuthMode(mock.Anything, testV2Dave, false).Return(nil).Once()
			},
			want: "02 00 b4 00 10 00 14 00",
		},
		{
			name: "registration fails", packet: "02 00 a6 04 26 00 a5 86 01 00 14 00 " + v2DaveNames + " 00",
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV2Dave, names).Return(errStore).Once()
				s.EXPECT().SetAuthMode(mock.Anything, testV2Dave, true).Return(nil).Once()
			},
			want: "02 00 54 01 10 00 14 00",
		},
		{
			name: "basic info", packet: setBasic,
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV2Dave, names).Return(nil).Once()
			},
			want: "02 00 e0 01 10 00 14 00",
		},
		{
			name: "basic info fails", packet: setBasic,
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV2Dave, names).Return(errStore).Once()
			},
			want: "02 00 ea 01 10 00 14 00",
		},
		{
			name: "details", packet: "02 00 b0 04 26 00 a5 86 01 00 14 00 " + v2DaveDetails,
			setup: func(s *mockLegacyService) {
				s.EXPECT().UpdateBasicInfo(mock.Anything, testV2Dave, location).Return(nil).Once()
				s.EXPECT().UpdateMoreInfo(mock.Anything, testV2Dave, more).Return(nil).Once()
				s.EXPECT().SetNotes(mock.Anything, testV2Dave, "Dave from the v2 lab.").Return(nil).Once()
			},
			want: "02 00 c8 00 10 00 14 00",
		},
		{
			name: "cut off", packet: "02 00 0a 05 26 00 a5 86 01 00 14 00 06 00",
			want: "02 00 1e 00 10 00 02 00 0a 05 26 00 a5 86 01 00 14 00 06 00",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			dave := e.online(testV2Dave, 16)
			if tt.setup != nil {
				e.service.EXPECT().GetFullUserInfo(mock.Anything, testV2Dave, testV2Dave).Return(&state.User{}, nil).Once()
				tt.setup(e.service)
			}
			e.receive(dave, tt.packet)
			e.assertSent(dave.Addr, "02 00 0a 00 26 00", tt.want)
		})
	}
}

func TestV2Handler_SetAuth(t *testing.T) {
	e := newV2Env(t)
	dave := e.online(testV2Dave, 18)
	e.service.EXPECT().SetAuthMode(mock.Anything, testV2Dave, true).Return(nil).Once()
	e.receive(dave, "02 00 14 05 2a 00 a5 86 01 00 16 00 00")
	e.assertSent(dave.Addr, "02 00 0a 00 2a 00", "02 00 f4 01 12 00 16 00")
}

func TestV2Handler_SetPassword(t *testing.T) {
	const request = "02 00 9c 04 2c 00 a5 86 01 00 17 00 09 00 64 61 76 65 35 36 37 38 00"
	for _, tt := range []struct {
		name string
		err  error
		want string
	}{
		{name: "changed", want: "02 00 40 01 13 00 17 00"},
		{name: "refused", err: errors.New("refused"), want: "02 00 1e 00 13 00 " + request},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newV2Env(t)
			dave := e.online(testV2Dave, 19)
			e.service.EXPECT().SetPassword(mock.Anything, testV2Dave, "", "dave5678").Return(tt.err).Once()
			e.receive(dave, request)
			e.assertSent(dave.Addr, "02 00 0a 00 2c 00", tt.want)
		})
	}
}

func TestV2Handler_Unregister(t *testing.T) {
	const request = "02 00 00 05 35 00 a5 86 01 00 37 01 a5 86 01 00 09 00 64 61 76 65 35 36 37 38 00"
	t.Run("deleted", func(t *testing.T) {
		e := newV2Env(t)
		dave := e.online(testV2Dave, 3)
		e.service.EXPECT().ValidateCredentials(mock.Anything, dave.Addr, testV2Dave, "dave5678").Return(true, nil).Once()
		e.service.EXPECT().Unregister(mock.Anything, testV2Dave, "dave5678").Return(nil).Once()
		e.receive(dave, request)
		e.assertSent(dave.Addr, "02 00 0a 00 35 00", "02 00 cc 01 03 00 37 01")
		assert.Nil(t, e.sessions.GetSession(testV2Dave))
	})
	t.Run("wrong password", func(t *testing.T) {
		e := newV2Env(t)
		dave := e.online(testV2Dave, 3)
		e.service.EXPECT().ValidateCredentials(mock.Anything, dave.Addr, testV2Dave, "dave5678").Return(false, nil).Once()
		e.receive(dave, request)
		e.assertSent(dave.Addr, "02 00 0a 00 35 00", "02 00 d6 01 03 00 37 01 00 00 00 00")
		assert.NotNil(t, e.sessions.GetSession(testV2Dave))
	})
}

func TestV2Handler_ReverseConnect(t *testing.T) {
	const request = "02 00 5e 01 09 00 a5 86 01 00 a6 86 01 00 ac 1c 00 18 f1 84 00 00 04 01 02 00 00 03 04 00 00 02 00"
	const refused = "02 00 68 01 00 00 a6 86 01 00 03 04 00 00 01 02 00 00"
	const ack = "02 00 0a 00 09 00"
	want := PeerRequest{
		FromUIN: testV2Dave, IP: 0x18001cac, Port: 0x84f1, Mode: 4, TargetPort: 0x201, OwnPort: 0x403, Version: 2,
	}
	t.Run("passed on", func(t *testing.T) {
		e := newV2Env(t)
		dave, eve := e.online(testV2Dave, 0), e.online(testV2Eve, 2)
		eve.SetDirectConnectionInfo(43703, 0x19001cac, 2, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequest(eve, want).Return(nil).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(dave, request)
		e.assertSent(dave.Addr, ack)
	})
	t.Run("target does not support it", func(t *testing.T) {
		e := newV2Env(t)
		dave, eve := e.online(testV2Dave, 0), e.online(testV2Eve, 2)
		eve.SetDirectConnectionInfo(43703, 0x19001cac, 2, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequest(eve, want).Return(errNoPeerRequests).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(dave, request)
		e.assertSent(dave.Addr, ack, refused)
	})
	t.Run("target offline", func(t *testing.T) {
		e := newV2Env(t)
		dave := e.online(testV2Dave, 0)
		e.receive(dave, request)
		e.assertSent(dave.Addr, ack, refused)
	})
	t.Run("failure passed on", func(t *testing.T) {
		e := newV2Env(t)
		dave, eve := e.online(testV2Dave, 0), e.online(testV2Eve, 2)
		dave.SetDirectConnectionInfo(43703, 0x18001cac, 2, 4)
		dispatcher := newMockMessageDispatcher(t)
		dispatcher.EXPECT().SendPeerRequestFailed(dave, testV2Eve, uint32(0x403), uint32(0x201)).Return(nil).Once()
		e.handler.SetDispatcher(dispatcher)
		e.receive(eve, "02 00 68 01 09 00 a6 86 01 00 a5 86 01 00 03 04 00 00 01 02 00 00")
	})
}

func TestV2Messages(t *testing.T) {
	pager := "Olha\xFE\xFE\xFEo@test.lan\xFE3\xFEhello"
	long := strings.Repeat("a", 511) + "b"
	tests := []struct {
		name    string
		msgType uint16
		text    string
		mac     bool
		want    []legacyMessage
	}{
		{name: "several recipients", msgType: 0x8001, text: "hi", want: []legacyMessage{{1, "hi"}}},
		{name: "long text is split", msgType: 1, text: long, want: []legacyMessage{{1, long[:511]}, {1, "b"}}},
		{name: "pager", msgType: 13, text: pager, want: []legacyMessage{{13, pager}}},
		{name: "mail", msgType: 14, text: pager, want: []legacyMessage{{14, pager}}},
		{name: "mail to the Macintosh client", msgType: 14, text: pager, mac: true, want: []legacyMessage{{1, "Olha o@test.lan\r\nhello"}}},
		{name: "contacts", msgType: 19, text: "1\xFE100\xFEOlha\xFE", want: []legacyMessage{{1, "Contacts:\r\nOlha (100)"}}},
		{name: "file request", msgType: 3, text: "x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, v2Messages(tt.msgType, tt.text, tt.mac))
		})
	}
}

func TestParseV2Login_ShortTail(t *testing.T) {
	full, err := hex.DecodeString(strings.ReplaceAll("88 13 00 00 05 00 74 65 73 74 00 72 00 04 00 0a 00 00 07 04 "+
		"01 00 00 00 02 00 00 00 05 00 00 00 00 00 00 00 00 00", " ", ""))
	require.NoError(t, err)

	login, ok := parseV2Login(full[:len(full)-2])
	assert.True(t, ok)
	assert.Equal(t, "test", login.password)
	assert.Equal(t, uint32(1), login.status)
	assert.Equal(t, uint16(5), login.requestID)
	assert.Zero(t, login.flags)

	_, ok = parseV2Login(full[:22])
	assert.False(t, ok)
}
