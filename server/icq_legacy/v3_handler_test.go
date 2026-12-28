package icq_legacy

import (
	"context"
	"encoding/binary"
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
	testV3Taras   = uint32(100208)
	testV3Solomia = uint32(100209)
)

var testV3ClientAddr = &net.UDPAddr{IP: net.IPv4(172, 28, 0, 31), Port: 41357}

// v3Env is a handler for one kind of V3 clients whose sent packets are recorded
// per address without their checkcodes.
type v3Env struct {
	t         *testing.T
	groupware bool
	handle    func(session *LegacySession, addr *net.UDPAddr, packet []byte) error
	v3        *V3Handler
	gw        *GroupwareHandler
	service   *mockLegacyService
	sessions  *LegacySessionManager
	sent      map[string][]string
	catalog   testCatalog
	// departments is the list of departments of the server.
	departments state.ICQDepartmentList
	// broadcaster is the UIN of the user who may broadcast.
	broadcaster   uint32
	takesRequests bool
}

func newV3Env(t *testing.T, groupware bool) *v3Env {
	sender := newMockPacketSender(t)
	e := &v3Env{t: t, groupware: groupware, service: newMockLegacyService(t), sent: map[string][]string{}}
	expectCatalog(e.service, &e.catalog)
	e.departments.Version = 1
	e.service.EXPECT().Departments(mock.Anything).RunAndReturn(func(context.Context) (state.ICQDepartmentList, error) {
		return e.departments, nil
	}).Maybe()
	e.service.EXPECT().GroupwareAccount(mock.Anything, mock.Anything).RunAndReturn(func(_ context.Context, uin uint32) (bool, bool, error) {
		return false, uin == e.broadcaster, nil
	}).Maybe()
	e.service.EXPECT().TakesRegistrationRequests().RunAndReturn(func() bool { return e.takesRequests }).Maybe()
	e.sessions = NewLegacySessionManager(newTestLegacySessionManager().sessionMgr,
		config.ICQLegacyConfig{DirectConnections: []int{3}}, slog.Default())
	record := func(addr *net.UDPAddr, packet []byte, groupware bool) {
		if groupware {
			assert.Zero(t, binary.LittleEndian.Uint32(packet[v3CheckOffset:]))
		} else {
			assert.True(t, validV3Checkcode(packet))
		}
		packet = append([]byte(nil), packet...)
		clear(packet[v3CheckOffset:v3HeaderLen])
		e.sent[addr.String()] = append(e.sent[addr.String()], hex.EncodeToString(packet))
	}
	sender.EXPECT().SendPacket(mock.Anything, mock.Anything).
		Run(func(addr *net.UDPAddr, packet []byte) { record(addr, packet, groupware) }).Return(nil).Maybe()
	sender.EXPECT().SendToSession(mock.Anything, mock.Anything).
		Run(func(session *LegacySession, packet []byte) { record(session.Addr, packet, session.Groupware) }).Return(nil).Maybe()

	e.v3 = NewV3Handler(e.sessions, e.service, sender, charmap.Windows1251, slog.Default())
	e.gw = NewGroupwareHandler(e.sessions, e.service, sender, charmap.Windows1251, slog.Default())
	dispatcher := NewProtocolDispatcher(nil, nil, e.v3, e.gw, nil, nil, config.ICQLegacyConfig{}, slog.Default())
	e.v3.SetDispatcher(dispatcher)
	e.gw.SetDispatcher(dispatcher)
	e.handle = e.v3.Handle
	if groupware {
		e.handle = e.gw.Handle
	}
	return e
}

// online creates a session for a user at an address of its own.
func (e *v3Env) online(uin uint32, nextSeqNum uint16) *LegacySession {
	addr := &net.UDPAddr{IP: net.IPv4(172, 28, 1, byte(uin)), Port: 40000}
	session, err := e.sessions.createSession(uin, addr, ICQLegacyVersionV3, testAuthSuccessInstance(),
		func(session *LegacySession) { session.Groupware = e.groupware })
	require.NoError(e.t, err)
	session.SeqNumServer = nextSeqNum
	return session
}

// receive handles a packet from a session, or from testV3ClientAddr without one.
func (e *v3Env) receive(session *LegacySession, command, seqNum, requestID uint16, uin uint32, body string) {
	e.t.Helper()
	addr := testV3ClientAddr
	if session != nil {
		addr = session.Addr
	}
	packet := buildV3CheckedPacket(command, seqNum, requestID, uin, v3Bytes(e.t, body))
	require.NoError(e.t, e.handle(e.sessions.GetSessionByAddr(addr), addr, packet))
}

// request handles a packet of a logged-in user with sequence number 9 and
// request id 7, and checks the packets sent after the acknowledgment.
func (e *v3Env) request(session *LegacySession, command uint16, body string, want ...string) {
	e.t.Helper()
	e.receive(session, command, 9, 7, session.UIN, body)
	ackID := uint16(0)
	if e.groupware {
		ackID = 7
	}
	e.assertSent(session.Addr, append([]string{v3Hex(ICQLegacySrvAck, 9, ackID, session.UIN, "")}, want...)...)
}

func (e *v3Env) assertSent(addr *net.UDPAddr, packets ...string) {
	e.t.Helper()
	var want []string
	for _, packet := range packets {
		want = append(want, strings.ReplaceAll(packet, " ", ""))
	}
	assert.Equal(e.t, want, e.sent[addr.String()])
}

// v3Hex returns a server packet with checkcode 0 as hexadecimal bytes.
func v3Hex(command, seqNum, requestID uint16, uin uint32, body string) string {
	return hex.EncodeToString(buildV3Packet(command, seqNum, requestID, uin, nil)) + body
}

const (
	v3SolomiaOnline = "71 87 01 00 ac 1c 01 71 8d a1 00 00 ac 1c 00 1f 04 00 00 01 00 03 00 00 00"
	v3SolomiaNames  = "08 00 53 6f 6c 6f 6d 69 61 00 08 00 53 6f 6c 6f 6d 69 61 00 0a 00 48 72 79 74 73 65 6e 6b 6f 00 " +
		"14 00 73 6f 6c 6f 6d 69 61 40 65 78 61 6d 70 6c 65 2e 6f 72 67 00"
	v3SolomiaDetails = "05 00 4c 76 69 76 00 7c 01 00 03 00 4c 56 00 1b 00 01 0b 00 30 33 32 32 31 32 33 34 35 36 00 " +
		"1b 00 68 74 74 70 3a 2f 2f 73 6f 6c 6f 6d 69 61 2e 65 78 61 6d 70 6c 65 2e 6f 72 67 00 01 00 00 98 34 01 00"
)

func v3TestUser() *state.User {
	user := &state.User{}
	user.ICQInfo.Basic = state.ICQBasicInfo{
		Nickname: "Solomia", FirstName: "Solomia", LastName: "Hrytsenko", EmailAddress: "solomia@example.org",
		City: "Lviv", CountryCode: 380, State: "LV", Phone: "0322123456", ZIPCode: "79000",
	}
	user.ICQInfo.More = state.ICQMoreInfo{Gender: 1, HomePageAddr: "http://solomia.example.org"}
	user.ICQInfo.Permissions.WebAware = true
	return user
}

func TestV3Handler_Login(t *testing.T) {
	const loginReply = "ac 1c 00 1f 00 00 00 00 00 00 00 00 78 00 00 00 2d 00 05 00 0a 00 05 00 00 00"
	login := strings.Replace(v3LoginBody, "00 00 11 00", "00 00 01 00", 1)

	t.Run("accepted once", func(t *testing.T) {
		e := newV3Env(t, false)
		e.service.EXPECT().AuthenticateUser(mock.Anything, testV3ClientAddr, AuthRequest{
			UIN: testV3Taras, Password: "taras456", Status: ICQLegacyStatusFlagWebAware, TCPPort: 33589, Version: 3,
		}).Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
		e.service.EXPECT().NotifyUserOnline(mock.Anything, testV3Taras, ICQLegacyStatusFlagWebAware).Return(nil).Once()

		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, login)
		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, login)

		ack := v3Hex(ICQLegacySrvAck, 1, 0, testV3Taras, "")
		e.assertSent(testV3ClientAddr, ack, v3Hex(ICQLegacySrvHello, 0, 1, testV3Taras, loginReply), ack)
		assert.False(t, e.sessions.GetSession(testV3Taras).isPresenceHeld())
	})
	t.Run("presence is held until the invisible list arrives", func(t *testing.T) {
		e := newV3Env(t, false)
		e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).
			Return(&AuthResult{Success: true, oscarSession: testAuthSuccessInstance()}, nil).Once()
		e.service.EXPECT().NotifyUserOnline(mock.Anything, testV3Taras,
			ICQLegacyStatusFlagWebAware|ICQLegacyStatusInvisible).Return(nil).Once()
		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, v3LoginBody)
		session := e.sessions.GetSession(testV3Taras)
		assert.True(t, session.isPresenceHeld())
		assert.False(t, e.sessions.isVisibleTo(session, testV3Solomia))

		e.service.EXPECT().NotifyUserOnline(mock.Anything, testV3Taras, ICQLegacyStatusFlagWebAware).Return(nil).Once()
		e.service.EXPECT().ProcessVisibilityLists(mock.Anything, mock.Anything).Return(nil).Once()
		e.receive(nil, ICQLegacyCmdInvisibleList, 7, 7, testV3Taras, "01 71 87 01 00")
		assert.False(t, session.isPresenceHeld())
		assert.False(t, e.sessions.isVisibleTo(session, testV3Solomia))
		assert.True(t, e.sessions.isVisibleTo(session, 100210))
	})
	t.Run("refused", func(t *testing.T) {
		e := newV3Env(t, false)
		e.service.EXPECT().AuthenticateUser(mock.Anything, mock.Anything, mock.Anything).Return(&AuthResult{}, nil).Once()
		e.receive(nil, ICQLegacyCmdLogin, 1, 1, testV3Taras, v3LoginBody)
		e.assertSent(testV3ClientAddr, v3Hex(ICQLegacySrvAck, 1, 0, testV3Taras, ""),
			v3Hex(ICQLegacySrvWrongPasswd, 0, 1, testV3Taras, ""))
	})
}

func TestV3Handler_BeforeLogin(t *testing.T) {
	const password = "09 00 74 61 72 61 73 34 35 36 00"
	e := newV3Env(t, false)
	e.service.EXPECT().RegisterNewUser(mock.Anything, "", "", "", "", "taras456").Return(testV3Taras, nil).Once()
	e.service.EXPECT().ValidateCredentials(mock.Anything, testV3ClientAddr, testV3Taras, "taras456").Return(false, nil).Once()

	e.receive(nil, ICQLegacyCmdFirstLogin, 1, 1, 0, "")
	e.receive(nil, ICQLegacyCmdRegNewUser, 2, 2, 0, password+"97 00 00 00 01 02 03 04 00 00 00 00")
	e.receive(nil, ICQLegacyCmdRegNewUser, 3, 2, 0, password+"97 00 00 00 01 02 03 04")
	e.receive(nil, ICQLegacyCmdGetDeps, 4, 3, 0, "70 87 01 00"+password+"97 00 00 00")
	e.receive(nil, ICQLegacyCmdKeepAlive, 5, 0, testV3Taras, "")

	newUIN := v3Hex(ICQLegacySrvNewUIN, 0xFFFF, 2, testV3Taras, "")
	e.assertSent(testV3ClientAddr,
		v3Hex(ICQLegacySrvAck, 1, 0, 0, ""),
		v3Hex(ICQLegacySrvAck, 2, 0, 0, ""), newUIN,
		v3Hex(ICQLegacySrvAck, 3, 0, 0, ""), newUIN,
		v3Hex(ICQLegacySrvAck, 4, 0, 0, ""), v3Hex(ICQLegacySrvPasswordWrong, 0xFFFF, 3, testV3Taras, ""),
		v3Hex(ICQLegacySrvNotConnected, 0xFFFF, 0, 0, ""),
	)
}

func TestV3Handler_WrongCheckcode(t *testing.T) {
	e := newV3Env(t, false)
	assert.Error(t, e.v3.Handle(nil, testV3ClientAddr, buildV3Packet(ICQLegacyCmdFirstLogin, 1, 1, 0, nil)))
	assert.Empty(t, e.sent)
}

func TestV3Handler_ContactList(t *testing.T) {
	e := newV3Env(t, false)
	taras, solomia := e.online(testV3Taras, 8), e.online(testV3Solomia, 0)
	solomia.SetDirectConnectionInfo(41357, 0x1f001cac, 3, 4)
	e.service.EXPECT().ProcessContactList(mock.Anything, taras.Instance, ContactListRequest{
		UIN: testV3Taras, Contacts: []uint32{testV3Solomia, 100210},
	}).Return(&ContactListResult{OnlineContacts: []ContactStatus{
		{UIN: testV3Solomia, Online: true, Status: ICQLegacyStatusFlagWebAware},
		{UIN: 100210, AuthRequired: true},
	}}, nil).Once()
	msg := LegacyOfflineMessage{FromUIN: testV3Solomia, MsgType: 1, Message: "See you at noon",
		Timestamp: time.Date(2026, 12, 23, 8, 29, 0, 0, time.UTC)}
	e.service.EXPECT().GetOfflineMessages(mock.Anything, testV3Taras).Return([]LegacyOfflineMessage{msg}, nil).Once()
	e.service.EXPECT().AckOfflineMessages(mock.Anything, testV3Taras).Return(nil).Once()

	e.request(taras, ICQLegacyCmdContactList, "02 71 87 01 00 72 87 01 00",
		v3Hex(ICQLegacySrvUserOnline, 8, 0, testV3Taras, v3SolomiaOnline),
		v3Hex(ICQLegacySrvAuthNeeded, 9, 0, testV3Taras, "72 87 01 00"),
		v3Hex(ICQLegacySrvUserListDone, 10, 0, testV3Taras, ""),
		v3Hex(ICQLegacySrvSysMsgDated, 11, 0, testV3Taras,
			"71 87 01 00 ea 07 0c 17 08 1d 01 00 10 00 53 65 65 20 79 6f 75 20 61 74 20 6e 6f 6f 6e 00"),
	)
}

func TestV3Handler_OfflineMessages(t *testing.T) {
	e := newV3Env(t, false)
	taras := e.online(testV3Taras, 1)
	e.service.EXPECT().GetOfflineMessages(mock.Anything, testV3Taras).Return([]LegacyOfflineMessage{{
		FromUIN: testV3Solomia, MsgType: 1, Message: "See you at noon", Timestamp: time.Date(2026, 12, 23, 8, 29, 0, 0, time.UTC),
	}}, nil).Once()
	e.request(taras, ICQLegacyCmdSysMsgReq, "",
		v3Hex(ICQLegacySrvSysMsgOffline, 1, 0, testV3Taras,
			"71 87 01 00 ea 07 0c 17 08 1d 01 00 10 00 53 65 65 20 79 6f 75 20 61 74 20 6e 6f 6f 6e 00"),
		v3Hex(ICQLegacySrvSysMsgDone, 2, 7, testV3Taras, ""),
	)
	assert.False(t, taras.takeOfflineRequest())
}

func TestV3Handler_UserInfo(t *testing.T) {
	details := strings.Replace(v3SolomiaDetails, "1b 00 01", "ff ff 01", 1) // no date of birth
	tests := []struct {
		name    string
		command uint16
		missing bool
		want    []string
	}{
		{name: "basic", command: ICQLegacyCmdInfoReq, want: []string{
			v3Hex(ICQLegacySrvInfoReply, 0, 7, testV3Taras, "71 87 01 00"+v3SolomiaNames+"01 01")}},
		{name: "details", command: ICQLegacyCmdExtInfoReq, want: []string{
			v3Hex(ICQLegacySrvExtInfoReply, 0, 7, testV3Taras, "71 87 01 00"+details)}},
		{name: "search", command: ICQLegacyCmdSearchUIN, want: []string{
			v3Hex(ICQLegacySrvSearchFound, 0, 7, testV3Taras, "71 87 01 00"+v3SolomiaNames+"01"),
			v3Hex(ICQLegacySrvSearchDone, 1, 7, testV3Taras, "00")}},
		{name: "no basic info", command: ICQLegacyCmdInfoReq, missing: true, want: []string{
			v3Hex(ICQLegacySrvInvalidUIN, 0, 7, testV3Taras, "")}},
		{name: "no details", command: ICQLegacyCmdExtInfoReq, missing: true, want: []string{
			v3Hex(ICQLegacySrvNoExtInfo, 0, 7, testV3Taras, "")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV3Env(t, false)
			taras := e.online(testV3Taras, 0)
			call := e.service.EXPECT().GetFullUserInfo(mock.Anything, testV3Taras, testV3Solomia)
			if tt.missing {
				call.Return(nil, state.ErrNoUser).Once()
			} else {
				call.Return(v3TestUser(), nil).Once()
			}
			e.request(taras, tt.command, "71 87 01 00", tt.want...)
		})
	}
}

func TestV3Handler_UpdateDetail(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want uint16
	}{
		{name: "stored", want: ICQLegacySrvUpdatedDetail},
		{name: "failed", err: errors.New("database closed"), want: ICQLegacySrvUpdateDetailFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV3Env(t, false)
			solomia := e.online(testV3Solomia, 0)
			e.service.EXPECT().GetFullUserInfo(mock.Anything, testV3Solomia, testV3Solomia).Return(&state.User{}, nil)
			var basic state.ICQBasicInfo
			e.service.EXPECT().UpdateBasicInfo(mock.Anything, testV3Solomia, mock.Anything).
				RunAndReturn(func(_ context.Context, _ uint32, info state.ICQBasicInfo) error { basic = info; return tt.err })
			e.service.EXPECT().UpdateMoreInfo(mock.Anything, testV3Solomia, mock.Anything).Return(nil).Maybe()
			e.service.EXPECT().SetNotes(mock.Anything, testV3Solomia, "").Return(nil).Maybe()
			e.request(solomia, ICQLegacyCmdUpdateDetail, v3SolomiaDetails, v3Hex(tt.want, 0, 7, testV3Solomia, ""))
			assert.Equal(t, "79000", basic.ZIPCode)
			assert.Equal(t, "Lviv", basic.City)
		})
	}
}

func TestV3Handler_SetAuth(t *testing.T) {
	e := newV3Env(t, false)
	taras := e.online(testV3Taras, 0)
	user := &state.User{}
	user.ICQInfo.Permissions.AllowSpam = true
	e.service.EXPECT().GetFullUserInfo(mock.Anything, testV3Taras, testV3Taras).Return(user, nil).Once()
	e.service.EXPECT().UpdatePermissions(mock.Anything, testV3Taras,
		state.ICQPermissions{AuthRequired: true, WebAware: true, AllowSpam: true}).Return(nil).Once()
	e.request(taras, ICQLegacyCmdSetAuth, "00 01 01", v3Hex(ICQLegacySrvAuthSet, 0, 7, testV3Taras, ""))
}

func TestV3Handler_Message(t *testing.T) {
	e := newV3Env(t, false)
	taras := e.online(testV3Taras, 0)
	require.NoError(t, e.v3.sendOnlineMessage(taras, testV3Solomia, 1, strings.Repeat("a", 600)))
	packets := e.sent[taras.Addr.String()]
	require.Len(t, packets, 2)
	assert.True(t, strings.HasPrefix(packets[1], v3Hex(ICQLegacySrvSysMsgOnline, 1, 0, testV3Taras, "71870100"+"0100")))
}

func TestV3Handler_Presence(t *testing.T) {
	e := newV3Env(t, false)
	taras := e.online(testV3Taras, 0)
	require.NoError(t, e.v3.sendUserStatus(taras, 200000, ICQLegacyStatusAway))
	require.NoError(t, e.v3.sendUserStatus(taras, 200000, ICQLegacyStatusDND|ICQLegacyStatusFlagWebAware))
	require.NoError(t, e.v3.sendUserOffline(taras, 200000))
	require.NoError(t, e.v3.sendKick(taras))
	e.assertSent(taras.Addr,
		v3Hex(ICQLegacySrvUserOnline, 0, 0, testV3Taras,
			"40 0d 03 00 00 00 00 00 00 00 00 00 00 00 00 00 06 01 00 00 00 03 00 00 00"),
		v3Hex(ICQLegacySrvUserStatus, 1, 0, testV3Taras, "40 0d 03 00 13 00 01 00"),
		v3Hex(ICQLegacySrvUserOffline, 2, 0, testV3Taras, "40 0d 03 00"),
		v3Hex(ICQLegacySrvSetOffline, 0xFFFF, 0, testV3Taras, ""),
	)
}

func TestV3Handler_PrivacyChange(t *testing.T) {
	e := newV3Env(t, false)
	taras, solomia := e.online(testV3Taras, 0), e.online(testV3Solomia, 0)
	solomia.AddContacts([]uint32{testV3Taras})
	e.service.EXPECT().ProcessVisibilityLists(mock.Anything, taras).Return(nil).Twice()
	e.receive(taras, ICQLegacyCmdChangeVILists, 9, 7, testV3Taras, "71 87 01 00 01 01")
	e.receive(taras, ICQLegacyCmdChangeVILists, 10, 8, testV3Taras, "71 87 01 00 01 00")
	packets := e.sent[solomia.Addr.String()]
	require.Len(t, packets, 2)
	assert.Equal(t, v3Hex(ICQLegacySrvUserOffline, 0, 0, testV3Solomia, "70870100"), packets[0])
	assert.True(t, strings.HasPrefix(packets[1], v3Hex(ICQLegacySrvUserOnline, 1, 0, testV3Solomia, "70870100")))
}

func TestV3Handler_ReverseConnect(t *testing.T) {
	// address 172.28.0.31, port 41357, mode 4, port of the target 33589, own port 1050, version 3
	const rest = "ac 1c 00 1f 8d a1 00 00 04 35 83 00 00 1a 04 00 00 03 00"
	e := newV3Env(t, false)
	taras, solomia := e.online(testV3Taras, 0), e.online(testV3Solomia, 0)
	taras.SetDirectConnectionInfo(33589, 0, 3, 4)
	e.request(solomia, ICQLegacyCmdReconnect, "70 87 01 00"+rest)
	e.assertSent(taras.Addr, v3Hex(ICQLegacySrvReconnect, 0, 0, testV3Taras, "71 87 01 00"+rest))

	e.receive(solomia, ICQLegacyCmdReconnect, 10, 8, testV3Solomia, "40 0d 03 00"+rest)
	packets := e.sent[solomia.Addr.String()]
	assert.Equal(t, strings.ReplaceAll(v3Hex(ICQLegacySrvReconnectFail, 0, 0, testV3Solomia,
		"40 0d 03 00 1a 04 00 00 35 83 00 00"), " ", ""), packets[len(packets)-1])
}

func TestV3Handler_RandomFind(t *testing.T) {
	e := newV3Env(t, false)
	taras := e.online(testV3Taras, 0)
	e.request(taras, ICQLegacyCmdRandomFind, "01 00 00 00",
		v3Hex(ICQLegacySrvRandomFound, 0, 7, testV3Taras, strings.Repeat("00", 25)))
}

func TestV3Messages(t *testing.T) {
	long := strings.Repeat("a", v3MaxText+1)
	fields := func(s ...string) string { return strings.Join(s, fieldSeparator) }
	tests := []struct {
		name    string
		msgType uint16
		text    string
		want    []legacyMessage
	}{
		{"plain", 1, "hi", []legacyMessage{{1, "hi"}}},
		{"several recipients", 0x8001, "hi", []legacyMessage{{0x8001, "hi"}}},
		{"long text", 1, long, []legacyMessage{{1, long[1:]}, {1, "a"}}},
		{"chat request", 2, "x", nil},
		{"file request", 3, "x", nil},
		{"contacts", 19, fields("1", "100208", "Taras", ""), []legacyMessage{{19, fields("1", "100208", "Taras", "")}}},
		{"unknown type", 77, fields("a", "", "b"), []legacyMessage{{1, "a\r\nb"}}},
		{"broadcast", 23, fields("n", "f", "l", "e", "1", "subj", "text", "url", "label"),
			[]legacyMessage{{9, fields("n", "f", "l", "e", "1", "subj\r\ntext\r\nurl")}}},
		{"broadcast without a link", 23, fields("n", "f", "l", "e", "1", "subj", "text", "", ""),
			[]legacyMessage{{9, fields("n", "f", "l", "e", "1", "subj\r\ntext")}}},
		{"long broadcast", 0x8017, fields("n", "f", "l", "e", "1", "", long, "", ""), []legacyMessage{
			{0x8009, fields("n", "f", "l", "e", "1", long[:v3MaxText-10])}, {0x8009, fields("n", "f", "l", "e", "1", long[v3MaxText-10:])}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, v3Messages(tt.msgType, tt.text)) })
	}
}

func TestV3Status(t *testing.T) {
	assert.Equal(t, uint32(0x13), v3Status(ICQLegacyStatusDND))
	assert.Equal(t, uint32(0x11), v3Status(ICQLegacyStatusOccupied))
	assert.Equal(t, uint32(0x05), v3Status(ICQLegacyStatusNA|ICQLegacyStatusAway))
	assert.Equal(t, uint32(0x20), v3Status(ICQLegacyStatusFFC))
	assert.Equal(t, uint32(0x10001), v3Status(ICQLegacyStatusAway|ICQLegacyStatusFlagWebAware))
}
