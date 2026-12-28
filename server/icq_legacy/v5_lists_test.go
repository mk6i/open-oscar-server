package icq_legacy

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const (
	testListOwner uint32 = 100001
	testListOther uint32 = 100002 // from Poland, on code page 1250
	testList      uint32 = 100003 // first free number
	testListPort         = "94 11 00 00"
	testListReg          = "a1 86 01 00 07 00 6f 6c 65 6e 61 31 00 07 00 6c 69 73 74 70 77 00 fd 2a 00 00 59 67 00 00 00 00 fd 2a 00 00 00 00"
)

// lstr returns a string field in hex.
func lstr(text string) string {
	return hex.EncodeToString(appendString(nil, text))
}

// listEnv is a V5 handler with a real service and store. The password of every
// user is "olena1".
type listEnv struct {
	*v5Env
	store *state.SQLiteUserStore
	svc   *ICQLegacyService
	host  *net.UDPAddr
}

func newListEnv(t *testing.T) *listEnv {
	store, err := state.NewSQLiteUserStore(filepath.Join(t.TempDir(), "test.sqlite"))
	require.NoError(t, err)
	ctx := context.Background()
	for uin, country := range map[uint32]uint16{testListOwner: 380, testListOther: 48} {
		name := state.DisplayScreenName(fmt.Sprint(uin))
		require.NoError(t, store.InsertUser(ctx, state.User{IdentScreenName: name.IdentScreenName(), DisplayScreenName: name, IsICQ: true}))
		require.NoError(t, store.SetBasicInfo(ctx, name.IdentScreenName(), state.ICQBasicInfo{Nickname: "Olena", CountryCode: country}))
	}
	auth := newMockAuthService(t)
	auth.EXPECT().FLAPLogin(mock.Anything, mock.Anything, mock.Anything).RunAndReturn(
		func(_ context.Context, frame wire.FLAPSignonFrame, _ config.Endpoint) (wire.TLVRestBlock, error) {
			block := wire.TLVRestBlock{}
			if password, _ := frame.String(wire.LoginTLVTagsPlaintextPassword); password != "olena1" {
				block.Append(wire.NewTLVBE(wire.LoginTLVTagsErrorSubcode, wire.LoginErrICQUserErr))
			}
			return block, nil
		}).Maybe()

	e := &listEnv{v5Env: newV5Env(t), store: store, host: &net.UDPAddr{IP: net.IPv4(172, 28, 0, 60), Port: 5000}}
	e.svc = &ICQLegacyService{
		authService: auth, userManager: store, userFinder: store, relationshipFetcher: store, offlineMessageManager: store,
		activeListStore: store, legacySessionManager: e.sessions, charset: charmap.Windows1251,
		loginLimiter: newUnlimitedLoginLimiter(), registrationEnabled: true, lastUIN: testListOther,
		passedChecks: cache.New(time.Minute, time.Minute), logger: slog.Default(), timeNow: time.Now,
	}
	e.v5.service = e.svc
	e.sessions.SetUserCharset(func(uin uint32) encoding.Encoding { return e.svc.UserCharset(ctx, uin) })
	e.sessions.SetOnSessionExpired(func(session *LegacySession) {
		for _, watcher := range e.sessions.VisibleWatchers(session) {
			assert.NoError(t, e.v5.sendUserOffline(watcher, session.UIN))
		}
	})
	return e
}

// ask sends a packet of the host and returns the replies after the
// acknowledgment as command, number in the header and body.
func (e *listEnv) ask(addr *net.UDPAddr, seqNum, command uint16, uin uint32, body string) []string {
	e.t.Helper()
	delete(e.sent, addr.String())
	packet := clientV5Packet(testV5Session, command, seqNum, seqNum, uin, v3Bytes(e.t, body))
	require.NoError(e.t, e.v5.Handle(e.sessions.GetSessionByAddr(addr), addr, packet))
	return e.taken(addr)
}

func (e *listEnv) taken(addr *net.UDPAddr) (replies []string) {
	e.t.Helper()
	for _, sent := range e.sent[addr.String()] {
		packet, err := hex.DecodeString(sent)
		require.NoError(e.t, err)
		if command := binary.LittleEndian.Uint16(packet[7:]); command != ICQLegacySrvAck {
			replies = append(replies, fmt.Sprintf("%04X %d %x", command, binary.LittleEndian.Uint32(packet[13:]), packet[v5ServerHeaderLen:]))
		}
	}
	delete(e.sent, addr.String())
	return replies
}

func listLogin(password string) string {
	return "01 02 03 04" + testListPort + lstr(password) + "fd 2a 02 00 ac 1c 00 3c 04 00 00 03 00 07 00 00 00" +
		"00 00 00 00 00 00 fd 2a 00 00 00 00 00 00 00 00 00 00 00 00"
}

// registered creates a list and logs its host in.
func (e *listEnv) registered() {
	e.t.Helper()
	assert.Equal(e.t, []string{"0046 100003 "}, e.ask(e.host, 1, ICQLegacyCmdRegisterList, 0, testListReg))
	replies := e.ask(e.host, 2, ICQLegacyCmdLogin, testList, listLogin("listpw"))
	require.Len(e.t, replies, 1)
	assert.Contains(e.t, replies[0], "005A 100003 ")
}

func TestV5Handler_RegisterActiveList(t *testing.T) {
	e := newListEnv(t)
	other := &net.UDPAddr{IP: e.host.IP, Port: 5001}
	wrong := "a1 86 01 00" + lstr("wrong") + lstr("listpw") + "fd 2a 00 00 59 67 00 00"

	assert.Equal(t, []string{"0050 0 "}, e.ask(e.host, 1, ICQLegacyCmdRegisterList, 0, wrong))
	assert.Equal(t, []string{"0050 0 "}, e.ask(e.host, 2, ICQLegacyCmdRegisterList, 0, "a1 86"))
	assert.Equal(t, []string{"0046 100003 "}, e.ask(e.host, 3, ICQLegacyCmdRegisterList, 0, testListReg))
	assert.Equal(t, []string{"0046 100003 "}, e.ask(e.host, 3, ICQLegacyCmdRegisterList, 0, testListReg), "repeated packet")
	assert.Equal(t, []string{"0046 100003 "}, e.ask(other, 1, ICQLegacyCmdRegisterList, 0, testListReg), "new connection")

	check := func(password string) string {
		return "a3 86 01 00" + lstr(password) + "fd 2a 00 00"
	}
	assert.Equal(t, []string{"003C 100003 "}, e.ask(other, 2, ICQLegacyCmdGetDeps, testList, check("olena1")))
	assert.Equal(t, []string{"0032 100003 "}, e.ask(other, 3, ICQLegacyCmdGetDeps, testList, check("listpw")))
	assert.Equal(t, []string{"0064 100003 "}, e.ask(other, 4, ICQLegacyCmdLogin, testList, listLogin("wrong")))
	assert.Len(t, e.ask(other, 5, ICQLegacyCmdLogin, testList, listLogin("listpw")), 1)
	assert.Equal(t, []string{"0046 100004 "}, e.ask(e.host, 4, ICQLegacyCmdRegisterList, 0, testListReg), "after the first login")

	uin, err := e.svc.nextFreeUIN(context.Background(), testListOther)
	require.NoError(t, err)
	assert.Equal(t, uint32(100005), uin, "users get no number of a list")

	e.svc.registrationEnabled = false
	assert.Equal(t, []string{"0050 0 "}, e.ask(e.host, 5, ICQLegacyCmdRegisterList, 0, testListReg))
}

func TestV5Handler_ActiveListRequests(t *testing.T) {
	e := newListEnv(t)
	e.registered()
	seqNum := uint16(10)
	request := func(number uint16, data string) []string {
		t.Helper()
		seqNum++
		return e.ask(e.host, seqNum, ICQLegacyCmdMetaUser, testList,
			hex.EncodeToString(binary.LittleEndian.AppendUint16(nil, number))+data)
	}
	ok := func(reply uint16, result uint8, data string) string {
		return fmt.Sprintf("03DE 100003 %x%02x%s", binary.LittleEndian.AppendUint16(nil, reply), result, data)
	}
	const (
		druzi = "0600c4f0f3e7b300" // "Друзі" in code page 1251
		home  = "05006c2e6c616e00"
	)

	for _, tt := range []struct {
		number uint16
		data   string
		reply  uint16
	}{
		{0x076E, druzi + lstr("l.lan") + lstr("short") + "24 00" + lstr("none"), 0x0386},
		{0x076C, lstr("long"), 0x0384},
		{0x0776, "01 65 00" + lstr("old cars"), 0x038E},
		{0x0774, "03 00", 0x038C},
		{0x0772, "02 00 00 00", 0x038A},
		{0x0770, "05 00 00 00", 0x0388},
		{0x0778, "a1 86 01 00" + lstr("olena1"), 0x0390},
	} {
		assert.Equal(t, []string{ok(tt.reply, v5ResultOK, "")}, request(tt.number, tt.data))
	}
	assert.Equal(t, []string{ok(0x0386, v5ResultFail, "")}, request(0x076E, "ff"))
	assert.Equal(t, []string{ok(0x0390, v5ResultFail, "")}, request(0x0778, "a2 86 01 00"+lstr("wrong")))
	assert.Empty(t, request(0x7777, ""), "no 0x00FA, from which the host does not recover")

	main := func(title, online string) string {
		return title + "a1860100" + lstr("l.lan") + lstr("short") + "2400" + lstr("none") + "03" + "05000000" + "02000000" + online
	}
	assert.Equal(t, []string{
		ok(0x03B8, v5ResultOK, main(druzi, "01")), ok(0x03B6, v5ResultOK, lstr("long")),
		ok(0x03BA, v5ResultOK, "0300"), ok(0x03BC, v5ResultOK, "016500"+lstr("old cars")),
	}, request(0x07A0, "a3 86 01 00"))
	assert.Equal(t, []string{ok(0x03B8, v5ResultFail, "")}, request(0x07A0, "a1 86 01 00"))

	// a client on code page 1252
	petro := e.online(testListOther, v5Family99b)
	petro.setCharset(charmap.Windows1252)
	find := func(number uint16, data string) []string {
		t.Helper()
		seqNum++
		return e.ask(petro.Addr, seqNum, ICQLegacyCmdMetaUser, petro.UIN,
			hex.EncodeToString(binary.LittleEndian.AppendUint16(nil, number))+data)
	}
	reply := func(number uint16, result uint8, data string) string {
		return fmt.Sprintf("03DE 100002 %x%02x%s", binary.LittleEndian.AppendUint16(nil, number), result, data)
	}
	found := "a3860100" + lstr("Druzi") + lstr("short") + "016500" + "05000000" + "02000000" + "03" + "01"
	found = fmt.Sprintf("%02x00", len(found)/2) + found + "00000000"
	notFound := []string{reply(0x03D6, v5ResultFail, "")}
	assert.Equal(t, []string{reply(0x03D6, v5ResultOK, found)}, find(0x07BE, "a3 86 01 00"))
	assert.Equal(t, []string{reply(0x03D6, v5ResultOK, found)}, find(0x07BC, "01 00 00 65 00"+lstr("CARS")+"00 01"))
	assert.Equal(t, notFound, find(0x07BE, "a1 86 01 00"), "a user")
	assert.Equal(t, notFound, find(0x07C0, "01 00 00 00 00 01 00 00 00 00"), "no conditions")
	assert.Equal(t, []string{
		reply(0x03B8, v5ResultOK, main(lstr("Druzi"), "01")), reply(0x03B6, v5ResultOK, lstr("long")),
		reply(0x03BC, v5ResultOK, "016500"+lstr("old cars")),
	}, find(0x079E, "a3 86 01 00"))
	assert.Equal(t, []string{reply(0x03BC, v5ResultFail, "")}, find(0x079E, "a1 86 01 00"))

	assert.Equal(t, []string{ok(0x038C, v5ResultOK, "")}, request(0x0774, "03 01"))
	hidden := "a3860100" + lstr("") + lstr("") + "00" + "00000000" + "00000000" + "03" + "01"
	assert.Equal(t, []string{reply(0x03D6, v5ResultOK, "1500"+hidden+"00000000")}, find(0x07BE, "a3 86 01 00"))
	assert.Equal(t, notFound, find(0x07BC, "01 00 00 65 00"+lstr("cars")+"00 00"))

	assert.Equal(t, []string{"0140 100003 "}, e.ask(e.host, 100, ICQLegacyCmdSetPassword, testList, lstr("new")))
	assert.Equal(t, []string{"0154 100003 "}, e.ask(e.host, 101, ICQLegacyCmdSetPassword, testList, "01 00 00"))
	assert.Equal(t, []string{ok(0x00B4, v5ResultFail, "")}, request(0x04C4, "a3 86 01 00"+lstr("listpw")))
	assert.Equal(t, []string{ok(0x00B4, v5ResultFail, "")}, request(0x04C4, "a1 86 01 00"+lstr("olena1")))
	assert.Equal(t, []string{ok(0x00B4, v5ResultOK, "")}, request(0x04C4, "a3 86 01 00"+lstr("new")))
	assert.Nil(t, e.sessions.listHost(testList))
	assert.Equal(t, notFound, find(0x07BE, "a3 86 01 00"))
}

func TestV5Handler_ActiveListPresence(t *testing.T) {
	e := newListEnv(t)
	petro, old := e.online(testListOther, v5Family99b), e.online(testListOwner, v5Family99a)
	assert.Equal(t, []string{"0046 100003 "}, e.ask(e.host, 1, ICQLegacyCmdRegisterList, 0, testListReg))
	old.AddContacts([]uint32{testList})

	assert.Empty(t, e.ask(petro.Addr, 1, ICQLegacyCmdUserAdd, petro.UIN, "a3 86 01 00"), "the list is offline")
	online := func() string {
		key := hex.EncodeToString(binary.LittleEndian.AppendUint32(nil, e.v5.peerKey(testList, petro.UIN)))
		return "006E 100002 a3860100" + "ac1c003c" + "94110000" + "ac1c003c" + "04" + "00000300" + "0700" + "0000" +
			key + "00000000" + "00000000" + "00000000"
	}
	login := func(addr *net.UDPAddr) {
		t.Helper()
		require.Len(t, e.ask(addr, 2, ICQLegacyCmdLogin, testList, listLogin("listpw")), 1)
	}
	login(e.host)
	assert.Equal(t, []string{online()}, e.taken(petro.Addr))
	assert.Empty(t, e.taken(old.Addr), "ICQ 99a has no ActiveLists")
	assert.Nil(t, e.sessions.GetSession(testList), "the list is not a user")
	assert.Equal(t, []string{online()}, e.ask(petro.Addr, 2, ICQLegacyCmdUserAdd, petro.UIN, "a3 86 01 00"))

	// a login from another address replaces the first one
	moved := &net.UDPAddr{IP: e.host.IP, Port: 5001}
	login(moved)
	assert.Equal(t, []string{"0028 100003 "}, e.taken(e.host))
	assert.Equal(t, []string{"0078 100002 a3860100", online()}, e.taken(petro.Addr))

	// answers to a request for membership
	assert.Empty(t, e.ask(moved, 3, ICQLegacyCmdThruServer, testList, "a1 86 01 00 01 00"+lstr("text")), "only answers pass")
	pending, err := e.store.RetrieveMessages(context.Background(), uinScreenName(100001))
	require.NoError(t, err)
	assert.Empty(t, pending)

	assert.Empty(t, e.ask(moved, 4, ICQLegacyCmdLogoff, testList, ""))
	assert.Equal(t, []string{"0078 100002 a3860100"}, e.taken(petro.Addr))

	// an operator removes the list
	login(moved)
	e.taken(petro.Addr)
	assert.Empty(t, e.ask(moved, 5, ICQLegacyCmdKeepAlive, testList, ""))
	require.NoError(t, e.store.DeleteICQActiveList(context.Background(), testList))
	assert.Len(t, e.ask(moved, 6, ICQLegacyCmdKeepAlive, testList, ""), 1)
	assert.Equal(t, []string{"0078 100002 a3860100"}, e.taken(petro.Addr))
}

func TestICQLegacyService_SendActiveListAnswer(t *testing.T) {
	e := newListEnv(t)
	ctx := context.Background()
	const text = "\xcf\xf0\xe8\xe2\xb3\xf2" // "Привіт" in code page 1251
	require.NoError(t, e.store.CreateICQActiveList(ctx, testList, testListOwner, "pw", "", time.Now()))
	e.svc.signupWatchStore = e.store
	require.NoError(t, e.svc.SendActiveListAnswer(ctx, testList, testListOther, ICQLegacyMsgAuthDeny, text, charmap.Windows1251))
	senders := func() (uins []uint32) {
		t.Helper()
		messages, err := e.svc.GetOfflineMessages(ctx, testListOther)
		require.NoError(t, err)
		for _, msg := range messages {
			assert.Equal(t, ICQLegacyMsgAuthDeny, msg.MsgType)
			assert.Equal(t, "Pryvit", msg.Message)
			uins = append(uins, msg.FromUIN)
		}
		return uins
	}
	assert.Equal(t, []uint32{testList}, senders())
	require.NoError(t, e.svc.UpdateActiveList(ctx, testList, func(list *state.ICQActiveList) { list.Owner = testListOther }))
	assert.Equal(t, []uint32{testListOwner}, senders(), "a message names a list that its account does not own")

	assert.ErrorIs(t, e.svc.SendActiveListAnswer(ctx, testList, 5, ICQLegacyMsgAuthDeny, "", nil), state.ErrNoUser)
	assert.ErrorIs(t, e.svc.SendActiveListAnswer(ctx, 5, testListOther, ICQLegacyMsgAuthDeny, "", nil), state.ErrNoICQActiveList)
}
