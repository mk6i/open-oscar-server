package icq_legacy

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/time/rate"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const testAIMNumber = uint32(900000000)

var testAIMName = state.NewIdentScreenName("cooldude")

func newTestScreenNames(t *testing.T) *ScreenNames {
	store := newMockScreenNameNumberStore(t)
	first, last := testAIMNumber, testAIMNumber+1
	store.EXPECT().ICQScreenNameNumbers(mock.Anything).Return(map[uint32]state.IdentScreenName{testAIMNumber: testAIMName}, nil)
	store.EXPECT().AssignICQNumber(mock.Anything, state.NewIdentScreenName("other"), first, last).Return(last, nil).Maybe()
	store.EXPECT().AssignICQNumber(mock.Anything, state.NewIdentScreenName("third"), first, last).Return(0, state.ErrNoFreeICQNumber).Maybe()
	store.EXPECT().AssignICQNumber(mock.Anything, state.NewIdentScreenName("nobody"), first, last).Return(0, state.ErrNoUser).Maybe()
	names, err := NewScreenNames(context.Background(), store, first, last, slog.Default())
	require.NoError(t, err)
	return names
}

func TestScreenNames(t *testing.T) {
	ctx := context.Background()
	names := newTestScreenNames(t)
	other, third := state.NewIdentScreenName("other"), state.NewIdentScreenName("third")

	assert.Equal(t, testAIMName, names.nameOf(testAIMNumber))
	assert.Equal(t, uinScreenName(100001), names.nameOf(100001))
	assert.Equal(t, testAIMNumber, names.numberOf(testAIMName))
	assert.Zero(t, names.numberOf(other))
	assert.Equal(t, testAIMNumber+1, names.assign(ctx, other))
	assert.Equal(t, testAIMNumber+1, names.assign(ctx, other))
	assert.Zero(t, names.assign(ctx, third))
	assert.Zero(t, names.assign(ctx, state.NewIdentScreenName("nobody")))
	assert.Equal(t, uint32(100001), names.assign(ctx, uinScreenName(100001)))
	assert.Equal(t, testAIMNumber+2, names.afterRange(testAIMNumber))
	assert.Equal(t, uint32(100001), names.afterRange(100001))

	var none *ScreenNames
	assert.Equal(t, uinScreenName(testAIMNumber), none.nameOf(testAIMNumber))
	assert.Zero(t, none.assign(ctx, other))
	assert.Equal(t, uint32(5), none.afterRange(5))

	var created []state.DisplayScreenName
	create := names.GuardAccounts(func(_ context.Context, name state.DisplayScreenName, _ string) error {
		created = append(created, name)
		return nil
	})
	assert.ErrorIs(t, create(ctx, "900000000", ""), state.ErrDupUser)
	assert.NoError(t, create(ctx, "CoolDude", ""))
	assert.NoError(t, create(ctx, "100001", ""))
	assert.Equal(t, []state.DisplayScreenName{"CoolDude", "100001"}, created)
}

func TestTextFromHTML(t *testing.T) {
	for message, want := range map[string]string{
		`<HTML><BODY BGCOLOR="#ffffff"><FONT LANG="0">Hi<BR>there &amp; you</FONT></BODY></HTML>`: "Hi\r\nthere & you",
		`<A HREF="http://a.example/">look</A>!`:                                                   "look (http://a.example/)!",
		`<a href="http://a.example/">http://a.example/</a>`:                                       "http://a.example/",
		"1 < 2":    "1 < 2",
		"&#1055;і": "Пі",
		"":         "",
	} {
		assert.Equal(t, want, textFromHTML(message))
	}
	assert.Equal(t, "1 &lt; 2 &amp; 3<BR>4<BR>5", htmlFromText("1 < 2 & 3\r\n4\n5"))
	assert.Equal(t, "1 < 2 & 3\r\n4", textFromHTML(htmlFromText("1 < 2 & 3\r\n4")))
}

func TestAIMMessage(t *testing.T) {
	cyrillic := charmap.Windows1251
	tests := []struct {
		msgType uint16
		text    string
		want    string
	}{
		{ICQLegacyMsgText, inCharset(t, cyrillic, "Привіт"), "Привіт"},
		{ICQLegacyMsgURL, inCharset(t, cyrillic, "сайт") + "\xfehttp://a", "сайт\r\nhttp://a"},
		{ICQLegacyMsgContacts, "1\xfe100001\xfe" + inCharset(t, cyrillic, "Олена") + "\xfe", contactsText([]string{"1", "100001", "Олена", ""})},
		{ICQLegacyMsgAuthReq, "a\xfeb\xfec\xfed\xfe1\xfewhy", ""},
		{ICQLegacyMsgAuthGrant, "", ""},
		{ICQLegacyMsgAdded, "a\xfeb\xfec\xfed\xfe1", ""},
		{ICQLegacyMsgChat, "hi", ""},
		{ICQLegacyMsgText, "", ""},
	}
	for _, tt := range tests {
		text, ok := aimMessage(cyrillic, tt.msgType, tt.text)
		assert.Equal(t, tt.want != "", ok, tt.msgType)
		assert.Equal(t, tt.want, text)
	}
}

// aimService returns a service that knows a user with a screen name.
func aimService(t *testing.T) *ICQLegacyService {
	users := newMockUserManager(t)
	users.EXPECT().User(mock.Anything, testAIMName).Return(&state.User{
		IdentScreenName: testAIMName, DisplayScreenName: "Cool Dude",
		ICQInfo: state.ICQInfo{Permissions: state.ICQPermissions{AuthRequired: true}},
	}, nil).Maybe()
	users.EXPECT().User(mock.Anything, mock.Anything).Return(&state.User{}, nil).Maybe()
	return &ICQLegacyService{
		userManager: users, charset: charmap.Windows1251, logger: slog.Default(),
		legacySessionManager: &LegacySessionManager{names: newTestScreenNames(t)},
	}
}

func TestICQLegacyService_ProcessMessage_toAIM(t *testing.T) {
	sender := newTestLegacySession(100001, legacySessionOptOSCARSess)
	frags, err := wire.ICBMFragmentList("Привіт &amp;<BR>")
	require.NoError(t, err)
	icbm := newMockICBMService(t)
	icbm.EXPECT().ChannelMsgToHost(mock.Anything, sender.Instance, mock.Anything, wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
		ChannelID: wire.ICBMChannelIM, ScreenName: "cooldude",
		TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
			wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags), wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
		}},
	}).Return(nil, nil).Once()

	service := aimService(t)
	service.icbmService = icbm
	require.NoError(t, service.ProcessMessage(context.Background(), sender, MessageRequest{
		FromUIN: 100001, ToUIN: testAIMNumber, MsgType: ICQLegacyMsgText, Message: inCharset(t, charmap.Windows1251, "Привіт &\r\n"),
	}))
	require.NoError(t, service.ProcessMessage(context.Background(), sender, MessageRequest{
		FromUIN: 100001, ToUIN: testAIMNumber, MsgType: ICQLegacyMsgAdded,
	}))
}

func TestICQLegacyService_AIMUserInfo(t *testing.T) {
	service := aimService(t)
	user, err := service.GetFullUserInfo(context.Background(), 100001, testAIMNumber)
	require.NoError(t, err)
	assert.Equal(t, uinScreenName(testAIMNumber), user.IdentScreenName)
	assert.Equal(t, "Cool Dude", user.ICQInfo.Basic.Nickname)
	assert.False(t, user.ICQInfo.Permissions.AuthRequired)

	_, text := service.CompleteMessage(context.Background(), testAIMNumber, charmap.Windows1251, ICQLegacyMsgAdded, "")
	assert.Equal(t, "Cool Dude\xfe\xfe\xfe\xfe1", text)
}

func TestICQLegacyService_loginWithAIMNumber(t *testing.T) {
	service := aimService(t)
	service.authService = newMockAuthService(t)
	service.loginLimiter = NewIPRateLimiter(rate.Inf, 1)
	ok, err := service.ValidateCredentials(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, testAIMNumber, "secret")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestICQLegacyService_GetOfflineMessages_fromAIM(t *testing.T) {
	frags, err := wire.ICBMFragmentList("<HTML><B>Hi</B> &lt;you&gt;</HTML>")
	require.NoError(t, err)
	stored := newMockOfflineMessageManager(t)
	stored.EXPECT().RetrieveMessages(mock.Anything, uinScreenName(100001)).Return([]state.OfflineMessage{{
		Sender: testAIMName,
		Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
			ChannelID:    wire.ICBMChannelIM,
			TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)}},
		},
	}}, nil)
	watches := newMockSignupWatchStore(t)
	watches.EXPECT().ICQSignupMatches(mock.Anything, uint32(100001)).Return(nil, nil)
	service := aimService(t)
	service.offlineMessageManager, service.signupWatchStore = stored, watches

	messages, err := service.GetOfflineMessages(context.Background(), 100001)
	require.NoError(t, err)
	require.Len(t, messages, 1)
	assert.Equal(t, testAIMNumber, messages[0].FromUIN)
	assert.Equal(t, "Hi <you>", messages[0].Message)
}

// TestLegacyMessageBridge_AIM delivers a message and the presence of a user with
// a screen name.
func TestLegacyMessageBridge_AIM(t *testing.T) {
	e := newV5Env(t)
	e.sessions.SetScreenNames(newTestScreenNames(t))
	petro := e.online(testV5Petro, v5Family99b)
	petro.SetContactList([]uint32{testAIMNumber})
	bridge := NewLegacyMessageBridge(e.sessions, NewProtocolDispatcher(nil, nil, nil, nil, nil, e.v5, config.ICQLegacyConfig{}, slog.Default()),
		&ICQLegacyService{}, charmap.Windows1251, slog.Default())
	frags, err := wire.ICBMFragmentList("<B>Hi</B>")
	require.NoError(t, err)

	info := func(flags uint16) wire.TLVUserInfo {
		return wire.TLVUserInfo{ScreenName: "Cool Dude", TLVBlock: wire.TLVBlock{TLVList: wire.TLVList{
			wire.NewTLVBE(wire.OServiceUserInfoUserFlags, flags),
		}}}
	}
	bridge.handleOSCARMessage(petro, wire.SNACMessage{
		Frame: wire.SNACFrame{FoodGroup: wire.ICBM, SubGroup: wire.ICBMChannelMsgToClient},
		Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
			ChannelID: wire.ICBMChannelIM, TLVUserInfo: info(0),
			TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)}},
		},
	})
	arrived := wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyArrived}
	bridge.handleOSCARMessage(petro, wire.SNACMessage{Frame: arrived, Body: wire.SNAC_0x03_0x0B_BuddyArrived{TLVUserInfo: info(wire.OServiceUserFlagOSCARFree)}})
	bridge.handleOSCARMessage(petro, wire.SNACMessage{Frame: arrived, Body: wire.SNAC_0x03_0x0B_BuddyArrived{TLVUserInfo: info(wire.OServiceUserFlagUnavailable)}})
	bridge.handleOSCARMessage(petro, wire.SNACMessage{
		Frame: wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDeparted},
		Body:  wire.SNAC_0x03_0x0C_BuddyDeparted{TLVUserInfo: info(0)},
	})
	got := e.sent[petro.Addr.String()]

	f := newV5Env(t)
	want := f.online(testV5Petro, v5Family99b)
	require.NoError(t, f.v5.sendOnlineMessage(want, testAIMNumber, ICQLegacyMsgText, "Hi"))
	require.NoError(t, f.v5.sendUserStatus(want, testAIMNumber, ICQLegacyStatusOnline))
	require.NoError(t, f.v5.sendUserStatus(want, testAIMNumber, ICQLegacyStatusAway))
	require.NoError(t, f.v5.sendUserOffline(want, testAIMNumber))
	require.Len(t, got, 4)
	assert.Equal(t, f.sent[want.Addr.String()][0], got[0])
	assert.Equal(t, f.sent[want.Addr.String()][2:], got[2:])
}

func TestLegacySession_visibilityOfAIMUser(t *testing.T) {
	session := newTestLegacySession(100001, legacySessionOptOSCARSess)
	session.names = newTestScreenNames(t)
	session.InvisibleList = []uint32{testAIMNumber}
	assert.Equal(t, []state.IdentScreenName{testAIMName}, session.applyVisibilityLists())
	assert.False(t, session.Instance.Session().VisibleTo(testAIMName))
}

func TestICQLegacyService_searchForScreenName(t *testing.T) {
	account := func(name state.DisplayScreenName, suspended uint16) *state.User {
		return &state.User{IdentScreenName: name.IdentScreenName(), DisplayScreenName: name, SuspendedStatus: suspended}
	}
	criterion := func(field state.ICQDirectoryField, match state.ICQDirectoryMatch, value string) state.ICQDirectoryCriterion {
		return state.ICQDirectoryCriterion{Field: field, Match: match, Value: value}
	}
	nick := state.ICQDirectoryNickname
	newService := func(t *testing.T) *ICQLegacyService {
		users := newMockUserManager(t)
		for _, user := range []*state.User{account("Cool Dude", 0), account("Other", 0), account("Third", 0), account("Gone", wire.LoginErrDeletedAccount)} {
			users.EXPECT().User(mock.Anything, user.IdentScreenName).Return(user, nil).Maybe()
		}
		users.EXPECT().User(mock.Anything, mock.Anything).Return(nil, nil).Maybe()
		finder := newMockICQUserFinder(t)
		finder.EXPECT().FindByICQName(mock.Anything, mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Maybe()
		finder.EXPECT().SearchICQDirectory(mock.Anything, mock.Anything, mock.Anything).Return(nil, nil).Maybe()
		sessions := newMockSessionRetriever(t)
		sessions.EXPECT().RetrieveSession(mock.Anything).Return(nil).Maybe()
		return &ICQLegacyService{
			userManager: users, userFinder: finder, sessionRetriever: sessions, timeNow: time.Now, charset: charmap.Windows1251, logger: slog.Default(),
			legacySessionManager: &LegacySessionManager{names: newTestScreenNames(t)},
		}
	}

	for _, tt := range []struct {
		nick, first string
		want        uint32
	}{
		{nick: "Cool Dude", want: testAIMNumber},
		{nick: "COOLDUDE", want: testAIMNumber},
		{nick: "other", want: testAIMNumber + 1},
		{nick: "third"}, // no number left
		{nick: "cool"},
		{nick: "gone"},
		{nick: "100001"},
		{nick: "Cool Dude", first: "Ann"},
	} {
		results, err := newService(t).SearchByName(context.Background(), 100001, tt.nick, tt.first, "", "")
		require.NoError(t, err)
		if tt.want == 0 {
			assert.Empty(t, results, tt.nick)
			continue
		}
		require.Len(t, results, 1, tt.nick)
		assert.Equal(t, tt.want, results[0].UIN)
		assert.NotEmpty(t, results[0].Nickname)
	}

	for _, tt := range []struct {
		criteria []state.ICQDirectoryCriterion
		limit    int
		want     []uint32
	}{
		{[]state.ICQDirectoryCriterion{criterion(nick, state.ICQDirectoryPattern, "Cool Dude")}, 5, []uint32{testAIMNumber}},
		{[]state.ICQDirectoryCriterion{criterion(nick, state.ICQDirectoryIs, "cooldude")}, 5, []uint32{testAIMNumber}},
		{[]state.ICQDirectoryCriterion{criterion(nick, state.ICQDirectoryIs, "cooldude")}, 0, []uint32{}},
		{[]state.ICQDirectoryCriterion{criterion(nick, state.ICQDirectoryPattern, "cooldude*")}, 5, []uint32{}},
		{[]state.ICQDirectoryCriterion{criterion(nick, state.ICQDirectoryContains, "cooldude")}, 5, []uint32{}},
		{[]state.ICQDirectoryCriterion{criterion(state.ICQDirectoryCity, state.ICQDirectoryIs, "cooldude")}, 5, []uint32{}},
		{[]state.ICQDirectoryCriterion{
			criterion(nick, state.ICQDirectoryIs, "cooldude"), criterion(state.ICQDirectoryCity, state.ICQDirectoryIs, "Lviv"),
		}, 5, []uint32{}},
	} {
		uins, err := newService(t).SearchDirectory(context.Background(), [][]state.ICQDirectoryCriterion{tt.criteria, tt.criteria}, tt.limit)
		require.NoError(t, err)
		assert.Equal(t, tt.want, uins)
	}
}
