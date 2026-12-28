package icq_legacy

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// inCharset returns text as the client of a user with this code page sends it.
func inCharset(t *testing.T, charset encoding.Encoding, text string) string {
	encoded, err := charset.NewEncoder().String(text)
	require.NoError(t, err)
	return encoded
}

func TestLatinForms(t *testing.T) {
	tests := []struct{ text, want string }{
		{"Їжак і Юля з Згорян", "Yizhak i Yulia z Zghorian"},
		{"ґанок, щастя, моє", "ganok, shchastia, moie"},
		{"Ελλάδα", "Ellada"},
		{"Łódź «é» №5", "Lódz «é» No5"},
		{"漢", "?"},
	}
	for _, tt := range tests {
		assert.Equal(t, inCharset(t, charmap.Windows1252, tt.want), encodeLegacyText(charmap.Windows1252, tt.text))
	}
}

func TestConvertMessage(t *testing.T) {
	cyrillic, western := charmap.Windows1251, charmap.Windows1252
	yulia := inCharset(t, cyrillic, "люблю")
	tests := []struct {
		name     string
		from, to encoding.Encoding
		msgType  uint16
		text     string
		want     string
	}{
		{"same code page keeps every byte", cyrillic, cyrillic, ICQLegacyMsgURL, yulia + "\x98", yulia + "\x98"},
		{"text", cyrillic, western, ICQLegacyMsgText, yulia, "liubliu"},
		{"several recipients", cyrillic, western, ICQLegacyMsgText | multiRecipientFlag, yulia, "liubliu"},
		{"fields", charmap.KOI8U, western, ICQLegacyMsgURL,
			inCharset(t, charmap.KOI8U, "сайт") + fieldSeparator + "http://a", "sait" + fieldSeparator + "http://a"},
		{"letter encoded as the separator", charmap.KOI8U, cyrillic, ICQLegacyMsgURL,
			inCharset(t, charmap.KOI8U, "ключ") + fieldSeparator + "http://a",
			inCharset(t, cyrillic, "кл") + "iu" + inCharset(t, cyrillic, "ч") + fieldSeparator + "http://a"},
		{"plugin data", cyrillic, western, ICQLegacyMsgPlugin,
			inCharset(t, cyrillic, "так") + pluginSeparator + "\xfe\xe0\x00", "tak" + pluginSeparator + "\xfe\xe0\x00"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, convertMessage(tt.from, tt.to, tt.msgType, tt.text))
		})
	}
}

func TestUserCharset(t *testing.T) {
	tests := []struct {
		charset string
		country uint16
		want    encoding.Encoding
	}{
		{"", 0, nil},
		{"", 1, nil},
		{"", 30, charmap.Windows1253},
		{"", 380, charmap.Windows1251},
		{"Windows1251", 49, charmap.Windows1251},
		{"Windows1252", 380, charmap.Windows1252},
	}
	for _, tt := range tests {
		info := state.ICQInfo{Charset: tt.charset, Basic: state.ICQBasicInfo{CountryCode: tt.country}}
		assert.Equal(t, tt.want, userCharset(info))
	}
}

// TestMessageBetweenCharsets passes a message of a legacy client through the
// service and to the client of the recipient, live and stored. The server
// default lacks the Greek letters.
func TestMessageBetweenCharsets(t *testing.T) {
	const from, to = 100001, 100002
	greek, cyrillic, western := charmap.Windows1253, charmap.Windows1251, charmap.Windows1252
	tests := []struct {
		name       string
		from, to   encoding.Encoding
		text       string
		want       string
		wantOption string
	}{
		{"both Greek", greek, greek, "Καλημέρα", "Καλημέρα", "Windows1253"},
		{"Greek to the default", greek, nil, "Καλημέρα", "Kalimera", "Windows1251"},
		{"default to Western", nil, western, "Привіт", "Pryvit", "Windows1252"},
		{"both default", nil, nil, "Привіт", "Привіт", "Windows1251"},
		{"ASCII", greek, western, "Hello", "Hello", "Windows1251"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newTestLegacySession(from, legacySessionOptOSCARSess)
			sender.charset = tt.from
			recipient := newTestLegacySession(to)
			recipient.charset = tt.to
			sessions := &LegacySessionManager{sessions: map[uint32]*LegacySession{from: sender, to: recipient}}
			var sent wire.SNAC_0x04_0x06_ICBMChannelMsgToHost
			icbm := newMockICBMService(t)
			icbm.EXPECT().ChannelMsgToHost(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(_ context.Context, _ *state.SessionInstance, _ wire.SNACFrame, body wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) {
					sent = body
				}).Return(nil, nil)
			store, watches := newMockOfflineMessageManager(t), newMockSignupWatchStore(t)
			service := &ICQLegacyService{
				icbmService: icbm, legacySessionManager: sessions, offlineMessageManager: store,
				signupWatchStore: watches, charset: cyrillic, logger: slog.Default(),
			}
			text := inCharset(t, sender.textCharset(cyrillic), tt.text)
			require.NoError(t, service.ProcessMessage(context.Background(), sender,
				MessageRequest{FromUIN: from, ToUIN: to, MsgType: ICQLegacyMsgText, Message: text}))

			want := inCharset(t, recipient.textCharset(cyrillic), tt.want)
			payload, _ := sent.Bytes(wire.ICBMTLVData)
			_, got, err := parseICQMessage(payload)
			require.NoError(t, err)
			assert.Equal(t, want, got)
			option, ok := sent.Bytes(wire.ICBMTLVStore)
			assert.True(t, ok)
			assert.Equal(t, tt.wantOption, string(option))

			live := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{TLVRestBlock: wire.TLVRestBlock{TLVList: sent.TLVList[:1]}}
			bridge := NewLegacyMessageBridge(sessions, nil, &ICQLegacyService{}, cyrillic, slog.Default())
			assert.Equal(t, recipient.textCharset(cyrillic), bridge.charsetOfMessage(recipient, from, live))

			watches.EXPECT().ICQSignupMatches(mock.Anything, uint32(to)).Return(nil, nil)
			store.EXPECT().RetrieveMessages(mock.Anything, uinScreenName(to)).
				Return([]state.OfflineMessage{{Sender: uinScreenName(from), Message: sent}}, nil)
			stored, err := service.GetOfflineMessages(context.Background(), to)
			require.NoError(t, err)
			assert.Equal(t, want, stored[0].Message)
		})
	}
}

func TestMessageFromOSCAR(t *testing.T) {
	const from, to = 100001, 100002
	recipient := newTestLegacySession(to)
	recipient.charset = charmap.Windows1253
	sessions := &LegacySessionManager{sessions: map[uint32]*LegacySession{to: recipient}}
	bridge := NewLegacyMessageBridge(sessions, nil, &ICQLegacyService{}, charmap.Windows1251, slog.Default())

	assert.Equal(t, charmap.Windows1251, bridge.charsetOfMessage(recipient, from, wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{}))
	frags, err := wire.ICBMFragmentListUnicode("Καλημέρα")
	require.NoError(t, err)
	got := bridge.channel1Text(recipient, wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
		TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags)}},
	})
	assert.Equal(t, inCharset(t, charmap.Windows1253, "Καλημέρα"), got)
}

func TestProfileCountry(t *testing.T) {
	const uin = 100001
	misread := decodeLegacyText(charmap.Windows1251, inCharset(t, charmap.Windows1253, "Ελένη"))
	tests := []struct {
		name     string
		previous uint16
		charset  string
		country  uint16
		want     string // stored name, or empty when it does not change
	}{
		{"first country", 0, "", 30, "Ελένη"},
		{"country without a code page of its own", 0, "", 49, ""},
		{"another country", 380, "", 30, ""},
		{"stored code page", 0, "Windows1251", 30, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := newTestLegacySession(uin, legacySessionOptOSCARSess)
			users, updater := newMockUserManager(t), newMockICQUserUpdater(t)
			user := &state.User{ICQInfo: state.ICQInfo{
				Charset: tt.charset, Basic: state.ICQBasicInfo{FirstName: misread, CountryCode: tt.previous},
			}}
			users.EXPECT().User(mock.Anything, uinScreenName(uin)).Return(user, nil).Maybe()
			updater.EXPECT().SetBasicInfo(mock.Anything, uinScreenName(uin), mock.Anything).Return(nil)
			var stored state.ICQInfo
			if tt.want != "" {
				updater.EXPECT().SetICQInfo(mock.Anything, uinScreenName(uin), mock.Anything).
					Run(func(_ context.Context, _ state.IdentScreenName, info state.ICQInfo) { stored = info }).Return(nil)
			}
			service := &ICQLegacyService{
				userManager: users, userUpdater: updater, charset: charmap.Windows1251, logger: slog.Default(),
				legacySessionManager: &LegacySessionManager{sessions: map[uint32]*LegacySession{uin: session}},
			}
			require.NoError(t, service.UpdateBasicInfo(context.Background(), uin,
				state.ICQBasicInfo{FirstName: misread, CountryCode: tt.country}))
			assert.Equal(t, tt.want, stored.Basic.FirstName)
			if tt.want != "" {
				assert.Equal(t, charmap.Windows1253, session.textCharset(charmap.Windows1251))
			}
		})
	}
}

func TestSessionCharset(t *testing.T) {
	sessions := NewLegacySessionManager(noopSessionRegistry{}, config.ICQLegacyConfig{}, slog.Default())
	sessions.SetUserCharset(func(uint32) encoding.Encoding { return charmap.Windows1253 })
	session, err := sessions.CreatePendingSession(100001, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, 5)
	require.NoError(t, err)
	assert.Equal(t, charmap.Windows1253, session.textCharset(charmap.Windows1251))

	r := bodyReader{data: appendString(nil, strings.Repeat("\xe1", 2))}
	assert.Equal(t, "αα", decodeLegacyText(session.textCharset(charmap.Windows1251), r.string()))
}

// TestMessageToOSCAR sends to a user without a legacy session. The stored copy
// has the code page of the profile and names it, an OSCAR client that is online
// gets the server default.
func TestMessageToOSCAR(t *testing.T) {
	const from, to = 100001, 100002
	tests := []struct {
		name       string
		online     *state.Session
		want       string
		wantOption string
	}{
		{"stored", nil, "Yulia", "Windows1253"},
		{"online", newTestOSCARInstance("100002").Session(), inCharset(t, charmap.Windows1251, "Юля"), "Windows1251"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sender := newTestLegacySession(from, legacySessionOptOSCARSess)
			users := newMockUserManager(t)
			users.EXPECT().User(mock.Anything, uinScreenName(to)).
				Return(&state.User{ICQInfo: state.ICQInfo{Basic: state.ICQBasicInfo{CountryCode: 30}}}, nil).Maybe()
			retriever := newMockSessionRetriever(t)
			retriever.EXPECT().RetrieveSession(uinScreenName(to)).Return(tt.online)
			var sent wire.SNAC_0x04_0x06_ICBMChannelMsgToHost
			icbm := newMockICBMService(t)
			icbm.EXPECT().ChannelMsgToHost(mock.Anything, mock.Anything, mock.Anything, mock.Anything).
				Run(func(_ context.Context, _ *state.SessionInstance, _ wire.SNACFrame, body wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) {
					sent = body
				}).Return(nil, nil)
			service := &ICQLegacyService{
				icbmService: icbm, userManager: users, sessionRetriever: retriever,
				charset: charmap.Windows1251, logger: slog.Default(),
				legacySessionManager: &LegacySessionManager{sessions: map[uint32]*LegacySession{from: sender}},
			}
			require.NoError(t, service.ProcessMessage(context.Background(), sender, MessageRequest{
				FromUIN: from, ToUIN: to, MsgType: ICQLegacyMsgText, Message: inCharset(t, charmap.Windows1251, "Юля"),
			}))
			payload, _ := sent.Bytes(wire.ICBMTLVData)
			_, got, err := parseICQMessage(payload)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
			option, _ := sent.Bytes(wire.ICBMTLVStore)
			assert.Equal(t, tt.wantOption, string(option))
		})
	}
}
