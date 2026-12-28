package icq_legacy

import (
	"context"
	"encoding/hex"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestOSCARMessage(t *testing.T) {
	const details = "nick\xfefirst\xfelast\xfemail\xfe1"
	tests := []struct {
		name     string
		msgType  uint16
		text     string
		wantType uint16
		wantText string
		wantOK   bool
	}{
		{"text", 1, "hello", 1, "hello", true},
		{"URL to several recipients", 4 | multiRecipientFlag, "a\xfeb", 4 | multiRecipientFlag, "a\xfeb", true},
		{"authorization granted", 8, "", 8, "", true},
		{"contacts", 19, "1\xfe100001\xfeOlena\xfe", 19, "1\xfe100001\xfeOlena\xfe", true},
		{"future user registered", 5, details, 1, "nick\r\nfirst\r\nlast\r\nmail\r\n1", true},
		{"broadcast", 23, details + "\xfesubject\xfetext\xfeurl\xfelabel", 9, details + "\xfesubject\r\ntext\r\nurl", true},
		{"plugin", 26, "text", 1, "text", true},
		{"unknown type", 300, "a\xfeb", 1, "a\r\nb", true},
		{"unknown type without a text", 300, "", 1, "", false},
		{"chat request", 2, "hello", 0, "", false},
		{"details request", 99, "hello", 0, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msgType, text, ok := oscarMessage(tt.msgType, tt.text)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantType, msgType)
			assert.Equal(t, tt.wantText, text)
		})
	}
}

func TestICQLegacyService_CompleteMessage(t *testing.T) {
	const sender = uint32(100001)
	const details = "Olena\xfe\xfe\xfe\xfe0"
	tests := []struct {
		name     string
		msgType  uint16
		text     string
		wantType uint16
		wantText string
	}{
		{"added without details", ICQLegacyMsgAdded, "", ICQLegacyMsgAdded, details},
		{"added", ICQLegacyMsgAdded, "a\xfeb\xfec\xfed\xfe1", ICQLegacyMsgAdded, "a\xfeb\xfec\xfed\xfe1"},
		{"request with a reason only", ICQLegacyMsgAuthReq, "please", ICQLegacyMsgAuthReq, details + "\xfeplease"},
		{"request without a reason", ICQLegacyMsgAuthReq, "a\xfeb\xfec\xfed\xfe1", ICQLegacyMsgAuthReq, "a\xfeb\xfec\xfed\xfe1\xfe"},
		{"request", ICQLegacyMsgAuthReq, "a\xfeb\xfec\xfed\xfe1\xfewhy", ICQLegacyMsgAuthReq, "a\xfeb\xfec\xfed\xfe1\xfewhy"},
		{"URL without a description", ICQLegacyMsgURL, "http://a", ICQLegacyMsgText, "http://a"},
		{"pager without fields", ICQLegacyMsgWWP | multiRecipientFlag, "a\xfeb", ICQLegacyMsgText | multiRecipientFlag, "a\r\nb"},
		{"broadcast without details", ICQLegacyMsgBroadcast, "a\xfeb\xfec\xfed", ICQLegacyMsgBroadcast, details + "\xfea\xfeb\xfec\xfed"},
		{"granted", ICQLegacyMsgAuthGrant, "", ICQLegacyMsgAuthGrant, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			finder := newMockICQUserFinder(t)
			finder.EXPECT().FindByUIN(mock.Anything, sender).Return(state.User{IdentScreenName: uinScreenName(sender), ICQInfo: state.ICQInfo{
				Basic:       state.ICQBasicInfo{Nickname: "Olena", EmailAddress: "hidden@example.com"},
				Permissions: state.ICQPermissions{AuthRequired: true},
			}}, nil).Maybe()
			service := &ICQLegacyService{userFinder: finder, logger: slog.Default()}
			msgType, text := service.CompleteMessage(context.Background(), sender, charmap.Windows1251, tt.msgType, tt.text)
			assert.Equal(t, tt.wantType, msgType)
			assert.Equal(t, tt.wantText, text)
		})
	}
}

type fakeOfflineStore struct {
	offlineMessageStore
	messages []state.OfflineMessage
}

func (f fakeOfflineStore) RetrieveMessages(context.Context, state.IdentScreenName) ([]state.OfflineMessage, error) {
	return f.messages, nil
}

func TestOSCARInbox_RetrieveMessages(t *testing.T) {
	stored := func(msgType uint8, text string, option wire.TLV) state.OfflineMessage {
		return state.OfflineMessage{Message: wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
			ChannelID: wire.ICBMChannelICQ,
			TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
				wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{UIN: 100001, MessageType: msgType, Message: text}),
				option,
			}},
		}}
	}
	western, oscar := storeOption(charmap.Windows1252), wire.NewTLVBE(wire.ICBMTLVStore, []byte{})
	store := fakeOfflineStore{messages: []state.OfflineMessage{
		stored(1, inCharset(t, charmap.Windows1252, "Café"), western),
		stored(5, "nick\xfefirst", western),
		stored(99, "", western),
		stored(26, "text\x00data", oscar),
	}}
	messages, err := NewOSCARInbox(store, charmap.Windows1250).RetrieveMessages(context.Background(), uinScreenName(100002))
	require.NoError(t, err)
	assert.Equal(t, []state.OfflineMessage{
		stored(1, inCharset(t, charmap.Windows1250, "Café"), oscar),
		stored(1, "nick\r\nfirst", oscar),
		stored(26, "text\x00data", oscar),
	}, messages)
}

func TestStatusMapping(t *testing.T) {
	tests := []struct {
		legacy, oscar, back uint32
	}{
		{0, 0, 0},
		{0x01, 0x01, 0x01},
		{0x02, 0x13, 0x02},
		{0x12, 0x13, 0x02},
		{0x05, 0x05, 0x04},
		{0x10, 0x11, 0x10},
		{0x20, 0x20, 0x20},
		{ICQLegacyStatusInvisible | ICQLegacyStatusFlagHideIP, 0x20100, 0x20100},
		{ICQLegacyStatusFlagWebAware | ICQLegacyStatusFlagWebFront, 0x10000, 0x10000},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.oscar, mapLegacyStatusToOSCAR(tt.legacy), "%#x", tt.legacy)
		assert.Equal(t, tt.back, oscarStatusToLegacy(tt.oscar), "%#x", tt.oscar)
	}
}

func TestV5PeerStatus(t *testing.T) {
	const status = ICQLegacyStatusFlagWebFront | ICQLegacyStatusAway
	assert.Equal(t, status, v5PeerStatus(status, v5PeerAddress{webPort: 80}))
	assert.Equal(t, ICQLegacyStatusAway, v5PeerStatus(status, v5PeerAddress{}))
}

// TestV5Handler_homepageBehindRelay reports a user with an own web server, whose
// address the relay hides.
func TestV5Handler_homepageBehindRelay(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		e, r := newV5Env(t), newRelayEnv(t)
		petro, olena := e.online(testV5Petro, v5Family99b), e.online(testV5Olena, v5Family99b)
		olena.SetDirectConnectionInfo(5000, 0, 6, 4)
		olena.v5.webPort = 80
		if relayed {
			r.sessions.sessions[testV5Olena] = olena
			e.sessions.SetPeerRelay(r.relay)
		}
		peer := e.v5.peerAddress(testV5Olena)
		status := ICQLegacyStatusFlagWebFront
		if relayed {
			assert.Zero(t, peer.webPort)
			status = 0
		} else {
			assert.EqualValues(t, 80, peer.webPort)
		}
		require.NoError(t, e.v5.sendUserOnline(petro, testV5Olena, ICQLegacyStatusFlagWebFront))
		require.NoError(t, e.v5.sendUserStatus(petro, testV5Olena, ICQLegacyStatusFlagWebFront))
		assert.Equal(t, []string{
			v5Hex(ICQLegacySrvUserOnline, 0, 0, testV5Petro, hex.EncodeToString(
				v5UserOnlineBody(v5Family99b, testV5Olena, status, peer, e.v5.peerKey(testV5Petro, testV5Olena)))),
			v5Hex(ICQLegacySrvUserStatus, 1, 0, testV5Petro, hex.EncodeToString(v5StatusBody(testV5Olena, status))),
		}, e.sent[petro.Addr.String()])
	}
}
