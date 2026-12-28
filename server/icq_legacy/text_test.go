package icq_legacy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestStoredMessage(t *testing.T) {
	card := pluginSeparator + string(v3Bytes(t, v5Card))
	tests := []struct {
		name    string
		msgType uint16
		text    string
		want    string
	}{
		{"text", ICQLegacyMsgText, "Hi", "Hi"},
		{"text ends at the first NUL", ICQLegacyMsgText, "Hi\x00there", "Hi"},
		{"several recipients", ICQLegacyMsgURL | multiRecipientFlag, "Page\xfehttp://a", "Page\xfehttp://a"},
		{"greeting card", ICQLegacyMsgPlugin, card, card},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newMockOfflineMessageManager(t)
			var saved state.OfflineMessage
			store.EXPECT().SaveMessage(mock.Anything, mock.Anything).
				Run(func(_ context.Context, msg state.OfflineMessage) { saved = msg }).Return(1, nil).Once()
			watches := newMockSignupWatchStore(t)
			watches.EXPECT().ICQSignupMatches(mock.Anything, mock.Anything).Return(nil, nil)
			users := newMockUserManager(t)
			users.EXPECT().User(mock.Anything, uinScreenName(100002)).Return(&state.User{}, nil).Maybe()
			service := &ICQLegacyService{
				signupWatchStore: watches, offlineMessageManager: store, userManager: users,
				legacySessionManager: &LegacySessionManager{}, charset: charmap.Windows1251,
			}
			service.StoreUndelivered(context.Background(), []LegacyOfflineMessage{
				{FromUIN: 100001, ToUIN: 100002, MsgType: tt.msgType, Message: tt.text},
			})

			store.EXPECT().RetrieveMessages(mock.Anything, state.NewIdentScreenName("100002")).
				Return([]state.OfflineMessage{saved}, nil).Once()
			messages, err := service.GetOfflineMessages(context.Background(), 100002)
			require.NoError(t, err)
			require.Len(t, messages, 1)
			assert.Equal(t, tt.msgType, messages[0].MsgType)
			assert.Equal(t, tt.want, messages[0].Message)
		})
	}
}

func TestParseICQMessage_cutShort(t *testing.T) {
	payload := wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{UIN: 1, MessageType: 1, Message: "Hi"}).Value
	_, _, err := parseICQMessage(payload[:len(payload)-1])
	assert.ErrorIs(t, err, errMalformedRequest)
}
