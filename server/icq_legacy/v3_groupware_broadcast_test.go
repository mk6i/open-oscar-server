package icq_legacy

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	groupwareMeeting = "60 00 4f 66 66 69 63 65 20 6d 65 65 74 69 6e 67 fe 54 65 61 6d 20 6d 65 65 74 " +
		"69 6e 67 20 61 74 20 31 35 3a 30 30 20 69 6e 20 74 68 65 20 4b 79 69 76 20 6f 66 66 69 63 65 2e " +
		"fe 68 74 74 70 3a 2f 2f 69 6e 74 72 61 6e 65 74 2e 63 6f 72 70 2e 6c 61 6e 2f 61 67 65 6e 64 61 " +
		"fe 41 67 65 6e 64 61 00"
	groupwareMeetingDate = "bc 75 2b 6b"
)

func groupwareTestBroadcast() state.ICQBroadcast {
	return state.ICQBroadcast{Sender: testIryna, Subject: "Office meeting", Text: "Team meeting at 15:00 in the Kyiv office.",
		URL: "http://intranet.corp.lan/agenda", Button: "Agenda"}
}

func TestGroupwareHandler_Broadcast(t *testing.T) {
	sent := groupwareTestBroadcast()
	stored := sent
	stored.ID, stored.Sent = 1, time.Unix(0x6b2b75bc, 0)

	t.Run("stored", func(t *testing.T) {
		e := newV3Env(t, true)
		e.broadcaster = testIryna
		oleh, iryna := e.online(testOleh, 4), e.online(testIryna, 0)
		e.service.EXPECT().StoreBroadcast(mock.Anything, sent).Return(stored, nil).Once()
		e.service.EXPECT().BroadcastReceivers(mock.Anything, stored).Return([]*LegacySession{oleh}, nil).Once()
		e.request(iryna, ICQLegacyCmdBroadcastAll, "00 00 00 00 14 00 "+groupwareMeeting)
		e.assertSent(oleh.Addr,
			v3Hex(ICQLegacySrvBroadcast, 4, 2, testOleh, "ea 03 00 00 "+groupwareMeetingDate+" 14 00 "+groupwareMeeting+" 00"),
			v3Hex(ICQLegacySrvBroadcastsDone, 5, 0, testOleh, "00"))
	})
	t.Run("to online users", func(t *testing.T) {
		e := newV3Env(t, true)
		e.broadcaster = testIryna
		oleh, iryna := e.online(testOleh, 6), e.online(testIryna, 0)
		toSales := sent
		toSales.Department = 2
		e.service.EXPECT().BroadcastReceivers(mock.Anything, toSales).Return([]*LegacySession{oleh}, nil).Once()
		e.request(iryna, ICQLegacyCmdBroadcastOnl, "02 00 00 00 14 00 "+groupwareMeeting)
		e.assertSent(oleh.Addr, v3Hex(ICQLegacySrvBroadcastOnline, 6, 2, testOleh, "ea 03 00 00 14 00 "+groupwareMeeting))
	})
	t.Run("to another client", func(t *testing.T) {
		e := newV3Env(t, true)
		e.broadcaster = testIryna
		iryna := e.online(testIryna, 0)
		other := e.online(testOleh, 0)
		other.Groupware = false
		text := strings.TrimSuffix(string(v3Bytes(t, groupwareMeeting)[2:]), "\x00")
		e.service.EXPECT().BroadcastReceivers(mock.Anything, sent).Return([]*LegacySession{other}, nil).Once()
		e.service.EXPECT().CompleteMessage(mock.Anything, testIryna, charmap.Windows1251, ICQLegacyMsgBroadcast, text).
			Return(ICQLegacyMsgBroadcast, "I\xfe\xfe\xfe\xfe1\xfe"+text).Once()
		e.receive(iryna, ICQLegacyCmdBroadcastOnl, 9, 7, testIryna, "00 00 00 00 14 00 "+groupwareMeeting)
		require.Len(t, e.sent[other.Addr.String()], 1)
		assert.Contains(t, e.sent[other.Addr.String()][0], "0900"+hex.EncodeToString([]byte{byte(len(text) + 3), 0})+"49fefefefe31fe")
	})
	t.Run("text without its end", func(t *testing.T) {
		e := newV3Env(t, true)
		e.broadcaster = testIryna
		iryna := e.online(testIryna, 0)
		e.service.EXPECT().BroadcastReceivers(mock.Anything, mock.MatchedBy(func(b state.ICQBroadcast) bool {
			return b.Subject == "a" && b.Text == "b" && b.Button == ""
		})).Return(nil, nil).Once()
		e.request(iryna, ICQLegacyCmdBroadcastOnl, "00 00 00 00 14 00 09 00 61 fe 62 fe fe")
	})
	t.Run("not allowed", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 0)
		e.request(iryna, ICQLegacyCmdBroadcastAll, "00 00 00 00 14 00 "+groupwareMeeting)
	})
	t.Run("malformed", func(t *testing.T) {
		e := newV3Env(t, true)
		iryna := e.online(testIryna, 0)
		e.request(iryna, ICQLegacyCmdBroadcastAll, "00 00 00 00 14 00 02 00 61 00")
	})
}

func TestGroupwareHandler_BroadcastsReq(t *testing.T) {
	stored := groupwareTestBroadcast()
	stored.Sent = time.Unix(0x6b2b75bc, 0)
	const request = "ad 75 2b 6b 00 00 00 00"
	after := time.Unix(0x6b2b75ad, 0)

	t.Run("first request", func(t *testing.T) {
		e := newV3Env(t, true)
		e.request(e.online(testOleh, 0), ICQLegacyCmdBroadcastsReq, "00 00 00 00 00 00 00 00")
	})
	t.Run("none", func(t *testing.T) {
		e := newV3Env(t, true)
		e.service.EXPECT().BroadcastsAfter(mock.Anything, testOleh, after, 6).Return(nil, nil).Once()
		e.request(e.online(testOleh, 0), ICQLegacyCmdBroadcastsReq, request)
	})
	t.Run("from the administrator", func(t *testing.T) {
		admin := state.ICQBroadcast{Sender: state.ICQAdministrator, Subject: "Office hours", Text: "The office opens at ten on Monday.",
			Sent: time.Unix(0x6b2ecbad, 0)}
		e := newV3Env(t, true)
		e.service.EXPECT().BroadcastsAfter(mock.Anything, testOleh, after, 6).Return([]state.ICQBroadcast{admin}, nil).Once()
		e.request(e.online(testOleh, 13), ICQLegacyCmdBroadcastsReq, request,
			v3Hex(ICQLegacySrvBroadcast, 13, 2, testOleh, "01 00 00 00 ad cb 2e 6b 14 00 41 00 49 43 51 20 "+
				"41 64 6d 69 6e fe fe fe fe 33 fe 4f 66 66 69 63 65 20 68 6f 75 72 73 fe 54 68 65 20 6f 66 66 69 "+
				"63 65 20 6f 70 65 6e 73 20 61 74 20 74 65 6e 20 6f 6e 20 4d 6f 6e 64 61 79 2e fe fe 00 00"),
			v3Hex(ICQLegacySrvBroadcastsDone, 14, 7, testOleh, "00"))
	})
	t.Run("more than five", func(t *testing.T) {
		e := newV3Env(t, true)
		oleh := e.online(testOleh, 0)
		e.service.EXPECT().BroadcastsAfter(mock.Anything, testOleh, after, 6).
			Return([]state.ICQBroadcast{stored, stored, stored, stored, stored, stored}, nil).Once()
		e.receive(oleh, ICQLegacyCmdBroadcastsReq, 9, 7, testOleh, request)
		sent := e.sent[oleh.Addr.String()]
		require.Len(t, sent, 7)
		assert.Equal(t, strings.ReplaceAll(v3Hex(ICQLegacySrvBroadcastsDone, 5, 7, testOleh, "01"), " ", ""), sent[6])
	})
	t.Run("long", func(t *testing.T) {
		long := stored
		long.Text = strings.Repeat("a", 600)
		e := newV3Env(t, true)
		oleh := e.online(testOleh, 0)
		e.service.EXPECT().BroadcastsAfter(mock.Anything, testOleh, after, 6).Return([]state.ICQBroadcast{long, long}, nil).Once()
		e.receive(oleh, ICQLegacyCmdBroadcastsReq, 9, 7, testOleh, request)
		sent := e.sent[oleh.Addr.String()]
		require.Len(t, sent, 6)
		multipart := hex.EncodeToString([]byte{0x66, 0x03})
		assert.Equal(t, multipart, sent[1][4:8])
		assert.Equal(t, sent[1][12:16], sent[2][12:16], "parts of one broadcast")
		assert.NotEqual(t, sent[1][12:16], sent[3][12:16], "parts of different broadcasts")
	})
}

func TestParseBroadcast(t *testing.T) {
	got, ok := parseBroadcast(charmap.Windows1251, "Subject\xfe"+encodeLegacyText(charmap.Windows1251, "Готують юшку")+"\xfehttp://a.lan\xfeMenu")
	assert.True(t, ok)
	want := state.ICQBroadcast{Subject: "Subject", Text: "Готують юшку", URL: "http://a.lan", Button: "Menu"}
	assert.Equal(t, want, got)
	assert.Equal(t, 1, strings.Count(broadcastFields(charmap.Windows1251, want, 100), "http"))
	assert.Equal(t, "Subject\xfeHotu\xfehttp://a.lan\xfeMenu", broadcastFields(charmap.Windows1252, want, 30))
	_, ok = parseBroadcast(charmap.Windows1251, "a\xfeb")
	assert.False(t, ok)
}
