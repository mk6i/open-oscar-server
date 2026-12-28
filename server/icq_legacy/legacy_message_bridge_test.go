package icq_legacy

import (
	"encoding/binary"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/wire"
)

func TestLegacyMessageBridge_channel1Text(t *testing.T) {
	unicode, err := wire.ICBMFragmentListUnicode("Привіт")
	require.NoError(t, err)
	codePage, err := wire.ICBMFragmentListASCII("\xcf\xf0 <3")
	require.NoError(t, err)

	tests := []struct {
		name  string
		frags []wire.ICBMCh1Fragment
		want  string
	}{
		{name: "Unicode text", frags: unicode, want: "\xcf\xf0\xe8\xe2\xb3\xf2"},
		{name: "code page text with a less-than sign", frags: codePage, want: "\xcf\xf0 <3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := NewLegacyMessageBridge(nil, nil, &ICQLegacyService{}, charmap.Windows1251, slog.Default())
			got := b.channel1Text(&LegacySession{}, wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
				TLVRestBlock: wire.TLVRestBlock{
					TLVList: wire.TLVList{wire.NewTLVBE(wire.ICBMTLVAOLIMData, tc.frags)},
				},
			})
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestLegacyMessageBridge_Presence(t *testing.T) {
	arrived := wire.SNACMessage{
		Frame: wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyArrived},
		Body:  wire.SNAC_0x03_0x0B_BuddyArrived{TLVUserInfo: wire.TLVUserInfo{ScreenName: "100213"}},
	}
	departed := wire.SNACMessage{
		Frame: wire.SNACFrame{FoodGroup: wire.Buddy, SubGroup: wire.BuddyDeparted},
		Body:  wire.SNAC_0x03_0x0C_BuddyDeparted{TLVUserInfo: wire.TLVUserInfo{ScreenName: "100213"}},
	}
	tests := []struct {
		name     string
		legacy   bool // the contact uses a legacy client
		contact  uint32
		messages []wire.SNACMessage
		want     []uint16
	}{
		{"arrival, change and departure", false, 100213, []wire.SNACMessage{arrived, arrived, departed, departed},
			[]uint16{ICQLegacySrvUserOnline, ICQLegacySrvUserStatus, ICQLegacySrvUserOffline}},
		{"contact with a legacy client", true, 100213, []wire.SNACMessage{arrived, departed}, nil},
		{"not a contact", false, 100214, []wire.SNACMessage{arrived, departed}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV4Env(t)
			session := e.online(100211, 1)
			session.SetContactList([]uint32{tt.contact})
			if tt.legacy {
				e.online(100213, 1)
			}
			bridge := NewLegacyMessageBridge(e.sessions, e.v4.dispatcher.(*ProtocolDispatcher), &ICQLegacyService{}, charmap.Windows1251, slog.Default())
			for _, message := range tt.messages {
				bridge.handleOSCARMessage(session, message)
			}
			var got []uint16
			for _, packet := range e.sent[session.Addr.String()] {
				got = append(got, binary.LittleEndian.Uint16(v3Bytes(t, packet)[2:]))
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestLegacyMessageBridge_ICQMessage(t *testing.T) {
	card := pluginSeparator + string(v3Bytes(t, v5Card))
	tests := []struct {
		name    string
		msgType uint16
		text    string
	}{
		{"text", ICQLegacyMsgText, "hello"},
		{"several recipients", ICQLegacyMsgURL | multiRecipientFlag, "a\xfeb"},
		{"authorization without a text", ICQLegacyMsgAuthGrant, ""},
		{"greeting card", ICQLegacyMsgPlugin, card},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro := e.online(testV5Petro, v5Family99b)
			require.NoError(t, e.v5.sendOnlineMessage(petro, testV5Olena, tt.msgType, tt.text))
			want := e.sent[petro.Addr.String()]
			require.Len(t, want, 1)

			f := newV5Env(t)
			petro = f.online(testV5Petro, v5Family99b)
			bridge := NewLegacyMessageBridge(f.sessions, NewProtocolDispatcher(nil, nil, nil, nil, nil, f.v5, config.ICQLegacyConfig{}, slog.Default()), &ICQLegacyService{}, charmap.Windows1251, slog.Default())
			bridge.handleICBMMessage(petro, wire.SNACMessage{Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
				ChannelID:   wire.ICBMChannelICQ,
				TLVUserInfo: wire.TLVUserInfo{ScreenName: uinScreenName(testV5Olena).String()},
				TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
					UIN: testV5Olena, MessageType: uint8(tt.msgType), Flags: icqMessageFlags(tt.msgType), Message: tt.text,
				})}},
			}})
			assert.Equal(t, want, f.sent[petro.Addr.String()])
		})
	}
}
