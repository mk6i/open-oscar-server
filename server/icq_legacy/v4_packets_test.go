package icq_legacy

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clientV4Packet builds an encrypted client packet.
func clientV4Packet(command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := binary.LittleEndian.AppendUint16(nil, ICQLegacyVersionV4)
	packet = binary.LittleEndian.AppendUint32(packet, 0x445)
	for _, value := range []uint16{command, seqNum, requestID} {
		packet = binary.LittleEndian.AppendUint16(packet, value)
	}
	packet = binary.LittleEndian.AppendUint32(packet, uin)
	packet = append(packet, 0, 0, 0, 0)
	packet = append(packet, body...)
	setCheckcode(packet, v4ClientCheckOffset, checkTable)
	return cryptV4Packet(packet)
}

func TestParseV4Packet(t *testing.T) {
	const (
		login = "04 00 a1 67 30 9e 0c 60 33 9e e5 63 43 19 e5 63 35 30 ff 2c a0 06 2c 6b f5 b3 00 00 08 00 62 6f " +
			"68 64 61 6e 34 00 9c 00 02 00 ac 1c 00 22 04 00 00 01 00 04 00 00 00 00 00 00 00 13 00 9c 00"
		passwordCheck = "04 00 40 c7 38 14 76 ee 3a 14 8f ed 76 87 01 00 7f 8e 8b 1e 76 87 01 00 07 00 70 65 74 72 " +
			"6f 34 00 9c 00 00 00"
		register = "04 00 f3 79 67 7c 4a 7e 65 7c b5 7d 00 00 00 00 21 30 9d 14 08 00 62 6f 68 64 61 6e 34 00 9c 00 " +
			"00 00 52 01 00 00 13 00 9c 00 00 00 00 00"
	)
	tests := []struct {
		name   string
		packet string
		want   *v4Packet
	}{
		{"captured login", login, &v4Packet{Command: ICQLegacyCmdLogin, SeqNum: 3, RequestID: 1, UIN: 100211}},
		{"captured password check", passwordCheck,
			&v4Packet{Command: ICQLegacyCmdGetDeps, SeqNum: 2, RequestID: 11, UIN: 100214}},
		{"captured registration", register, &v4Packet{Command: ICQLegacyCmdRegNewUser, SeqNum: 2, RequestID: 3}},
		{"changed byte", strings.Replace(login, "33 9e e5", "34 9e e5", 1), nil},
		{"too short", "04 00 a1 67", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			packet := v3Bytes(t, tt.packet)
			pkt, err := parseV4Packet(packet)
			if tt.want == nil {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			tt.want.Data = packet[v4ClientHeaderLen:]
			assert.Equal(t, tt.want, pkt)
		})
	}
}

func TestCryptV4Packet(t *testing.T) {
	for size := range 700 {
		body := make([]byte, size)
		pkt, err := parseV4Packet(clientV4Packet(ICQLegacyCmdThruServer, 7, 9, 100211, body))
		require.NoError(t, err)
		require.Equal(t, &v4Packet{Command: ICQLegacyCmdThruServer, SeqNum: 7, RequestID: 9, UIN: 100211, Data: body}, pkt)
	}
}

func TestBuildV4Packet(t *testing.T) {
	for range 500 {
		packet := buildV4Packet(ICQLegacySrvHello, 7, 9, 100211, []byte{1, 2})
		require.Equal(t, []byte{3, 0, 0x5A, 0, 7, 0, 9, 0, 0x73, 0x87, 1, 0}, packet[:v4ServerCheckOffset])
		require.True(t, validCheckcode(packet, v4ServerCheckOffset, checkTable))
	}
}

func TestV4Messages(t *testing.T) {
	fields := func(s ...string) string { return strings.Join(s, fieldSeparator) }
	broadcast := fields("n", "f", "l", "e", "1", "subj", "text", "url", "label")
	contacts := fields("1", "100208", "Taras", "")
	long := strings.Repeat("a", v4MaxText+1)
	release107 := &LegacySession{ClientBuild: 0x98, DCVersion: 3}
	beta120 := &LegacySession{ClientBuild: 0x9C, DCVersion: 4}
	windowsCE := &LegacySession{ClientBuild: 100}
	tests := []struct {
		name    string
		session *LegacySession
		msgType uint16
		text    string
		want    []legacyMessage
	}{
		{"broadcast to 1.07", release107, 23, broadcast, []legacyMessage{{23, broadcast}}},
		{"broadcast to beta 120", beta120, 23, broadcast,
			[]legacyMessage{{9, fields("n", "f", "l", "e", "1", "subj\r\ntext\r\nurl")}}},
		{"incomplete broadcast", release107, 23, fields("n", "f", "l", "e", "1", "subj"),
			[]legacyMessage{{9, fields("n", "f", "l", "e", "1", "subj")}}},
		{"contacts", beta120, 19, contacts, []legacyMessage{{19, contacts}}},
		{"contacts to Windows CE", windowsCE, 19, contacts, []legacyMessage{{1, "Contacts:\r\nTaras (100208)"}}},
		{"several recipients", beta120, 0x8001, "hi", []legacyMessage{{0x8001, "hi"}}},
		{"long text", beta120, 1, long, []legacyMessage{{1, long[1:]}, {1, "a"}}},
		{"chat request", beta120, 2, "x", nil},
		{"unknown type", beta120, 77, fields("a", "", "b"), []legacyMessage{{1, "a\r\nb"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, v4Messages(v4ClientOf(tt.session), tt.msgType, tt.text))
		})
	}
}
