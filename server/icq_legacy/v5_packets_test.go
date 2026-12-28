package icq_legacy

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// v5Login98a is a login of the 98a client as it was sent.
const v5Login98a = "05 00 00 00 00 00 79 87 01 00 23 44 b3 61 2a 3a 7a d0 d5 39 49 71 d1 6b " +
	"51 ad 9f 52 91 eb ca 39 dc fc ab 58 a7 88 cb 08 e7 cf 98 99 d5 fe b1 95 c9 fc eb 3d " +
	"d5 fc d2 39 d1 fc b4 39 d5 fc d0 39 ce fc 0b 39"

// clientV5Packet builds an encrypted client packet.
func clientV5Packet(sessionID uint32, command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := make([]byte, v5ClientHeaderLen, v5ClientHeaderLen+len(body))
	binary.LittleEndian.PutUint16(packet, ICQLegacyVersionV5)
	binary.LittleEndian.PutUint32(packet[6:], uin)
	binary.LittleEndian.PutUint32(packet[10:], sessionID)
	binary.LittleEndian.PutUint16(packet[14:], command)
	binary.LittleEndian.PutUint16(packet[16:], seqNum)
	binary.LittleEndian.PutUint16(packet[18:], requestID)
	packet = append(packet, body...)
	setCheckcode(packet, v5ClientCheckOffset, v5CheckTable)
	code := binary.LittleEndian.Uint32(packet[v5ClientCheckOffset:])

	packet = cryptV5Packet(packet, code)
	var sent uint32
	for _, bits := range v5CheckBits {
		sent |= code >> bits.low & (1<<bits.count - 1) << (bits.low + bits.up)
	}
	binary.LittleEndian.PutUint32(packet[v5ClientCheckOffset:], sent)
	return packet
}

func TestParseV5Packet(t *testing.T) {
	require.Len(t, v5CheckTable, 256)
	packet := v3Bytes(t, v5Login98a)
	pkt, err := parseV5Packet(packet)
	require.NoError(t, err)
	assert.Equal(t, &v5Packet{
		UIN: 100217, SessionID: 0x9D667D90, Command: ICQLegacyCmdLogin, SeqNum: 11439, RequestID: 1,
		Data: v3Bytes(t, "84 51 2c 6b 44 17 00 00 09 00 6d 61 72 74 61 31 32 33 00 a0 00 02 00 ac 1c 00 25 "+
			"04 00 00 01 00 04 00 00 00 00 00 00 00 1b 00 a0 00"),
	}, pkt)

	for i := v5ClientCheckOffset; i < v5ClientHeaderLen; i++ {
		changed := append([]byte(nil), packet...)
		changed[i] ^= 0x40
		_, err := parseV5Packet(changed)
		assert.Error(t, err, "byte %d", i)
	}
	_, err = parseV5Packet(packet[:v5ClientHeaderLen-1])
	assert.Error(t, err)
}

func TestParseV5Packet_lengths(t *testing.T) {
	for _, size := range []int{0, 1, 2, 3, 4, 231, 232, 233, 600} {
		body := []byte(strings.Repeat("x", size))
		for range 50 {
			pkt, err := parseV5Packet(clientV5Packet(0x5981B400, ICQLegacyCmdMetaUser, 7, 8, 100220, body))
			require.NoError(t, err, "size %d", size)
			assert.Equal(t, body, pkt.Data)
		}
	}
}

func TestBuildV5Packet(t *testing.T) {
	packet := buildV5Packet(0x5981B400, ICQLegacySrvMetaUser, 5, 7, 100220, []byte{0x64, 0, 0x0a})
	assert.True(t, validCheckcode(packet, v5ServerCheckOffset, v5CheckTable))
	assert.Equal(t, "05000000b48159de03050007007c870100", hex.EncodeToString(packet[:v5ServerCheckOffset]))
	assert.Equal(t, []byte{0x64, 0, 0x0a}, packet[v5ServerHeaderLen:])
}

func TestV5FamilyOf(t *testing.T) {
	tests := []struct {
		name              string
		build, clientType uint16
		extraLen          int
		want              v5Family
	}{
		{"98a 1.30", 160, 2, 0, v5Family98a},
		{"99a", 241, 2, 16, v5Family99a},
		{"99a without details", 203, 2, 12, v5Family99a},
		{"99b", 317, 2, 28, v5Family99b},
		{"2000a Alpha", 418, 2, 40, v5Family2000a},
		{"Palm OS", 1021, 2, 0, v5FamilyPalm},
		{"Macintosh", 0xA7, 7, 0, v5FamilyMac},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, v5FamilyOf(tt.build, tt.clientType, tt.extraLen))
		})
	}
}

func TestParseV5Login(t *testing.T) {
	const common = "01 02 03 04 d2 73 00 00 09 00 6e 65 77 73 31 32 33 34 00"
	t.Run("99b", func(t *testing.T) {
		login, ok := parseV5Login(v3Bytes(t, common+"3f 01 02 00 ac 1c 00 2e 04 00 00 01 00 06 00 00 00 00 00 00 00 "+
			"00 00 00 00 50 00 00 00 03 00 00 00 05 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 04 00 49 43 51 00"))
		require.True(t, ok)
		assert.Equal(t, &v5Login{
			v5Client: v5Client{family: v5Family99b, build: 319, clock: 0x04030201, webPort: 80, features: 3, infoTime: 5},
			port:     0x73d2, password: "news1234", localIP: 0x2e001cac, mode: 4, status: ICQLegacyStatusFlagWebAware, peerVer: 6,
		}, login)
	})
	t.Run("Palm address is reversed", func(t *testing.T) {
		login, ok := parseV5Login(v3Bytes(t, common+"fd 03 02 00 2e 00 1c ac 04 00 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00"))
		require.True(t, ok)
		assert.Equal(t, v5FamilyPalm, login.family)
		assert.Equal(t, uint32(0x2e001cac), login.localIP)
	})
	t.Run("cut short", func(t *testing.T) {
		_, ok := parseV5Login(v3Bytes(t, common+"3f 01"))
		assert.False(t, ok)
	})
}

func TestParseV5Login_2000a(t *testing.T) {
	login, ok := parseV5Login(v3Bytes(t, "0f a4 31 6b 8e 2d 00 00 09 00 70 61 73 73 31 32 33 34 00 a2 01 0c 00 ac 1c 00 27 "+
		"04 00 00 03 00 07 00 00 00 00 00 00 00 02 00 a2 01 50 00 00 00 03 00 00 00 02 a3 31 6b e8 03 00 00 "+
		"f8 a2 31 6b 00 00 00 00"))
	assert.True(t, ok)
	assert.Equal(t, v5Client{
		family: v5Family2000a, build: 418, clock: 0x6b31a40f, webPort: 80, features: 3,
		infoTime: 0x6b31a302, moreInfoTime: 0x6b31a2f8,
	}, login.v5Client)
}
