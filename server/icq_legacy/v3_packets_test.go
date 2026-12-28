package icq_legacy

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Captured login of a V3 client, sent twice. Only the checkcode differs.
const (
	v3LoginHeader      = "03 00 e8 03 01 00 01 00 70 87 01 00 8a 82 fe 69 "
	v3LoginHeaderAgain = "03 00 e8 03 01 00 01 00 70 87 01 00 95 cd 78 61 "
	v3LoginBody        = "93 86 2b 6b 35 83 00 00 09 00 74 61 72 61 73 34 35 36 00 97 00 02 00 ac 1c 00 1b 04 " +
		"00 00 11 00 03 00 00 00 00 00 00 00 13 00 97 00"
)

func v3Bytes(t *testing.T, packet string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.ReplaceAll(packet, " ", ""))
	require.NoError(t, err)
	return raw
}

func TestValidV3Checkcode(t *testing.T) {
	require.Len(t, checkTable, 256)

	tests := []struct {
		name   string
		packet string
		want   bool
	}{
		{"captured login", v3LoginHeader + v3LoginBody, true},
		{"captured login, sent again", v3LoginHeaderAgain + v3LoginBody, true},
		{"other request id", "03 00 e8 03 01 00 02 00 70 87 01 00 8a 82 fe 69 " + v3LoginBody, false},
		{"checkcode 0", "03 00 ec 04 01 00 02 00 00 00 00 00 00 00 00 00", false},
		{"too short", "03 00 ec 04", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, validV3Checkcode(v3Bytes(t, tt.packet)))
		})
	}
}

func TestBuildV3CheckedPacket(t *testing.T) {
	for _, size := range []int{0, 1, 44, 600} {
		for range 500 {
			packet := buildV3CheckedPacket(ICQLegacySrvHello, 7, 9, 100208, make([]byte, size))
			require.True(t, validV3Checkcode(packet), "body of %d bytes: %x", size, packet)
		}
	}
}

func TestParseV3Packet(t *testing.T) {
	pkt, err := parseV3Packet(v3Bytes(t, v3LoginHeader+v3LoginBody))
	require.NoError(t, err)
	assert.Equal(t, &v3Packet{
		Command: ICQLegacyCmdLogin, SeqNum: 1, RequestID: 1, UIN: 100208, Data: v3Bytes(t, v3LoginBody),
	}, pkt)

	_, err = parseV3Packet(make([]byte, v3HeaderLen-1))
	assert.Error(t, err)
}
