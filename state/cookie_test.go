package state

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/wire"
)

func TestHMACCookieBaker_IssueCrackTTL(t *testing.T) {
	tests := []struct {
		name    string
		ttl     time.Duration
		wantErr string
	}{
		{
			name: "default TTL",
			ttl:  DefaultCookieTTL,
		},
		{
			name: "year-long TTL",
			ttl:  365 * 24 * time.Hour,
		},
		{
			name:    "already expired",
			ttl:     -time.Second,
			wantErr: "HMAC cookie expired",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			baker, err := NewHMACCookieBaker()
			require.NoError(t, err)

			cookie, err := baker.Issue([]byte("the-payload"), tc.ttl)
			require.NoError(t, err)
			assert.Len(t, cookie, authCookieLen)

			payload, expiry, err := baker.Crack(cookie)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []byte("the-payload"), payload)
			// second-granularity in the wire format, so allow a second of slop
			assert.WithinDuration(t, time.Now().Add(tc.ttl), expiry, time.Second)
		})
	}
}

// A token stays valid when its trailing zeros are trimmed, even if some of them
// belong to the signature.
func TestHMACCookieBaker_Crack_trimmedPadding(t *testing.T) {
	baker, err := NewHMACCookieBaker()
	require.NoError(t, err)

	// about 1 signature in 256 ends in a zero byte
	for i := uint32(0); ; i++ {
		data := binary.BigEndian.AppendUint32(nil, i)
		cookie, err := baker.Issue(data, DefaultCookieTTL)
		require.NoError(t, err)

		var tok hmacToken
		require.NoError(t, wire.UnmarshalBE(&tok, bytes.NewReader(cookie)))
		if tok.Sig[len(tok.Sig)-1] != 0 {
			continue
		}

		payload, _, err := baker.Crack(bytes.TrimRight(cookie, "\x00"))
		require.NoError(t, err)
		assert.Equal(t, data, payload)
		return
	}
}
