package icq_legacy

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestRandomPartner(t *testing.T) {
	const group = 3
	tests := []struct {
		name    string
		change  func(petro, olena *LegacySession)
		blocked bool
		err     error
		want    bool
	}{
		{name: "available", want: true},
		{name: "other group", change: func(_, olena *LegacySession) {
			olena.setRandomChat(randomChat{available: true, group: 4})
		}},
		{name: "not available", change: func(_, olena *LegacySession) {
			setRandomGroup(olena, []byte{0xFF, 0xFF, 0xFF, 0xFF})
		}},
		{name: "contact", change: func(petro, _ *LegacySession) { petro.AddContacts([]uint32{testV5Olena}) }},
		{name: "hidden", change: func(_, olena *LegacySession) { olena.SetInvisibleList([]uint32{testV5Petro}) }},
		{name: "invisible", change: func(_, olena *LegacySession) { olena.SetStatus(ICQLegacyStatusInvisible) }},
		{name: "no direct connections", change: func(_, olena *LegacySession) { olena.SetDirectConnectionInfo(1, 1, 0, 1) }},
		{name: "2000a partner", change: func(_, olena *LegacySession) { olena.v5.family = v5Family2000a }},
		{name: "2000a searches", change: func(petro, _ *LegacySession) { petro.v5.family = v5Family2000a }},
		{name: "both 2000a", change: func(petro, olena *LegacySession) {
			petro.v5.family, olena.v5.family = v5Family2000a, v5Family2000a
		}, want: true},
		{name: "blocked", blocked: true},
		{name: "block not known", err: errors.New("database closed")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newV5Env(t)
			petro, olena := e.online(testV5Petro, v5Family99b), e.online(testV5Olena, v5Family98a)
			olena.SetDirectConnectionInfo(1, 1, 4, 4)
			for _, session := range []*LegacySession{petro, olena} {
				session.setRandomChat(randomChat{available: true, group: group})
			}
			if tt.change != nil {
				tt.change(petro, olena)
			}
			e.service.EXPECT().IsBlocked(mock.Anything, testV5Petro, testV5Olena).Return(tt.blocked, tt.err).Maybe()
			if tt.want {
				assert.Same(t, olena, e.v5.randomPartner(petro, group))
			} else {
				assert.Nil(t, e.v5.randomPartner(petro, group))
			}
		})
	}
}

func TestRandomChat(t *testing.T) {
	const partner = "ac 1c 01 7b d2 73 00 00 ac 1c 00 2d 04"
	t.Run("98a", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family98a), e.online(testV5Olena, v5Family98a)
		olena.SetDirectConnectionInfo(0x73d2, 0x2d001cac, 4, 4)
		e.service.EXPECT().IsBlocked(mock.Anything, testV5Petro, testV5Olena).Return(false, nil)
		e.request(olena, ICQLegacyCmdRandomSet, "03 00 00 00")
		e.request(petro, ICQLegacyCmdRandomFind, "03 00 00 00",
			v5Hex(ICQLegacySrvRandomFound, 0, 7, testV5Petro, "7b 87 01 00"+partner+"00 00 00 00 04 00 00 00"))
		e.request(petro, ICQLegacyCmdRandomFind, "04 00 00 00",
			v5Hex(ICQLegacySrvRandomFound, 0, 7, testV5Petro, strings.Repeat("00", 25)))
	})
	t.Run("2000a", func(t *testing.T) {
		e := newV5Env(t)
		petro, olena := e.online(testV5Petro, v5Family2000a), e.online(testV5Olena, v5Family2000a)
		olena.SetDirectConnectionInfo(0x73d2, 0x2d001cac, 7, 4)
		olena.v5.webPort, olena.v5.features = 80, 3
		e.service.EXPECT().IsBlocked(mock.Anything, testV5Petro, testV5Olena).Return(false, nil)
		// the group, then the login data as the client sends them
		e.request(olena, ICQLegacyCmdMetaUser, "58 07 03 00 00 00 03 00 ac 1c 00 27 9a 5c 00 00 ac 1c 00 27 04 07 00 "+
			"00 00 00 00 00 00 50 00 00 00 03 00 00 00")
		key := hex.EncodeToString(v5UINBody(e.v5.peerKey(testV5Petro, testV5Olena)))
		e.request(petro, ICQLegacyCmdMetaUser, "4e 07 03 00", v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro,
			"66 03 0a 7b 87 01 00 03 00"+partner+"07 00 00 00"+key+"50 00 00 00 03 00 00 00"))
		e.request(olena, ICQLegacyCmdMetaUser, "58 07 00 00")
		e.request(petro, ICQLegacyCmdMetaUser, "4e 07 03 00",
			v5Hex(ICQLegacySrvMetaUser, 0, 7, testV5Petro, "66 03 32"))
	})
}
