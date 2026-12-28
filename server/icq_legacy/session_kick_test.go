package icq_legacy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLegacySessionManager_Kick(t *testing.T) {
	e := newV3Env(t, false)
	const localIP, port = 0x1f001cac, 41357
	var kicked, expired []uint32
	e.sessions.SetOnKicked(func(session *LegacySession) { kicked = append(kicked, session.UIN) })
	e.sessions.SetOnSessionExpired(func(session *LegacySession) { expired = append(expired, session.UIN) })

	first := e.online(testV3Taras, 0)
	first.SetDirectConnectionInfo(port, localIP, 3, 4)
	e.sessions.Kick(testV3Taras)
	e.sessions.Kick(testV3Taras)
	assert.Equal(t, []uint32{testV3Taras}, kicked)
	assert.Equal(t, []uint32{testV3Taras}, expired)
	assert.False(t, e.sessions.refusesReturn(testV3Taras, localIP, port), "nobody is online")

	second := e.online(testV3Taras, 0)
	second.SetDirectConnectionInfo(5000, 0x20001cac, 3, 4)
	assert.False(t, e.sessions.refusesReturn(testV3Taras, 0x21001cac, 6000), "another client")
	for range maxDisplacedRefusals {
		assert.True(t, e.sessions.refusesReturn(testV3Taras, localIP, port))
	}
	assert.False(t, e.sessions.refusesReturn(testV3Taras, localIP, port), "the user logs in again")
}
