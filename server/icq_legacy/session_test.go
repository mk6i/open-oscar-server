package icq_legacy

import (
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
)

func TestLegacySessionManager_AddressIndex(t *testing.T) {
	addrX := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4000}
	addrY := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 4001}
	const uinA, uinB = uint32(1000), uint32(2000)

	newInstance := func() *state.SessionInstance {
		return state.NewSession().AddInstance()
	}

	tests := []struct {
		name string
		// run performs the session operations and returns the session expected
		// to hold addrX afterwards, or nil if none should.
		run          func(t *testing.T, m *LegacySessionManager) *LegacySession
		wantNotified []uint32
		wantOnline   []uint32
	}{
		{
			name: "login from an address held by another UIN replaces that session",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				_, err := m.CreateSession(uinA, addrX, ICQLegacyVersionV5, newInstance())
				require.NoError(t, err)
				b, err := m.CreateSession(uinB, addrX, ICQLegacyVersionV5, newInstance())
				require.NoError(t, err)
				return b
			},
			wantNotified: []uint32{uinA},
			wantOnline:   []uint32{uinB},
		},
		{
			name: "pending session from an address held by another UIN replaces that session",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				_, err := m.CreateSession(uinA, addrX, ICQLegacyVersionV4, newInstance())
				require.NoError(t, err)
				b, err := m.CreatePendingSession(uinB, addrX, ICQLegacyVersionV4)
				require.NoError(t, err)
				return b
			},
			wantNotified: []uint32{uinA},
			wantOnline:   []uint32{uinB},
		},
		{
			name: "attach at an address held by another UIN replaces that session",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				_, err := m.CreateSession(uinA, addrX, ICQLegacyVersionV4, newInstance())
				require.NoError(t, err)
				_, err = m.CreatePendingSession(uinB, addrY, ICQLegacyVersionV4)
				require.NoError(t, err)
				b, err := m.AttachOSCARSession(uinB, addrX, newInstance())
				require.NoError(t, err)
				assert.Nil(t, m.GetSessionByAddr(addrY))
				return b
			},
			wantNotified: []uint32{uinA},
			wantOnline:   []uint32{uinB},
		},
		{
			name: "displaced pending session is not reported offline",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				_, err := m.CreatePendingSession(uinA, addrX, ICQLegacyVersionV4)
				require.NoError(t, err)
				b, err := m.CreateSession(uinB, addrX, ICQLegacyVersionV4, newInstance())
				require.NoError(t, err)
				return b
			},
			wantOnline: []uint32{uinB},
		},
		{
			name: "expired pending session is not reported offline",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				pending, err := m.CreatePendingSession(uinA, addrX, ICQLegacyVersionV4)
				require.NoError(t, err)
				pending.LastActivity = time.Now().Add(-time.Hour)
				assert.Equal(t, 1, m.CleanupExpired())
				return nil
			},
		},
		{
			name: "login from a new address frees the old address",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				_, err := m.CreateSession(uinA, addrX, ICQLegacyVersionV5, newInstance())
				require.NoError(t, err)
				a, err := m.CreateSession(uinA, addrY, ICQLegacyVersionV5, newInstance())
				require.NoError(t, err)
				assert.Equal(t, a, m.GetSessionByAddr(addrY))
				return nil
			},
			wantOnline: []uint32{uinA},
		},
		{
			name: "expired session does not remove the login that replaced it",
			run: func(t *testing.T, m *LegacySessionManager) *LegacySession {
				old, err := m.CreateSession(uinA, addrX, ICQLegacyVersionV5, newInstance())
				require.NoError(t, err)
				old.LastActivity = time.Now().Add(-time.Hour)

				var replacement *LegacySession
				m.SetOnSessionExpired(func(s *LegacySession) {
					// the user logs in again while contacts are being notified
					replacement, err = m.CreateSession(uinA, addrX, ICQLegacyVersionV5, newInstance())
					require.NoError(t, err)
				})
				assert.Equal(t, 0, m.CleanupExpired())
				return replacement
			},
			wantOnline: []uint32{uinA},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewLegacySessionManager(noopSessionRegistry{}, config.ICQLegacyConfig{SessionTimeout: time.Minute}, slog.Default())
			var notified []uint32
			m.SetOnSessionExpired(func(s *LegacySession) {
				notified = append(notified, s.UIN)
			})

			wantAtX := tt.run(t, m)

			assert.Equal(t, wantAtX, m.GetSessionByAddr(addrX))
			assert.Equal(t, tt.wantNotified, notified)
			var online []uint32
			for _, s := range m.GetAllSessions() {
				online = append(online, s.UIN)
			}
			assert.ElementsMatch(t, tt.wantOnline, online)
			if wantAtX != nil {
				assert.Equal(t, wantAtX, m.GetSession(wantAtX.UIN))
			}
		})
	}
}
