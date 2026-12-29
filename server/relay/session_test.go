package relay

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
)

// signedOn returns an instance of a session signed on as name.
func signedOn(name string) *state.SessionInstance {
	sess := state.NewSession()
	sess.SetIdentScreenName(state.NewIdentScreenName(name))
	return sess.AddInstance()
}

func Test_session_claim(t *testing.T) {
	offererIP := netip.MustParseAddr("203.0.113.1")
	recipientIP := netip.MustParseAddr("203.0.113.2")
	otherInstanceIP := netip.MustParseAddr("203.0.113.3")
	type arrival struct {
		ip        netip.Addr
		wantFirst bool
		wantErr   error
	}
	tests := []struct {
		name     string
		setup    func(sess *session)
		arrivals []arrival
	}{
		{
			name:     "the recipient, then the offerer",
			arrivals: []arrival{{ip: recipientIP, wantFirst: true}, {ip: offererIP}},
		},
		{
			name:     "the offerer can't arrive first",
			arrivals: []arrival{{ip: offererIP, wantErr: errOtherSide}},
		},
		{
			name: "the recipient can't fill the offerer's side",
			arrivals: []arrival{
				{ip: recipientIP, wantFirst: true},
				{ip: recipientIP, wantErr: errOtherSide},
				{ip: offererIP},
			},
		},
		{
			name: "a side after the pair",
			arrivals: []arrival{
				{ip: recipientIP, wantFirst: true},
				{ip: offererIP},
				{ip: offererIP, wantErr: errSessionFull},
			},
		},
		{
			name:  "the accept names the recipient's instance",
			setup: func(sess *session) { sess.markAccepted(otherInstanceIP) },
			arrivals: []arrival{
				{ip: recipientIP, wantErr: errOtherSide},
				{ip: otherInstanceIP, wantFirst: true},
			},
		},
		{
			name:     "an abandoned session",
			setup:    func(sess *session) { sess.abandon() },
			arrivals: []arrival{{ip: recipientIP, wantErr: errNoSession}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess := &session{
				offerer:      signedOn("offerer"),
				offererIP:    offererIP,
				recipientIPs: []netip.Addr{recipientIP, otherInstanceIP},
				acceptHeld:   make(chan struct{}),
				arrived:      make(chan struct{}),
				released:     make(chan struct{}),
			}
			if tt.setup != nil {
				tt.setup(sess)
			}
			for _, a := range tt.arrivals {
				conn, _ := net.Pipe()
				first, err := sess.claim(conn, a.ip)
				assert.ErrorIs(t, err, a.wantErr)
				assert.Equal(t, a.wantFirst, first)
			}
		})
	}
}

// A first side stands for the recipient only once the server holds the
// recipient's accept.
func Test_session_firstUser(t *testing.T) {
	offerer := state.NewIdentScreenName("offerer")
	recipient := state.NewIdentScreenName("recipient")
	recipientIP := netip.MustParseAddr("203.0.113.2")
	tests := []struct {
		name    string
		accepts int
		want    state.IdentScreenName
	}{
		{name: "without an accept", want: offerer},
		{name: "after the accept", accepts: 1, want: recipient},
		{name: "after a repeated accept", accepts: 2, want: recipient},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sess := &session{
				offerer:      signedOn("offerer"),
				recipient:    recipient,
				recipientIPs: []netip.Addr{recipientIP},
				acceptHeld:   make(chan struct{}),
			}
			assert.Equal(t, []state.IdentScreenName{offerer, recipient}, sess.users(), "an offer counts against both users")
			for range tt.accepts {
				sess.markAccepted(recipientIP)
			}

			conn, _ := net.Pipe()
			first, err := sess.claim(conn, recipientIP)
			require.NoError(t, err)
			require.True(t, first)
			assert.Equal(t, tt.want, sess.firstUser)
			if tt.want == offerer {
				assert.Equal(t, []state.IdentScreenName{offerer}, sess.users())
			} else {
				assert.Equal(t, []state.IdentScreenName{offerer, recipient}, sess.users())
			}
		})
	}
}

// A relay that ends after its offer was cancelled and the cookie offered again
// leaves the new offer registered.
func Test_registry_remove(t *testing.T) {
	instance := signedOn("offerer")
	cookie := [8]byte{1}
	newSession := func() *session {
		return &session{cookie: cookie, offerer: instance, recipient: state.NewIdentScreenName("recipient")}
	}
	r := newRegistry()
	older := newSession()
	require.NoError(t, r.reserve(older, time.Minute, defaultLimits))
	require.True(t, r.cancel(cookie))
	newer := newSession()
	require.NoError(t, r.reserve(newer, time.Minute, defaultLimits))

	r.remove(older)
	got, err := r.lookup(cookie)
	require.NoError(t, err)
	assert.Same(t, newer, got)

	r.remove(newer)
	_, err = r.lookup(cookie)
	assert.ErrorIs(t, err, errNoSession)
}
