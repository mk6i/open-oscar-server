package relay

import (
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// signIn signs name in from ip. The session is real, so messages relayed to
// it can be read back.
func signIn(sessionRetriever *mockSessionRetriever, name, ip string) *state.SessionInstance {
	sess := state.NewSession()
	ident := state.NewIdentScreenName(name)
	sess.SetIdentScreenName(ident)
	instance := sess.AddInstance()
	addr := netip.AddrPortFrom(netip.MustParseAddr(ip), 5190)
	instance.SetRemoteAddr(&addr)
	sessionRetriever.EXPECT().RetrieveSession(ident).Return(sess).Maybe()
	return instance
}

func newTestServer(sessionRetriever SessionRetriever, logger *slog.Logger) *Server {
	srv := NewServer(nil, netip.MustParseAddr("192.0.2.7"), 4443, logger, sessionRetriever)
	srv.headerWait = 100 * time.Millisecond
	return srv
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// directOffer has the fields AIM 5.9 sends in a direct proposal.
func directOffer(cookie [8]byte, capability [16]byte) wire.ICBMCh2Fragment {
	frag := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessagePropose, Cookie: cookie, Capability: capability}
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsSeqNum, uint16(1)))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequestHostChk, []byte{}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRdvIP, []byte{10, 0, 0, 5}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsIPXOR, []byte{245, 255, 255, 250}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, []byte{10, 0, 0, 5}))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPort, uint16(4000)))
	frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsPortXOR, ^uint16(4000)))
	return frag
}

func assertServerAddress(t *testing.T, frag wire.ICBMCh2Fragment) {
	t.Helper()
	requester, _ := frag.Bytes(wire.ICBMRdvTLVTagsRequesterIP)
	verified, _ := frag.Bytes(wire.ICBMRdvTLVTagsVerifiedIP)
	port, _ := frag.Uint16BE(wire.ICBMRdvTLVTagsPort)
	assert.Equal(t, []byte{192, 0, 2, 7}, requester)
	assert.Equal(t, []byte{192, 0, 2, 7}, verified)
	assert.Equal(t, uint16(4443), port)
	assert.False(t, frag.HasTag(wire.ICBMRdvTLVTagsRdvIP))
	assert.False(t, frag.HasTag(wire.ICBMRdvTLVTagsIPXOR))
	assert.False(t, frag.HasTag(wire.ICBMRdvTLVTagsPortXOR))
	assert.False(t, frag.HasTag(wire.ICBMRdvTLVTagsUseARS))
}

func TestServer_BrokerRendezvous(t *testing.T) {
	tests := []struct {
		name       string
		capability [16]byte
	}{
		{name: "Direct IM", capability: wire.CapDirectICBM},
		{name: "Send File", capability: wire.CapFileTransfer},
		{name: "Get File", capability: wire.CapFileSharing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			signIn(sessionRetriever, "recipient", "203.0.113.2")
			logs := bytes.Buffer{}
			srv := newTestServer(sessionRetriever, slog.New(slog.NewTextHandler(&logs, nil)))
			cookie := [8]byte{1}

			got, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, tt.capability))
			require.True(t, ok)

			assertServerAddress(t, got)
			assert.True(t, got.HasTag(wire.ICBMRdvTLVTagsRequestHostChk))
			seq, _ := got.Uint16BE(wire.ICBMRdvTLVTagsSeqNum)
			assert.Equal(t, uint16(1), seq)
			assert.Contains(t, logs.String(), `tags_in="000a 000f 0002 0016 0003 0005 0017"`)
			assert.Contains(t, logs.String(), `tags_out="000a 000f 0003 0005 0004"`)

			sess, err := srv.registry.lookup(cookie)
			require.NoError(t, err)
			assert.Equal(t, netip.MustParseAddr("203.0.113.1"), sess.offererIP)
			assert.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.2")}, sess.recipientIPs)
		})
	}
}

func TestServer_BrokerRendezvous_passThrough(t *testing.T) {
	withARS := directOffer([8]byte{2}, wire.CapDirectICBM)
	withARS.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsUseARS, []byte{}))
	secondOffer := directOffer([8]byte{3}, wire.CapDirectICBM)
	secondOffer.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsSeqNum, uint16(2)))
	accept := directOffer([8]byte{4}, wire.CapDirectICBM)
	accept.Type = wire.ICBMRdvMessageAccept

	tests := []struct {
		name string
		frag wire.ICBMCh2Fragment
	}{
		{name: "room invite", frag: directOffer([8]byte{5}, wire.CapChat)},
		{name: "voice", frag: directOffer([8]byte{6}, wire.CapVoiceChat)},
		{name: "an offer that uses the proxy", frag: withARS},
		{name: "a later offer", frag: secondOffer},
		{name: "an accept", frag: accept},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			srv := newTestServer(sessionRetriever, discardLogger())
			offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
			_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), tt.frag)
			assert.False(t, ok)
			_, err := srv.registry.lookup(tt.frag.Cookie)
			assert.ErrorIs(t, err, errNoSession)
		})
	}
}

func TestServer_BrokerRendezvous_cookieInUse(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	signIn(sessionRetriever, "recipient", "203.0.113.2")
	cookie := [8]byte{7}

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)
	_, ok = srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	assert.False(t, ok)
}

// An accept can't tell an offerer's second offer under a cookie from its
// first, so the second ends the session.
func TestServer_BrokerRendezvous_secondOffer(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
	cookie := [8]byte{11}
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapFileTransfer))
	require.True(t, ok)

	connectToMe := directOffer(cookie, wire.CapFileTransfer)
	connectToMe.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsSeqNum, uint16(2)))
	_, ok = srv.BrokerRendezvous(recipient, state.NewIdentScreenName("offerer"), connectToMe)
	assert.False(t, ok)
	_, err := srv.registry.lookup(cookie)
	require.NoError(t, err, "the recipient's proposal leaves the session")

	_, ok = srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapFileTransfer))
	assert.False(t, ok)
	accept := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie, Capability: wire.CapFileTransfer}
	assert.False(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept))
	sess, _ := srv.registry.find(netip.MustParseAddr("203.0.113.2"), true)
	assert.Nil(t, sess)
}

func TestServer_BrokerRendezvous_cancel(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
	cookie := [8]byte{8}

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	cancel := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageCancel, Cookie: cookie, Capability: wire.CapDirectICBM}
	_, ok = srv.BrokerRendezvous(recipient, state.NewIdentScreenName("offerer"), cancel)
	assert.False(t, ok)
	_, err := srv.registry.lookup(cookie)
	assert.ErrorIs(t, err, errNoSession)
}

// AIM 5.9 declines with a client error, code 3, and sends no cancel.
func TestServer_RefuseRendezvous(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	signIn(sessionRetriever, "recipient", "203.0.113.2")
	cookie := [8]byte{0x23, 0xc2, 0xab, 0x7a, 0x47, 0x17}

	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)

	srv.RefuseRendezvous(binary.BigEndian.Uint64(cookie[:]))
	_, err := srv.registry.lookup(cookie)
	assert.ErrorIs(t, err, errNoSession)
}

func TestServer_HoldRendezvous(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
	elsewhere := recipient.Session().AddInstance()
	addr := netip.AddrPortFrom(netip.MustParseAddr("203.0.113.3"), 5190)
	elsewhere.SetRemoteAddr(&addr)
	cookie := [8]byte{9}
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
	require.True(t, ok)
	accept := func(cookie [8]byte, capability [16]byte) wire.ICBMCh2Fragment {
		return wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie, Capability: capability}
	}

	assert.False(t, srv.HoldRendezvous(offerer, recipient.IdentScreenName(), accept(cookie, wire.CapDirectICBM)), "only the recipient's accept is held")
	assert.False(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept([8]byte{10}, wire.CapDirectICBM)), "no session")
	assert.False(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageCancel, Cookie: cookie}))
	assert.False(t, srv.HoldRendezvous(recipient, state.NewIdentScreenName("someone"), accept(cookie, wire.CapDirectICBM)), "sent to someone other than the offerer")
	assert.False(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept(cookie, wire.CapFileSharing)), "accepts another kind of offer")
	assert.True(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept(cookie, wire.CapDirectICBM)))
	assert.True(t, srv.HoldRendezvous(recipient, offerer.IdentScreenName(), accept(cookie, [16]byte{})), "an accept with no capability")

	sess, err := srv.registry.lookup(cookie)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.2")}, sess.recipientIPs, "the instance that accepted dials")
}

// A stranger who reserves a cookie first doesn't get the accept meant for
// another offer that uses it.
func TestServer_HoldRendezvous_cookieTaken(t *testing.T) {
	tests := []struct {
		name       string
		to         string
		capability [16]byte
	}{
		{name: "a copy of a friend's offer", to: "friend", capability: wire.CapDirectICBM},
		{name: "another kind of offer from the stranger", to: "stranger", capability: wire.CapFileSharing},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sessionRetriever := newMockSessionRetriever(t)
			srv := newTestServer(sessionRetriever, discardLogger())
			stranger := signIn(sessionRetriever, "stranger", "203.0.113.66")
			signIn(sessionRetriever, "friend", "203.0.113.1")
			recipient := signIn(sessionRetriever, "recipient", "203.0.113.2")
			cookie := [8]byte{12}
			_, ok := srv.BrokerRendezvous(stranger, state.NewIdentScreenName("recipient"), directOffer(cookie, wire.CapDirectICBM))
			require.True(t, ok)

			accept := wire.ICBMCh2Fragment{Type: wire.ICBMRdvMessageAccept, Cookie: cookie, Capability: tt.capability}
			assert.False(t, srv.HoldRendezvous(recipient, state.NewIdentScreenName(tt.to), accept))
			sess, _ := srv.registry.find(netip.MustParseAddr("203.0.113.2"), true)
			assert.Nil(t, sess)
		})
	}
}

func TestServer_BrokerRendezvous_expiry(t *testing.T) {
	sessionRetriever := newMockSessionRetriever(t)
	srv := newTestServer(sessionRetriever, discardLogger())
	srv.acceptTimeout = 10 * time.Millisecond
	offerer := signIn(sessionRetriever, "offerer", "203.0.113.1")
	sessionRetriever.EXPECT().RetrieveSession(state.NewIdentScreenName("recipient")).Return(nil)
	_, ok := srv.BrokerRendezvous(offerer, state.NewIdentScreenName("recipient"), directOffer([8]byte{11}, wire.CapDirectICBM))
	require.True(t, ok)

	require.Eventually(t, func() bool {
		_, err := srv.registry.lookup([8]byte{11})
		return err != nil
	}, time.Second, 2*time.Millisecond)
}
