package icq_legacy

import (
	"context"
	"log/slog"
	"net"
	"strconv"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/stretchr/testify/mock"
	"golang.org/x/time/rate"
)

// testClientAddr is the address of the client in service tests.
var testClientAddr = &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4000}

// newUnlimitedLoginLimiter returns a login limiter that never refuses.
func newUnlimitedLoginLimiter() *IPRateLimiter {
	return NewIPRateLimiter(rate.Inf, 1)
}

// mockParams is a helper struct that centralizes mock function call parameters
// in one place for a table test
type mockParams struct {
	userManagerParams
	sessionRetrieverParams
	offlineMessageManagerParams
	icqUserFinderParams
}

// userManagerParams is a helper struct that contains mock parameters for
// UserManager methods
type userManagerParams struct {
	userParams
}

// userParams is the list of parameters passed at the mock
// UserManager.User call site
type userParams []struct {
	screenName state.IdentScreenName
	result     *state.User
	err        error
}

// sessionRetrieverParams is a helper struct that contains mock parameters for
// SessionRetriever methods
type sessionRetrieverParams struct {
	retrieveSessionParams
}

// retrieveSessionParams is the list of parameters passed at the mock
// SessionRetriever.RetrieveSession call site
type retrieveSessionParams []struct {
	screenName state.IdentScreenName
	result     *state.Session
}

// offlineMessageManagerParams is a helper struct that contains mock parameters for
// OfflineMessageManager methods
type offlineMessageManagerParams struct {
	retrieveMessagesParams
}

// retrieveMessagesParams is the list of parameters passed at the mock
// OfflineMessageManager.RetrieveMessages call site
type retrieveMessagesParams []struct {
	recip    state.IdentScreenName
	messages []state.OfflineMessage
	err      error
}

// icqUserFinderParams is a helper struct that contains mock parameters for
// ICQUserFinder methods
type icqUserFinderParams struct {
	findByICQEmailParams
	findByICQNameParams
}

// findByICQEmailParams is the list of parameters passed at the mock
// ICQUserFinder.FindByICQEmail call site
type findByICQEmailParams []struct {
	email  string
	result state.User
	err    error
}

// findByICQNameParams is the list of parameters passed at the mock
// ICQUserFinder.FindByICQName call site
type findByICQNameParams []struct {
	firstName string
	lastName  string
	nickName  string
	result    []state.User
	err       error
}

// newTestLegacySession creates a *LegacySession with configurable fields for
// use in table-driven tests. Fields not set remain at their zero values.
func newTestLegacySession(uin uint32, opts ...func(*LegacySession)) *LegacySession {
	legacySess := &LegacySession{
		UIN:  uin,
		Addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4000},
	}
	for _, opt := range opts {
		opt(legacySess)
	}
	return legacySess
}

// legacySessionOptVersion sets the protocol version on the legacy session.
func legacySessionOptVersion(version uint16) func(*LegacySession) {
	return func(s *LegacySession) {
		s.Version = version
	}
}

// legacySessionOptOSCARSess attaches an OSCAR session instance for tests that need Instance set.
func legacySessionOptOSCARSess(s *LegacySession) {
	oscarSess := state.NewSession()
	oscarSess.SetUIN(s.UIN)
	oscarSess.SetDisplayScreenName(state.DisplayScreenName(strconv.FormatUint(uint64(s.UIN), 10)))
	oscarSess.SetIdentScreenName(oscarSess.DisplayScreenName().IdentScreenName())
	s.Instance = oscarSess.AddInstance()
}

func newTestOSCARInstance(screenName state.DisplayScreenName) *state.SessionInstance {
	oscarSess := state.NewSession()
	oscarSess.SetDisplayScreenName(screenName)
	oscarSess.SetIdentScreenName(screenName.IdentScreenName())
	return oscarSess.AddInstance()
}

// legacySessionOptContactList sets the contact list on the legacy session.
func legacySessionOptContactList(contacts []uint32) func(*LegacySession) {
	return func(s *LegacySession) {
		s.ContactList = make([]uint32, len(contacts))
		copy(s.ContactList, contacts)
	}
}

// matchContext matches any instance of context.Context interface.
func matchContext() any {
	return mock.MatchedBy(func(ctx any) bool {
		_, ok := ctx.(context.Context)
		return ok
	})
}

// registerSession adds a session to the manager without a login.
func registerSession(mgr *LegacySessionManager, session *LegacySession) {
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	mgr.sessions[session.UIN] = session
	if session.Addr != nil {
		mgr.addrIndex[session.Addr.String()] = session
	}
}

// noopSessionRegistry satisfies SessionRegistry for tests that remove legacy sessions.
type noopSessionRegistry struct{}

func (noopSessionRegistry) RemoveSession(*state.Session) {}

// newTestLegacySessionManager returns a session manager without sessions.
func newTestLegacySessionManager() *LegacySessionManager {
	return NewLegacySessionManager(noopSessionRegistry{}, config.ICQLegacyConfig{}, slog.Default())
}

// testAuthSuccessInstance returns the OSCAR side of a new session.
func testAuthSuccessInstance() *state.SessionInstance {
	return newTestOSCARInstance(state.DisplayScreenName("100001"))
}
