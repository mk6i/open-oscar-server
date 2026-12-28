package oscar

import (
	"context"
	"net"

	"github.com/stretchr/testify/mock"

	"github.com/mk6i/open-oscar-server/state"
)

// matchContext matches any instance of Context interface.
func matchContext() interface{} {
	return mock.MatchedBy(func(ctx any) bool {
		_, ok := ctx.(context.Context)
		return ok
	})
}

// noopRateLimitUpdater satisfies RateLimitUpdater without running the monitor.
type noopRateLimitUpdater struct{}

func (noopRateLimitUpdater) MonitorRateLimits(context.Context, *state.Session) {}

type fakeConn struct {
	net.Conn // embed the real connection
	local    net.Addr
	remote   net.Addr
}

func (f fakeConn) RemoteAddr() net.Addr { return f.remote }
