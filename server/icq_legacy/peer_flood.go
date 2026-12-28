package icq_legacy

import (
	"sync"
	"time"
)

// floodGuard delays frames to a client that blocks an address after too many
// frames. All frames of the relay come from one address, so this client would
// block the relay.
//
// The client counts in whole seconds and does not count a frame that comes 11 s
// or more after the one before. It blocks the address after six counted frames
// with an average interval of at most 5 s, or after five intervals of 0 s in a
// row. The counters last as long as the program runs.
type floodGuard struct {
	mu     sync.Mutex
	last   time.Time
	zeros  int // intervals of 0 s in a row
	strict bool
	// runs has the counters for each login, because a login may come from a
	// restarted program or from one that still has its old counters.
	runs    []floodRun
	session *LegacySession
}

type floodRun struct {
	frames int
	excess int // sum of the intervals minus 6 s for each frame
}

const (
	floodGap = 11100 * time.Millisecond // interval after which a frame is not counted
	// floodUncertain is an interval that the client may see as 11 s.
	floodUncertain = 9900 * time.Millisecond
	// floodSecond is an interval that the client sees as at least 1 s.
	floodSecond = 1200 * time.Millisecond
	// floodJitter is the uneven delay of the network that is allowed for.
	floodJitter    = 100 * time.Millisecond
	floodFirstFree = 159 // first build of version 4 without the filter
	// maxFloodRuns limits the counters that are kept.
	maxFloodRuns = 8
)

// needsFloodGuard reports whether a client has the filter. A strict client
// closes the connection at the first interval of 0 s.
func needsFloodGuard(session *LegacySession) (guard, strict bool) {
	session.mu.RLock()
	defer session.mu.RUnlock()
	strict = session.DCVersion == 3 && session.DCSubversion == 0x0101
	return strict || session.Version == ICQLegacyVersionV4 && session.DCVersion >= 4 && session.ClientBuild < floodFirstFree, strict
}

// seenSeconds is the shortest interval that the client may measure.
func seenSeconds(interval time.Duration) int {
	return max(int((interval-floodJitter)/time.Second), 0)
}

// reserve returns how long to wait before the next frame and counts it.
func (g *floodGuard) reserve(now time.Time, session *LegacySession) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	if session != g.session {
		g.session = session
		g.runs = append(g.runs, floodRun{})
		if len(g.runs) > maxFloodRuns {
			g.runs = g.runs[1:]
		}
	}
	at := now
	if at.Before(g.last) {
		at = g.last
	}
	at = at.Add(g.delay(at.Sub(g.last)))
	if interval := at.Sub(g.last); interval < floodGap {
		seconds := seenSeconds(interval)
		for i := range g.runs {
			g.runs[i].frames++
			g.runs[i].excess += seconds - 6
		}
		g.zeros++
		if seconds > 0 {
			g.zeros = 0
		}
	}
	g.last = at
	return at.Sub(now)
}

// delay returns the time to add to the interval since the last frame.
func (g *floodGuard) delay(interval time.Duration) time.Duration {
	if interval >= floodGap {
		return 0
	}
	seconds := seenSeconds(interval)
	if g.strict && seconds == 0 {
		return floodSecond - interval + g.delay(floodSecond)
	}
	blocks := interval >= floodUncertain || seconds == 0 && g.zeros+1 >= 5
	for _, run := range g.runs {
		blocks = blocks || run.frames+1 >= 6 && run.excess+seconds-6 < 0
	}
	if blocks {
		return floodGap + floodJitter - interval
	}
	return 0
}
