package icq_legacy

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPacketQueue(t *testing.T) {
	slow := &net.UDPAddr{IP: net.IPv4(172, 28, 0, 31), Port: 4001}
	other := &net.UDPAddr{IP: net.IPv4(172, 28, 0, 31), Port: 4002}
	release := make(chan struct{})
	handled := make(chan byte, maxQueuedPackets+1)
	otherHandled := make(chan struct{})
	q := newPacketQueue(func(addr *net.UDPAddr, packet []byte) {
		if addr.Port == other.Port {
			close(otherHandled)
			return
		}
		<-release
		handled <- packet[0]
	})
	receive := func(ch <-chan struct{}) {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			require.Fail(t, "packet was not handled")
		}
	}

	accepted := 0
	for i := range 2 * maxQueuedPackets {
		if q.add(slow, []byte{byte(i)}) {
			accepted++
		}
	}
	assert.GreaterOrEqual(t, accepted, maxQueuedPackets)
	assert.LessOrEqual(t, accepted, maxQueuedPackets+1)

	assert.True(t, q.add(other, []byte{0}))
	receive(otherHandled)

	close(release)
	last := -1
	for range accepted {
		got := int(<-handled)
		assert.Greater(t, got, last)
		last = got
	}
	assert.Eventually(t, func() bool {
		q.mu.Lock()
		defer q.mu.Unlock()
		return len(q.waiting) == 0
	}, 5*time.Second, time.Millisecond)
}
