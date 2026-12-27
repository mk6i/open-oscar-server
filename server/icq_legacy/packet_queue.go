package icq_legacy

import (
	"net"
	"net/netip"
	"sync"
)

// maxQueuedPackets is the number of packets that wait for one client. Further
// packets are dropped, and the client sends them again.
const maxQueuedPackets = 64

// packetQueue handles the packets of one address one after another, because
// clients send requests that change the same data without waiting for replies.
// Packets of different addresses are handled at the same time.
type packetQueue struct {
	mu      sync.Mutex
	waiting map[netip.AddrPort][][]byte
	handle  func(addr *net.UDPAddr, packet []byte)
}

func newPacketQueue(handle func(addr *net.UDPAddr, packet []byte)) *packetQueue {
	return &packetQueue{waiting: make(map[netip.AddrPort][][]byte), handle: handle}
}

// add queues a packet and returns false when too many packets of its address
// are waiting.
func (q *packetQueue) add(addr *net.UDPAddr, packet []byte) bool {
	key := addr.AddrPort()
	q.mu.Lock()
	defer q.mu.Unlock()
	waiting, busy := q.waiting[key]
	if len(waiting) >= maxQueuedPackets {
		return false
	}
	q.waiting[key] = append(waiting, packet)
	if !busy {
		go q.run(key, addr)
	}
	return true
}

// run handles the packets of an address until none is left.
func (q *packetQueue) run(key netip.AddrPort, addr *net.UDPAddr) {
	for {
		q.mu.Lock()
		waiting := q.waiting[key]
		if len(waiting) == 0 {
			delete(q.waiting, key)
			q.mu.Unlock()
			return
		}
		q.waiting[key] = waiting[1:]
		q.mu.Unlock()
		q.handle(addr, waiting[0])
	}
}
