package icq_legacy

import (
	"encoding/binary"
	"slices"
	"time"

	"github.com/patrickmn/go-cache"
)

const (
	// retransmitInterval is the time after which an unacknowledged packet is sent again.
	retransmitInterval = 5 * time.Second
	// maxTransmissions is how often a packet is sent before its session ends.
	maxTransmissions = 6
	// seenSeqLimit is the number of recent client sequence numbers kept per session.
	seenSeqLimit = 1024
	// lastServerSeqNum ends a session before its sequence numbers run out.
	// Clients disconnect on number 0xFFFF.
	lastServerSeqNum = 0xFF00
	// replyLifetime is how long the reply to a request without a session is
	// kept for repeated copies of that request.
	replyLifetime = 30 * time.Second
)

// pendingPacket is a server packet that the client has not acknowledged yet.
type pendingPacket struct {
	data     []byte
	sentAt   time.Time
	attempts int
}

// sentMessage is a message sent to a client in one or more packets.
type sentMessage struct {
	seqNums []uint16
	message LegacyOfflineMessage
}

// takesNoSequenceNumber reports whether the client handles a server command
// at once, without an acknowledgment and without counting its sequence number.
func takesNoSequenceNumber(command uint16) bool {
	switch command {
	case ICQLegacySrvAck, ICQLegacySrvSetOffline, ICQLegacySrvUserDepsList,
		ICQLegacySrvPasswordWrong, ICQLegacySrvNewUIN, ICQLegacySrvRegistrationFail,
		ICQLegacySrvNotConnected, ICQLegacySrvBusy:
		return true
	}
	return false
}

// tracksPackets reports whether packets to the client are sent again until it
// acknowledges them.
func (s *LegacySession) tracksPackets() bool {
	return s.Version >= ICQLegacyVersionV1 && s.Version <= ICQLegacyVersionV5
}

// trackSent keeps a sent packet until the client acknowledges it. The command
// and the sequence number have the same place in the server packets of versions
// 1 to 4 and another one in those of version 5.
func (s *LegacySession) trackSent(packet []byte, now time.Time) {
	command, seqNum := 2, 4
	if s.Version == ICQLegacyVersionV5 {
		command, seqNum = v5ServerCommandOffset, v5ServerSeqOffset
	}
	if !s.tracksPackets() || len(packet) < seqNum+2 {
		return
	}
	if takesNoSequenceNumber(binary.LittleEndian.Uint16(packet[command:])) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[uint16]*pendingPacket)
	}
	s.pending[binary.LittleEndian.Uint16(packet[seqNum:])] = &pendingPacket{data: packet, sentAt: now, attempts: 1}
}

// acknowledge drops the pending packet with the given sequence number.
func (s *LegacySession) acknowledge(seqNum uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, seqNum)
}

// takeDue returns the packets to send again now. The second result is false
// when a packet stayed unacknowledged after its last transmission or when the
// sequence numbers are used up.
func (s *LegacySession) takeDue(now time.Time) ([][]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tracksPackets() && s.SeqNumServer >= lastServerSeqNum {
		return nil, false
	}
	var due [][]byte
	for _, p := range s.pending {
		if now.Sub(p.sentAt) < retransmitInterval {
			continue
		}
		if p.attempts >= maxTransmissions {
			return nil, false
		}
		p.attempts++
		p.sentAt = now
		due = append(due, p.data)
	}
	return due, true
}

// sendMessage sends a message by calling send for its packets and keeps the
// message until the client has acknowledged all of them. The packets take their
// sequence numbers from the session.
func (s *LegacySession) sendMessage(message LegacyOfflineMessage, send func() error) error {
	s.mu.RLock()
	first := s.SeqNumServer
	s.mu.RUnlock()
	err := send()

	s.mu.Lock()
	defer s.mu.Unlock()
	sent := sentMessage{message: message}
	for seqNum := first; seqNum != s.SeqNumServer; seqNum++ {
		sent.seqNums = append(sent.seqNums, seqNum)
	}
	s.sentMessages = append(slices.DeleteFunc(s.sentMessages, func(m sentMessage) bool {
		return !s.isPendingLocked(m)
	}), sent)
	return err
}

// isPendingLocked reports whether a packet of the message is not acknowledged.
func (s *LegacySession) isPendingLocked(sent sentMessage) bool {
	return slices.ContainsFunc(sent.seqNums, func(seqNum uint16) bool {
		return s.pending[seqNum] != nil
	})
}

// takeUndelivered removes and returns the messages that the client has not
// acknowledged.
func (s *LegacySession) takeUndelivered() []LegacyOfflineMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	var messages []LegacyOfflineMessage
	for _, sent := range s.sentMessages {
		if s.isPendingLocked(sent) {
			messages = append(messages, sent.message)
		}
	}
	s.pending, s.sentMessages = nil, nil
	return messages
}

// markSeen records a client sequence number. It returns false when the number
// was already recorded, so the packet is a repetition.
func (s *LegacySession) markSeen(seqNum uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[seqNum]; ok {
		return false
	}
	if s.seen == nil {
		s.seen = make(map[uint16]struct{})
	}
	if len(s.seenOrder) >= seenSeqLimit {
		delete(s.seen, s.seenOrder[0])
		s.seenOrder = s.seenOrder[1:]
	}
	s.seen[seqNum] = struct{}{}
	s.seenOrder = append(s.seenOrder, seqNum)
	return true
}

// replyCache holds the replies to requests that come before the login, so that
// a repeated request gets the same reply without being executed again.
type replyCache struct {
	cache *cache.Cache
}

func newReplyCache() *replyCache {
	return &replyCache{cache: cache.New(replyLifetime, replyLifetime)}
}

// once executes a request and returns its reply. For a repeated key it returns
// the stored reply, or nil while the request is still being executed. A nil
// reply is not stored.
func (c *replyCache) once(key string, request func() []byte) []byte {
	if c.cache.Add(key, []byte(nil), cache.DefaultExpiration) != nil {
		stored, _ := c.cache.Get(key)
		reply, _ := stored.([]byte)
		return reply
	}
	reply := request()
	if reply == nil {
		c.cache.Delete(key)
		return nil
	}
	c.cache.SetDefault(key, reply)
	return reply
}
