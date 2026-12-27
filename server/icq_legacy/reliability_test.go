package icq_legacy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestLegacySession_retransmission(t *testing.T) {
	start := time.Now()
	message := buildV1Packet(ICQLegacySrvSysMsgOnline, 0, v1MessageBody(100001, legacyMessage{1, "hi"}))
	newSession := func() *LegacySession {
		return &LegacySession{UIN: 100002, Version: ICQLegacyVersionV1}
	}

	t.Run("sent again until acknowledged", func(t *testing.T) {
		s := newSession()
		s.trackSent(message, start)
		due, alive := s.takeDue(start.Add(retransmitInterval - time.Second))
		assert.Empty(t, due)
		assert.True(t, alive)

		due, alive = s.takeDue(start.Add(retransmitInterval))
		assert.Equal(t, [][]byte{message}, due)
		assert.True(t, alive)

		s.acknowledge(0)
		due, _ = s.takeDue(start.Add(2 * retransmitInterval))
		assert.Empty(t, due)
	})

	t.Run("session ends after the last transmission", func(t *testing.T) {
		s := newSession()
		original := LegacyOfflineMessage{FromUIN: 100001, ToUIN: 100002, MsgType: 1, Message: "hi"}
		assert.NoError(t, s.sendMessage(original, func() error {
			s.trackSent(message, start)
			s.NextServerSeqNum()
			return nil
		}))
		for i := 1; i < maxTransmissions; i++ {
			due, alive := s.takeDue(start.Add(time.Duration(i) * retransmitInterval))
			assert.Len(t, due, 1)
			assert.True(t, alive)
		}
		_, alive := s.takeDue(start.Add(maxTransmissions * retransmitInterval))
		assert.False(t, alive)

		assert.Equal(t, []LegacyOfflineMessage{original}, s.takeUndelivered())
		assert.Empty(t, s.takeUndelivered())
	})

	t.Run("a message is undelivered until all its packets are acknowledged", func(t *testing.T) {
		s := newSession()
		original := LegacyOfflineMessage{FromUIN: 100001, ToUIN: 100002, MsgType: 1, Message: "long"}
		assert.NoError(t, s.sendMessage(original, func() error {
			for range 2 {
				s.trackSent(buildV1Packet(ICQLegacySrvSysMsgOnline, s.NextServerSeqNum(), nil), start)
			}
			return nil
		}))
		s.acknowledge(0)
		assert.Equal(t, []LegacyOfflineMessage{original}, s.takeUndelivered())
	})

	t.Run("an acknowledged message is delivered", func(t *testing.T) {
		s := newSession()
		assert.NoError(t, s.sendMessage(LegacyOfflineMessage{}, func() error {
			s.trackSent(message, start)
			s.NextServerSeqNum()
			return nil
		}))
		s.acknowledge(0)
		assert.Empty(t, s.takeUndelivered())
	})

	t.Run("session ends before the sequence numbers run out", func(t *testing.T) {
		s := newSession()
		s.SeqNumServer = lastServerSeqNum
		_, alive := s.takeDue(start)
		assert.False(t, alive)
	})

	t.Run("packets without a sequence number are not tracked", func(t *testing.T) {
		s := newSession()
		s.trackSent(buildV1Packet(ICQLegacySrvAck, 7, nil), start)
		due, _ := s.takeDue(start.Add(retransmitInterval))
		assert.Empty(t, due)
	})
}

func TestLegacySession_markSeen(t *testing.T) {
	s := &LegacySession{}
	assert.True(t, s.markSeen(1))
	assert.True(t, s.markSeen(3))
	assert.False(t, s.markSeen(1))
	for i := range seenSeqLimit {
		assert.True(t, s.markSeen(uint16(100+i)))
	}
	assert.True(t, s.markSeen(1))
}
