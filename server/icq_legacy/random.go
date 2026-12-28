package icq_legacy

import (
	"context"
	"math/rand/v2"
)

// noRandomChat is the group of a user who is not available for random chat.
const noRandomChat uint32 = 0xFFFFFFFF

// randomChat is the random chat group in which a user can be found.
type randomChat struct {
	available bool
	group     uint32
}

// setRandomChat makes the user available for random chat in a group. The client
// repeats this after every login.
func (s *LegacySession) setRandomChat(chat randomChat) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.randomChat = chat
}

func (s *LegacySession) isInRandomGroup(group uint32) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.randomChat == randomChat{available: true, group: group}
}

// setRandomGroup carries out the request 0x0564, which names the group in which
// the user wants to be found.
func setRandomGroup(session *LegacySession, data []byte) {
	r := bodyReader{data: data}
	if group := r.uint32(); !r.failed {
		session.setRandomChat(randomChat{available: group != noRandomChat, group: group})
	}
}

// randomPartner returns a random user of a random chat group, or nil if there is
// none. The client connects to the partner directly and refuses one from its own
// contact list. The 2000a client requests the details of the partner in a form of
// its own, so it finds only users of the same client, and other clients do not
// find them.
func (h *BaseHandler) randomPartner(session *LegacySession, group uint32) *LegacySession {
	is2000a := session.v5Client().family == v5Family2000a
	candidates := h.sessions.GetAllSessions()
	rand.Shuffle(len(candidates), func(i, j int) {
		candidates[i], candidates[j] = candidates[j], candidates[i]
	})
	for _, partner := range candidates {
		if partner == session || !partner.isInRandomGroup(group) || session.IsContact(partner.UIN) ||
			partner.v5Client().family == v5Family2000a != is2000a ||
			h.sessions.directPeer(partner.UIN, session.Version) != partner ||
			!h.sessions.isVisibleTo(partner, session.UIN) {
			continue
		}
		blocked, err := h.service.IsBlocked(context.Background(), session.UIN, partner.UIN)
		if err != nil {
			h.logger.Error("failed to check a random chat partner", "uin", session.UIN, "partner", partner.UIN, "err", err)
			continue
		}
		if !blocked {
			return partner
		}
	}
	return nil
}
