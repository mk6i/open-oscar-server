package icq_legacy

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/mk6i/open-oscar-server/state"
)

// GroupwareAccount reports whether a user has to change the password and whether
// the user may send broadcasts.
func (s *ICQLegacyService) GroupwareAccount(ctx context.Context, uin uint32) (mustChangePassword, canBroadcast bool, err error) {
	user, err := s.userManager.User(ctx, s.nameOf(uin))
	if err != nil || user == nil {
		return false, false, err
	}
	return user.ICQInfo.MustChangePassword, user.ICQInfo.CanBroadcast && s.broadcastEnabled, nil
}

// StoreBroadcast stores a broadcast and returns it with its time.
func (s *ICQLegacyService) StoreBroadcast(ctx context.Context, broadcast state.ICQBroadcast) (state.ICQBroadcast, error) {
	return s.broadcastStore.SaveICQBroadcast(ctx, broadcast)
}

// BroadcastsAfter returns the oldest stored broadcasts to a user after a time, at
// most limit.
func (s *ICQLegacyService) BroadcastsAfter(ctx context.Context, uin uint32, after time.Time, limit int) ([]state.ICQBroadcast, error) {
	if !s.broadcastEnabled {
		return nil, nil
	}
	return s.broadcastStore.ICQBroadcastsAfter(ctx, uin, after, limit)
}

// BroadcastReceivers returns the sessions of the online users who get a
// broadcast: all or the members of its department, without the sender.
func (s *ICQLegacyService) BroadcastReceivers(ctx context.Context, broadcast state.ICQBroadcast) ([]*LegacySession, error) {
	var members []uint32
	if broadcast.Department != 0 {
		var err error
		if members, err = s.broadcastStore.ICQDepartmentMembers(ctx, broadcast.Department); err != nil {
			return nil, fmt.Errorf("getting the members of a department: %w", err)
		}
	}
	return slices.DeleteFunc(s.legacySessionManager.GetAllSessions(), func(session *LegacySession) bool {
		return session.UIN == broadcast.Sender || session.Instance == nil || session.isPresenceHeld() ||
			broadcast.Department != 0 && !slices.Contains(members, session.UIN)
	}), nil
}
