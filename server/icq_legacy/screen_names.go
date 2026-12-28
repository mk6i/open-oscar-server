package icq_legacy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"sync"

	"github.com/mk6i/open-oscar-server/state"
)

// ScreenNameNumberStore stores the numbers under which legacy clients see users
// who have a screen name.
type ScreenNameNumberStore interface {
	ICQScreenNameNumbers(ctx context.Context) (map[uint32]state.IdentScreenName, error)
	// AssignICQNumber returns the number of a screen name. A new one is taken from
	// the range first to last. The result is state.ErrNoUser for a name without an
	// account.
	AssignICQNumber(ctx context.Context, screenName state.IdentScreenName, first, last uint32) (uint32, error)
}

// ScreenNames translates between numbers, the only names that legacy clients
// know, and screen names. A nil *ScreenNames knows only the users whose screen
// name is a number.
type ScreenNames struct {
	store       ScreenNameNumberStore
	first, last uint32 // range of new numbers
	logger      *slog.Logger

	mu     sync.RWMutex
	byUIN  map[uint32]state.IdentScreenName
	byName map[state.IdentScreenName]uint32
}

// NewScreenNames loads the assigned numbers. New ones are taken from the range
// first to last, or none if last is 0.
func NewScreenNames(ctx context.Context, store ScreenNameNumberStore, first, last uint32, logger *slog.Logger) (*ScreenNames, error) {
	byUIN, err := store.ICQScreenNameNumbers(ctx)
	if err != nil {
		return nil, fmt.Errorf("loading the numbers of screen names: %w", err)
	}
	n := &ScreenNames{
		store: store, first: first, last: last, logger: logger,
		byUIN: maps.Clone(byUIN), byName: make(map[state.IdentScreenName]uint32, len(byUIN)),
	}
	for uin, name := range byUIN {
		n.byName[name] = uin
	}
	return n, nil
}

// Assigned reports whether a number stands for a screen name.
func (n *ScreenNames) Assigned(uin uint32) bool {
	if n == nil {
		return false
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, ok := n.byUIN[uin]
	return ok
}

// nameOf returns the screen name of the user with a number.
func (n *ScreenNames) nameOf(uin uint32) state.IdentScreenName {
	if n != nil {
		n.mu.RLock()
		defer n.mu.RUnlock()
		if name, ok := n.byUIN[uin]; ok {
			return name
		}
	}
	return uinScreenName(uin)
}

// namesOf returns the screen names of the users with these numbers.
func (n *ScreenNames) namesOf(uins []uint32) []state.IdentScreenName {
	names := make([]state.IdentScreenName, 0, len(uins))
	for _, uin := range uins {
		names = append(names, n.nameOf(uin))
	}
	return names
}

// numberOf returns the number of a user, or 0 for a user without one.
func (n *ScreenNames) numberOf(name state.IdentScreenName) uint32 {
	if uin, ok := parseUIN(name.String()); ok {
		return uin
	}
	if n == nil {
		return 0
	}
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.byName[name]
}

// assign is numberOf that gives a user without a number a new one. The result is
// 0 when there is none left or the user has no account.
func (n *ScreenNames) assign(ctx context.Context, name state.IdentScreenName) uint32 {
	uin := n.numberOf(name)
	if uin != 0 || n == nil || n.last == 0 || name.String() == "" {
		return uin
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if uin, ok := n.byName[name]; ok {
		return uin
	}
	uin, err := n.store.AssignICQNumber(ctx, name, n.first, n.last)
	if errors.Is(err, state.ErrNoUser) {
		return 0
	}
	if err != nil {
		n.logger.Error("failed to assign a number to a screen name", "screen_name", name, "err", err)
		return 0
	}
	n.byUIN[uin], n.byName[name] = name, uin
	return uin
}

// afterRange returns the first number behind the range of new numbers, or the
// number itself when it is not in that range.
func (n *ScreenNames) afterRange(uin uint32) uint32 {
	if n != nil && uin >= n.first && uin <= n.last {
		return n.last + 1
	}
	return uin
}

// uinScreenName returns the screen name of a user whose screen name is a number.
func uinScreenName(uin uint32) state.IdentScreenName {
	return state.NewIdentScreenName(strconv.FormatUint(uint64(uin), 10))
}

// GuardAccounts returns createAccount for all names except the numbers that
// stand for a screen name. For these the result is state.ErrDupUser.
func (n *ScreenNames) GuardAccounts(createAccount state.CreateAccountFunc) state.CreateAccountFunc {
	return func(ctx context.Context, screenName state.DisplayScreenName, password string) error {
		if n.Assigned(screenName.IdentScreenName().UIN()) {
			return state.ErrDupUser
		}
		return createAccount(ctx, screenName, password)
	}
}

// findAIMUser returns the user whose screen name is the given one, or nil. A user
// without a number gets one.
func (s *ICQLegacyService) findAIMUser(ctx context.Context, screenName string) (*state.User, error) {
	name := state.NewIdentScreenName(screenName)
	if name.String() == "" || name.UIN() != 0 || !isASCII(screenName) {
		return nil, nil
	}
	user, err := s.activeUser(ctx, name)
	if errors.Is(err, state.ErrNoUser) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("finding a user by screen name: %w", err)
	}
	if user == nil || s.legacySessionManager.assignNumber(ctx, name) == 0 {
		return nil, nil
	}
	return user, nil
}

// isExactNickname reports whether a criterion compares the whole nickname with a
// text without wildcards.
func isExactNickname(c state.ICQDirectoryCriterion) bool {
	if c.Field != state.ICQDirectoryNickname {
		return false
	}
	return c.Match == state.ICQDirectoryIs || c.Match == state.ICQDirectoryPattern && !strings.Contains(c.Value, "*")
}
