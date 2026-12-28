package icq_legacy

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

// Limits of the input fields for the data of an ActiveList in the host program
// and the clients, in bytes.
const (
	activeListMaxTitle        = 20
	activeListMaxHomepage     = 100
	activeListMaxShort        = 80
	activeListMaxRequirements = 100
)

var (
	errWrongPassword = errors.New("wrong password")
	errNoActiveLists = errors.New("this server has no ActiveLists")
)

// RegisterActiveList creates an ActiveList for an owner who gives the password
// of their own account, and returns its number. A request that is repeated before
// the first login of the host returns the same number.
func (s *ICQLegacyService) RegisterActiveList(ctx context.Context, addr *net.UDPAddr, req ActiveListRegistration) (uint32, error) {
	if s.activeListStore == nil {
		return 0, errNoActiveLists
	}
	if !s.registrationEnabled {
		return 0, errRegistrationDisabled
	}
	if ok, err := s.ValidateCredentials(ctx, addr, req.Owner, req.OwnerPassword); err != nil {
		return 0, err
	} else if !ok {
		return 0, errWrongPassword
	}

	s.registration.Lock()
	defer s.registration.Unlock()
	key := fmt.Sprintf("%s/%d/%d", addr.IP, req.Owner, req.Random)
	uin, err := s.activeListStore.ICQActiveListByRegistration(ctx, key)
	if err != nil {
		return 0, err
	}
	if uin != 0 {
		if ok, err := s.activeListStore.CheckICQActiveListPassword(ctx, uin, req.Password); err != nil {
			return 0, err
		} else if ok {
			return uin, nil
		}
	}
	if uin, err = s.nextFreeUIN(ctx, s.lastUIN); err != nil {
		return 0, err
	}
	if err := s.activeListStore.CreateICQActiveList(ctx, uin, req.Owner, req.Password, key, s.timeNow()); err != nil {
		return 0, err
	}
	s.lastUIN = uin
	s.logger.Info("registered new ActiveList", "list", uin, "owner", req.Owner)
	return uin, nil
}

// CheckActiveListPassword reports whether a password is that of an ActiveList,
// for a host at addr. The attempts count as logins, like those of
// ValidateCredentials.
func (s *ICQLegacyService) CheckActiveListPassword(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (bool, error) {
	if s.activeListStore == nil || !s.allowLogin(ctx, addr, uin) {
		return false, nil
	}
	ok, err := s.activeListStore.CheckICQActiveListPassword(ctx, uin, password)
	if ok {
		s.passedChecks.SetDefault(passedCheckKey(addr, uin), struct{}{})
	}
	return ok, err
}

// LoginActiveList checks the login of the host of an ActiveList. The result is
// nil when it is refused.
func (s *ICQLegacyService) LoginActiveList(ctx context.Context, addr *net.UDPAddr, uin uint32, password string) (*state.ICQActiveList, error) {
	if s.activeListStore == nil || (!s.takePassedCheck(addr, uin) && !s.allowLogin(ctx, addr, uin)) {
		return nil, nil
	}
	if ok, err := s.activeListStore.CheckICQActiveListPassword(ctx, uin, password); err != nil || !ok {
		return nil, err
	}
	if err := s.activeListStore.ICQActiveListRegistered(ctx, uin); err != nil {
		return nil, err
	}
	return s.ActiveList(ctx, uin)
}

// ActiveList returns the directory entry of an ActiveList, or nil when there is
// no such list.
func (s *ICQLegacyService) ActiveList(ctx context.Context, uin uint32) (*state.ICQActiveList, error) {
	if s.activeListStore == nil {
		return nil, nil
	}
	list, err := s.activeListStore.ICQActiveList(ctx, uin)
	if errors.Is(err, state.ErrNoICQActiveList) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &list, nil
}

// SearchActiveLists returns the ActiveLists that meet all conditions.
func (s *ICQLegacyService) SearchActiveLists(ctx context.Context, search state.ICQActiveListSearch) ([]state.ICQActiveList, error) {
	if s.activeListStore == nil {
		return nil, nil
	}
	return s.activeListStore.SearchICQActiveLists(ctx, search)
}

// UpdateActiveList changes the directory entry of an ActiveList.
func (s *ICQLegacyService) UpdateActiveList(ctx context.Context, uin uint32, change func(list *state.ICQActiveList)) error {
	if s.activeListStore == nil {
		return errNoActiveLists
	}
	s.activeListUpdate.Lock()
	defer s.activeListUpdate.Unlock()
	list, err := s.activeListStore.ICQActiveList(ctx, uin)
	if err != nil {
		return err
	}
	change(&list)
	return s.activeListStore.SaveICQActiveList(ctx, list)
}

// SetActiveListPassword changes the password of an ActiveList.
func (s *ICQLegacyService) SetActiveListPassword(ctx context.Context, uin uint32, password string) error {
	if s.activeListStore == nil {
		return errNoActiveLists
	}
	return s.activeListStore.SetICQActiveListPassword(ctx, uin, password)
}

// DeleteActiveList removes an ActiveList. Its number is not used again.
func (s *ICQLegacyService) DeleteActiveList(ctx context.Context, uin uint32) error {
	if s.activeListStore == nil {
		return errNoActiveLists
	}
	return s.activeListStore.DeleteICQActiveList(ctx, uin)
}

// SendActiveListAnswer sends a user the answer of an ActiveList to a request for
// membership: an authorization or a refusal with a text in the given code page.
// It is stored for a user who has no legacy client online.
func (s *ICQLegacyService) SendActiveListAnswer(ctx context.Context, list, to uint32, msgType uint16, text string, charset encoding.Encoding) error {
	if _, err := s.userFinder.FindByUIN(ctx, to); err != nil {
		return err
	}
	entry, err := s.ActiveList(ctx, list)
	if err != nil {
		return err
	}
	if entry == nil {
		return state.ErrNoICQActiveList
	}
	rel, err := s.relationshipFetcher.Relationship(ctx, uinScreenName(to), uinScreenName(list))
	if err != nil {
		return err
	}
	if rel.YouBlock {
		return nil
	}
	target := s.charsetFor(ctx, to)
	msg := LegacyOfflineMessage{
		FromUIN: list, ToUIN: to, Timestamp: s.timeNow(), MsgType: msgType,
		Message: convertMessage(charset, target, msgType, text),
	}
	if session := s.legacySessionManager.GetSession(to); session != nil && session.Instance != nil {
		if session.Instance.RelayMessageToInstance(icqMessageToClient(msg, storeOption(target, s.charset))) == state.SessSendOK {
			return nil
		}
	}
	return s.storeMessageOf(ctx, entry.Owner, msg)
}

// storedSender returns the sender of a stored message: the ActiveList that the
// message names when the account under which it was stored owns the list, or else
// that account.
func (s *ICQLegacyService) storedSender(ctx context.Context, account, named uint32) uint32 {
	if named == account {
		return account
	}
	list, err := s.ActiveList(ctx, named)
	if err != nil {
		s.logger.Error("failed to look up the sender of a message", "uin", named, "err", err)
	}
	if list == nil || list.Owner != account {
		return account
	}
	return named
}
