package icq_legacy

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

const (
	// maxWatchedEmail is the longest email address of a signup watch in bytes.
	maxWatchedEmail = 255
	// maxDetailsField is the longest field of a details text in bytes.
	maxDetailsField = 64
)

var errInvalidEmail = errors.New("invalid email address")

// watchSignup stores the request of a user about a person who is not registered
// yet. The packet starts with the email address. This user is told about the
// registration, and with addMe the new user is asked to add this user.
func (h *BaseHandler) watchSignup(session *LegacySession, r *bodyReader, addMe bool) error {
	email := r.string()
	if r.failed {
		return errMalformedRequest
	}
	return h.service.SaveSignupWatch(context.Background(), session.UIN, email, addMe)
}

// handleSignupWatch carries out the requests 0x0474 and 0x047E, which have no
// reply. The own details that follow the address in 0x047E are not used, because
// the server knows them.
func (h *BaseHandler) handleSignupWatch(session *LegacySession, command uint16, data []byte) {
	if err := h.watchSignup(session, &bodyReader{data: data}, command == ICQLegacyCmdAddMeAtSignup); err != nil {
		h.logger.Info("signup watch refused", "uin", session.UIN, "err", err)
	}
}

// SaveSignupWatch stores the request of a user about the person with an email
// address that no user has published yet.
func (s *ICQLegacyService) SaveSignupWatch(ctx context.Context, uin uint32, email string, addMe bool) error {
	email = strings.TrimSpace(email)
	if !strings.Contains(email, "@") || len(email) > maxWatchedEmail {
		return errInvalidEmail
	}
	watch := state.ICQSignupWatch{Watcher: uin, Email: email, Notify: true, AddMe: addMe}
	return s.signupWatchStore.SaveICQSignupWatch(ctx, watch, s.timeNow())
}

// deliverSignupNotices sends the notices of the signup watches that uin made or
// that are about uin. Only legacy clients know these messages: the notice for a
// user without a legacy session waits until the client requests the stored
// messages. With store set, the client of uin is about to receive those.
func (s *ICQLegacyService) deliverSignupNotices(ctx context.Context, uin uint32, store bool) {
	matches, err := s.signupWatchStore.ICQSignupMatches(ctx, uin)
	if err != nil {
		s.logger.Error("failed to look up signup watches", "uin", uin, "err", err)
		return
	}
	for _, match := range matches {
		done, err := s.deliverSignupNotice(ctx, match, uin, store)
		if err != nil {
			s.logger.Error("failed to deliver signup notice", "watcher", match.Watcher, "registered", match.Registered, "err", err)
		}
		if !done.Notify && !done.AddMe {
			continue
		}
		if err := s.signupWatchStore.EndICQSignupWatch(ctx, done); err != nil {
			s.logger.Error("failed to end signup watch", "watcher", match.Watcher, "err", err)
		}
	}
}

// deliverSignupNotice sends the notices of one signup watch. The returned watch
// has those parts set that are done.
func (s *ICQLegacyService) deliverSignupNotice(ctx context.Context, match state.ICQSignupWatch, uin uint32, store bool) (state.ICQSignupWatch, error) {
	done := state.ICQSignupWatch{Watcher: match.Watcher, Email: match.Email}
	rel, err := s.relationshipFetcher.Relationship(ctx, uinScreenName(match.Watcher), uinScreenName(match.Registered))
	if err != nil {
		return done, err
	}
	if rel.BlocksYou || rel.YouBlock {
		return match, nil
	}

	send := func(from, to uint32, msgType uint16) (bool, error) {
		session := s.legacySessionManager.GetSession(to)
		stored := store && to == uin
		if !stored && (session == nil || session.Instance == nil) {
			return false, nil
		}
		sender, err := s.userFinder.FindByUIN(ctx, from)
		if err != nil {
			return false, err
		}
		charset := s.charsetFor(ctx, to)
		msg := LegacyOfflineMessage{
			FromUIN: from, ToUIN: to, Timestamp: s.timeNow(), MsgType: msgType, Message: detailsText(charset, sender),
		}
		if stored {
			return true, s.storeMessage(ctx, msg)
		}
		return session.Instance.RelayMessageToInstance(icqMessageToClient(msg, storeOption(charset, s.charset))) == state.SessSendOK, nil
	}

	if match.Notify {
		if done.Notify, err = send(match.Registered, match.Watcher, ICQLegacyMsgRegistered); err != nil {
			done.Notify = false
			return done, err
		}
	}
	if match.AddMe {
		if done.AddMe, err = send(match.Watcher, match.Registered, ICQLegacyMsgAddMe); err != nil {
			done.AddMe = false
			return done, err
		}
	}
	return done, nil
}

// icqMessageToClient returns a message in the form in which the session of the
// recipient receives messages from OSCAR. The option names the code page.
func icqMessageToClient(msg LegacyOfflineMessage, option wire.TLV) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{FoodGroup: wire.ICBM, SubGroup: wire.ICBMChannelMsgToClient},
		Body: wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
			ChannelID:   wire.ICBMChannelICQ,
			TLVUserInfo: wire.TLVUserInfo{ScreenName: uinScreenName(msg.FromUIN).String()},
			TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
				wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
					UIN:         msg.FromUIN,
					MessageType: uint8(msg.MsgType),
					Flags:       icqMessageFlags(msg.MsgType),
					Message:     msg.Message,
				}),
				option,
			}},
		},
	}
}

// detailsText returns the details of a user as the fields of a message: nick,
// first name, last name, email and 1 if everyone may add the user, otherwise 0.
func detailsText(charset encoding.Encoding, user state.User) string {
	basic := user.ICQInfo.Basic
	email, mayAdd := "", "1"
	if basic.PublishEmail {
		email = basic.EmailAddress
	}
	if user.ICQInfo.Permissions.AuthRequired {
		mayAdd = "0"
	}
	fields := []string{basic.Nickname, basic.FirstName, basic.LastName, email}
	for i, field := range fields {
		fields[i] = cutText(encodeLegacyField(charset, field), maxDetailsField)
	}
	return strings.Join(append(fields, mayAdd), fieldSeparator)
}
