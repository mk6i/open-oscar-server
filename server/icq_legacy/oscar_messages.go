package icq_legacy

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// oscarMessage converts a message of a legacy client for an OSCAR client. Types
// that OSCAR does not have become text or system messages. The result is false
// for a message that has no meaning for an OSCAR client.
func oscarMessage(msgType uint16, text string) (uint16, string, bool) {
	flag := msgType & multiRecipientFlag
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return 0, "", false
	}
	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 1, 4, 6, 7, 8, 9, 12, 13, 14, 19:
		return msgType | flag, text, true
	case 23:
		return ICQLegacyMsgServer | flag, broadcastText(fields), true
	case 99: // request for the details of the user, which has no readable text
		return 0, "", false
	case ICQLegacyMsgPlugin:
		text = pluginText(text)
	default:
		text = joinNonEmpty(fields, "\r\n")
	}
	return ICQLegacyMsgText | flag, text, text != ""
}

// CompleteMessage adds the fields that a legacy client needs to display a typed
// message and that OSCAR clients leave out. The details of the sender come from
// the profile. The text and the result are in the given code page.
func (s *ICQLegacyService) CompleteMessage(
	ctx context.Context, fromUIN uint32, charset encoding.Encoding, msgType uint16, text string,
) (uint16, string) {
	fields := strings.Split(text, fieldSeparator)
	flag := msgType & multiRecipientFlag
	switch msgType &^ multiRecipientFlag {
	case ICQLegacyMsgAuthReq:
		switch {
		case len(fields) > 5:
			return msgType, text
		case len(fields) == 5:
			return msgType, text + fieldSeparator
		}
		reason := joinNonEmpty(fields, " ")
		return msgType, s.senderDetails(ctx, fromUIN, charset) + fieldSeparator + reason
	case ICQLegacyMsgAdded:
		if len(fields) < 5 {
			return msgType, s.senderDetails(ctx, fromUIN, charset)
		}
	case ICQLegacyMsgBroadcast:
		if len(fields) == 4 {
			return msgType, s.senderDetails(ctx, fromUIN, charset) + fieldSeparator + text
		}
	case ICQLegacyMsgURL:
		if len(fields) < 2 {
			return ICQLegacyMsgText | flag, text
		}
	case ICQLegacyMsgWWP, ICQLegacyMsgEmailPager:
		if len(fields) < 6 {
			return ICQLegacyMsgText | flag, joinNonEmpty(fields, "\r\n")
		}
	}
	return msgType, text
}

func (s *ICQLegacyService) senderDetails(ctx context.Context, uin uint32, charset encoding.Encoding) string {
	sender, err := s.senderOf(ctx, uin)
	if err != nil && !errors.Is(err, state.ErrNoUser) {
		s.logger.Error("failed to get the details of a sender", "uin", uin, "err", err)
	}
	return detailsText(charset, s.shownUser(uin, sender))
}

func (s *ICQLegacyService) senderOf(ctx context.Context, uin uint32) (state.User, error) {
	name := s.nameOf(uin)
	if name.UIN() != 0 {
		return s.userFinder.FindByUIN(ctx, uin)
	}
	user, err := s.activeUser(ctx, name)
	if err != nil || user == nil {
		return state.User{}, err
	}
	return *user, nil
}

// offlineMessageStore has the methods with which OSCAR services access stored
// messages.
type offlineMessageStore interface {
	DeleteMessages(ctx context.Context, recip state.IdentScreenName) error
	RetrieveMessages(ctx context.Context, recip state.IdentScreenName) ([]state.OfflineMessage, error)
	SaveMessage(ctx context.Context, offlineMessage state.OfflineMessage) (int, error)
	SetOfflineMsgCount(ctx context.Context, screenName state.IdentScreenName, count int) error
}

// OSCARInbox gives OSCAR clients the stored messages of legacy clients in a form
// that they can display. Messages of OSCAR clients are not changed.
type OSCARInbox struct {
	offlineMessageStore
	charset encoding.Encoding
}

// NewOSCARInbox creates an OSCARInbox. The charset is the code page in which
// OSCAR clients expect ICQ messages.
func NewOSCARInbox(store offlineMessageStore, charset encoding.Encoding) *OSCARInbox {
	return &OSCARInbox{offlineMessageStore: store, charset: charset}
}

// RetrieveMessages returns the stored messages of a user.
func (o *OSCARInbox) RetrieveMessages(ctx context.Context, recip state.IdentScreenName) ([]state.OfflineMessage, error) {
	stored, err := o.offlineMessageStore.RetrieveMessages(ctx, recip)
	if err != nil {
		return nil, err
	}
	messages := make([]state.OfflineMessage, 0, len(stored))
	for _, msg := range stored {
		if o.convert(&msg.Message) {
			messages = append(messages, msg)
		}
	}
	return messages, nil
}

// convert changes a message of a legacy client, which is known by the name of
// its code page. The result is false when an OSCAR client can't display it.
func (o *OSCARInbox) convert(msg *wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) bool {
	from, ok := messageCharset(msg.TLVRestBlock)
	if !ok || msg.ChannelID != wire.ICBMChannelICQ {
		return true
	}
	at := slices.IndexFunc(msg.TLVList, func(tlv wire.TLV) bool { return tlv.Tag == wire.ICBMTLVData })
	if at < 0 {
		return true
	}
	msgType, text, err := parseICQMessage(msg.TLVList[at].Value)
	if err != nil {
		return true
	}
	if msgType, text, ok = oscarMessage(msgType, text); !ok {
		return false
	}
	uin := binary.LittleEndian.Uint32(msg.TLVList[at].Value)
	msg.TLVList = slices.Clone(msg.TLVList)
	msg.TLVList[at] = wire.NewTLVLE(wire.ICBMTLVData, wire.ICBMCh4Message{
		UIN:         uin,
		MessageType: uint8(msgType),
		Flags:       icqMessageFlags(msgType),
		Message:     convertMessage(from, o.charset, msgType, text),
	})
	for i, tlv := range msg.TLVList {
		if tlv.Tag == wire.ICBMTLVStore {
			msg.TLVList[i] = wire.NewTLVBE(wire.ICBMTLVStore, []byte{})
		}
	}
	return true
}
