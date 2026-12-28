package foodgroup

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"

	"github.com/patrickmn/go-cache"
	"golang.org/x/net/html"
	"golang.org/x/text/encoding"
)

const (
	evilDelta         = uint16(100)
	evilDeltaAnon     = uint16(30)
	warningDecayPct   = -50
	rateDecayInterval = 5 * time.Minute
	// maxClientErrInfoLen is the longest ErrInfo, in bytes, that ClientErr
	// relays
	maxClientErrInfoLen = 8192
)

// NewICBMService returns a new instance of ICBMService.
func NewICBMService(bartItemManager BARTItemManager, messageRelayer MessageRelayer, offlineMessageSaver OfflineMessageManager, relationshipFetcher RelationshipFetcher, sessionRetriever SessionRetriever, userManager UserManager, feedbagManager FeedbagManager, contactPreAuthorizer ContactPreAuthorizer, arsRecipientLinker ARSRecipientLinker, snacRateLimits wire.SNACRateLimits, legacyCharset encoding.Encoding, logger *slog.Logger) *ICBMService {
	return &ICBMService{
		relationshipFetcher:   relationshipFetcher,
		buddyBroadcaster:      newBuddyNotifier(bartItemManager, relationshipFetcher, messageRelayer, sessionRetriever),
		messageRelayer:        messageRelayer,
		offlineMessageSaver:   offlineMessageSaver,
		offlineMessageManager: offlineMessageSaver,
		userManager:           userManager,
		feedbagManager:        feedbagManager,
		contactPreAuthorizer:  contactPreAuthorizer,
		arsRecipientLinker:    arsRecipientLinker,
		timeNow:               time.Now,
		sessionRetriever:      sessionRetriever,
		snacRateLimits:        snacRateLimits,
		legacyCharset:         legacyCharset,
		convoTracker:          newConvoTracker(),
		logger:                logger,
		interval:              rateDecayInterval,
		forwardICQAuthEvents: func(ctx context.Context, sender state.IdentScreenName, recipient state.IdentScreenName, authMsg wire.ICBMCh4Message) error {
			return errors.New("forwardICQAuthEvents not implemented")
		},
	}
}

// ICBMService provides functionality for the ICBM food group, which is
// responsible for sending and receiving instant messages and associated
// functionality such as warning, typing events, etc.
type ICBMService struct {
	relationshipFetcher   RelationshipFetcher
	buddyBroadcaster      buddyBroadcaster
	messageRelayer        MessageRelayer
	offlineMessageSaver   OfflineMessageManager
	userManager           UserManager
	feedbagManager        FeedbagManager
	contactPreAuthorizer  ContactPreAuthorizer
	timeNow               func() time.Time
	sessionRetriever      SessionRetriever
	snacRateLimits        wire.SNACRateLimits
	legacyCharset         encoding.Encoding
	convoTracker          *convoTracker
	logger                *slog.Logger
	interval              time.Duration
	offlineMessageManager OfflineMessageManager
	rendezvousBroker      RendezvousBroker
	arsRecipientLinker    ARSRecipientLinker
	forwardICQAuthEvents  func(ctx context.Context, sender state.IdentScreenName, recipient state.IdentScreenName, authMsg wire.ICBMCh4Message) error
}

// BridgeFeedbagService enables the ICBMService to forward legacy ICQ events to
// the ICBM service.
func (s *ICBMService) BridgeFeedbagService(service *FeedbagService) {
	s.forwardICQAuthEvents = service.ForwardICQAuthEvents
}

// ParameterQuery returns ICBM service parameters.
func (s *ICBMService) ParameterQuery(_ context.Context, inFrame wire.SNACFrame) wire.SNACMessage {
	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMParameterReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x04_0x05_ICBMParameterReply{
			MaxSlots:             100,
			ICBMFlags:            3,
			MaxIncomingICBMLen:   512,
			MaxSourceEvil:        999,
			MaxDestinationEvil:   999,
			MinInterICBMInterval: 0,
		},
	}
}

// SetRendezvousBroker hands rendezvous messages to broker before they're
// relayed.
func (s *ICBMService) SetRendezvousBroker(broker RendezvousBroker) {
	s.rendezvousBroker = broker
}

// ChannelMsgToHost relays the instant message SNAC wire.ICBMChannelMsgToHost
// from the sender to the intended recipient. It returns wire.ICBMHostAck if
// the wire.ICBMChannelMsgToHost message contains a request acknowledgement
// flag.
func (s *ICBMService) ChannelMsgToHost(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
	recip := state.NewIdentScreenName(inBody.ScreenName)

	rel, err := s.relationshipFetcher.Relationship(ctx, instance.IdentScreenName(), recip)
	if err != nil {
		return nil, err
	}

	switch {
	case rel.BlocksYou:
		return newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
	case rel.YouBlock:
		return newICBMErr(inFrame.RequestID, wire.ErrorCodeInLocalPermitDeny), nil
	}

	recipSess := s.sessionRetriever.RetrieveSession(recip)
	if recipSess == nil {
		// check for TLV that indicates that the message should be saved offline.
		// For AIM 6/7, this is only set if the sender has the recipient on
		// their buddy list and they've seen them online at least once.
		if _, saveOffline := inBody.Bytes(wire.ICBMTLVStore); !saveOffline {
			return newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
		}
		if inBody.ChannelID != wire.ICBMChannelIM && inBody.ChannelID != wire.ICBMChannelICQ {
			s.logger.Info("offline ICBM flag set for unsupported channel",
				"channel", inBody.ChannelID,
				"client_id", instance.ClientID())
			return newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
		}
		canSend, err := s.canSendOfflineMessage(ctx, inBody)
		if err != nil {
			return nil, err
		}
		if !canSend {
			return newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
		}
		msg, err := s.sendOfflineMessage(ctx, instance, inFrame, inBody)
		if errors.Is(err, state.ErrNoUser) {
			return newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
		}
		return msg, err
	}

	if inBody.ChannelID == wire.ICBMChannelICQ {
		if b, ok := inBody.Bytes(wire.ICBMTLVData); ok {
			authMsg := wire.ICBMCh4Message{}
			if err = wire.UnmarshalLE(&authMsg, bytes.NewReader(b)); err != nil {
				return nil, fmt.Errorf("failed to unmarshal ICBM authMsg: %w", err)
			}
			if authMsg.MessageType == wire.ICBMMsgTypeAuthReq ||
				authMsg.MessageType == wire.ICBMMsgTypeAuthDeny ||
				authMsg.MessageType == wire.ICBMMsgTypeAuthOK ||
				authMsg.MessageType == wire.ICBMMsgTypeAdded {
				if recipSess.UsesFeedbag() {
					return nil, s.forwardICQAuthEvents(ctx, instance.IdentScreenName(), recipSess.IdentScreenName(), authMsg)
				} else if authMsg.MessageType == wire.ICBMMsgTypeAuthOK {
					if err := s.contactPreAuthorizer.RecordPreAuth(ctx, instance.IdentScreenName(), recipSess.IdentScreenName()); err != nil {
						return nil, fmt.Errorf("RecordPreAuth: %w", err)
					}
				}
			}
		}
	}

	clientIM := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
		Cookie:       inBody.Cookie,
		ChannelID:    inBody.ChannelID,
		TLVUserInfo:  instance.Session().TLVUserInfo(),
		TLVRestBlock: wire.TLVRestBlock{},
	}

	for _, tlv := range inBody.TLVList {
		if tlv.Tag == wire.ICBMTLVRequestHostAck {
			// Exclude this TLV, because its presence breaks chat invitations
			// on macOS client v4.0.9.
			continue
		}
		if tlv.Tag == wire.ICBMTLVStore {
			// Strip the store message directive.
			continue
		}
		if tlv.Tag == wire.ICBMTLVSendTime {
			// Only the server stamps a send time, and only on a message replayed
			// out of the offline store. Forwarding the sender's would let them
			// pass a live message off as a stored one and date it at will.
			continue
		}
		if clientIM.ChannelID == wire.ICBMChannelRendezvous && tlv.Tag == wire.ICBMTLVData {
			if tlv, err = s.rendezvousTLV(instance, recip, tlv); err != nil {
				if errors.Is(err, errRendezvousHeld) {
					return nil, nil
				}
				return nil, fmt.Errorf("rendezvousTLV: %w", err)
			}
		}
		// Strip HTML from ICQ messages if recipient doesn't support XHTML.
		// AIM clients send HTML formatted messages that should be preserved.
		if instance.UIN() > 0 &&
			(clientIM.ChannelID == wire.ICBMChannelIM || clientIM.ChannelID == wire.ICBMChannelMIME) &&
			tlv.Tag == wire.ICBMTLVAOLIMData {
			if !recipSess.HasCap(wire.CapXHTMLIM) {
				if transformedTLV, err := stripHTMLFromICBMTLV(tlv); err == nil {
					tlv = transformedTLV
				}
			}
		}

		if tlv.Tag == wire.ICBMTLVAOLIMData && recipSess.UIN() != 0 &&
			(clientIM.ChannelID == wire.ICBMChannelIM || clientIM.ChannelID == wire.ICBMChannelMIME) {
			if transcoded, err := transcodeICQMessage(s.legacyCharset, recipSess.HasCap(wire.CapUTF8Messages), tlv); err != nil {
				s.logger.WarnContext(ctx, "unable to transcode message", "recipient", recipSess.IdentScreenName(), "err", err)
			} else {
				tlv = transcoded
			}
		}

		clientIM.Append(tlv)
	}

	if instance.TypingEventsEnabled() && (inBody.ChannelID == wire.ICBMChannelIM || inBody.ChannelID == wire.ICBMChannelMIME) {
		// tell the receiver that we want to receive their typing events
		clientIM.Append(wire.NewTLVBE(wire.ICBMTLVWantEvents, []byte{}))
	}

	if recipSess.Inactive() {
		s.messageRelayer.RelayToScreenName(ctx, recipSess.IdentScreenName(), wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMChannelMsgToClient,
				RequestID: wire.ReqIDFromServer,
			},
			Body: clientIM,
		})
	} else {
		s.messageRelayer.RelayToScreenNameActiveOnly(ctx, recipSess.IdentScreenName(), wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMChannelMsgToClient,
				RequestID: wire.ReqIDFromServer,
			},
			Body: clientIM,
		})
	}

	s.convoTracker.trackConvo(time.Now(), instance.IdentScreenName(), recipSess.IdentScreenName())

	if _, requestedConfirmation := inBody.Bytes(wire.ICBMTLVRequestHostAck); !requestedConfirmation {
		// don't ack message
		return nil, nil
	}

	// ack message back to sender
	return &wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMHostAck,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x04_0x0C_ICBMHostAck{
			Cookie:     inBody.Cookie,
			ChannelID:  inBody.ChannelID,
			ScreenName: inBody.ScreenName,
		},
	}, nil
}

// transcodeICQMessage recodes the ICQ message into Unicode or the fallback encoding
// depending on the recipient's Unicode support. Recode ASCII/Latin-1 containing
// non ASCII/Latin-1 bytes into Unicode; Recode Unicode into the fallback encoding
// if the recipient does not support Unicode.
func transcodeICQMessage(enc encoding.Encoding, recipUnicode bool, tlv wire.TLV) (wire.TLV, error) {
	var frags []wire.ICBMCh1Fragment
	if err := wire.UnmarshalBE(&frags, bytes.NewReader(tlv.Value)); err != nil {
		return tlv, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
	}

	msgIndex := slices.IndexFunc(frags, func(frg wire.ICBMCh1Fragment) bool {
		return frg.ID == 1
	})
	if msgIndex == -1 {
		return tlv, fmt.Errorf("unable to find ICBM fragment #1")
	}

	msg := wire.ICBMCh1Message{}
	err := wire.UnmarshalBE(&msg, bytes.NewReader(frags[msgIndex].Payload))
	if err != nil {
		return tlv, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
	}

	if msg.Charset == wire.ICBMMessageEncodingUnicode {
		if recipUnicode {
			return tlv, nil
		}
		frags, err = transcodeFromUnicode(enc, msg.Text)
		if err != nil {
			return wire.TLV{}, err
		}
		return wire.NewTLVBE(tlv.Tag, frags), nil
	}

	if wire.AllASCII(string(msg.Text)) || !recipUnicode {
		return tlv, nil
	}

	frags, err = transcodeToUnicode(enc, msg.Text)
	if err != nil {
		return wire.TLV{}, err
	}

	return wire.NewTLVBE(tlv.Tag, frags), nil
}

// transcodeFromUnicode encodes UCS-2BE text into enc. Characters enc cannot
// represent become '?'.
func transcodeFromUnicode(enc encoding.Encoding, msg []byte) ([]wire.ICBMCh1Fragment, error) {
	text, err := encodeLegacy(enc, wire.DecodeUCS2BE(msg))
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
	}

	frags, err := wire.ICBMFragmentListASCII(string(text))
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
	}
	return frags, nil
}

func encodeLegacy(enc encoding.Encoding, text string) ([]byte, error) {
	encoded, err := encoding.ReplaceUnsupported(enc.NewEncoder()).Bytes([]byte(text))
	if err != nil {
		return nil, err
	}
	// ReplaceUnsupported substitutes the non-printing ASCII SUB character.
	return bytes.ReplaceAll(encoded, []byte{encoding.ASCIISub}, []byte{'?'}), nil
}

// transcodeToUnicode decodes ASCII/Latin-1 tagged text into a UCS-2BE fragment.
// Text that is already valid UTF-8 is kept as is: clients that write UTF-8 (mICQ
// and climm in a UTF-8 terminal, for one) tag it ASCII, and decoding it from enc
// would garble every non-ASCII character ("пишу" -> "РїРёС€Сѓ"). Legacy 8-bit
// text with non-ASCII bytes is almost never valid UTF-8, so it still goes
// through enc.
func transcodeToUnicode(enc encoding.Encoding, msg []byte) ([]wire.ICBMCh1Fragment, error) {
	text := msg
	if !utf8.Valid(msg) {
		decoded, err := enc.NewDecoder().Bytes(msg)
		if err != nil {
			return nil, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
		}
		text = decoded
	}

	frags, err := wire.ICBMFragmentListUnicode(string(text))
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal ICBM message: %w", err)
	}
	return frags, nil
}

// canSendOfflineMessage returns true if the user can send an offline message.
//
//	For ICQ users, always return true. Todo: Check ICQ recipient's preferences.
//
//	For AIM users, only return false if the recipient has specifically opted out
//	of receiving offline messages or they do not have a stored buddy list.
func (s *ICBMService) canSendOfflineMessage(ctx context.Context, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (bool, error) {
	bag, err := s.feedbagManager.Feedbag(ctx, state.NewIdentScreenName(inBody.ScreenName))
	if err != nil {
		return false, fmt.Errorf("get feedbag failed: %w", err)
	}

	for _, item := range bag {
		if item.ClassID == wire.FeedbagClassIdBuddyPrefs {
			// wire.BuddyPref defaults AcceptOfflineIM to true when the bit is
			// absent, matching AIM 6.0+ behavior: the preference did not exist
			// prior to AIM 6, so users who never ran a capable client are
			// assumed to accept stored offline messages.
			return wire.BuddyPref(item.TLVList, wire.FeedbagBuddyPrefsAcceptOfflineIM), nil
		}
	}

	return true, nil
}

func (s *ICBMService) sendOfflineMessage(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x06_ICBMChannelMsgToHost) (*wire.SNACMessage, error) {
	recip := state.NewIdentScreenName(inBody.ScreenName)

	offlineMsg := state.OfflineMessage{
		Message:   inBody,
		Recipient: recip,
		Sender:    instance.IdentScreenName(),
		Sent:      s.timeNow().UTC(),
	}
	if _, err := s.offlineMessageSaver.SaveMessage(ctx, offlineMsg); err != nil {
		if errors.Is(err, state.ErrOfflineInboxFull) {
			return newICBMErr(
				inFrame.RequestID,
				wire.ErrorCodeNotLoggedOn,
				wire.NewTLVBE(wire.ErrorTLVErrorSubcode, wire.ICBMSubErrOfflineIMExceedMax),
			), nil
		}
		return nil, fmt.Errorf("save ICBM offline message failed: %w", err)
	}

	if _, requestedConfirmation := inBody.Bytes(wire.ICBMTLVRequestHostAck); requestedConfirmation {
		// ack message back to sender
		return &wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMHostAck,
				RequestID: inFrame.RequestID,
			},
			Body: wire.SNAC_0x04_0x0C_ICBMHostAck{
				Cookie:     inBody.Cookie,
				ChannelID:  inBody.ChannelID,
				ScreenName: inBody.ScreenName,
			},
		}, nil
	}
	return nil, nil
}

// errRendezvousHeld means a rendezvous message goes no further.
var errRendezvousHeld = errors.New("rendezvous message held")

// rendezvousTLV returns the rendezvous data to relay to the recipient.
func (s *ICBMService) rendezvousTLV(instance *state.SessionInstance, recip state.IdentScreenName, tlv wire.TLV) (wire.TLV, error) {
	frag := wire.ICBMCh2Fragment{}
	if err := wire.UnmarshalBE(&frag, bytes.NewReader(tlv.Value)); err != nil {
		return tlv, fmt.Errorf("wire.UnmarshalBE: %w", err)
	}
	if frag.HasTag(wire.ICBMRdvTLVTagsUseARS) {
		if frag.Type != wire.ICBMRdvMessagePropose {
			return tlv, nil
		}
		// the proposal sends the recipient to a proxy session, which only the
		// server's own ARS can vouch for
		if !s.arsRecipientLinker.LinkARSRecipient(instance, recip, frag) {
			return tlv, errRendezvousHeld
		}
		if s.rendezvousBroker != nil {
			// The clients have moved this rendezvous to ARS, which carries it
			// instead of the broker. Ending the broker's session for the
			// cookie keeps it from holding the ARS session's accepts.
			s.rendezvousBroker.RefuseRendezvous(binary.BigEndian.Uint64(frag.Cookie[:]))
		}
		// the sender holds an ARS session: RequesterIP and RdvIP carry the
		// proxy's IP and Port carries the PIN, which the recipient needs
		// unchanged to join it
		return tlv, nil
	}
	if s.rendezvousBroker != nil {
		if s.rendezvousBroker.HoldRendezvous(instance, recip, frag) {
			return tlv, errRendezvousHeld
		}
		if rewritten, ok := s.rendezvousBroker.BrokerRendezvous(instance, recip, frag); ok {
			return wire.NewTLVBE(tlv.Tag, rewritten), nil
		}
	}
	return addExternalIP(instance, tlv)
}

// addExternalIP appends the client's IP address to the TLV if it's an ICBM
// rendezvous proposal/accept message.
func addExternalIP(instance *state.SessionInstance, tlv wire.TLV) (wire.TLV, error) {
	frag := wire.ICBMCh2Fragment{}
	if err := wire.UnmarshalBE(&frag, bytes.NewReader(tlv.Value)); err != nil {
		return tlv, fmt.Errorf("wire.UnmarshalBE: %w", err)
	}
	if frag.Type != wire.ICBMRdvMessagePropose {
		return tlv, nil
	}
	if frag.HasTag(wire.ICBMRdvTLVTagsRequesterIP) && instance.RemoteAddr() != nil && instance.RemoteAddr().Addr().Is4() {
		ip := instance.RemoteAddr().Addr()
		// replace the IP set by the client with the actual IP seen by the
		// server. unlike AOL's original behavior, this allows NATed clients
		// to use rendezvous by replacing their LAN IP with the correct
		// external IP.
		frag.Set(wire.NewTLVBE(wire.ICBMRdvTLVTagsRequesterIP, ip.AsSlice()))
		// append the client's IP as seen by the server. the recipient uses
		// this to verify that the sender's claimed IP matches what the server
		// detects. although redundant since we override the requester IP
		// above, it remains required for client compatibility.
		frag.Append(wire.NewTLVBE(wire.ICBMRdvTLVTagsVerifiedIP, ip.AsSlice()))
		return wire.NewTLVBE(tlv.Tag, frag), nil
	}

	return tlv, nil
}

// stripHTML extracts plaintext from HTML content.
func stripHTML(text []byte) []byte {
	if len(text) == 0 {
		return text
	}

	var result strings.Builder
	tok := html.NewTokenizer(strings.NewReader(string(text)))

	for {
		tt := tok.Next()
		switch tt {
		case html.TextToken:
			result.Write(tok.Text())
		case html.SelfClosingTagToken, html.StartTagToken:
			tn, _ := tok.TagName()
			if string(tn) == "br" {
				result.WriteByte('\n')
			}
		case html.ErrorToken:
			if tok.Err() == io.EOF {
				return []byte(result.String())
			}
			// on error return what we have
			return []byte(result.String())
		}
	}
}

// stripHTMLFromICBMTLV transforms an ICBMTLVAOLIMData TLV by stripping HTML
// from the message text for clients that don't support XHTML.
func stripHTMLFromICBMTLV(tlv wire.TLV) (wire.TLV, error) {
	var frags []wire.ICBMCh1Fragment
	if err := wire.UnmarshalBE(&frags, bytes.NewBuffer(tlv.Value)); err != nil {
		return tlv, fmt.Errorf("unmarshal ICBM fragments: %w", err)
	}

	modified := false
	for i, frag := range frags {
		if frag.ID == 1 { // 1 = message text
			msg := wire.ICBMCh1Message{}
			if err := wire.UnmarshalBE(&msg, bytes.NewBuffer(frag.Payload)); err != nil {
				continue
			}

			// Strip HTML from message text
			strippedText := stripHTML(msg.Text)
			if !bytes.Equal(strippedText, msg.Text) {
				msg.Text = strippedText

				// Remarshal the message
				msgBuf := bytes.Buffer{}
				if err := wire.MarshalBE(msg, &msgBuf); err != nil {
					continue
				}
				frags[i].Payload = msgBuf.Bytes()
				modified = true
			}
		}
	}

	if !modified {
		return tlv, nil
	}

	// Remarshal the fragments
	newValue, err := wire.MarshalICBMFragmentList(frags)
	if err != nil {
		return tlv, err
	}

	return wire.NewTLVBE(tlv.Tag, newValue), nil
}

// ClientEvent relays SNAC wire.ICBMClientEvent typing events from the
// sender to the recipient.
func (s *ICBMService) ClientEvent(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x14_ICBMClientEvent) error {
	blocked, err := s.relationshipFetcher.Relationship(ctx, instance.IdentScreenName(), state.NewIdentScreenName(inBody.ScreenName))

	switch {
	case err != nil:
		return err
	case blocked.BlocksYou || blocked.YouBlock:
		return nil
	default:
		recipient := state.NewIdentScreenName(inBody.ScreenName)
		s.messageRelayer.RelayToScreenNameActiveOnly(ctx, recipient, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMClientEvent,
				RequestID: wire.ReqIDFromServer,
			},
			Body: wire.SNAC_0x04_0x14_ICBMClientEvent{
				Cookie:     inBody.Cookie,
				ChannelID:  inBody.ChannelID,
				ScreenName: string(instance.DisplayScreenName()),
				Event:      inBody.Event,
			},
		})

		return nil
	}
}

// ClientErr relays SNAC wire.ICBMClientErr from the sender to the recipient.
// Clients use it to decline a rendezvous and to send ICQ auto-responses. The
// message is dropped if either user blocks the other or if ErrInfo is longer
// than maxClientErrInfoLen.
func (s *ICBMService) ClientErr(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x0B_ICBMClientErr) error {
	if len(inBody.ErrInfo) > maxClientErrInfoLen {
		s.logger.DebugContext(ctx, "dropping client error: ErrInfo too long", "len", len(inBody.ErrInfo))
		return nil
	}

	recip := state.NewIdentScreenName(inBody.ScreenName)
	rel, err := s.relationshipFetcher.Relationship(ctx, instance.IdentScreenName(), recip)
	if err != nil {
		return err
	}
	if rel.BlocksYou || rel.YouBlock {
		return nil
	}

	if s.rendezvousBroker != nil && inBody.ChannelID == wire.ICBMChannelRendezvous {
		s.rendezvousBroker.RefuseRendezvous(inBody.Cookie)
	}
	s.messageRelayer.RelayToScreenName(ctx, recip, wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMClientErr,
			RequestID: wire.ReqIDFromServer,
		},
		Body: wire.SNAC_0x04_0x0B_ICBMClientErr{
			Cookie:     inBody.Cookie,
			ChannelID:  inBody.ChannelID,
			ScreenName: instance.DisplayScreenName().String(),
			Code:       inBody.Code,
			ErrInfo:    inBody.ErrInfo,
		},
	})
	return nil
}

// EvilRequest handles user warning (a.k.a evil) notifications. It receives
// wire.ICBMEvilRequest warning SNAC, increments the warned user's warning
// level, and sends the warned user a notification informing them that they
// have been warned. The user may choose to warn anonymously or
// non-anonymously. It returns SNAC wire.ICBMEvilReply to confirm that the
// warning was sent. Users may not warn themselves or warn users they have
// blocked or are blocked by.
func (s *ICBMService) EvilRequest(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame, inBody wire.SNAC_0x04_0x08_ICBMEvilRequest) (wire.SNACMessage, error) {
	identScreenName := state.NewIdentScreenName(inBody.ScreenName)

	// don't let users warn themselves, it causes the AIM client to go into a
	// weird state.
	if identScreenName == instance.IdentScreenName() {
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeNotSupportedByHost), nil
	}

	blocked, err := s.relationshipFetcher.Relationship(ctx, instance.IdentScreenName(), identScreenName)
	if err != nil {
		return wire.SNACMessage{}, err
	}
	if blocked.BlocksYou || blocked.YouBlock {
		// user or target is blocked
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
	}

	recipSess := s.sessionRetriever.RetrieveSession(identScreenName)
	if recipSess == nil {
		// target user is offline
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeNotLoggedOn), nil
	}

	if recipSess.AllUserInfoBitmask(wire.OServiceUserFlagBot) {
		// target user is a bot, bots can't be warned
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeRequestDenied), nil
	}

	canWarn := s.convoTracker.trackWarn(time.Now(), instance.IdentScreenName(), recipSess.IdentScreenName())
	if !canWarn {
		// user has warned target too many times or not enough messages have
		// been received from target
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeRequestDenied), nil
	}

	increase := evilDelta
	if inBody.SendAs == 1 {
		increase = evilDeltaAnon
	}

	// get the rate class for sending IMs, which gets limited when the user gets warned
	classID, ok := s.snacRateLimits.RateClassLookup(wire.ICBM, wire.ICBMChannelMsgToHost)
	if !ok {
		panic("failed to retrieve rate class for ICBMChannelMsgToHost")
	}

	ok, newLevel := recipSess.ScaleWarningAndRateLimit(int16(increase), classID)
	if !ok {
		// target's warning is at 100%
		return *newICBMErr(inFrame.RequestID, wire.ErrorCodeRequestDenied), nil
	}

	notif := wire.SNAC_0x01_0x10_OServiceEvilNotification{
		NewEvil: newLevel,
	}

	// append info about user who sent the warning
	if inBody.SendAs == 0 {
		notif.Snitcher = &struct {
			wire.TLVUserInfo
		}{
			TLVUserInfo: wire.TLVUserInfo{
				ScreenName:   instance.DisplayScreenName().String(),
				WarningLevel: instance.Warning(),
			},
		}
	}

	s.messageRelayer.RelayToScreenName(ctx, recipSess.IdentScreenName(), wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.OService,
			SubGroup:  wire.OServiceEvilNotification,
		},
		Body: notif,
	})

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMEvilReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x04_0x09_ICBMEvilReply{
			EvilDeltaApplied: increase,
			UpdatedEvilValue: newLevel,
		},
	}, nil
}

func (s *ICBMService) OfflineRetrieve(ctx context.Context, instance *state.SessionInstance, inFrame wire.SNACFrame) (wire.SNACMessage, error) {
	msgList, err := s.offlineMessageManager.RetrieveMessages(ctx, instance.IdentScreenName())
	if err != nil {
		return wire.SNACMessage{}, fmt.Errorf("retrieving messages: %w", err)
	}

	recipUnicode := instance.Session().HasCap(wire.CapUTF8Messages)

	for _, event := range msgList {
		clientIM := wire.SNAC_0x04_0x07_ICBMChannelMsgToClient{
			Cookie:    event.Message.Cookie,
			ChannelID: event.Message.ChannelID,
			TLVUserInfo: wire.TLVUserInfo{
				ScreenName: event.Sender.String(),
			},
			TLVRestBlock: wire.TLVRestBlock{},
		}

		for _, tlv := range event.Message.TLVList {
			// The stored SNAC is whatever the sender sent. A send time it carries
			// is not ours, and TLVList lookups return the first match, so it would
			// shadow the stamp appended below.
			if tlv.Tag == wire.ICBMTLVSendTime {
				continue
			}
			// The sender's capabilities are unknown at retrieval time, so the
			// message charset alone decides the conversion. A TLV that fails to
			// transcode is delivered as stored.
			if tlv.Tag == wire.ICBMTLVAOLIMData && instance.UIN() != 0 &&
				(clientIM.ChannelID == wire.ICBMChannelIM || clientIM.ChannelID == wire.ICBMChannelMIME) {
				if transcoded, err := transcodeICQMessage(s.legacyCharset, recipUnicode, tlv); err != nil {
					s.logger.WarnContext(ctx, "unable to transcode offline message", "sender", event.Sender, "err", err)
				} else {
					tlv = transcoded
				}
			}
			clientIM.Append(tlv)
		}
		clientIM.Append(wire.NewTLVBE(wire.ICBMTLVSendTime, uint32(event.Sent.Unix())))

		// Retrieval answers the instance that asked for it. Relaying to the screen
		// name would hand this reply to every other instance of the account, which
		// never requested it and cannot tell it apart from a live message.
		s.messageRelayer.RelayToSelf(ctx, instance, wire.SNACMessage{
			Frame: wire.SNACFrame{
				FoodGroup: wire.ICBM,
				SubGroup:  wire.ICBMChannelMsgToClient,
				RequestID: wire.ReqIDFromServer,
			},
			Body: clientIM,
		})
	}

	if len(msgList) > 0 {
		if err := s.offlineMessageManager.DeleteMessages(ctx, instance.IdentScreenName()); err != nil {
			return wire.SNACMessage{}, fmt.Errorf("offlineMessageManager.DeleteMessages: %w", err)
		}
	}

	return wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMOfflineRetrieveReply,
			RequestID: inFrame.RequestID,
		},
		Body: wire.SNAC_0x04_0x17_ICBMOfflineRetrieveReply{},
	}, nil
}

// RestoreWarningLevel restores the warning level from the last stored value at login time,
// accounting for time passed between logins.
func (s *ICBMService) RestoreWarningLevel(ctx context.Context, instance *state.SessionInstance) error {
	u, err := s.userManager.User(ctx, instance.IdentScreenName())
	if err != nil {
		return fmt.Errorf("failed to get user: %w", err)
	}
	if u == nil {
		return state.ErrNoUser
	}

	if u.LastWarnLevel == 0 {
		// user had no warning at the end of last session
		return nil
	}

	// get the rate class for sending IMs, which gets limited when the user gets warned
	classID, ok := s.snacRateLimits.RateClassLookup(wire.ICBM, wire.ICBMChannelMsgToHost)
	if !ok {
		panic("failed to retrieve rate class for ICBMChannelMsgToHost")
	}

	// increment warning level by the amount of time that has passed since last
	// login, proportionally increasing the warning level
	warnDelta := calcElapsedWarningLevel(u.LastWarnUpdate, s.timeNow(), s.interval)
	newWarning := int16(u.LastWarnLevel) + warnDelta
	instance.Session().SetWarning(0)
	instance.Session().ScaleWarningAndRateLimit(newWarning, classID)

	if instance.Warning() > 0 {
		s.logger.DebugContext(ctx, "restored warning level with time decay applied since last login",
			"stored_level", u.LastWarnLevel,
			"time_since_update", s.timeNow().Sub(u.LastWarnUpdate),
			"decay_delta", warnDelta,
			"final_level", instance.Warning(),
		)
	} else {
		s.logger.DebugContext(ctx, "warning level decayed to zero since last login",
			"stored_level", u.LastWarnLevel,
			"time_since_update", s.timeNow().Sub(u.LastWarnUpdate),
			"decay_delta", warnDelta,
		)
	}

	return nil
}

// UpdateWarnLevel periodically updates the warning level relative to time
// elapsed between warnings. It is the only reader of the session's warning
// channel, so start it once per account from a Session.RunOnce block. It runs
// until the session closes or ctx is cancelled.
func (s *ICBMService) UpdateWarnLevel(ctx context.Context, instance *state.SessionInstance) {
	var inProgress bool
	var ticker *time.Ticker
	var tickC <-chan time.Time // nil when idle, enables/disables the select case
	var doReset bool

	stopTicker := func() {
		if ticker != nil {
			ticker.Stop()
			ticker = nil
		}
		tickC = nil
		inProgress = false
		s.logger.DebugContext(ctx, "warning decay stopped")
	}

	startTicker := func(interval time.Duration) {
		ticker = time.NewTicker(interval)
		tickC = ticker.C
		inProgress = true
		s.logger.DebugContext(ctx, "warning decay started")
	}

	if instance.Warning() > 0 {
		u, err := s.userManager.User(ctx, instance.IdentScreenName())
		if err != nil {
			s.logger.ErrorContext(ctx, "failed to get user", "err", err)
			return
		}
		newInterval := timeTillNextInterval(u.LastWarnUpdate, s.timeNow(), s.interval)
		interval := s.interval
		if newInterval > 0 {
			interval = newInterval
		}
		s.logger.DebugContext(ctx, "starting warning level update with interval adjusted to next boundary",
			"user", instance.IdentScreenName(),
			"adjusted_interval", interval,
			"default_interval", s.interval,
			"time_since_last_update", s.timeNow().Sub(u.LastWarnUpdate),
		)
		startTicker(interval)
		doReset = true
	}

	// get the rate class for sending IMs, which gets limited when the user gets warned
	classID, ok := s.snacRateLimits.RateClassLookup(wire.ICBM, wire.ICBMChannelMsgToHost)
	if !ok {
		panic("failed to retrieve rate class for ICBMChannelMsgToHost")
	}

	warnCh := make(chan struct{}, 1)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(warnCh)
		for {
			select {
			case <-instance.Session().Closed():
				return
			case <-ctx.Done():
				return
			case warning := <-instance.WarningCh():
				if warning > 0 {
					warnCh <- struct{}{}
				}
				if err := s.userManager.SetWarnLevel(ctx, instance.IdentScreenName(), s.timeNow(), warning); err != nil {
					s.logger.ErrorContext(ctx, "failed to set warn level", "err", err)
				}

				info := instance.Session().TLVUserInfo()
				// lock in the current warning level to avoid race conditions
				// where the warning level might change during this broadcast
				// operation
				info.WarningLevel = warning
				if err := s.buddyBroadcaster.BroadcastBuddyArrived(ctx, instance.IdentScreenName(), info); err != nil {
					s.logger.ErrorContext(ctx, "BroadcastBuddyArrived failed", "err", err)
				} else {
					s.logger.DebugContext(ctx, "warning lowered", "remaining", warning)
				}
			}
		}
	}()

	defer wg.Wait()

	for {
		select {
		case <-instance.Session().Closed():
			stopTicker()
			return
		case <-ctx.Done():
			stopTicker()
			return

		case <-warnCh:
			if inProgress {
				s.logger.DebugContext(ctx, "warning decay already in progress")
				continue
			}
			startTicker(s.interval)

		case <-tickC:
			if doReset {
				ticker.Reset(s.interval)
				doReset = false
			}

			ok, warning := instance.Session().ScaleWarningAndRateLimit(warningDecayPct, classID)
			if !ok {
				s.logger.ErrorContext(ctx, "warning increment out of rage", "level", warning)
				stopTicker()
				return
			}

			if warning == 0 {
				s.logger.DebugContext(ctx, "warning decay complete")
				stopTicker()
			}
		}
	}
}

func newICBMErr(requestID uint32, errCode uint16, tlvs ...wire.TLV) *wire.SNACMessage {
	body := wire.SNACError{
		Code: errCode,
	}
	if len(tlvs) > 0 {
		body.AppendList(tlvs)
	}
	return &wire.SNACMessage{
		Frame: wire.SNACFrame{
			FoodGroup: wire.ICBM,
			SubGroup:  wire.ICBMErr,
			RequestID: requestID,
		},
		Body: body,
	}
}

func calcElapsedWarningLevel(lastWarnUpdate time.Time, now time.Time, interval time.Duration) int16 {
	// time passed since last signoff
	since := now.Sub(lastWarnUpdate)

	// how many times warning decayed since last signoff
	decayPeriods := int(since / interval)
	// total amount warning decreased since last signoff
	warnDelta := decayPeriods * warningDecayPct

	return int16(warnDelta)
}

func timeTillNextInterval(lastWarned time.Time, now time.Time, interval time.Duration) time.Duration {
	return interval - (now.Sub(lastWarned) % interval)
}

// convoTracker keeps track of messages initiated from a sender to a recipient.
// A user (the warner) can only warn another user (the warnee) only if the
// warner has received a message from the warnee. The warner may only warn 1
// time per message received from warnee. The warner may only warn the warnee
// up to 3 times per warn window.
type convoTracker struct {
	convos *cache.Cache
	warns  *cache.Cache
	window time.Duration
}

func newConvoTracker() *convoTracker {
	window := 1 * time.Hour
	return &convoTracker{
		convos: cache.New(window, window),
		warns:  cache.New(window, window),
		window: window,
	}
}

// trackConvo records a conversation from sender to recipient at the given time.
func (w *convoTracker) trackConvo(now time.Time, sender, recip state.IdentScreenName) {
	k := w.key(sender, recip)

	buf, found := w.convos.Get(k)
	if !found {
		buf = &ringBuffer{}
		w.convos.Set(k, buf, time.Hour)
	}

	buf.(*ringBuffer).set(now)
}

// trackWarn attempts to record a warning from warner to warnee.
// It returns true if the warning is allowed (warnee has sent more messages
// than warnings in the current window), or false if the warning limit has been
// reached or no conversation exists in the current window.
func (w *convoTracker) trackWarn(now time.Time, warner, warnee state.IdentScreenName) bool {
	key := w.key(warnee, warner)

	convos, found := w.convos.Get(key)
	if !found {
		// no convos tracked, can't warn
		return false
	}

	windowStart := now.Add(-w.window)

	// get convo count during window
	var convoCt int
	for _, v := range convos.(*ringBuffer).vals {
		if v.After(windowStart) {
			convoCt++
		}
	}

	warns, found := w.warns.Get(key)
	if !found {
		warns = &ringBuffer{}
		w.warns.Set(key, warns, time.Hour)
	}

	// get warn count during window
	var warnCount int
	for _, v := range warns.(*ringBuffer).vals {
		if v.After(windowStart) {
			warnCount++
		}
	}

	if convoCt <= warnCount {
		return false
	}

	warns.(*ringBuffer).set(now)

	return true
}

func (w *convoTracker) key(sender state.IdentScreenName, recip state.IdentScreenName) string {
	return sender.String() + recip.String()
}

// ringBuffer is a fixed-size circular buffer with 3 slots for storing time values.
type ringBuffer struct {
	cur  int          // Current cursor position (0, 1, or 2)
	vals [3]time.Time // Fixed-size array to store time values
}

// val returns the time at the current cursor position.
func (r *ringBuffer) val() time.Time {
	return r.vals[r.cur]
}

// set stores the given time at the current cursor position and advances the cursor.
func (r *ringBuffer) set(v time.Time) {
	r.vals[r.cur] = v
	r.cur = (r.cur + 1) % len(r.vals)
}
