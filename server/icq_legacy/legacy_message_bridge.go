package icq_legacy

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// LegacyMessageBridge implements LegacyMessageSender by routing
// messages through the ProtocolDispatcher to the appropriate legacy handler.
// This bridges the OSCAR->legacy gap: when an OSCAR/AIM user sends a message
// to a UIN connected via legacy protocol, the ICBM service uses this bridge
// to deliver the message instead of storing it offline.
//
// All protocol conversion logic (UIN validation, status mapping, character
// encoding) lives here to minimize impact on the main OSCAR codebase.
type LegacyMessageBridge struct {
	sessions   *LegacySessionManager
	dispatcher *ProtocolDispatcher
	completer  messageCompleter
	charset    encoding.Encoding
	logger     *slog.Logger
}

// messageCompleter adds the fields that OSCAR clients leave out of a message.
type messageCompleter interface {
	CompleteMessage(ctx context.Context, fromUIN uint32, charset encoding.Encoding, msgType uint16, text string) (uint16, string)
}

// NewLegacyMessageBridge creates a new bridge for OSCAR->legacy message delivery.
// The charset is the code page of the legacy clients.
func NewLegacyMessageBridge(sessions *LegacySessionManager, dispatcher *ProtocolDispatcher, completer messageCompleter, charset encoding.Encoding, logger *slog.Logger) *LegacyMessageBridge {
	return &LegacyMessageBridge{
		sessions:   sessions,
		dispatcher: dispatcher,
		completer:  completer,
		charset:    charset,
		logger:     logger,
	}
}

// SendUserOnline sends a user online notification to a legacy client.
func (b *LegacyMessageBridge) SendUserOnline(uin uint32, targetUIN uint32, status uint32, ip net.IP, port uint16) error {
	session := b.sessions.GetSession(uin)
	if session == nil {
		return fmt.Errorf("UIN %d not online via legacy protocol", uin)
	}
	return b.dispatcher.SendUserOnline(session, targetUIN, status)
}

// SendUserOffline sends a user offline notification to a legacy client.
func (b *LegacyMessageBridge) SendUserOffline(uin uint32, targetUIN uint32) error {
	session := b.sessions.GetSession(uin)
	if session == nil {
		return fmt.Errorf("UIN %d not online via legacy protocol", uin)
	}
	return b.dispatcher.SendUserOffline(session, targetUIN)
}

// StartOSCARMessagePump starts a goroutine that drains OSCAR SNAC messages
// from a legacy session's unified SessionInstance and converts them into
// legacy protocol packets.
//
// When an OSCAR client changes status or goes online/offline, the buddy
// notification system (BroadcastBuddyArrived/BroadcastBuddyDeparted) sends
// SNAC messages to ALL sessions in InMemorySessionManager - including legacy
// sessions. But legacy clients communicate over UDP, not TCP FLAP, so nobody
// reads those SNACs. This pump consumes them and translates:
//   - BuddyArrived -> SendUserOnline
//   - BuddyDeparted -> SendUserOffline
//   - ICBMChannelMsgToClient -> SendOnlineMessage (OSCAR->legacy IM delivery)
func (b *LegacyMessageBridge) StartOSCARMessagePump(session *LegacySession) {
	if session == nil || session.Instance == nil {
		b.logger.Warn("StartOSCARMessagePump: nil session or instance, pump NOT started")
		return
	}

	b.logger.Info("StartOSCARMessagePump: starting pump",
		"uin", session.UIN,
		"version", session.Version,
		"instance_closed", session.Instance.Closed() == nil,
	)

	go func() {
		instance := session.Instance
		b.logger.Info("OSCAR message pump goroutine started",
			"uin", session.UIN,
		)
		for {
			select {
			case <-instance.Closed():
				b.logger.Info("OSCAR message pump: instance closed, exiting",
					"uin", session.UIN,
				)
				return
			case <-session.done:
				return
			case msg, ok := <-instance.ReceiveMessage():
				if !ok {
					b.logger.Info("OSCAR message pump: channel closed, exiting",
						"uin", session.UIN,
					)
					return
				}
				b.logger.Info("OSCAR message pump: received SNAC",
					"uin", session.UIN,
					"food_group", msg.Frame.FoodGroup,
					"sub_group", msg.Frame.SubGroup,
				)
				b.handleOSCARMessage(session, msg)
			}
		}
	}()
}

// handleOSCARMessage processes a single OSCAR SNAC message destined for a
// legacy session and converts it to the appropriate legacy protocol packet.
func (b *LegacyMessageBridge) handleOSCARMessage(session *LegacySession, msg wire.SNACMessage) {
	switch {
	case msg.Frame.FoodGroup == wire.Buddy && msg.Frame.SubGroup == wire.BuddyArrived:
		b.handleBuddyArrived(session, msg)
	case msg.Frame.FoodGroup == wire.Buddy && msg.Frame.SubGroup == wire.BuddyDeparted:
		b.handleBuddyDeparted(session, msg)
	case msg.Frame.FoodGroup == wire.ICBM && msg.Frame.SubGroup == wire.ICBMChannelMsgToClient:
		b.handleICBMMessage(session, msg)
	default:
		// Silently ignore other SNAC types - legacy clients don't need them.
		// This includes typing notifications, rate limit updates, etc.
	}
}

// handleBuddyArrived converts an OSCAR BuddyArrived SNAC into a legacy
// user online notification. The handlers report users of legacy clients
// themselves, because these have their own visible and invisible lists.
func (b *LegacyMessageBridge) handleBuddyArrived(session *LegacySession, msg wire.SNACMessage) {
	arrived, ok := msg.Body.(wire.SNAC_0x03_0x0B_BuddyArrived)
	if !ok {
		return
	}

	uin := b.sessions.numberOf(state.NewIdentScreenName(arrived.ScreenName))
	if uin == 0 {
		return // a user without a number is in no contact list of a legacy client
	}

	if !session.IsContact(uin) || b.sessions.GetSession(uin) != nil {
		return
	}

	oscarStatus, _ := arrived.Uint32BE(wire.OServiceUserInfoStatus)
	legacyStatus := shownStatus(arrived.TLVUserInfo)

	b.logger.Debug("OSCAR->legacy buddy arrived",
		"to_uin", session.UIN,
		"arrived_uin", uin,
		"oscar_status", fmt.Sprintf("0x%08X", oscarStatus),
		"legacy_status", fmt.Sprintf("0x%08X", legacyStatus),
	)

	// Use SendUserOnline for the first arrival, SendStatusChange for
	// subsequent status updates. V5 clients use different packet types
	// (SRV_USER_ONLINE vs SRV_USER_STATUS) and only update the status
	// icon when the correct packet type is used.
	if session.MarkContactOnline(uin) {
		// Already known online — this is a status change
		if err := b.dispatcher.SendStatusChange(session, uin, legacyStatus); err != nil {
			b.logger.Debug("failed to send status change to legacy client",
				"to_uin", session.UIN,
				"changed_uin", uin,
				"err", err,
			)
		}
	} else {
		// First time seeing this contact online
		if err := b.dispatcher.SendUserOnline(session, uin, legacyStatus); err != nil {
			b.logger.Debug("failed to send user online to legacy client",
				"to_uin", session.UIN,
				"online_uin", uin,
				"err", err,
			)
		}
	}
}

// handleBuddyDeparted converts an OSCAR BuddyDeparted SNAC into a legacy
// user offline notification. It skips contacts that are already reported as
// offline.
func (b *LegacyMessageBridge) handleBuddyDeparted(session *LegacySession, msg wire.SNACMessage) {
	departed, ok := msg.Body.(wire.SNAC_0x03_0x0C_BuddyDeparted)
	if !ok {
		return
	}

	uin := b.sessions.numberOf(state.NewIdentScreenName(departed.ScreenName))
	if uin == 0 {
		return
	}

	if !session.IsContact(uin) || b.sessions.GetSession(uin) != nil || !session.MarkContactOffline(uin) {
		return
	}

	b.logger.Debug("OSCAR->legacy buddy departed",
		"to_uin", session.UIN,
		"departed_uin", uin,
	)

	if err := b.dispatcher.SendUserOffline(session, uin); err != nil {
		b.logger.Debug("failed to send user offline to legacy client",
			"to_uin", session.UIN,
			"offline_uin", uin,
			"err", err,
		)
	}
}

// handleICBMMessage converts an OSCAR ICBM channel message into a legacy
// online message. This handles the case where the OSCAR relay system delivers
// a message to a legacy session's SNAC queue (e.g., from another OSCAR user
// who has this legacy user's UIN as a buddy).
func (b *LegacyMessageBridge) handleICBMMessage(session *LegacySession, msg wire.SNACMessage) {
	clientMsg, ok := msg.Body.(wire.SNAC_0x04_0x07_ICBMChannelMsgToClient)
	if !ok {
		b.logger.Warn("handleICBMMessage: body type assertion failed",
			"uin", session.UIN,
			"body_type", fmt.Sprintf("%T", msg.Body),
		)
		return
	}

	b.logger.Debug("handleICBMMessage: received",
		"uin", session.UIN,
		"channel_id", clientMsg.ChannelID,
		"from_screen_name", clientMsg.ScreenName,
		"tlv_count", len(clientMsg.TLVList),
	)

	// Handle channel 1 (IM) and channel 4 (ICQ) messages
	// ICQ 2003b and later send ICQ-to-ICQ messages on channel 4
	if clientMsg.ChannelID != wire.ICBMChannelIM && clientMsg.ChannelID != wire.ICBMChannelICQ {
		b.logger.Debug("handleICBMMessage: skipping unsupported channel",
			"uin", session.UIN,
			"channel_id", clientMsg.ChannelID,
		)
		return
	}

	var text string
	if clientMsg.ChannelID == wire.ICBMChannelIM {
		if text = b.channel1Text(session, clientMsg); text == "" {
			return
		}
	}

	fromUIN := b.sessions.assignNumber(context.Background(), state.NewIdentScreenName(clientMsg.ScreenName))
	if fromUIN == 0 {
		b.logger.Debug("handleICBMMessage: sender without a number",
			"uin", session.UIN,
			"screen_name", clientMsg.ScreenName,
		)
		return
	}

	var msgType uint16

	if clientMsg.ChannelID == wire.ICBMChannelICQ {
		// Channel 4: extract ICBMCh4Message which has message type
		payload, hasPayload := clientMsg.Bytes(wire.ICBMTLVData)
		if hasPayload {
			if parsedType, parsedText, err := parseICQMessage(payload); err == nil {
				charset := session.textCharset(b.charset)
				text = convertMessage(b.charsetOfMessage(session, fromUIN, clientMsg), charset, parsedType, parsedText)
				msgType, text = b.completer.CompleteMessage(context.Background(), fromUIN, charset, parsedType, text)
			}
		}
	} else {
		msgType = ICQLegacyMsgText
	}

	if text == "" && msgType == 0 {
		b.logger.Debug("handleICBMMessage: no message content",
			"uin", session.UIN,
			"from_uin", fromUIN,
		)
		return
	}

	// For auth grant (0x08), text may be empty — that's OK
	if msgType == 0 {
		msgType = ICQLegacyMsgText
	}

	b.logger.Debug("OSCAR->legacy ICBM message",
		"to_uin", session.UIN,
		"from_uin", fromUIN,
		"msg_type", fmt.Sprintf("0x%04X", msgType),
		"text_len", len(text),
	)

	if err := b.dispatcher.SendOnlineMessage(session, fromUIN, msgType, text); err != nil {
		b.logger.Debug("failed to deliver ICBM to legacy client",
			"to_uin", session.UIN,
			"from_uin", fromUIN,
			"err", err,
		)
	}
}

// ---------------------------------------------------------------------------
// UIN validation
// ---------------------------------------------------------------------------

// parseUIN converts an OSCAR screen name to a numeric UIN.
// Returns (0, false) if the screen name is not a valid numeric UIN.
func parseUIN(screenName string) (uint32, bool) {
	// Strip spaces (OSCAR normalizes screen names by removing spaces)
	s := strings.ReplaceAll(screenName, " ", "")
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint32(v), true
}

// ---------------------------------------------------------------------------
// Status mapping (OSCAR <-> legacy ICQ)
// ---------------------------------------------------------------------------

// shownStatus returns the status of an OSCAR user for legacy clients. AIM clients
// report away only as a user flag.
func shownStatus(info wire.TLVUserInfo) uint32 {
	oscarStatus, _ := info.Uint32BE(wire.OServiceUserInfoStatus)
	status := oscarStatusToLegacy(oscarStatus)
	if status&0xFF == ICQLegacyStatusOnline && info.IsAway() {
		status |= ICQLegacyStatusAway
	}
	return status
}

// oscarStatusToLegacy converts OSCAR status flags to legacy ICQ status value.
// The bit patterns are nearly identical between OSCAR and legacy ICQ, but we
// do an explicit mapping to be safe against future divergence.
//
// OSCAR status bits (wire/snacs.go):
//
//	0x0000 = Available    -> 0x00000000 ICQLegacyStatusOnline
//	0x0001 = Away         -> 0x00000001 ICQLegacyStatusAway
//	0x0002 = DND          -> 0x00000002 ICQLegacyStatusDND
//	0x0004 = Out/NA       -> 0x00000004 ICQLegacyStatusNA
//	0x0010 = Busy         -> 0x00000010 ICQLegacyStatusOccupied
//	0x0020 = Chat/FFC     -> 0x00000020 ICQLegacyStatusFFC
//	0x0100 = Invisible    -> 0x00000100 ICQLegacyStatusInvisible
func oscarStatusToLegacy(oscarStatus uint32) uint32 {
	var legacyStatus uint32

	// ICQ 2003b sends combined status bits:
	//   Available  = 0x00
	//   FFC        = 0x20
	//   Away       = 0x01
	//   N/A        = 0x05 (Away|Out)
	//   Occupied   = 0x11 (Away|Busy)
	//   DND        = 0x13 (Away|DND|Busy)
	// Match exact combined values first, then fall back to bitmask.
	statusByte := oscarStatus & 0xFF
	switch statusByte {
	case 0x00:
		legacyStatus = ICQLegacyStatusOnline
	case 0x01:
		legacyStatus = ICQLegacyStatusAway
	case 0x02:
		legacyStatus = ICQLegacyStatusDND
	case 0x04:
		legacyStatus = ICQLegacyStatusNA
	case 0x05: // Away|Out -> N/A
		legacyStatus = ICQLegacyStatusNA
	case 0x10:
		legacyStatus = ICQLegacyStatusOccupied
	case 0x11: // Away|Busy -> Occupied
		legacyStatus = ICQLegacyStatusOccupied
	case 0x13: // Away|DND|Busy -> DND
		legacyStatus = ICQLegacyStatusDND
	case 0x20:
		legacyStatus = ICQLegacyStatusFFC
	default:
		// Fallback: check bits from most to least specific
		switch {
		case statusByte&0x20 != 0:
			legacyStatus = ICQLegacyStatusFFC
		case statusByte&0x02 != 0 && statusByte&0x10 != 0:
			legacyStatus = ICQLegacyStatusDND
		case statusByte&0x10 != 0:
			legacyStatus = ICQLegacyStatusOccupied
		case statusByte&0x04 != 0:
			legacyStatus = ICQLegacyStatusNA
		case statusByte&0x02 != 0:
			legacyStatus = ICQLegacyStatusDND
		case statusByte&0x01 != 0:
			legacyStatus = ICQLegacyStatusAway
		default:
			legacyStatus = ICQLegacyStatusOnline
		}
	}

	// Map flags
	if oscarStatus&wire.OServiceUserStatusInvisible != 0 {
		legacyStatus |= ICQLegacyStatusInvisible
	}
	if oscarStatus&wire.OServiceUserStatusWebAware != 0 {
		legacyStatus |= ICQLegacyStatusFlagWebAware
	}
	if oscarStatus&wire.OServiceUserStatusHideIP != 0 {
		legacyStatus |= ICQLegacyStatusFlagHideIP
	}
	if oscarStatus&wire.OServiceUserStatusBirthday != 0 {
		legacyStatus |= ICQLegacyStatusFlagBirthday
	}
	if oscarStatus&wire.OServiceUserStatusDirectRequireAuth != 0 {
		legacyStatus |= ICQLegacyStatusFlagDCAuth
	}

	return legacyStatus
}

// charsetOfMessage returns the code page of an ICQ message. The service has
// converted messages of legacy clients to the code page of the recipient, OSCAR
// clients send the server default.
func (b *LegacyMessageBridge) charsetOfMessage(
	session *LegacySession, fromUIN uint32, clientMsg wire.SNAC_0x04_0x07_ICBMChannelMsgToClient,
) encoding.Encoding {
	if charset, ok := messageCharset(clientMsg.TLVRestBlock); ok {
		return charset
	}
	if b.sessions.GetSession(fromUIN) != nil {
		return session.textCharset(b.charset)
	}
	return b.charset
}

// channel1Text returns the text of a channel 1 message in the code page of the
// client.
func (b *LegacyMessageBridge) channel1Text(session *LegacySession, clientMsg wire.SNAC_0x04_0x07_ICBMChannelMsgToClient) string {
	payload, ok := clientMsg.Bytes(wire.ICBMTLVAOLIMData)
	if !ok {
		return ""
	}
	text, err := wire.UnmarshalICBMMessageText(payload)
	if err != nil {
		b.logger.Debug("failed to read message text", "from", clientMsg.ScreenName, "err", err)
		return ""
	}
	sender := state.NewIdentScreenName(clientMsg.ScreenName)
	if sender.UIN() != 0 && isASCII(text) {
		return text
	}
	return plainText(b.charset, session.textCharset(b.charset), sender, text)
}

// isASCII returns true if all bytes in the string are 7-bit ASCII.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7F {
			return false
		}
	}
	return true
}

// Compile-time check that LegacyMessageBridge implements LegacyMessageSender.
var _ LegacyMessageSender = (*LegacyMessageBridge)(nil)
