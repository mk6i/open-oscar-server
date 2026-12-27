package icq_legacy

import "strings"

// v2MaxText is the longest message text in bytes, without the terminating NUL.
// V2 clients copy the text into a buffer of 512 bytes.
const v2MaxText = 511

// v2Messages converts a message for a V2 client. Types without a window in that
// client become text or system messages, and long text is split. The Macintosh
// client has no window for mail messages (type 14). The result is empty for
// requests that work only between two connected clients.
func v2Messages(msgType uint16, text string, mac bool) []legacyMessage {
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if msgType == ICQLegacyMsgPlugin {
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}

	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 4, 5, 6, 7, 8, 9, 11, 12, 13:
		return []legacyMessage{{msgType, cutText(text, v2MaxText)}}
	case 14:
		if !mac {
			return []legacyMessage{{msgType, cutText(text, v2MaxText)}}
		}
		text = gatewayText(fields)
	case 19:
		text = contactsText(fields)
	case 23:
		return []legacyMessage{{9, cutText(broadcastText(fields), v2MaxText)}}
	case 1:
	default:
		text = joinNonEmpty(fields, "\r\n")
	}
	return splitText(text, v2MaxText)
}

// v2Status maps a status to those that V2 clients know: Online (0), Away (1)
// and Do Not Disturb (0x11). The invisible flag is kept.
func v2Status(status uint32) uint32 {
	invisible := status & ICQLegacyStatusInvisible
	switch {
	case status&(ICQLegacyStatusDND|ICQLegacyStatusOccupied) != 0:
		return invisible | 0x11
	case status&(ICQLegacyStatusAway|ICQLegacyStatusNA) != 0:
		return invisible | ICQLegacyStatusAway
	}
	return invisible
}
