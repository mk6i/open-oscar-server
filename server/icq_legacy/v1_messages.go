package icq_legacy

import "strings"

// v1MaxText is the longest message text in bytes, without the terminating NUL.
// V1 clients copy the text into a buffer of 512 bytes.
const v1MaxText = 511

// v1Messages converts a message for a V1 client. Types without a window in
// that client become text or system messages, and long text is split. The
// result is empty for requests that work only between two connected clients.
func v1Messages(msgType uint16, text string) []legacyMessage {
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if msgType == ICQLegacyMsgPlugin {
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}

	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 4, 5, 6, 7, 8, 9, 11, 12:
		return []legacyMessage{{msgType, cutText(text, v1MaxText)}}
	case 13, 14:
		text = gatewayText(fields)
	case 19:
		text = contactsText(fields)
	case 23:
		return []legacyMessage{{9, cutText(broadcastText(fields), v1MaxText)}}
	case 1:
	default:
		text = joinNonEmpty(fields, "\r\n")
	}
	return splitText(text, v1MaxText)
}

// v1Status maps a status to Online (0) or Away (1), the only two that V1
// clients know.
func v1Status(status uint32) uint32 {
	const absent = ICQLegacyStatusAway | ICQLegacyStatusDND | ICQLegacyStatusNA | ICQLegacyStatusOccupied
	if status&absent != 0 {
		return ICQLegacyStatusAway
	}
	return ICQLegacyStatusOnline
}
