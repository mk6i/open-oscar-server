package icq_legacy

import "strings"

// v3MaxText is the longest message text in bytes, without the terminating NUL.
// V3 clients copy the text into a buffer of 512 bytes.
const v3MaxText = 511

// v3Messages converts a message for a V3 client. Types without a window in that
// client become text, and long text is split. The result is empty for requests
// that work only between two connected clients.
func v3Messages(msgType uint16, text string) []legacyMessage {
	flag := msgType & multiRecipientFlag
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if msgType == ICQLegacyMsgPlugin {
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}

	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 1:
	case 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 20, 21, 99:
		return []legacyMessage{{msgType | flag, cutText(text, v3MaxText)}}
	case 19:
		if len(text) <= v3MaxText {
			return []legacyMessage{{msgType | flag, text}}
		}
		text = contactsText(fields)
	case 23:
		if !v3ShowsBroadcast(fields) {
			msgType, text = 9, broadcastText(fields)
		}
		return []legacyMessage{{msgType | flag, cutText(text, v3MaxText)}}
	default:
		text = joinNonEmpty(fields, "\r\n")
	}

	messages := splitText(text, v3MaxText)
	for i := range messages {
		messages[i].msgType |= flag
	}
	return messages
}

// v3ShowsBroadcast reports whether a broadcast has a subject, a text, a URL and
// a button label after the five sender fields. The client skips empty fields
// and would take the next one in their place.
func v3ShowsBroadcast(fields []string) bool {
	if len(fields) != 9 {
		return false
	}
	for _, field := range fields[5:] {
		if field == "" {
			return false
		}
	}
	return true
}

// v3Status maps a status to the values that V3 clients send: Online (0), Away
// (1), N/A (5), Occupied (0x11), Do Not Disturb (0x13) and Free For Chat (0x20).
// The flags for web presence and for a hidden IP address are kept.
func v3Status(status uint32) uint32 {
	flags := status & (ICQLegacyStatusFlagWebAware | ICQLegacyStatusFlagShowIP)
	switch {
	case status&ICQLegacyStatusDND != 0:
		return flags | 0x13
	case status&ICQLegacyStatusOccupied != 0:
		return flags | 0x11
	case status&ICQLegacyStatusNA != 0:
		return flags | 0x05
	case status&ICQLegacyStatusAway != 0:
		return flags | ICQLegacyStatusAway
	case status&ICQLegacyStatusFFC != 0:
		return flags | ICQLegacyStatusFFC
	}
	return flags
}
