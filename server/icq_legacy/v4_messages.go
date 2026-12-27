package icq_legacy

import "strings"

// v4MaxText is the longest message text in bytes, without the terminating NUL.
// V4 clients copy the text into a buffer of 512 bytes.
const v4MaxText = 511

// v4Client says which message windows a V4 client has.
type v4Client struct {
	windowsCE     bool
	hasBroadcasts bool
}

// v4ClientOf returns the kind of client of a session. Clients that encrypt their
// peer packets have no window for broadcasts and end when one is opened.
func v4ClientOf(session *LegacySession) v4Client {
	session.mu.RLock()
	defer session.mu.RUnlock()
	windowsCE := session.ClientBuild == uint32(v4BuildCE)
	return v4Client{windowsCE: windowsCE, hasBroadcasts: !windowsCE && session.DCVersion < v4MinPeerEncrypted}
}

// v4Messages converts a message for a V4 client. Types without a window in that
// client become text or system messages, and long text is split. The result is
// empty for requests that work only between two connected clients.
func v4Messages(client v4Client, msgType uint16, text string) []legacyMessage {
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
	case 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 99:
		return []legacyMessage{{msgType | flag, cutText(text, v4MaxText)}}
	case 19, 20, 21:
		if !client.windowsCE && len(text) <= v4MaxText {
			return []legacyMessage{{msgType | flag, text}}
		}
		if msgType == 19 {
			text = contactsText(fields)
		} else {
			text = joinNonEmpty(fields, "\r\n")
		}
	case 23:
		if !client.hasBroadcasts || !v4ShowsBroadcast(fields) {
			msgType, text = 9, broadcastText(fields)
		}
		return []legacyMessage{{msgType | flag, cutText(text, v4MaxText)}}
	default:
		text = joinNonEmpty(fields, "\r\n")
	}

	messages := splitText(text, v4MaxText)
	for i := range messages {
		messages[i].msgType |= flag
	}
	return messages
}

// v4ShowsBroadcast reports whether a broadcast has a subject, a text, a URL and
// a button label after the five sender fields. The client skips empty fields
// and would take the next one in their place.
func v4ShowsBroadcast(fields []string) bool {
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

// v4Status maps a status to the values that V4 clients send: Online (0), Away
// (1), N/A (5), Occupied (0x11), Do Not Disturb (0x13) and Free For Chat (0x20).
// The flags for web presence and for a hidden IP address are kept.
func v4Status(status uint32) uint32 {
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
