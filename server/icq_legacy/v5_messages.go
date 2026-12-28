package icq_legacy

import (
	"strings"

	"github.com/mk6i/open-oscar-server/state"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

const (
	// v5MaxText is the longest message text in bytes, without the terminating NUL.
	v5MaxText = 511
	// v5PalmMaxText is the same for the Palm client, whose message window takes
	// 450 characters.
	v5PalmMaxText = 449
	// v5PalmGatewayUIN is the sender of pager and mail messages for the Palm
	// client. It can't open messages of senders with a UIN up to 100.
	v5PalmGatewayUIN uint32 = 1111
	// v5ListMessage is the type of a message from an ActiveList. The type of the
	// message itself and the number of the list follow the text.
	v5ListMessage uint16 = 1009
)

// v5Message is a message in a form that a V5 client displays.
type v5Message struct {
	msgType uint16
	text    string
	plugin  string // plugin block and data after the text
}

// v5Messages converts a message for a V5 client. Types without a window in that
// client become text or system messages, and long text is split. The result is
// empty for requests that work only between two connected clients.
func v5Messages(family v5Family, msgType uint16, text string) []v5Message {
	if family == v5FamilyPalm {
		return v5PalmMessages(msgType, text)
	}
	flag := msgType & multiRecipientFlag
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if family == v5FamilyMac {
		flag = 0
	}

	if msgType == ICQLegacyMsgPlugin {
		plain, plugin := splitPluginMessage(text)
		if family.hasNumberedRequests() && plugin != "" {
			return []v5Message{{msgType | flag, plain, plugin}}
		}
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}

	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 1:
	case 4, 5, 6, 7, 8, 9, 11, 12, 13:
		return []v5Message{{msgType: msgType | flag, text: cutText(text, v5MaxText)}}
	case 14, 20, 21, 99:
		if family != v5FamilyMac {
			return []v5Message{{msgType: msgType | flag, text: cutText(text, v5MaxText)}}
		}
		if msgType == 14 {
			text = gatewayText(fields)
		} else {
			text = joinNonEmpty(fields, "\r\n")
		}
	case 19:
		if family != v5FamilyMac && len(text) <= v5MaxText {
			return []v5Message{{msgType: msgType | flag, text: text}}
		}
		text = contactsText(fields)
	case 23:
		var messages []v5Message
		for _, msg := range broadcastMessages(flag, fields, v5MaxText) {
			messages = append(messages, v5Message{msgType: msg.msgType, text: msg.text})
		}
		return messages
	default:
		text = joinNonEmpty(fields, "\r\n")
	}

	var messages []v5Message
	for _, part := range splitText(text, v5MaxText) {
		messages = append(messages, v5Message{msgType: part.msgType | flag, text: part.text})
	}
	return messages
}

// v5SystemText turns a system message or a broadcast from a user into a text
// message, without the sender fields. The 2000a client shows system messages only
// from the administrator, and the Palm client has no window for them.
func v5SystemText(fromUIN uint32, msgType uint16, text string) (uint16, string) {
	fields := strings.Split(text, fieldSeparator)
	switch msgType &^ multiRecipientFlag {
	case ICQLegacyMsgBroadcast:
		fields = strings.Split(broadcastText(fields), fieldSeparator)
	case ICQLegacyMsgServer:
	default:
		return msgType, text
	}
	if fromUIN == state.ICQAdministrator || len(fields) <= 5 {
		return msgType, text
	}
	return msgType&multiRecipientFlag | ICQLegacyMsgText, joinNonEmpty(fields[5:], "\r\n")
}

// v5PalmMessages converts a message for the Palm client, which displays only a
// few types.
func v5PalmMessages(msgType uint16, text string) []v5Message {
	msgType &^= multiRecipientFlag
	if peerOnlyMessage(msgType) {
		return nil
	}
	if msgType == ICQLegacyMsgPlugin {
		msgType, text = ICQLegacyMsgText, pluginText(text)
	}
	fields := strings.Split(text, fieldSeparator)
	switch msgType {
	case 6, 7, 8, 12:
		return []v5Message{{msgType: msgType, text: cutText(text, v5PalmMaxText+1)}}
	case 1, 4:
		text = strings.Join(fields, "\r\n")
	case 13, 14:
		msgType, text = ICQLegacyMsgText, gatewayText(fields)
	case 19:
		msgType, text = ICQLegacyMsgText, contactsText(fields)
	default:
		msgType, text = ICQLegacyMsgText, joinNonEmpty(fields, "\r\n")
	}

	var messages []v5Message
	for _, part := range splitText(text, v5PalmMaxText) {
		// The client reserves one byte too few for a text without a CR.
		messages = append(messages, v5Message{msgType: msgType, text: part.text + "\r"})
	}
	return messages
}

// v5Status maps a status to the values that V5 clients send: Online (0), Away
// (1), N/A (5), Occupied (0x11), Do Not Disturb (0x13) and Free For Chat (0x20).
// The flags for web presence, a hidden IP address, a birthday and an own web
// server are kept.
func v5Status(status uint32) uint32 {
	flags := status & (ICQLegacyStatusFlagWebAware | ICQLegacyStatusFlagHideIP |
		ICQLegacyStatusFlagBirthday | ICQLegacyStatusFlagWebFront)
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

// v5PeerStatus is v5Status for a user at an address. The flag for an own web
// server is left out when others can't reach that server.
func v5PeerStatus(status uint32, peer v5PeerAddress) uint32 {
	status = v5Status(status)
	if peer.webPort == 0 {
		status &^= ICQLegacyStatusFlagWebFront
	}
	return status
}

// v5MacCharset returns the Macintosh code page for the languages of a Windows
// code page.
func v5MacCharset(charset encoding.Encoding) encoding.Encoding {
	if charset == charmap.Windows1251 {
		return charmap.MacintoshCyrillic
	}
	return charmap.Macintosh
}

// v5DoublesApostrophes reports whether the Macintosh client writes every
// apostrophe twice in messages of this type.
func v5DoublesApostrophes(msgType uint16) bool {
	msgType &^= multiRecipientFlag
	return msgType == ICQLegacyMsgURL || msgType == ICQLegacyMsgAuthReq
}

// v5SingleApostrophes undoes the doubling of apostrophes.
func v5SingleApostrophes(text string) string {
	return strings.ReplaceAll(text, "''", "'")
}
