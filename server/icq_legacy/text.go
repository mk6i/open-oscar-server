package icq_legacy

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
)

// encodeLegacyText converts UTF-8 text to the code page of a legacy client. A
// character that the code page lacks becomes its Latin form or '?'. Text that is
// not valid UTF-8 is taken to be in the code page already and is returned
// unchanged.
func encodeLegacyText(charset encoding.Encoding, text string) string {
	if isASCII(text) || !utf8.ValidString(text) {
		return text
	}
	return encodeRunes(charset, text, false)
}

// encodeLegacyField is encodeLegacyText for a field of a message. A character
// encoded as the separator of the fields is replaced too.
func encodeLegacyField(charset encoding.Encoding, text string) string {
	if !utf8.ValidString(text) {
		return strings.ReplaceAll(text, fieldSeparator, "?")
	}
	return encodeRunes(charset, text, true)
}

func encodeRunes(charset encoding.Encoding, text string, isField bool) string {
	var sb strings.Builder
	var previous rune
	for _, r := range text {
		sb.WriteString(encodeRune(charset, r, previous, isField))
		previous = r
	}
	return sb.String()
}

// encodeRune converts the character r, which follows the character previous.
func encodeRune(charset encoding.Encoding, r, previous rune, isField bool) string {
	encoded, err := charset.NewEncoder().String(string(r))
	if err == nil && (!isField || encoded != fieldSeparator) {
		return encoded
	}
	if form, ok := latinForm(r, previous); ok {
		return form
	}
	return "?"
}

// decodeLegacyText converts text in the code page of legacy clients to UTF-8.
func decodeLegacyText(charset encoding.Encoding, text string) string {
	if isASCII(text) {
		return text
	}
	decoded, err := charset.NewDecoder().String(text)
	if err != nil {
		return strings.ToValidUTF8(text, "?")
	}
	return decoded
}

const (
	// multiRecipientFlag marks the type of a message sent to several users.
	multiRecipientFlag uint16 = 0x8000

	// fieldSeparator separates the fields of a typed message text.
	fieldSeparator = "\xFE"
)

// legacyMessage is a message in a form that the receiving client displays.
type legacyMessage struct {
	msgType uint16
	text    string
}

// pluginSeparator separates the text of a plugin message from the plugin block
// and the plugin data.
const pluginSeparator = "\x00"

// splitPluginMessage returns the text of a plugin message and the bytes after it.
func splitPluginMessage(message string) (text string, plugin string) {
	text, plugin, _ = strings.Cut(message, pluginSeparator)
	return text, plugin
}

// greetingCard is the function name of a plugin message with a greeting card.
const greetingCard = "Greeting Card"

// pluginText returns a plugin message as plain text for clients without plugins:
// its text, the name of the plugin function and, for a greeting card, the title,
// the message and the name of the sender.
func pluginText(message string) string {
	text, plugin := splitPluginMessage(message)
	r := bodyReader{data: []byte(plugin)}
	block := bodyReader{data: r.take(int(r.uint16()))}
	block.take(16) // id of the plugin
	block.uint16() // number of the function
	name := block.longString()
	parts := append(strings.Split(text, fieldSeparator), name)
	if name == greetingCard {
		card := bodyReader{data: []byte(r.longString())}
		var fields [8]string
		for i := range fields {
			fields[i] = card.longString()
		}
		parts = append(parts, fields[4], fields[6], fields[7])
	}
	return joinNonEmpty(parts, "\r\n")
}

// icqMultiRecipientFlag is the flag of an ICQ message in OSCAR that corresponds
// to multiRecipientFlag.
const icqMultiRecipientFlag uint8 = 0x80

// icqMessageFlags returns the flags of an ICQ message in OSCAR for a message type.
func icqMessageFlags(msgType uint16) uint8 {
	return uint8(msgType>>8) & icqMultiRecipientFlag
}

// parseICQMessage reads the payload of an ICQ message in OSCAR: the UIN of the
// sender, the type, the flags and the text. The text of a plugin message includes
// the plugin data, any other text ends at the first NUL.
func parseICQMessage(payload []byte) (msgType uint16, text string, err error) {
	r := bodyReader{data: payload}
	r.uint32() // UIN of the sender
	msgType = uint16(r.uint8()) | uint16(r.uint8()&icqMultiRecipientFlag)<<8
	text = r.string()
	if r.failed {
		return 0, "", errMalformedRequest
	}
	if msgType&^multiRecipientFlag != ICQLegacyMsgPlugin {
		text, _, _ = strings.Cut(text, "\x00")
	}
	return msgType, text, nil
}

// peerOnlyMessage reports whether a message type works only on a direct
// connection between two clients, such as a chat or file request.
func peerOnlyMessage(msgType uint16) bool {
	switch msgType {
	case 2, 3, 10, 15, 22:
		return true
	}
	return msgType >= 1000 && msgType <= 1008
}

// cutText limits a text to maxLen bytes.
func cutText(text string, maxLen int) string {
	return text[:min(len(text), maxLen)]
}

// splitText returns a text as messages of at most maxLen bytes.
func splitText(text string, maxLen int) []legacyMessage {
	var messages []legacyMessage
	for len(text) > maxLen {
		messages = append(messages, legacyMessage{ICQLegacyMsgText, text[:maxLen]})
		text = text[maxLen:]
	}
	return append(messages, legacyMessage{ICQLegacyMsgText, text})
}

// gatewayText turns the fields of a pager or mail message (nick, first name,
// last name, email, an unused field and the text) into plain text.
func gatewayText(fields []string) string {
	if len(fields) < 6 {
		return joinNonEmpty(fields, "\r\n")
	}
	sender := joinNonEmpty([]string{fields[0], fields[3]}, " ")
	return sender + "\r\n" + strings.Join(fields[5:], " ")
}

// contactsText turns the fields of a contacts message (the count, then number
// and nick of each contact) into one line per contact.
func contactsText(fields []string) string {
	lines := []string{"Contacts:"}
	for i := 1; i+1 < len(fields); i += 2 {
		lines = append(lines, fields[i+1]+" ("+fields[i]+")")
	}
	return strings.Join(lines, "\r\n")
}

// broadcastText turns the fields of a broadcast (five sender fields, subject,
// text, URL and button label) into those of a system message, which has one text
// after the sender fields.
func broadcastText(fields []string) string {
	if len(fields) > 5 {
		body := joinNonEmpty(fields[5:min(len(fields), 8)], "\r\n")
		fields = append(fields[:5:5], body)
	}
	return strings.Join(fields, fieldSeparator)
}

// broadcastMessages returns a broadcast as system messages of at most maxLen
// bytes, each with the sender fields.
func broadcastMessages(flag uint16, fields []string, maxLen int) []legacyMessage {
	text := broadcastText(fields)
	if len(text) <= maxLen || len(fields) <= 5 {
		return []legacyMessage{{ICQLegacyMsgServer | flag, cutText(text, maxLen)}}
	}
	sender := strings.Join(fields[:5], fieldSeparator) + fieldSeparator
	if len(sender) >= maxLen {
		sender = strings.Repeat(fieldSeparator, 5)
	}
	messages := splitText(text[len(strings.Join(fields[:5], fieldSeparator))+1:], maxLen-len(sender))
	for i := range messages {
		messages[i] = legacyMessage{ICQLegacyMsgServer | flag, sender + messages[i].text}
	}
	return messages
}

// joinNonEmpty joins the parts that are not empty.
func joinNonEmpty(parts []string, separator string) string {
	var kept []string
	for _, part := range parts {
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, separator)
}
