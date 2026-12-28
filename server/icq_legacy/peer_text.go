package icq_legacy

import (
	"encoding/binary"
	"encoding/hex"
	"strings"

	"golang.org/x/text/encoding"
)

// Text conversion for connections between two clients with different code pages.

const (
	peerMaxNick      = 20   // longest nick that a client accepts as input, in bytes
	peerMaxChatCode  = 1024 // longest argument block of a chat control code; font names are much shorter
	peerMaxFileFrame = 8192 // longest frame of a file transfer; a data frame has 2049 bytes
)

// recode converts text and cuts it at a character to at most limit bytes.
func recode(from, to encoding.Encoding, text string, limit int) string {
	var sb strings.Builder
	var previous rune
	for _, r := range decodeLegacyText(from, text) {
		encoded := encodeRune(to, r, previous, false)
		if sb.Len()+len(encoded) > limit {
			break
		}
		sb.WriteString(encoded)
		previous = r
	}
	return sb.String()
}

// peerString returns the string at offset o of a frame, without its final zero,
// and the offset behind it. The string starts with its length as a WORD.
func peerString(frame []byte, o int) (text string, end int, ok bool) {
	if o < 0 || o+2 > len(frame) {
		return "", 0, false
	}
	end = o + 2 + int(binary.LittleEndian.Uint16(frame[o:]))
	if end > len(frame) {
		return "", 0, false
	}
	text, _, _ = strings.Cut(string(frame[o+2:end]), "\x00")
	return text, end, true
}

// replacePeerString returns the frame with another string at offset o. An empty
// string stays as it is, because clients write it in two forms.
func replacePeerString(frame []byte, o int, convert func(string) string) []byte {
	text, end, ok := peerString(frame, o)
	if !ok || text == "" {
		return frame
	}
	out := appendString(append([]byte{}, frame[:o]...), convert(text))
	return append(out, frame[end:]...)
}

// streamConverter converts the bytes that one client sends to another. Bytes of
// an incomplete unit are kept until the rest arrives.
type streamConverter interface {
	convert(data []byte) []byte
}

// chatConverter converts the text of a chat after its handshake. The text is
// mixed with control codes, whose form depends on the versions of the peer
// protocol of both clients.
type chatConverter struct {
	from, to encoding.Encoding
	// longCodes means that a control code is a zero byte, the code, its length as
	// a DWORD and the arguments.
	longCodes bool
	version1  bool
	pending   []byte
	line      []int // encoded length of each character in the current line
	previous  rune
	raw       bool // set after an invalid control code; the rest passes unchanged
}

func newChatConverter(from, to encoding.Encoding, sender, receiver uint16) *chatConverter {
	return &chatConverter{from: from, to: to, longCodes: sender >= 6 && receiver >= 5, version1: sender < 2}
}

// chatCodeArguments are the argument lengths of the short control codes. Font
// names (0x10) have a string before these bytes.
var chatCodeArguments = map[byte]int{
	0x00: 4, 0x01: 4, 0x02: 4, 0x05: 4, 0x06: 4, 0x09: 6, 0x0E: 2, 0x0F: 6, 0x10: 2, 0x11: 4, 0x12: 4,
}

// codeLength returns the length of the control code at the start of b, 0 for a
// text character, or false when the code is not complete.
func (c *chatConverter) codeLength(b []byte) (int, bool) {
	code, length := b[0], 0
	switch {
	case c.longCodes && code != 0:
		if code == 0x07 || code == 0x08 || code == '\n' || code == '\r' {
			return 1, true
		}
		return 0, true
	case c.longCodes:
		if len(b) < 6 {
			return 0, false
		}
		size := binary.LittleEndian.Uint32(b[2:])
		if size > peerMaxChatCode {
			c.raw = true
			return 0, true
		}
		length = 6 + int(size)
		if (b[1] == 0x10 || b[1] == 0x14) && size > 0 {
			length-- // the length of font and picture codes is one too large
		}
	case code > 0x12, c.version1 && (code > 0x0F || code == 0x0B):
		return 0, true
	default:
		length = 1 + chatCodeArguments[code]
		if code == 0x10 {
			if len(b) < 3 {
				return 0, false
			}
			length += 2 + int(binary.LittleEndian.Uint16(b[1:]))
			if length > peerMaxChatCode {
				c.raw = true
				return 0, true
			}
		}
	}
	return length, len(b) >= length
}

func (c *chatConverter) convert(data []byte) []byte {
	c.pending = append(c.pending, data...)
	var out []byte
	for len(c.pending) > 0 {
		length := 0
		if !c.raw {
			var ok bool
			if length, ok = c.codeLength(c.pending); !ok {
				return out
			}
		}
		if c.raw {
			out = append(out, c.pending...)
			c.pending = nil
			return out
		}
		if length == 0 {
			for _, r := range decodeLegacyText(c.from, string(c.pending[:1])) {
				encoded := encodeRune(c.to, r, c.previous, false)
				out = append(out, encoded...)
				c.line = append(c.line, len(encoded))
				c.previous = r
			}
			c.pending = c.pending[1:]
			continue
		}
		code := c.pending[:length]
		switch {
		case length == 1 && code[0] == 0x08 && len(c.line) > 0:
			// A character may have several letters at the receiver.
			for range c.line[len(c.line)-1] {
				out = append(out, 0x08)
			}
			c.line = c.line[:len(c.line)-1]
			c.previous = 0
		default:
			if length == 1 && code[0] == '\r' {
				c.line, c.previous = nil, 0
			}
			out = append(out, code...)
		}
		c.pending = c.pending[length:]
	}
	return out
}

// fileConverter converts the nicks and file names in the frames of a file
// transfer. The file data pass unchanged.
type fileConverter struct {
	from, to encoding.Encoding
	pending  []byte
	raw      bool // set after an invalid frame length; the rest passes unchanged
}

func (c *fileConverter) convert(data []byte) []byte {
	c.pending = append(c.pending, data...)
	var out []byte
	for !c.raw && len(c.pending) >= 2 {
		length := int(binary.LittleEndian.Uint16(c.pending))
		if length == 0 || length > peerMaxFileFrame {
			c.raw = true
			break
		}
		if len(c.pending) < 2+length {
			return out
		}
		out = append(out, peerFrame(c.convertFrame(c.pending[2:2+length]))...)
		c.pending = c.pending[2+length:]
	}
	if c.raw {
		out = append(out, c.pending...)
		c.pending = nil
	}
	return out
}

// convertFrame converts one frame: types 0 and 1 have the nick of a user, type 2
// has the name and the folder of a file.
func (c *fileConverter) convertFrame(frame []byte) []byte {
	nick := func(text string) string { return recode(c.from, c.to, text, peerMaxNick) }
	switch frame[0] {
	case 0:
		return replacePeerString(frame, 17, nick)
	case 1:
		return replacePeerString(frame, 5, nick)
	case 2:
		frame = replacePeerString(frame, 2, c.fileName)
		if _, end, ok := peerString(frame, 2); ok {
			frame = replacePeerString(frame, end, c.fileName)
		}
	}
	return frame
}

// fileNameReplacer replaces the characters that Windows does not allow in file
// names.
var fileNameReplacer = strings.NewReplacer("<", "_", ">", "_", ":", "_", `"`, "_", "/", "_", `\`, "_", "|", "_", "?", "_", "*", "_")

// fileName converts a file name. A Latin form gets no character that Windows
// does not allow in file names.
func (c *fileConverter) fileName(text string) string {
	var sb strings.Builder
	var previous rune
	for _, r := range decodeLegacyText(c.from, text) {
		encoded := encodeRune(c.to, r, previous, false)
		if r > 0x7F {
			encoded = fileNameReplacer.Replace(encoded)
		}
		sb.WriteString(encoded)
		previous = r
	}
	return sb.String()
}

// peerFrame puts the length, a WORD, before a frame.
func peerFrame(frame []byte) []byte {
	return append(binary.LittleEndian.AppendUint16(nil, uint16(len(frame))), frame...)
}

// pluginLayouts describes the data of the plugin messages that have texts, by
// the plugin and its function. The letters stand for w WORD, d DWORD, i plugin
// ID of 16 bytes, x bytes that stay as they are, t one text and l a list of
// texts separated by 0x9E. The last three have their length as a DWORD in front.
var pluginLayouts = map[pluginFunction]string{
	{"01e53b482ae4d111b679006097e1e294", 0}: "xttxtttt",  // greeting card
	{"d1dd5906c8fad211acb600104bbc2b53", 1}: "tdxidxxxt", // request for the files of a plugin
	{"d1d031c02c31d2118a0900104b9b48ab", 0}: "xt",        // voice message
	{"712b77cc0c2fd311af130090270d89ab", 0}: "wwl",       // ActiveList invitation
	{"11f4c136b1abd211aca800104bbc2b53", 0}: "wwwwl",     // message to a service contact
	{"11f4c136b1abd211aca800104bbc2b53", 1}: "wwl",       // list of service contacts
	{"c2e5d4f39049d311addf0090271a8bea", 0}: "ttxt",      // mail notice
}

type pluginFunction struct {
	id       string // in hexadecimal
	function uint16
}

const pluginListSeparator = "\x9e"

// convertPlugin converts the texts in a plugin block and its data. The block is
// a WORD length, the plugin ID, the function as a WORD and further fields; the
// length of the data follows as a DWORD. Unknown data stay unchanged.
func convertPlugin(from, to encoding.Encoding, plugin []byte) []byte {
	if len(plugin) < 20 {
		return plugin
	}
	start := 2 + int(binary.LittleEndian.Uint16(plugin)) + 4
	layout := pluginLayouts[pluginFunction{hex.EncodeToString(plugin[2:18]), binary.LittleEndian.Uint16(plugin[18:])}]
	if layout == "" || start < 24 || start > len(plugin) {
		return plugin
	}
	var out []byte
	rest := plugin[start:]
	for _, kind := range layout {
		size := map[rune]int{'w': 2, 'd': 4, 'i': 16}[kind]
		if size > 0 {
			if len(rest) < size {
				return plugin
			}
			out, rest = append(out, rest[:size]...), rest[size:]
			continue
		}
		if len(rest) < 4 || uint64(binary.LittleEndian.Uint32(rest)) > uint64(len(rest)-4) {
			return plugin
		}
		size = 4 + int(binary.LittleEndian.Uint32(rest))
		text := string(rest[4:size])
		switch kind {
		case 't':
			text = encodeLegacyText(to, decodeLegacyText(from, text))
		case 'l':
			parts := strings.Split(text, pluginListSeparator)
			for i, part := range parts {
				part = encodeLegacyText(to, decodeLegacyText(from, part))
				parts[i] = strings.ReplaceAll(part, pluginListSeparator, "?")
			}
			text = strings.Join(parts, pluginListSeparator)
		}
		out = append(binary.LittleEndian.AppendUint32(out, uint32(len(text))), text...)
		rest = rest[size:]
	}
	out = append(out, rest...)
	head := append([]byte{}, plugin[:start-4]...)
	return append(binary.LittleEndian.AppendUint32(head, uint32(len(out))), out...)
}
