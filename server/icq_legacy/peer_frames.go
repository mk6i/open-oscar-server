package icq_legacy

import (
	"bytes"
	"encoding/binary"
	"strings"

	"golang.org/x/text/encoding"
)

// Rewriting of the frames between two clients that are connected through the
// relay. Every address in a frame becomes the address of the relay, every port a
// port of the relay, and texts are converted between the code pages.

// Commands of the frames on the main connection of two clients.
const (
	peerCancel    uint16 = 0x07D0
	peerReply     uint16 = 0x07DA
	peerReverse   uint16 = 0x07E4 // first frame between a version 1 client and a client that was asked to connect
	peerRequest   uint16 = 0x07EE
	peerKeepalive uint16 = 0x0802
	peerFirewall  uint16 = 0x080C
)

// Request types that exist only between two clients.
const (
	peerTypeChat      uint16 = 2
	peerTypeFile      uint16 = 3
	peerTypePhoneCall uint16 = 21
	peerTypeFolder    uint16 = 25
	peerTypeRoom      uint16 = 1004 // text of a user who is free for chat
	peerTypePhoneList uint16 = 1008
)

const (
	peerDirectMode   uint8  = 4   // connection mode of a user who accepts connections
	peerMaxText             = 511 // longest text that a client before version 6 accepts, in bytes
	peerMaxText6            = 0x7FFE
	peerMaxFrameV1          = 0x400 // receive buffer of a version 1 client for one frame
	peerHelloLength         = 26
	peerHelloLength6        = 44
	peerHelloLength7        = 48
	peerHelloShift6         = 6    // offset of the fields in a version 6 hello from those of the older one
	peerChatFormV1   uint32 = 0x0B // first DWORD of a version 1 chat handshake
	peerBodyLength          = 17   // address, status and mode fields after the text of a frame
	peerUnavailable         = "The chat room information of this user is not available."
)

// peerAccepted is the answer of a version 6 client to a hello.
var peerAccepted = []byte{1, 0, 0, 0}

// peerPortKind tells which kind of connection a port of the relay accepts.
type peerPortKind int

const (
	peerPortMain peerPortKind = iota
	peerPortChat
	peerPortFile
)

// peerUser describes a client for the relay.
type peerUser struct {
	uin         uint32
	version     uint16 // version of the peer protocol
	port        uint16 // port of the main connection
	mode        uint8  // connection mode in the login
	charset     encoding.Encoding
	mac         bool
	noRoomReply bool // the client ends with a fault when it is asked for its chat room
}

// ignoresContacts reports whether the client drops messages with contacts.
func (u peerUser) ignoresContacts() bool {
	return u.version < 3 || u.mac
}

// peerPorts maps the ports of clients to ports of the relay.
type peerPorts interface {
	// open returns the port of the relay that leads to a port of a user, or 0
	// when there is none. The partner is the user who is expected to connect.
	open(kind peerPortKind, owner, partner uint32, port uint16) uint16
	// owned reports whether a port belongs to the relay.
	owned(port uint16) bool
}

// peerRewriter rewrites what one user sends to another.
type peerRewriter struct {
	address  [4]byte // address of the relay
	ports    peerPorts
	from, to peerUser
}

// mainPort returns the port of the relay for the main connection of a user.
func (w peerRewriter) mainPort(user peerUser) uint16 {
	return w.ports.open(peerPortMain, user.uin, 0, user.port)
}

// mapped returns the port of the relay for a port of the sender. A port that the
// relay has given out before stays as it is.
func (w peerRewriter) mapped(kind peerPortKind, port uint16) uint16 {
	if port == 0 || w.ports.owned(port) {
		return port
	}
	return w.ports.open(kind, w.from.uin, w.to.uin, port)
}

// setAddress replaces an address in a frame. An empty address stays empty.
func (w peerRewriter) setAddress(field []byte) {
	if !bytes.Equal(field[:4], make([]byte, 4)) {
		copy(field, w.address[:])
	}
}

// isPeerHello reports whether a frame is the hello at the start of a connection.
func isPeerHello(frame []byte) bool {
	return len(frame) > 0 && frame[0] == 0xFF && (len(frame) == peerHelloLength ||
		isLongPeerHello(frame) && int(binary.LittleEndian.Uint16(frame[3:])) == len(frame)-5)
}

// isLongPeerHello reports whether a hello has the form of version 6 or 7.
func isLongPeerHello(hello []byte) bool {
	return len(hello) == peerHelloLength6 || len(hello) == peerHelloLength7
}

// peerHelloUIN returns the number of the user who sent a hello.
func peerHelloUIN(hello []byte) uint32 {
	if isLongPeerHello(hello) {
		return binary.LittleEndian.Uint32(hello[9+peerHelloShift6:])
	}
	return binary.LittleEndian.Uint32(hello[9:])
}

// hello rewrites a hello: 0xFF, WORD version, WORD subversion, DWORD session
// port, UIN, address, local address, BYTE mode and DWORD port. Version 6 has a
// WORD length and the UIN of the receiver after the version, and the port of the
// personal web server near its end. Version 7 adds the DWORD identifier of a
// requested connection.
func (w peerRewriter) hello(hello []byte, kind peerPortKind) []byte {
	out := append([]byte{}, hello...)
	fields := out
	if isLongPeerHello(out) {
		if len(out) == peerHelloLength6 && binary.LittleEndian.Uint16(out[1:]) > 6 {
			binary.LittleEndian.PutUint16(out[1:], 6)
		}
		clear(out[36:40])
		fields = out[peerHelloShift6:]
	}
	if session := uint16(binary.LittleEndian.Uint32(fields[5:])); session != 0 {
		if kind == peerPortChat {
			session = w.mapped(peerPortChat, session)
		} else if kind == peerPortMain && session == w.from.port {
			session = w.mainPort(w.from)
		}
		binary.LittleEndian.PutUint32(fields[5:], uint32(session))
	}
	w.setAddress(fields[13:])
	w.setAddress(fields[17:])
	fields[21] = peerDirectMode
	if binary.LittleEndian.Uint32(fields[22:]) != 0 {
		binary.LittleEndian.PutUint32(fields[22:], uint32(w.mainPort(w.from)))
	}
	return out
}

// newHello builds the hello for a version 1 client, which sends none. Clients of
// version 6 answer a connection only after a hello.
func (w peerRewriter) newHello(kind peerPortKind) []byte {
	port := uint32(w.mainPort(w.from))
	session := port
	if kind == peerPortMain {
		session = 0
	}
	out := []byte{0xFF, 1, 0, 0, 0}
	out = binary.LittleEndian.AppendUint32(out, session)
	out = binary.LittleEndian.AppendUint32(out, w.from.uin)
	out = append(append(out, w.address[:]...), w.address[:]...)
	return binary.LittleEndian.AppendUint32(append(out, peerDirectMode), port)
}

// swappedPort returns the port in a DWORD field that has it in network byte order.
func swappedPort(field []byte) uint16 { return binary.BigEndian.Uint16(field) }

// setPorts writes a port in network byte order at one offset and as an ordinary
// DWORD at another. Offsets that are not in the frame are left out.
func setPorts(frame []byte, swapped, plain int, port uint16) {
	if swapped >= 0 && swapped+4 <= len(frame) {
		binary.BigEndian.PutUint16(frame[swapped:], port)
	}
	if plain >= 0 && plain+4 <= len(frame) {
		binary.LittleEndian.PutUint32(frame[plain:], uint32(port))
	}
}

// peerFrameHeader is the start of a frame before version 6: DWORD UIN, WORD
// version, WORD command and WORD sequence.
type peerFrameHeader struct {
	uin              uint32
	version, command uint16
}

const peerHeaderLength = 10

func parsePeerFrame(frame []byte) (peerFrameHeader, bool) {
	if len(frame) < peerHeaderLength {
		return peerFrameHeader{}, false
	}
	h := peerFrameHeader{
		uin:     binary.LittleEndian.Uint32(frame),
		version: binary.LittleEndian.Uint16(frame[4:]),
		command: binary.LittleEndian.Uint16(frame[6:]),
	}
	switch h.command {
	case peerCancel, peerReply, peerReverse, peerRequest, peerKeepalive, peerFirewall:
		return h, h.version > 0 && h.version <= 6
	}
	return h, false
}

const (
	peerTypeOffset = 14 // a WORD, after the header and the UIN of the sender
	peerTextOffset = 16
)

// frame rewrites a readable frame of a version before 6: the header, DWORD UIN,
// WORD type, the text, the address, the local address, DWORD port, BYTE mode,
// DWORD status and the fields of the type.
func (w peerRewriter) frame(frame []byte, version uint16) []byte {
	out := append([]byte{}, frame...)
	if len(out) < peerHeaderLength {
		return out
	}
	command := binary.LittleEndian.Uint16(out[6:])
	if version == 1 && len(out) >= peerHeaderLength+4 {
		clear(out[len(out)-4:]) // unused bytes that may contain a part of the password
	}
	if command == peerKeepalive || len(out) < peerTextOffset {
		return out
	}
	_, body, ok := peerString(out, peerTextOffset)
	if !ok || body+peerBodyLength > len(out) {
		return out
	}
	w.setAddress(out[body:])
	w.setAddress(out[body+4:])
	if binary.LittleEndian.Uint32(out[body+8:]) != 0 {
		binary.LittleEndian.PutUint32(out[body+8:], uint32(w.mainPort(w.from)))
	}
	out[body+12] = peerDirectMode

	msgType := binary.LittleEndian.Uint16(out[peerTypeOffset:]) &^ multiRecipientFlag
	accepted := command == peerReply && binary.LittleEndian.Uint32(out[body+13:]) == 0
	w.sessionPort(out, msgType, command, accepted, body+peerBodyLength, version)
	return w.frameText(out, msgType, command, version)
}

// sessionPort replaces the port of a chat or a file transfer in the fields of a
// request or an answer. An answer names the port that the user has opened, and a
// chat request may name the port of a chat that the other user can join.
func (w peerRewriter) sessionPort(frame []byte, msgType, command uint16, accepted bool, fields int, version uint16) {
	kind, swapped, plain := peerPortChat, -1, -1
	switch {
	case msgType == peerTypeChat && (accepted || command == peerRequest):
		if _, end, ok := peerString(frame, fields); ok {
			swapped, plain = end, end+4
		}
	case msgType == peerTypeFile && accepted:
		kind, swapped = peerPortFile, fields
		if _, end, ok := peerString(frame, fields+4); ok {
			plain = end + 4
		}
	}
	if swapped < 0 || swapped+4 > len(frame) {
		return
	}
	if port := swappedPort(frame[swapped:]); port != 0 {
		if version == 1 {
			plain = -1
		}
		setPorts(frame, swapped, plain, w.mapped(kind, port))
	}
}

// frameText converts the texts of a frame before version 6.
func (w peerRewriter) frameText(frame []byte, msgType, command, version uint16) []byte {
	if w.from.mac && command == peerRequest && msgType == ICQLegacyMsgURL {
		// The Macintosh client doubles apostrophes in web addresses.
		frame = replacePeerString(frame, peerTextOffset, func(text string) string { return strings.ReplaceAll(text, "''", "'") })
	}
	limit := func(text string) int {
		if version == 1 {
			return min(peerMaxText, peerMaxFrameV1-(len(frame)-len(text)))
		}
		return peerMaxText
	}
	if w.from.charset == w.to.charset || command == peerFirewall {
		return frame
	}
	name := func(text string) string { return recode(w.from.charset, w.to.charset, text, limit(text)) }
	fields := func() int {
		_, end, _ := peerString(frame, peerTextOffset)
		return end + peerBodyLength
	}
	frame = replacePeerString(frame, peerTextOffset, func(text string) string {
		return w.text(text, msgType, command, limit(text))
	})
	switch {
	case command == peerRequest && msgType == peerTypeFile:
		frame = replacePeerString(frame, fields()+4, name)
	case command == peerRequest && msgType == peerTypeChat:
		frame = replacePeerString(frame, fields(), name)
	case command == peerReply && msgType == peerTypePhoneList:
		frame = convertPhoneList(frame, fields()+4, name)
	}
	return frame
}

// text converts the text of a request, an answer or a cancellation. Only some
// types have fields in it.
func (w peerRewriter) text(text string, msgType, command uint16, limit int) string {
	hasFields := msgType == peerTypePhoneCall
	if command == peerRequest {
		switch msgType {
		case ICQLegacyMsgText, peerTypeChat, peerTypeFile, 10, 16, 17, 18: // the last four start other programs
		default:
			hasFields = true
		}
	}
	if !hasFields {
		return recode(w.from.charset, w.to.charset, text, limit)
	}
	return cutText(convertFields(w.from.charset, w.to.charset, text), limit)
}

// convertPhoneList converts the strings of a list of telephone numbers at offset
// o: DWORD count, then for each number the location, the area code, the number,
// the country, a DWORD and the extension.
func convertPhoneList(frame []byte, o int, convert func(string) string) []byte {
	if o < 0 || o+4 > len(frame) {
		return frame
	}
	count := int(int32(binary.LittleEndian.Uint32(frame[o:])))
	o += 4
	for range max(count, 0) {
		for _, gap := range []int{0, 0, 0, 4, 0} {
			frame = replacePeerString(frame, o, convert)
			_, end, ok := peerString(frame, o)
			if !ok {
				return frame
			}
			o = end + gap
		}
	}
	return frame
}

// peerFrame6 has the offsets in a readable version 6 frame: DWORD check code, WORD
// command, a block with a WORD length, WORD type, DWORD status, the text and the
// fields of the type.
type peerFrame6 struct {
	command, msgType uint16
	status           uint32
	block, fields    int // offset behind the block and offset of the fields
}

func parsePeerFrame6(frame []byte) (peerFrame6, bool) {
	if len(frame) < 8 {
		return peerFrame6{}, false
	}
	f := peerFrame6{command: binary.LittleEndian.Uint16(frame[4:])}
	f.block = 8 + int(binary.LittleEndian.Uint16(frame[6:]))
	if f.block+6 > len(frame) {
		return f, false
	}
	f.msgType = binary.LittleEndian.Uint16(frame[f.block:]) &^ multiRecipientFlag
	f.status = binary.LittleEndian.Uint32(frame[f.block+2:])
	var ok bool
	_, f.fields, ok = peerString(frame, f.block+6)
	return f, ok
}

// frame6 rewrites a readable version 6 frame. It has no address, because the
// receiver takes it from the hello.
func (w peerRewriter) frame6(frame []byte) []byte {
	out := append([]byte{}, frame...)
	f, ok := parsePeerFrame6(out)
	if !ok {
		return out
	}
	w.sessionPort6(out, f)
	if w.from.charset == w.to.charset {
		return out
	}
	name := func(text string) string { return recode(w.from.charset, w.to.charset, text, peerMaxText6) }
	out = replacePeerString(out, f.block+6, func(text string) string { return w.text(text, f.msgType, f.command, peerMaxText6) })
	f, _ = parsePeerFrame6(out)
	switch {
	case f.msgType == peerTypeFile && f.command == peerRequest:
		out = replacePeerString(out, f.fields+4, name)
	case f.msgType == peerTypeChat && f.command != peerCancel:
		out = replacePeerString(out, f.fields, name)
	case f.msgType == peerTypePhoneList && f.command == peerReply:
		out = convertPhoneList(out, f.fields, name)
	case f.msgType == ICQLegacyMsgPlugin && f.command == peerRequest:
		out = append(out[:f.fields:f.fields], convertPlugin(w.from.charset, w.to.charset, out[f.fields:])...)
	}
	return out
}

// Plugins whose messages have the port of a file transfer.
var (
	peerVoicePlugin    = []byte("\xd1\xd0\x31\xc0\x2c\x31\xd2\x11\x8a\x09\x00\x10\x4b\x9b\x48\xab")
	peerDownloadPlugin = []byte("\xd1\xdd\x59\x06\xc8\xfa\xd2\x11\xac\xb6\x00\x10\x4b\xbc\x2b\x53")
)

func (w peerRewriter) sessionPort6(frame []byte, f peerFrame6) {
	accepted := f.command == peerReply && f.status == 0
	kind, swapped, plain := peerPortFile, -1, -1
	switch {
	case f.msgType == peerTypeChat && (accepted || f.command == peerRequest):
		if _, end, ok := peerString(frame, f.fields); ok {
			kind, swapped, plain = peerPortChat, end, end+4
		}
	case f.msgType == peerTypeFile && accepted:
		swapped = f.fields
		if _, end, ok := peerString(frame, f.fields+4); ok {
			plain = end + 4
		}
	case f.msgType == peerTypeFolder && f.command == peerRequest:
		swapped = f.fields
	case f.msgType == ICQLegacyMsgPlugin:
		swapped = pluginPort(frame, f, accepted)
	}
	if swapped < 0 || swapped+2 > len(frame) {
		return
	}
	if port := swappedPort(frame[swapped:]); port != 0 {
		port = w.mapped(kind, port)
		binary.BigEndian.PutUint16(frame[swapped:], port)
		if plain >= 0 && plain+4 <= len(frame) {
			binary.LittleEndian.PutUint32(frame[plain:], uint32(port))
		}
	}
}

// pluginPort returns the offset of the port in a plugin message, or -1. An
// accepted voice message has it at the start of its data. A request for the files
// of a plugin has it after a comment, a DWORD, the name and the plugin ID.
func pluginPort(frame []byte, f peerFrame6, accepted bool) int {
	if f.fields+20 > len(frame) {
		return -1
	}
	id, function := frame[f.fields+2:f.fields+18], binary.LittleEndian.Uint16(frame[f.fields+18:])
	data := f.fields + 2 + int(binary.LittleEndian.Uint16(frame[f.fields:]))
	if data+4 > len(frame) {
		return -1
	}
	size := binary.LittleEndian.Uint32(frame[data:])
	data += 4
	if accepted && bytes.Equal(id, peerVoicePlugin) && size >= 4 {
		return data
	}
	if f.command != peerRequest || function != 1 || !bytes.Equal(id, peerDownloadPlugin) {
		return -1
	}
	r := bodyReader{data: frame[data:]}
	r.longString()
	r.uint32()
	r.longString()
	r.take(16)
	if r.failed {
		return -1
	}
	return len(frame) - len(r.data)
}

// roomReply answers a request for the chat room of a user whose client cannot
// answer it. The request is a readable frame before version 6.
func (w peerRewriter) roomReply(request []byte) []byte {
	_, body, ok := peerString(request, peerTextOffset)
	if !ok || body+peerBodyLength > len(request) {
		return nil
	}
	out := binary.LittleEndian.AppendUint32(nil, w.to.uin)
	out = append(out, request[4:6]...)
	out = binary.LittleEndian.AppendUint16(out, peerReply)
	out = append(out, request[8:10]...)
	out = binary.LittleEndian.AppendUint32(out, w.to.uin)
	out = binary.LittleEndian.AppendUint16(out, peerTypeRoom)
	out = appendString(out, peerUnavailable)
	out = append(append(out, w.address[:]...), w.address[:]...)
	out = binary.LittleEndian.AppendUint32(out, uint32(w.mainPort(w.to)))
	out = binary.LittleEndian.AppendUint32(append(out, peerDirectMode), 0)
	return append(out, request[body+peerBodyLength:]...)
}

// roomReply6 is roomReply for version 6.
func roomReply6(request []byte, f peerFrame6) []byte {
	out := binary.LittleEndian.AppendUint16(make([]byte, 4), peerReply)
	out = append(out, request[6:f.block]...)
	out = binary.LittleEndian.AppendUint16(out, peerTypeRoom)
	out = appendString(append(out, 0, 0, 0, 0), peerUnavailable)
	return append(out, make([]byte, 8)...)
}

// contactsAsText sends contacts as an ordinary message to a client that drops
// them. The sender waits for an answer to its own type, so the type of the
// answer is changed back.
type contactsAsText struct {
	types map[string]uint16 // types of the changed requests by their ID
	order []uint16          // types of the unanswered messages to a version 1 client, whose answers have no ID
}

// request changes a request with contacts into a text message.
func (c *contactsAsText) request(frame []byte, to peerUser) []byte {
	msgType := binary.LittleEndian.Uint16(frame[peerTypeOffset:]) &^ multiRecipientFlag
	if to.version == 1 && (msgType == ICQLegacyMsgText || msgType == ICQLegacyMsgContacts) {
		c.order = append(c.order, msgType)
	}
	text, end, ok := peerString(frame, peerTextOffset)
	if msgType != ICQLegacyMsgContacts || !to.ignoresContacts() || !ok || len(frame) != end+peerBodyLength+4 {
		return frame
	}
	if c.types == nil {
		c.types = make(map[string]uint16)
	}
	c.types[string(frame[len(frame)-4:])] = msgType
	out := binary.LittleEndian.AppendUint16(append([]byte{}, frame[:peerTypeOffset]...), ICQLegacyMsgText)
	out = appendString(out, cutText(contactsText(strings.Split(text, fieldSeparator)), peerMaxText))
	return append(out, frame[end:]...)
}

// reply restores the type in the answer to a changed request.
func (c *contactsAsText) reply(frame []byte, version uint16) []byte {
	if len(frame) < peerTextOffset+4 {
		return frame
	}
	msgType, found := c.types[string(frame[len(frame)-4:])]
	if version == 1 {
		found = binary.LittleEndian.Uint16(frame[peerTypeOffset:]) == ICQLegacyMsgText && len(c.order) > 0
		if found {
			msgType, c.order = c.order[0], c.order[1:]
		}
	}
	if !found {
		return frame
	}
	delete(c.types, string(frame[len(frame)-4:]))
	out := append([]byte{}, frame...)
	binary.LittleEndian.PutUint16(out[peerTypeOffset:], msgType)
	return out
}
