package icq_legacy

import (
	"bytes"
	"encoding/binary"
)

// Handshake of a chat connection. The user who connects sends a hello with the
// own nick and chat port, the other one answers with a nick and the list of the
// members, to whom the first user then connects too.

// peerChatHello has the values of a chat hello that the relay needs.
type peerChatHello struct {
	uin     uint32
	version uint16 // version of the peer protocol
	short   bool   // form of version 1, without extension blocks
}

func parseChatHello(frame []byte) (peerChatHello, bool) {
	if len(frame) < 12 {
		return peerChatHello{}, false
	}
	h := peerChatHello{uin: binary.LittleEndian.Uint32(frame[8:]), version: 1}
	switch binary.LittleEndian.Uint32(frame) {
	case peerChatFormV1:
		h.short = true
		return h, true
	case 0x64, 0x65:
		// The second DWORD is the negative version of the peer protocol.
		h.version = uint16(-int32(binary.LittleEndian.Uint32(frame[4:])))
		return h, h.version >= 1 && h.version <= 100
	}
	return h, false
}

// chatNick converts the nick at offset o of a chat handshake.
func (w peerRewriter) chatNick(frame []byte, o int) []byte {
	if w.from.charset == w.to.charset {
		return frame
	}
	return replacePeerString(frame, o, func(text string) string { return recode(w.from.charset, w.to.charset, text, peerMaxNick) })
}

// chatHello rewrites a chat hello: DWORD form, DWORD key or version, DWORD UIN,
// the nick, the port in network byte order, two colours and the short list of
// members.
func (w peerRewriter) chatHello(frame []byte) ([]byte, bool) {
	out := w.chatNick(append([]byte{}, frame...), 12)
	_, o, ok := peerString(out, 12)
	if !ok || o+11 > len(out) {
		return nil, false
	}
	binary.BigEndian.PutUint16(out[o:], w.mapped(peerPortChat, binary.BigEndian.Uint16(out[o:])))
	if binary.LittleEndian.Uint32(out) == peerChatFormV1 {
		return out, w.shortMembers(out, o+10)
	}
	return out, true
}

// shortMembers rewrites the list of members at offset o: a count and, for each
// member, the address and the port in network byte order.
func (w peerRewriter) shortMembers(frame []byte, o int) bool {
	if o >= len(frame) || o+1+6*int(frame[o]) > len(frame) {
		return false
	}
	for i := range int(frame[o]) {
		w.hideStranger(frame[o+1+6*i:], binary.BigEndian.Uint16(frame[o+5+6*i:]))
	}
	return true
}

// hideStranger removes the address of a chat member who is not reached through
// the relay.
func (w peerRewriter) hideStranger(address []byte, port uint16) {
	if !bytes.Equal(address[:4], w.address[:]) || !w.ports.owned(port) {
		clear(address[:4])
	}
}

// chatExtension rewrites the extension block at offset o and returns the offset
// behind it: WORD version, WORD subversion, DWORD session port, address, local
// address, BYTE mode, WORD port, two DWORDs, the font name and two BYTEs.
func (w peerRewriter) chatExtension(frame []byte, o int) (int, bool) {
	if o+27 > len(frame) {
		return 0, false
	}
	_, end, ok := peerString(frame, o+27)
	if !ok || end+2 > len(frame) {
		return 0, false
	}
	session := w.mapped(peerPortChat, uint16(binary.LittleEndian.Uint32(frame[o+4:])))
	binary.LittleEndian.PutUint32(frame[o+4:], uint32(session))
	w.setAddress(frame[o+8:])
	w.setAddress(frame[o+12:])
	frame[o+16] = peerDirectMode
	if binary.LittleEndian.Uint16(frame[o+17:]) != 0 {
		binary.LittleEndian.PutUint16(frame[o+17:], w.mainPort(w.from))
	}
	return end + 2, true
}

const peerChatMemberLength = 29 // of an entry in the long list of members

// chatReply rewrites the answer to a chat hello: DWORD form, DWORD UIN, the nick,
// two colours, the extension block unless the hello was short, and the members.
// It returns the peer protocol version of the user who answers.
func (w peerRewriter) chatReply(frame []byte, hello peerChatHello) ([]byte, uint16, bool) {
	if len(frame) < 8 || binary.LittleEndian.Uint32(frame[4:]) != w.from.uin {
		return nil, 0, false
	}
	out := w.chatNick(append([]byte{}, frame...), 8)
	_, o, ok := peerString(out, 8)
	o += 8
	version := uint16(1)
	if ok && binary.LittleEndian.Uint32(out) != peerChatFormV1 {
		version = 2 // the exact version has no effect for a partner of version 1
	}
	if !ok || hello.short || version == 1 {
		return out, version, ok && w.shortMembers(out, o)
	}
	if o+2 > len(out) {
		return nil, 0, false
	}
	version = binary.LittleEndian.Uint16(out[o:])
	if o, ok = w.chatExtension(out, o); !ok || o >= len(out) || o+1+peerChatMemberLength*int(out[o]) > len(out) {
		return nil, 0, false
	}
	for i := range int(out[o]) {
		// The entry has the address at 12, the local address at 16, the mode at 20
		// and the chat port at 21.
		entry := out[o+1+peerChatMemberLength*i:]
		w.hideStranger(entry[12:], binary.LittleEndian.Uint16(entry[21:]))
		copy(entry[16:20], entry[12:16])
		entry[20] = peerDirectMode
	}
	return out, version, true
}
