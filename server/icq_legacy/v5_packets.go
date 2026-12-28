package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	// v5ClientHeaderLen is the size of the header of client packets in bytes.
	v5ClientHeaderLen = 24
	// v5ClientCheckOffset is the position of the checkcode in client packets.
	v5ClientCheckOffset = 20
	// v5CryptOffset is the position of the first encrypted byte in client packets.
	v5CryptOffset = 10
	// v5ServerHeaderLen is the size of the header of server packets in bytes.
	v5ServerHeaderLen = 21
	// v5ServerCheckOffset is the position of the checkcode in server packets.
	v5ServerCheckOffset = 17
	// v5ServerCommandOffset is the position of the command in server packets.
	v5ServerCommandOffset = 7
	// v5ServerSeqOffset is the position of the sequence number in server packets.
	v5ServerSeqOffset = 9
	// v5KeyFactor is multiplied by the packet length to make the encryption key.
	v5KeyFactor uint32 = 0x68656C6C
)

// v5CheckTable are the 256 bytes that the checkcode and the encryption use.
const v5CheckTable = "Y`7kebFHSaLY`W[=^4m6P?ogSaLY@Gc9P__?oGCiH31d5ZJBV@gSA\x07lIX;MFhCiH31DebFHSA\x07liH3QT]NlI8KUJbFH3Q4m6P___?oG" +
	"cY@g31d5ZjRn<Q4m6P__?O7K5ZJbfX;MfX[]NlIX;MfX;MFHSaLY@g31dUj2>DERn<1dUjRNliHSaL90oGcY`W[=>d5::ZjRNliHSal" +
	"IX;MFhc9P__?ogSA%A<QT=^T]NL9P___?oGCiH3QT]n<1d5Z\x00\x00"

// v5CheckBits says how the bits of the checkcode are rearranged in a client
// packet: the lowest bit of a group, its size and how far it moves up.
var v5CheckBits = [8]struct{ low, count, up int }{
	{0, 5, 12}, {5, 5, 1}, {10, 1, -10}, {11, 5, 16}, {16, 5, -15}, {21, 5, 1}, {26, 1, -15}, {27, 5, -10},
}

// v5Packet is a decrypted packet from a V5 client. A reply carries the request
// id of the packet that it answers.
type v5Packet struct {
	UIN       uint32 // 0 before the client has a user
	SessionID uint32 // chosen by the client
	Command   uint16
	SeqNum    uint16
	RequestID uint16
	Data      []byte // the body after the header
}

// v5ReadCheckcode returns the checkcode of a client packet with its bits in order.
func v5ReadCheckcode(packet []byte) uint32 {
	sent := binary.LittleEndian.Uint32(packet[v5ClientCheckOffset:])
	var code uint32
	for _, bits := range v5CheckBits {
		code |= sent >> (bits.low + bits.up) & (1<<bits.count - 1) << bits.low
	}
	return code
}

// cryptV5Packet returns the encrypted form of a plain client packet or the plain
// form of an encrypted one. The bytes of the checkcode have no meaning in the
// result.
func cryptV5Packet(packet []byte, checkcode uint32) []byte {
	size := len(packet)
	key := uint32(size)*v5KeyFactor + checkcode
	out := make([]byte, size+3) // the last 32-bit word may reach past the end
	copy(out, packet)
	for i := v5CryptOffset; i < size; i += 4 {
		word := binary.LittleEndian.Uint32(out[i:])
		binary.LittleEndian.PutUint32(out[i:], word^(key+uint32(v5CheckTable[i%len(v5CheckTable)])))
	}
	return out[:size]
}

// parseV5Packet decrypts a client packet, verifies its checkcode and reads its
// header. The client samples the byte for the checkcode while the field of the
// checkcode itself is 0.
func parseV5Packet(packet []byte) (*v5Packet, error) {
	if len(packet) < v5ClientHeaderLen {
		return nil, errors.New("packet too short")
	}
	code := v5ReadCheckcode(packet)
	packet = cryptV5Packet(packet, code)
	clear(packet[v5ClientCheckOffset:v5ClientHeaderLen])
	code ^= checkcodeKey(packet)
	position := int(code >> 24)
	if position >= len(packet) || byte(code>>16) != ^packet[position] || byte(code) != ^v5CheckTable[byte(code>>8)] {
		return nil, errors.New("wrong checkcode")
	}
	r := bodyReader{data: packet[6:]} // after the version and four zero bytes
	return &v5Packet{
		UIN: r.uint32(), SessionID: r.uint32(), Command: r.uint16(), SeqNum: r.uint16(), RequestID: r.uint16(),
		Data: packet[v5ClientHeaderLen:],
	}, nil
}

// buildV5Packet builds a server packet, which is not encrypted.
func buildV5Packet(sessionID uint32, command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := make([]byte, 0, v5ServerHeaderLen+len(body))
	packet = binary.LittleEndian.AppendUint16(packet, ICQLegacyVersionV5)
	packet = append(packet, 0)
	packet = binary.LittleEndian.AppendUint32(packet, sessionID)
	for _, value := range []uint16{command, seqNum, requestID} {
		packet = binary.LittleEndian.AppendUint16(packet, value)
	}
	packet = binary.LittleEndian.AppendUint32(packet, uin)
	packet = binary.LittleEndian.AppendUint32(packet, 0)
	packet = append(packet, body...)
	setCheckcode(packet, v5ServerCheckOffset, v5CheckTable)
	return packet
}

// v5Family is a group of V5 clients whose packets have the same layout.
type v5Family uint8

const (
	v5Family98a      v5Family = iota // ICQ 98a 1.30, whose requests are commands of their own
	v5Family99a                      // ICQ 99a
	v5Family99b                      // ICQ 99b
	v5Family2000a                    // ICQ 2000a Alpha
	v5FamilyPalm                     // ICQ for Palm OS
	v5FamilyMac                      // ICQ for Macintosh
	v5FamilyListHost                 // program that hosts an ActiveList
)

const (
	v5First99bBuild  uint16 = 300
	v5First2000Build uint16 = 400
	v5PalmBuild      uint16 = 1001
	v5Palm102Build   uint16 = 1021
	v5MacBuild161    uint16 = 0xA1
	// v5MacClient is the client type of the Macintosh client. It follows the
	// build number, where other clients send their operating system.
	v5MacClient uint16 = 7
	// v5ExtraLen is the number of bytes that at least follow the common fields in
	// the login of the 99a client and later ones.
	v5ExtraLen = 12
)

// v5FamilyOf returns the family of a client from its login: the build number,
// the value after it and the number of bytes after the common fields.
func v5FamilyOf(build, clientType uint16, extraLen int) v5Family {
	switch {
	case clientType == v5MacClient && extraLen < v5ExtraLen:
		return v5FamilyMac
	case build == v5PalmBuild || build == v5Palm102Build:
		return v5FamilyPalm
	case extraLen < v5ExtraLen:
		return v5Family98a
	case build < v5First99bBuild:
		return v5Family99a
	case build < v5First2000Build:
		return v5Family99b
	}
	return v5Family2000a
}

// hasNumberedRequests reports whether the client sends its requests inside
// command 0x064A. Such clients also have an authentication key for each peer.
func (f v5Family) hasNumberedRequests() bool {
	return f == v5Family99a || f == v5Family99b || f == v5Family2000a || f == v5FamilyListHost
}

// answersPeerRequests reports whether the client opens a peer connection when
// the server passes on a request for one.
func (f v5Family) answersPeerRequests() bool {
	return f != v5FamilyMac && f != v5FamilyPalm && f != v5Family2000a && f != v5FamilyListHost
}

// asksForOfflineMessages reports whether the client requests its stored messages.
// The others get them without a request.
func (c v5Client) asksForOfflineMessages() bool {
	switch c.family {
	case v5Family98a, v5FamilyPalm:
		return true
	case v5FamilyMac:
		return c.build == v5MacBuild161 && c.clock == 0
	}
	return false
}

// v5Client is what the login of a V5 client says about the program.
type v5Client struct {
	family   v5Family
	build    uint16
	clock    uint32
	webPort  uint32
	features uint32
	infoTime uint32 // last change of the user's own details, in seconds since 1970

	// Last changes of the details that only the 2000a client has: information
	// and status from its plugins.
	moreInfoTime   uint32
	moreStatusTime uint32
}

// Kinds of details in a status change of the 2000a client.
const (
	v5DetailsInfo       uint8 = 1
	v5DetailsMoreInfo   uint8 = 2
	v5DetailsMoreStatus uint8 = 3
)

// v5Login is the body of a login request (0x03E8).
type v5Login struct {
	v5Client
	port       uint32
	password   string
	localIP    uint32 // in network byte order when written little-endian
	mode       uint8
	status     uint32
	peerVer    uint16
	peerSubver uint16
	survey     uint32 // answers to a survey during the installation
}

// parseV5Login reads a login request.
func parseV5Login(data []byte) (login *v5Login, ok bool) {
	r := bodyReader{data: data}
	login = &v5Login{v5Client: v5Client{clock: r.uint32()}, port: r.uint32(), password: r.string()}
	login.build = r.uint16()
	clientType := r.uint16()
	login.localIP, login.mode, login.status = r.uint32(), r.uint8(), r.uint32()
	login.peerVer, login.peerSubver = r.uint16(), r.uint16()
	r.uint32() // address of a SOCKS proxy
	login.survey = r.uint32()
	if r.failed {
		return nil, false
	}
	login.family = v5FamilyOf(login.build, clientType, len(r.data))
	switch {
	case login.family == v5FamilyPalm:
		// This client writes the address with its bytes in reverse order.
		login.localIP = binary.BigEndian.Uint32(binary.LittleEndian.AppendUint32(nil, login.localIP))
	case login.family.hasNumberedRequests():
		login.webPort, login.features = r.uint32(), r.uint32()
		if len(r.data) >= 4 {
			login.infoTime = r.uint32()
		}
		if login.family == v5Family2000a && len(r.data) >= 12 {
			r.uint32() // always 1000
			login.moreInfoTime, login.moreStatusTime = r.uint32(), r.uint32()
		}
	}
	return login, true
}

// v5PeerAddress says how other clients reach a V5 client.
type v5PeerAddress struct {
	ip       net.IP
	port     uint32
	localIP  uint32 // in network byte order when written little-endian
	mode     uint8
	version  uint16 // version of the peer protocol
	subver   uint16
	webPort  uint32
	features uint32
	infoTime uint32

	moreInfoTime   uint32
	moreStatusTime uint32
}

// v5UINBody returns a body that starts with a UIN.
func v5UINBody(uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, uin)
}

// v5PeerBody returns the record about a user that all families have in common.
func v5PeerBody(uin uint32, status uint32, peer v5PeerAddress) []byte {
	body := append(v5UINBody(uin), ipv4Bytes(peer.ip)...)
	body = binary.LittleEndian.AppendUint32(body, peer.port)
	body = binary.LittleEndian.AppendUint32(body, peer.localIP)
	body = append(body, peer.mode)
	body = binary.LittleEndian.AppendUint32(body, status)
	body = binary.LittleEndian.AppendUint16(body, peer.version)
	return binary.LittleEndian.AppendUint16(body, peer.subver)
}

// v5UserOnlineBody returns the body of the contact online packet. The key is the
// authentication key for connections between the two users.
func v5UserOnlineBody(family v5Family, uin uint32, status uint32, peer v5PeerAddress, key uint32) []byte {
	body := v5PeerBody(uin, status, peer)
	if !family.hasNumberedRequests() {
		return body
	}
	for _, value := range []uint32{key, peer.webPort, peer.features, peer.infoTime} {
		body = binary.LittleEndian.AppendUint32(body, value)
	}
	if family == v5Family2000a && peer.version >= 7 {
		body = binary.LittleEndian.AppendUint32(body, peer.moreInfoTime)
		body = binary.LittleEndian.AppendUint32(body, peer.moreStatusTime)
	}
	return body
}

// v5RandomBody returns the record of a random chat partner (0x024E).
func v5RandomBody(family v5Family, uin uint32, status uint32, peer v5PeerAddress, key uint32) []byte {
	body := v5PeerBody(uin, status, peer)
	if family.hasNumberedRequests() {
		for _, value := range []uint32{key, peer.webPort, peer.features} {
			body = binary.LittleEndian.AppendUint32(body, value)
		}
	}
	return body
}

// v5RandomData returns the record of a random chat partner for the 2000a client,
// which has the group in place of the status.
func v5RandomData(uin uint32, group uint16, peer v5PeerAddress, key uint32) []byte {
	data := binary.LittleEndian.AppendUint16(v5UINBody(uin), group)
	data = binary.LittleEndian.AppendUint32(append(data, ipv4Bytes(peer.ip)...), peer.port)
	data = append(binary.LittleEndian.AppendUint32(data, peer.localIP), peer.mode)
	data = binary.LittleEndian.AppendUint16(data, peer.version)
	data = binary.LittleEndian.AppendUint16(data, peer.subver)
	for _, value := range []uint32{key, peer.webPort, peer.features} {
		data = binary.LittleEndian.AppendUint32(data, value)
	}
	return data
}

// v5StatusBody returns the body of the contact status packet.
func v5StatusBody(uin uint32, status uint32) []byte {
	return binary.LittleEndian.AppendUint32(v5UINBody(uin), status)
}

// v5AuthByte returns the authorization byte: 0 = authorization required, 1 =
// anyone may add.
func v5AuthByte(authRequired bool) byte {
	if authRequired {
		return 0
	}
	return 1
}

// v5PeerRequestBody returns the body that asks a client for a peer connection.
func v5PeerRequestBody(request PeerRequest) []byte {
	body := v5UINBody(request.FromUIN)
	body = binary.LittleEndian.AppendUint32(body, request.IP)
	body = binary.LittleEndian.AppendUint32(body, request.Port)
	body = append(body, request.Mode)
	body = binary.LittleEndian.AppendUint32(body, request.TargetPort)
	body = binary.LittleEndian.AppendUint32(body, request.OwnPort)
	return append(binary.LittleEndian.AppendUint16(body, request.Version), request.Extra...)
}

// v5ReconnectFailBody returns the body that ends a pending peer connection. The
// ports are those of the request.
func v5ReconnectFailBody(uin uint32, ownPort uint32, targetPort uint32) []byte {
	body := binary.LittleEndian.AppendUint32(v5UINBody(uin), ownPort)
	return binary.LittleEndian.AppendUint32(body, targetPort)
}

// parseV5PeerRequest reads a request to open a peer connection. It returns the
// user who is asked and the bytes that only the 2000a client adds.
func parseV5PeerRequest(fromUIN uint32, data []byte) (target uint32, request PeerRequest, extra []byte, ok bool) {
	r := bodyReader{data: data}
	target = r.uint32()
	request = PeerRequest{
		FromUIN: fromUIN, IP: r.uint32(), Port: r.uint32(), Mode: r.uint8(),
		TargetPort: r.uint32(), OwnPort: r.uint32(), Version: r.uint16(),
	}
	return target, request, r.data, !r.failed
}
