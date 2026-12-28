package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
	"time"
)

// v2UnreachableMode is the connection mode of a client behind a firewall that
// accepts no peer connections.
const v2UnreachableMode uint8 = 1

// Client types in the high word of the build number, and a build number in the
// high word of the login flags.
const (
	v2ClientTypeMac = 7
	v2BuildJava     = 0x72
)

// v2LoginWords are the last ten 16-bit values of the login reply. The first
// four are the newest ids of the server list, the system messages, the external
// applications and the tips; with 0 the client requests none of them. The sixth
// must be 0, because any other value stops the client from sending its contact
// list.
var v2LoginWords = [10]uint16{
	0, 0, 0, 0,
	60, // time limit for a reply (s)
	0,
	45, // interval between keepalives (s)
	5,  // timer tick (s)
	10, // time after which a packet is sent again (s)
	5,  // number of repetitions before the client disconnects
}

// v2Packet is a packet from a V2 client.
type v2Packet struct {
	Command uint16
	SeqNum  uint16
	UIN     uint32 // 0 for requests that do not start with the UIN of the client
	Data    []byte // the body after the UIN
	raw     []byte // the complete packet
}

// parseV2Packet reads the header of a client packet and the UIN of the client.
func parseV2Packet(packet []byte) (*v2Packet, error) {
	r := bodyReader{data: packet}
	r.uint16() // version
	pkt := &v2Packet{Command: r.uint16(), SeqNum: r.uint16(), raw: packet}
	switch pkt.Command {
	case ICQLegacyCmdRegNewUser, ICQLegacyCmdGetDeps, ICQLegacyCmdFirstLogin:
	default:
		pkt.UIN = r.uint32()
	}
	if r.failed {
		return nil, errors.New("packet too short")
	}
	pkt.Data = r.data
	return pkt, nil
}

// v2Login is the body of a login request (0x03E8) after the UIN.
type v2Login struct {
	port       uint32
	password   string
	build      uint32 // build number in the low word, client type in the high word
	localIP    uint32 // in network byte order when written little-endian
	mode       uint8
	status     uint32
	peerVer    uint16
	peerSubver uint16
	requestID  uint16
	flags      uint32
}

// parseV2Login reads a login request. The fields after the status are 0 when the
// packet ends before them.
func parseV2Login(data []byte) (login v2Login, ok bool) {
	r := bodyReader{data: data}
	login = v2Login{
		port:     r.uint32(),
		password: r.string(),
		build:    r.uint32(),
		localIP:  r.uint32(),
		mode:     r.uint8(),
		status:   r.uint32(),
	}
	if r.failed {
		return login, false
	}
	login.peerVer = r.uint16()
	login.peerSubver = r.uint16()
	login.requestID = r.uint16()
	r.uint32() // address of the SOCKS proxy
	login.flags = r.uint32()
	return login, true
}

// v2PeerAddress says how other clients reach a V2 client.
type v2PeerAddress struct {
	ip      net.IP
	port    uint32
	localIP uint32 // in network byte order when written little-endian
	mode    uint8
	version uint16 // version of the peer protocol
	subver  uint16
}

// buildV2Packet builds a packet for a V2 client.
func buildV2Packet(command uint16, seqNum uint16, body []byte) []byte {
	return buildPacket(ICQLegacyVersionV2, command, seqNum, body)
}

// v2UINBody returns a body that starts with a UIN.
func v2UINBody(uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, uin)
}

// v2ReplyBody returns a body that starts with the id of the answered request.
func v2ReplyBody(requestID uint16) []byte {
	return binary.LittleEndian.AppendUint16(nil, requestID)
}

// v2UINReplyBody returns the id of the answered request and a UIN.
func v2UINReplyBody(requestID uint16, uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(v2ReplyBody(requestID), uin)
}

// v2LoginReplyBody returns the 30-byte body of the login reply. The address is
// the one that the server sees.
func v2LoginReplyBody(uin uint32, ip net.IP, requestID uint16, words [10]uint16) []byte {
	body := append(v2UINBody(uin), ipv4Bytes(ip)...)
	body = binary.LittleEndian.AppendUint16(body, requestID)
	for _, word := range words {
		body = binary.LittleEndian.AppendUint16(body, word)
	}
	return body
}

// v2UserOnlineBody returns the 25-byte body of the contact online packet.
func v2UserOnlineBody(uin uint32, status uint32, peer v2PeerAddress) []byte {
	body := append(v2UINBody(uin), ipv4Bytes(peer.ip)...)
	body = binary.LittleEndian.AppendUint32(body, peer.port)
	body = binary.LittleEndian.AppendUint32(body, peer.localIP)
	body = append(body, peer.mode)
	body = binary.LittleEndian.AppendUint32(body, status)
	body = binary.LittleEndian.AppendUint16(body, peer.version)
	return binary.LittleEndian.AppendUint16(body, peer.subver)
}

// v2StatusBody returns the body of the contact status packet.
func v2StatusBody(uin uint32, status uint32) []byte {
	return binary.LittleEndian.AppendUint32(v2UINBody(uin), status)
}

// v2MessageBody returns the body of a message delivered live.
func v2MessageBody(fromUIN uint32, msg legacyMessage) []byte {
	body := binary.LittleEndian.AppendUint16(v2UINBody(fromUIN), msg.msgType)
	return appendString(body, msg.text)
}

// v2OfflineMessageBody returns the body of a stored message with its send time.
func v2OfflineMessageBody(fromUIN uint32, sent time.Time, msg legacyMessage) []byte {
	body := binary.LittleEndian.AppendUint16(v2UINBody(fromUIN), uint16(sent.Year()))
	body = append(body, byte(sent.Month()), byte(sent.Day()), byte(sent.Hour()), byte(sent.Minute()))
	body = binary.LittleEndian.AppendUint16(body, msg.msgType)
	return appendString(body, msg.text)
}

// v2BasicInfoBody returns the request id, the UIN, the names, the email address
// and the authorization byte: 0 = authorization required, 1 = anyone may add.
// Search results have the same body.
func v2BasicInfoBody(requestID uint16, info *LegacyUserInfo) []byte {
	body := v2UINReplyBody(requestID, info.UIN)
	for _, s := range []string{info.Nickname, info.FirstName, info.LastName, info.Email} {
		body = appendString(body, s)
	}
	if info.AuthRequired {
		return append(body, 0)
	}
	return append(body, 1)
}

// v2ExtInfoBody returns the body of the extended user info reply.
func v2ExtInfoBody(requestID uint16, info *LegacyUserInfo) []byte {
	body := appendString(v2UINReplyBody(requestID, info.UIN), info.City)
	body = binary.LittleEndian.AppendUint16(body, info.Country)
	body = append(body, info.TimeZone)
	body = appendString(body, info.State)
	body = binary.LittleEndian.AppendUint16(body, info.Age)
	body = append(body, info.Gender)
	for _, s := range []string{info.Phone, info.Homepage, info.About} {
		body = appendString(body, s)
	}
	return body
}

// v2PeerRequestBody returns the body that asks a client for a peer connection.
func v2PeerRequestBody(uin uint32, request PeerRequest) []byte {
	body := v2UINBody(uin)
	for _, value := range []uint32{request.FromUIN, request.IP, request.Port} {
		body = binary.LittleEndian.AppendUint32(body, value)
	}
	body = append(body, request.Mode)
	body = binary.LittleEndian.AppendUint32(body, request.TargetPort)
	body = binary.LittleEndian.AppendUint32(body, request.OwnPort)
	return binary.LittleEndian.AppendUint16(body, request.Version)
}

// v2ReconnectFailBody returns the body that ends a pending peer connection. The
// ports are those of the request.
func v2ReconnectFailBody(uin uint32, ownPort uint32, targetPort uint32) []byte {
	body := binary.LittleEndian.AppendUint32(v2UINBody(uin), ownPort)
	return binary.LittleEndian.AppendUint32(body, targetPort)
}
