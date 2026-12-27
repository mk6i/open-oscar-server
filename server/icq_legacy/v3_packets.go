package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	// v3HeaderLen is the size of the header in bytes.
	v3HeaderLen = 16
	// v3CheckOffset is the position of the checkcode in the header.
	v3CheckOffset = 12
)

// v3Packet is a packet from a V3 client. A reply carries the request id of the
// packet that it answers.
type v3Packet struct {
	Command   uint16
	SeqNum    uint16
	RequestID uint16
	UIN       uint32 // 0 before the client has a user
	Data      []byte // the body after the header
}

// parseV3Packet reads the header of a client packet. The checkcode is not
// verified.
func parseV3Packet(packet []byte) (*v3Packet, error) {
	r := bodyReader{data: packet}
	r.uint16() // version
	pkt := &v3Packet{Command: r.uint16(), SeqNum: r.uint16(), RequestID: r.uint16(), UIN: r.uint32()}
	r.uint32() // checkcode
	if r.failed {
		return nil, errors.New("packet too short")
	}
	pkt.Data = r.data
	return pkt, nil
}

// buildV3Packet builds a packet with the 16-byte header and a checkcode of 0.
func buildV3Packet(command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := make([]byte, 0, v3HeaderLen+len(body))
	for _, value := range []uint16{ICQLegacyVersionV3, command, seqNum, requestID} {
		packet = binary.LittleEndian.AppendUint16(packet, value)
	}
	packet = binary.LittleEndian.AppendUint32(packet, uin)
	packet = binary.LittleEndian.AppendUint32(packet, 0)
	return append(packet, body...)
}

// buildV3CheckedPacket builds a packet with a valid checkcode.
func buildV3CheckedPacket(command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := buildV3Packet(command, seqNum, requestID, uin, body)
	setCheckcode(packet, v3CheckOffset, checkTable)
	return packet
}

// validV3Checkcode reports whether a packet has a valid checkcode.
func validV3Checkcode(packet []byte) bool {
	return validCheckcode(packet, v3CheckOffset, checkTable)
}

// v3PeerAddress says how other clients reach a V3 client.
type v3PeerAddress struct {
	ip      net.IP
	port    uint32
	localIP uint32 // in network byte order when written little-endian
	mode    uint8
	version uint16 // version of the peer protocol
	subver  uint16
}

// v3UINBody returns a body that starts with a UIN.
func v3UINBody(uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, uin)
}

// v3UserOnlineBody returns the 25-byte body of the contact online packet.
func v3UserOnlineBody(uin uint32, status uint32, peer v3PeerAddress) []byte {
	body := append(v3UINBody(uin), ipv4Bytes(peer.ip)...)
	body = binary.LittleEndian.AppendUint32(body, peer.port)
	body = binary.LittleEndian.AppendUint32(body, peer.localIP)
	body = append(body, peer.mode)
	body = binary.LittleEndian.AppendUint32(body, status)
	body = binary.LittleEndian.AppendUint16(body, peer.version)
	return binary.LittleEndian.AppendUint16(body, peer.subver)
}

// v3StatusBody returns the body of the contact status packet.
func v3StatusBody(uin uint32, status uint32) []byte {
	return binary.LittleEndian.AppendUint32(v3UINBody(uin), status)
}

// v3NamesBody returns the names, the email address and the authorization byte:
// 0 = authorization required, 1 = anyone may add.
func v3NamesBody(body []byte, info *LegacyUserInfo) []byte {
	for _, s := range []string{info.Nickname, info.FirstName, info.LastName, info.Email} {
		body = appendString(body, s)
	}
	if info.AuthRequired {
		return append(body, 0)
	}
	return append(body, 1)
}

// v3PeerRequestBody returns the body that asks a client for a peer connection.
func v3PeerRequestBody(request PeerRequest) []byte {
	body := v3UINBody(request.FromUIN)
	body = binary.LittleEndian.AppendUint32(body, request.IP)
	body = binary.LittleEndian.AppendUint32(body, request.Port)
	body = append(body, request.Mode)
	body = binary.LittleEndian.AppendUint32(body, request.TargetPort)
	body = binary.LittleEndian.AppendUint32(body, request.OwnPort)
	return binary.LittleEndian.AppendUint16(body, request.Version)
}

// v3ReconnectFailBody returns the body that ends a pending peer connection. The
// ports are those of the request.
func v3ReconnectFailBody(uin uint32, ownPort uint32, targetPort uint32) []byte {
	body := binary.LittleEndian.AppendUint32(v3UINBody(uin), ownPort)
	return binary.LittleEndian.AppendUint32(body, targetPort)
}

// parseV3PeerRequest reads a request to open a peer connection and returns the
// user who is asked.
func parseV3PeerRequest(fromUIN uint32, data []byte) (target uint32, request PeerRequest, ok bool) {
	r := bodyReader{data: data}
	target = r.uint32()
	request = PeerRequest{
		FromUIN: fromUIN, IP: r.uint32(), Port: r.uint32(), Mode: r.uint8(),
		TargetPort: r.uint32(), OwnPort: r.uint32(), Version: r.uint16(),
	}
	return target, request, !r.failed
}
