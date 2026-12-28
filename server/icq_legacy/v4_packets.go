package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
)

const (
	// v4ClientHeaderLen is the size of the header of client packets in bytes.
	v4ClientHeaderLen = 20
	// v4ClientCheckOffset is the position of the checkcode in client packets.
	v4ClientCheckOffset = 16
	// v4ServerHeaderLen is the size of the header of server packets in bytes.
	v4ServerHeaderLen = 16
	// v4ServerCheckOffset is the position of the checkcode in server packets.
	v4ServerCheckOffset = 12
	// v4ServerVersion is the version number in server packets.
	v4ServerVersion uint16 = 3
	// v4KeyFactor is multiplied by the packet length to make the encryption key.
	v4KeyFactor uint32 = 0x66756B65
)

// v4Packet is a decrypted packet from a V4 client. A reply carries the request
// id of the packet that it answers.
type v4Packet struct {
	Command   uint16
	SeqNum    uint16
	RequestID uint16
	UIN       uint32 // 0 before the client has a user
	Data      []byte // the body after the header
}

// cryptV4Packet returns the encrypted form of a plain client packet or the plain
// form of an encrypted one. Only the 32-bit words at offsets below a quarter of
// the length change. The version and the checkcode are never encrypted.
func cryptV4Packet(packet []byte) []byte {
	size := len(packet)
	key := uint32(size)*v4KeyFactor + binary.LittleEndian.Uint32(packet[v4ClientCheckOffset:])
	out := append([]byte(nil), packet...)
	for i := 0; i < (size+3)/4; i += 4 {
		word := binary.LittleEndian.Uint32(out[i:])
		binary.LittleEndian.PutUint32(out[i:], word^(key+uint32(checkTable[i%len(checkTable)])))
	}
	copy(out[:2], packet)
	copy(out[v4ClientCheckOffset:v4ClientHeaderLen], packet[v4ClientCheckOffset:])
	return out
}

// parseV4Packet decrypts a client packet, verifies its checkcode and reads its
// header.
func parseV4Packet(packet []byte) (*v4Packet, error) {
	if len(packet) < v4ClientHeaderLen {
		return nil, errors.New("packet too short")
	}
	packet = cryptV4Packet(packet)
	if !validCheckcode(packet, v4ClientCheckOffset, checkTable) {
		return nil, errors.New("wrong checkcode")
	}
	r := bodyReader{data: packet[6:]} // after the version and a random number
	return &v4Packet{
		Command: r.uint16(), SeqNum: r.uint16(), RequestID: r.uint16(), UIN: r.uint32(),
		Data: packet[v4ClientHeaderLen:],
	}, nil
}

// buildV4Packet builds a server packet, which is not encrypted.
func buildV4Packet(command, seqNum, requestID uint16, uin uint32, body []byte) []byte {
	packet := make([]byte, 0, v4ServerHeaderLen+len(body))
	for _, value := range []uint16{v4ServerVersion, command, seqNum, requestID} {
		packet = binary.LittleEndian.AppendUint16(packet, value)
	}
	packet = binary.LittleEndian.AppendUint32(packet, uin)
	packet = binary.LittleEndian.AppendUint32(packet, 0)
	packet = append(packet, body...)
	setCheckcode(packet, v4ServerCheckOffset, checkTable)
	return packet
}

// v4PeerAddress says how other clients reach a V4 client.
type v4PeerAddress struct {
	ip      net.IP
	port    uint32
	localIP uint32 // in network byte order when written little-endian
	mode    uint8
	version uint16 // version of the peer protocol
	subver  uint16
}

// v4UINBody returns a body that starts with a UIN.
func v4UINBody(uin uint32) []byte {
	return binary.LittleEndian.AppendUint32(nil, uin)
}

// v4UserOnlineBody returns the 25-byte body of the contact online packet.
func v4UserOnlineBody(uin uint32, status uint32, peer v4PeerAddress) []byte {
	body := append(v4UINBody(uin), ipv4Bytes(peer.ip)...)
	body = binary.LittleEndian.AppendUint32(body, peer.port)
	body = binary.LittleEndian.AppendUint32(body, peer.localIP)
	body = append(body, peer.mode)
	body = binary.LittleEndian.AppendUint32(body, status)
	body = binary.LittleEndian.AppendUint16(body, peer.version)
	return binary.LittleEndian.AppendUint16(body, peer.subver)
}

// v4StatusBody returns the body of the contact status packet.
func v4StatusBody(uin uint32, status uint32) []byte {
	return binary.LittleEndian.AppendUint32(v4UINBody(uin), status)
}

// v4NamesBody returns the names, the email address and the authorization byte:
// 0 = authorization required, 1 = anyone may add.
func v4NamesBody(body []byte, info *LegacyUserInfo) []byte {
	for _, s := range []string{info.Nickname, info.FirstName, info.LastName, info.Email} {
		body = appendString(body, s)
	}
	if info.AuthRequired {
		return append(body, 0)
	}
	return append(body, 1)
}

// v4PeerRequestBody returns the body that asks a client for a peer connection.
func v4PeerRequestBody(request PeerRequest) []byte {
	body := v4UINBody(request.FromUIN)
	body = binary.LittleEndian.AppendUint32(body, request.IP)
	body = binary.LittleEndian.AppendUint32(body, request.Port)
	body = append(body, request.Mode)
	body = binary.LittleEndian.AppendUint32(body, request.TargetPort)
	body = binary.LittleEndian.AppendUint32(body, request.OwnPort)
	return binary.LittleEndian.AppendUint16(body, request.Version)
}

// v4ReconnectFailBody returns the body that ends a pending peer connection. The
// ports are those of the request.
func v4ReconnectFailBody(uin uint32, ownPort uint32, targetPort uint32) []byte {
	body := binary.LittleEndian.AppendUint32(v4UINBody(uin), ownPort)
	return binary.LittleEndian.AppendUint32(body, targetPort)
}

// parseV4PeerRequest reads a request to open a peer connection and returns the
// user who is asked.
func parseV4PeerRequest(fromUIN uint32, data []byte) (target uint32, request PeerRequest, ok bool) {
	r := bodyReader{data: data}
	target = r.uint32()
	request = PeerRequest{
		FromUIN: fromUIN, IP: r.uint32(), Port: r.uint32(), Mode: r.uint8(),
		TargetPort: r.uint32(), OwnPort: r.uint32(), Version: r.uint16(),
	}
	return target, request, !r.failed
}
