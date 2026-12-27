package icq_legacy

import (
	"encoding/binary"
	"errors"
	"net"
)

// errMalformedRequest is returned for a request whose body ends too early.
var errMalformedRequest = errors.New("malformed request")

// buildPacket builds a packet with the 6-byte header of versions 1 and 2: the
// version, the command and the sequence number as 16-bit values, then the body.
func buildPacket(version uint16, command uint16, seqNum uint16, body []byte) []byte {
	packet := make([]byte, 0, 6+len(body))
	packet = binary.LittleEndian.AppendUint16(packet, version)
	packet = binary.LittleEndian.AppendUint16(packet, command)
	packet = binary.LittleEndian.AppendUint16(packet, seqNum)
	return append(packet, body...)
}

// appendString appends a string with its 16-bit length and terminating NUL,
// which the length includes.
func appendString(body []byte, s string) []byte {
	body = binary.LittleEndian.AppendUint16(body, uint16(len(s)+1))
	body = append(body, s...)
	return append(body, 0)
}

// ipv4Bytes returns the four bytes of an IPv4 address, or zeros for any other.
func ipv4Bytes(ip net.IP) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4
	}
	return make([]byte, net.IPv4len)
}

// bodyReader reads the fields of a packet body. After a read past the end,
// failed is set and every further read returns a zero value.
type bodyReader struct {
	data   []byte
	failed bool
}

func (r *bodyReader) take(n int) []byte {
	if r.failed || len(r.data) < n {
		r.failed = true
		return make([]byte, n)
	}
	field := r.data[:n]
	r.data = r.data[n:]
	return field
}

func (r *bodyReader) uint8() uint8 { return r.take(1)[0] }

func (r *bodyReader) uint16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }

func (r *bodyReader) uint32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }

// string reads a string with a 16-bit length that includes the terminating NUL.
func (r *bodyReader) string() string {
	s := string(r.take(int(r.uint16())))
	if len(s) > 0 && s[len(s)-1] == 0 {
		s = s[:len(s)-1]
	}
	return s
}

// longString reads a string with a 32-bit length and no terminating NUL.
func (r *bodyReader) longString() string {
	size := r.uint32()
	if uint64(size) > uint64(len(r.data)) {
		r.failed = true
		return ""
	}
	return string(r.take(int(size)))
}

// uins reads a list of UINs with an 8-bit count.
func (r *bodyReader) uins() []uint32 {
	uins := make([]uint32, r.uint8())
	for i := range uins {
		uins[i] = r.uint32()
	}
	if r.failed {
		return nil
	}
	return uins
}
