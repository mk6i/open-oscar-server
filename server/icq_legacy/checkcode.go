package icq_legacy

import (
	"encoding/binary"
	"math/rand/v2"
)

// checkcodeLen is the size of the checkcode in bytes.
const checkcodeLen = 4

// checkTable is the text from which the checkcode samples one byte in versions 3
// and 4.
const checkTable = "\n[1] You can modify the sounds ICQ makes. Just select \"Sounds\" from the \"preferences/misc\" in ICQ or " +
	"from the \"Sounds\" in the control panel. Credit: Eran\n[2] Can't remember what was said?  " +
	"Double-click on a user to get a dialog of all messages sent incomin"

// checkcodeKey returns the part of the checkcode that comes from the header: the
// bytes at the offsets 8, 4, 2 and 6.
func checkcodeKey(packet []byte) uint32 {
	return uint32(packet[8])<<24 | uint32(packet[4])<<16 | uint32(packet[2])<<8 | uint32(packet[6])
}

// setCheckcode writes a checkcode at an offset of a complete packet. It holds
// the position and the inverted value of one byte of the packet, then the
// position and the inverted value of one byte of the table, which has 256 bytes.
func setCheckcode(packet []byte, offset int, table string) {
	position := rand.IntN(min(len(packet), 256) - checkcodeLen)
	if position >= offset {
		position += checkcodeLen // the checkcode does not sample itself
	}
	sample := rand.IntN(len(table))
	code := uint32(position)<<24 | uint32(^packet[position])<<16 | uint32(sample)<<8 | uint32(^table[sample])
	binary.LittleEndian.PutUint32(packet[offset:], checkcodeKey(packet)^code)
}

// validCheckcode reports whether a packet has a valid checkcode at an offset.
func validCheckcode(packet []byte, offset int, table string) bool {
	if len(packet) < offset+checkcodeLen {
		return false
	}
	code := binary.LittleEndian.Uint32(packet[offset:]) ^ checkcodeKey(packet)
	position := int(code >> 24)
	if position >= len(packet) || (position >= offset && position < offset+checkcodeLen) {
		return false
	}
	return byte(code>>16) == ^packet[position] && byte(code) == ^table[byte(code>>8)]
}
