package icq_legacy

import (
	"encoding/binary"
	"math/rand/v2"
)

// Encryption of the frames between two clients whose peer protocol has version 4
// or later. About the first quarter of a frame is XORed with a key that comes
// from the frame length and from a check code in the frame. The check code also
// proves that the frame was decrypted correctly.

const (
	peerKeyFactor uint32 = 0x67657268
	// peerTableText is the length of the key table part that is the same in every
	// client of version 4 and 5.
	peerTableText = 224
	// peerTableText6 is the length of the part that version 6 checks.
	peerTableText6 = 220
)

const peerTableStart = "As part of this software beta version Mirabilis is granting a limited access to the ICQ network, servers, " +
	"directories, listings, information and databases (\"ICQ Services and Information\"). The ICQ Service and " +
	"Information may"

// peerTable is the key table of versions 4 and 5. The part after the text is
// other data of the client program.
var peerTable = []byte(peerTableStart +
	"\x00\x00\x00\x00\x00\x00\x00\x00\xbc\x1cL\x00\x00\x00\x00\x00.H\x00\x00\x03\x00\x00\x00There is")

// peerTable6 is the key table of version 6.
var peerTable6 = []byte(string(peerTable[:peerTableText]) + " databases (\"ICQ Services and In")

// peerCipher describes the frames of one version of the peer protocol.
type peerCipher struct {
	table   []byte
	checked int // length of the table part that takes part in the check
	check   int // offset of the check code
	clear   int // number of bytes at the start that stay readable
	minimum int // length of the shortest encrypted frame
	span    int // number of leading bytes that the check code may refer to
}

var (
	// peerCipher4 is for versions 4 and 5: DWORD UIN, WORD version, DWORD check
	// code, WORD command, WORD sequence and the body.
	peerCipher4 = peerCipher{table: peerTable, checked: peerTableText, check: 6, clear: 10, minimum: 14, span: 256}
	// peerCipher6 is for version 6: DWORD check code, WORD command and the body.
	peerCipher6 = peerCipher{table: peerTable6, checked: peerTableText6, check: 0, clear: 4, minimum: 11, span: 255}
)

// crypt encrypts or decrypts a frame; both are the same operation.
func (c peerCipher) crypt(frame []byte) []byte {
	out := append(append([]byte{}, frame...), 0, 0, 0) // the last DWORD may reach past the end
	key := uint32(len(frame))*peerKeyFactor + binary.LittleEndian.Uint32(frame[c.check:])
	for i := 0; i < (len(frame)+3)/4; i += 4 {
		mask := key + uint32(int32(int8(c.table[i%256])))
		binary.LittleEndian.PutUint32(out[i:], binary.LittleEndian.Uint32(out[i:])^mask)
	}
	copy(out, frame[:c.clear])
	return out[:len(frame)]
}

// header returns the part of the check code that comes from the frame header.
func (c peerCipher) header(frame []byte) uint32 {
	if c.check == 0 {
		return uint32(frame[4])<<24 | uint32(frame[6])<<16 | uint32(frame[4])<<8 | uint32(frame[6])
	}
	return uint32(frame[10])<<24 | uint32(frame[12])<<16 | uint32(frame[2])<<8 | uint32(frame[0])
}

// decrypt returns the readable frame, or false when it is not an encrypted one.
func (c peerCipher) decrypt(frame []byte) ([]byte, bool) {
	if len(frame) < c.minimum {
		return nil, false
	}
	out := c.crypt(frame)
	code := binary.LittleEndian.Uint32(out[c.check:]) ^ c.header(out)
	at, row := int(code>>24), int(code>>8&0xFF)
	if at < 10 || at >= len(frame) || byte(code>>16) != ^out[at] ||
		row < c.checked && byte(code) != ^c.table[row] {
		return nil, false
	}
	return out, true
}

// encrypt sets a new check code in a readable frame and encrypts it.
func (c peerCipher) encrypt(frame []byte) []byte {
	at := 10 + rand.IntN(min(len(frame), c.span)-10)
	row := rand.IntN(c.checked)
	code := uint32(at)<<24 | uint32(^frame[at])<<16 | uint32(row)<<8 | uint32(^c.table[row])
	out := append([]byte{}, frame...)
	binary.LittleEndian.PutUint32(out[c.check:], c.header(out)^code)
	return c.crypt(out)
}
