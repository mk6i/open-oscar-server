package wire

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFlapClient_SendPayloadSize(t *testing.T) {
	snacLen := 10 // SNAC frame size

	tests := []struct {
		name string
		// send sends a payload of the given size
		send func(f *FlapClient, size int) error
	}{
		{
			name: "SendDataFrame",
			send: func(f *FlapClient, size int) error {
				return f.SendDataFrame(make([]byte, size))
			},
		},
		{
			name: "SendSNAC",
			send: func(f *FlapClient, size int) error {
				return f.SendSNAC(SNACFrame{}, struct{ Val []byte }{Val: make([]byte, size-snacLen)})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name+" at the maximum size", func(t *testing.T) {
			w := &bytes.Buffer{}
			f := NewFlapClient(100, nil, w)

			assert.NoError(t, tt.send(f, int(FLAPMaxDataSize)))
			assert.Equal(t, 6+int(FLAPMaxDataSize), w.Len())
			assert.Equal(t, []byte{0x2A, FLAPFrameData, 0x00, 0x64, 0xFF, 0xF9}, w.Bytes()[:6])

			// the sequence number advances
			w.Reset()
			assert.NoError(t, f.SendKeepAliveFrame())
			assert.Equal(t, []byte{0x2A, FLAPFrameKeepAlive, 0x00, 0x65, 0x00, 0x00}, w.Bytes())
		})
		t.Run(tt.name+" over the maximum size", func(t *testing.T) {
			for _, size := range []int{int(FLAPMaxDataSize) + 1, 65536, 65536 + 10} {
				w := &bytes.Buffer{}
				f := NewFlapClient(100, nil, w)

				assert.ErrorIs(t, tt.send(f, size), ErrFLAPPayloadTooBig)
				assert.Empty(t, w.Bytes())

				// the sequence number does not advance
				assert.NoError(t, f.SendKeepAliveFrame())
				assert.Equal(t, []byte{0x2A, FLAPFrameKeepAlive, 0x00, 0x64, 0x00, 0x00}, w.Bytes())
			}
		})
	}
}
