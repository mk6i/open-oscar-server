package icq_legacy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

func TestChatConverter(t *testing.T) {
	cyrillic, western := charmap.Windows1251, charmap.Windows1252
	u := func(text string) string { return inCharset(t, cyrillic, text) }
	const colour, font = "\x00\xff\xe9\x08\x0d", "\x10\x08\x00Courier\x00\xcc\x31"
	const smiley = "\x00\x14\x0b\x00\x00\x00\x08\x00Smiley1\x00"
	tests := []struct {
		name             string
		from, to         encoding.Encoding
		sender, receiver uint16
		text, want       string
	}{
		{"short codes and backspace", cyrillic, western, 3, 1,
			colour + font + u("Їжак і борщ") + "\x08" + u("щ, день") + "\x08\x08\r\x0b",
			colour + font + "Yizhak i borshch\x08\x08\x08\x08shch, den\x08\r\x0b"},
		{"backspace at the start of a line", cyrillic, western, 3, 1, "\x08" + u("я") + "\r\x08", "\x08ya\r\x08"},
		{"arguments that look like text", cyrillic, western, 3, 1, "\x09\xe9\x00\x00\x00\x01\x02" + u("ж"), "\x09\xe9\x00\x00\x00\x01\x02zh"},
		{"version 1", cyrillic, western, 1, 3,
			"\x0b\x10\x12" + u("ж") + "\x0f\xe9\xe9\xe9\xe9\xe9\xe9", "\x0b\x10\x12zh\x0f\xe9\xe9\xe9\xe9\xe9\xe9"},
		{"long codes", cyrillic, western, 6, 6, "\x00\x00\x04\x00\x00\x00\xe9\xff\x00\x00" + smiley + u("щ") + "\x08\r",
			"\x00\x00\x04\x00\x00\x00\xe9\xff\x00\x00" + smiley + "shch\x08\x08\x08\x08\r"},
		{"version 6 to an older client", cyrillic, western, 6, 3, "\x00\xe9\xff\x00\x00" + u("щ"), "\x00\xe9\xff\x00\x00shch"},
		{"accents", western, cyrillic, 3, 3, inCharset(t, western, "café") + "\x08", "cafe\x08"},
		{"invalid code", cyrillic, western, 6, 6, "\x00\x00\xff\xff\x00\x00" + u("щ"), "\x00\x00\xff\xff\x00\x00" + u("щ")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testConverter(t, func() streamConverter { return newChatConverter(tt.from, tt.to, tt.sender, tt.receiver) }, tt.text, tt.want)
		})
	}
}

// testConverter passes text as one piece and byte by byte.
func testConverter(t *testing.T, create func() streamConverter, text, want string) {
	assert.Equal(t, want, string(create().convert([]byte(text))))
	converter := create()
	var got []byte
	for i := range len(text) {
		got = append(got, converter.convert([]byte(text[i:i+1]))...)
	}
	assert.Equal(t, want, string(got))
}

func TestFileConverter(t *testing.T) {
	cyrillic, western := charmap.Windows1251, charmap.Windows1252
	frame := func(head string, fields ...string) string {
		b := []byte(head)
		for _, field := range fields {
			b = appendString(b, field)
		}
		return string(peerFrame(append(b, make([]byte, 12)...)))
	}
	u := func(text string) string { return inCharset(t, cyrillic, text) }
	nick := "\x00" + string(make([]byte, 16))
	data := string(peerFrame([]byte("\x06" + u("дані"))))
	text := frame(nick, u("Леся")) + frame("\x01\x00\x00\x00\x00", u("щщщщщщ")) + frame("\x02\x00", u("щось «1».txt"), u("Мій\\Том")) + data
	want := frame(nick, "Lesia") + frame("\x01\x00\x00\x00\x00", "shchshchshchshchshch") + frame("\x02\x00", "shchos \xab1\xbb.txt", "Mii\\Tom") + data
	testConverter(t, func() streamConverter { return &fileConverter{from: cyrillic, to: western} }, text, want)

	quotes := frame("\x02\x00", inCharset(t, western, "a«b"), "")
	testConverter(t, func() streamConverter { return &fileConverter{from: western, to: charmap.Windows874} },
		quotes, frame("\x02\x00", "a_b", ""))
	invalid := "\x00\x00" + u("щ")
	testConverter(t, func() streamConverter { return &fileConverter{from: cyrillic, to: western} }, invalid, invalid)
}

func TestConvertPlugin(t *testing.T) {
	cyrillic, western := charmap.Windows1251, charmap.Windows1252
	block := string(v3Bytes(t, "1200"+"712b77cc0c2fd311af130090270d89ab"+"0000"))
	xstr := func(text string) string { return string([]byte{byte(len(text)), 0, 0, 0}) + text }
	u := func(text string) string { return inCharset(t, cyrillic, text) }

	card := string(v3Bytes(t, "1200"+"01e53b482ae4d111b679006097e1e294"+"0000"))
	fields := func(a, b string) string {
		return xstr("\xe9") + xstr(a) + xstr(b) + xstr("\xe9") + xstr("") + xstr("") + xstr("") + xstr("") + "\xe9"
	}
	tests := []struct{ name, plugin, want string }{
		{"greeting card", card + xstr(fields(u("Юля"), u("щастя"))), card + xstr(fields("Yulia", "shchastia"))},
		{"list", block + xstr("\xe9\x00\x01\x00"+xstr(u("Кіт")+"\x9e"+u("пес"))), block + xstr("\xe9\x00\x01\x00"+xstr("Kit\x9epes"))},
		{"cut off", block + xstr("\xe9\x00\x01\x00\x09\x00\x00\x00\xe9"), block + xstr("\xe9\x00\x01\x00\x09\x00\x00\x00\xe9")},
		{"unknown plugin", string(make([]byte, 20)) + xstr(u("щ")), string(make([]byte, 20)) + xstr(u("щ"))},
		{"short", "\x02", "\x02"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, string(convertPlugin(cyrillic, western, []byte(tt.plugin))))
		})
	}
	assert.Equal(t, card+xstr(fields(u("Юля"), "")), string(convertPlugin(cyrillic, cyrillic, []byte(card+xstr(fields(u("Юля"), ""))))))
}
