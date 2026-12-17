package wire

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
)

// kutaisi1251 is "Кутаиси" in Windows-1251.
const kutaisi1251 = "\xca\xf3\xf2\xe0\xe8\xf1\xe8"

func TestLegacyTextToUTF8(t *testing.T) {
	tests := []struct {
		name string
		enc  encoding.Encoding
		in   string
		want string
	}{
		{name: "legacy charset text becomes UTF-8", enc: charmap.Windows1251, in: kutaisi1251, want: "Кутаиси"},
		{name: "ASCII is kept", enc: charmap.Windows1251, in: "Vitaly", want: "Vitaly"},
		{name: "UTF-8 text is kept", enc: charmap.Windows1251, in: "ქართული", want: "ქართული"},
		{name: "without a legacy charset text is kept", in: kutaisi1251, want: kutaisi1251},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, LegacyTextToUTF8(tt.enc, tt.in))
		})
	}
}

func TestUTF8TextToLegacy(t *testing.T) {
	tests := []struct {
		name string
		enc  encoding.Encoding
		in   string
		want string
	}{
		{name: "representable text is encoded", enc: charmap.Windows1251, in: "Кутаиси", want: kutaisi1251},
		{name: "ASCII is kept", enc: charmap.Windows1251, in: "Vitaly", want: "Vitaly"},
		{name: "unrepresentable text is kept as UTF-8", enc: charmap.Windows1251, in: "привет 👋", want: "привет 👋"},
		{name: "text already in the legacy charset is kept", enc: charmap.Windows1251, in: kutaisi1251, want: kutaisi1251},
		{name: "without a legacy charset text is kept", in: "Кутаиси", want: "Кутаиси"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, utf8TextToLegacy(tt.enc, tt.in))
		})
	}
}

// keywords returns two coded keywords holding text.
func keywords(text string) []struct {
	Code    uint16
	Keyword string `oscar:"len_prefix=uint16,nullterm"`
} {
	list := make([]struct {
		Code    uint16
		Keyword string `oscar:"len_prefix=uint16,nullterm"`
	}, 2)
	for i := range list {
		list[i].Keyword = text
	}
	return list
}

func TestICQMetaRequests_ToUTF8(t *testing.T) {
	type request interface {
		ToUTF8(enc encoding.Encoding)
	}
	build := map[string]func(text string) request{
		"ICQ_0x07D0_0x0515_DBQueryMetaReqSearchByDetails": func(text string) request {
			return &ICQ_0x07D0_0x0515_DBQueryMetaReqSearchByDetails{
				FirstName: text,
				LastName:  text,
				NickName:  text,
			}
		},
		"ICQ_0x07D0_0x0533_DBQueryMetaReqSearchWhitePages": func(text string) request {
			return &ICQ_0x07D0_0x0533_DBQueryMetaReqSearchWhitePages{
				FirstName:           text,
				LastName:            text,
				Nickname:            text,
				Email:               text,
				City:                text,
				State:               text,
				Company:             text,
				Department:          text,
				Position:            text,
				PastKeywords:        text,
				InterestsKeyword:    text,
				AffiliationsKeyword: text,
				HomePageKeywords:    text,
			}
		},
		"ICQ_0x07D0_0x03FD_DBQueryMetaReqSetMoreInfo": func(text string) request {
			return &ICQ_0x07D0_0x03FD_DBQueryMetaReqSetMoreInfo{
				HomePageAddr: text,
			}
		},
		"ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo": func(text string) request {
			return &ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
				City:       text,
				State:      text,
				Phone:      text,
				Fax:        text,
				Address:    text,
				ZIP:        text,
				Company:    text,
				Department: text,
				Position:   text,
				WebPage:    text,
			}
		},
		"ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes": func(text string) request {
			return &ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
				Notes: text,
			}
		},
		"ICQ_0x07D0_0x0410_DBQueryMetaReqSetInterests": func(text string) request {
			return &ICQ_0x07D0_0x0410_DBQueryMetaReqSetInterests{
				Interests: keywords(text),
			}
		},
		"ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations": func(text string) request {
			return &ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
				PastAffiliations: keywords(text),
				Affiliations:     keywords(text),
			}
		},
		"ICQ_0x07D0_0x03EA_DBQueryMetaReqSetBasicInfo": func(text string) request {
			return &ICQ_0x07D0_0x03EA_DBQueryMetaReqSetBasicInfo{
				Nickname:     text,
				FirstName:    text,
				LastName:     text,
				EmailAddress: text,
				City:         text,
				State:        text,
				Phone:        text,
				Fax:          text,
				HomeAddress:  text,
				CellPhone:    text,
				ZIP:          text,
			}
		},
	}
	for name, build := range build {
		t.Run(name, func(t *testing.T) {
			got := build(kutaisi1251)
			got.ToUTF8(charmap.Windows1251)
			assert.Equal(t, build("Кутаиси"), got)
		})
	}
}

func TestICQMetaReplies_ToLegacy(t *testing.T) {
	type reply interface {
		ToLegacy(enc encoding.Encoding)
	}
	build := map[string]func(text string) reply{
		"ICQ_0x07DA_0x00C8_DBQueryMetaReplyBasicInfo": func(text string) reply {
			return &ICQ_0x07DA_0x00C8_DBQueryMetaReplyBasicInfo{
				Nickname:  text,
				FirstName: text,
				LastName:  text,
				Email:     text,
				City:      text,
				State:     text,
				Phone:     text,
				Fax:       text,
				Address:   text,
				CellPhone: text,
				ZIP:       text,
			}
		},
		"ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo": func(text string) reply {
			return &ICQ_0x07DA_0x00DC_DBQueryMetaReplyMoreInfo{
				HomePageAddr: text,
				City:         text,
				State:        text,
			}
		},
		"ICQ_0x07DA_0x00F0_DBQueryMetaReplyInterests": func(text string) reply {
			return &ICQ_0x07DA_0x00F0_DBQueryMetaReplyInterests{
				Interests: keywords(text),
			}
		},
		"ICQ_0x07DA_0x0104_DBQueryMetaReplyShortInfo": func(text string) reply {
			return &ICQ_0x07DA_0x0104_DBQueryMetaReplyShortInfo{
				Nickname:  text,
				FirstName: text,
				LastName:  text,
				Email:     text,
			}
		},
		"ICQUserSearchRecord": func(text string) reply {
			return &ICQUserSearchRecord{
				Nickname:  text,
				FirstName: text,
				LastName:  text,
				Email:     text,
			}
		},
		"ICQ_0x07DA_0x00D2_DBQueryMetaReplyWorkInfo": func(text string) reply {
			return &ICQ_0x07DA_0x00D2_DBQueryMetaReplyWorkInfo{
				ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo: ICQ_0x07D0_0x03F3_DBQueryMetaReqSetWorkInfo{
					City:       text,
					State:      text,
					Phone:      text,
					Fax:        text,
					Address:    text,
					ZIP:        text,
					Company:    text,
					Department: text,
					Position:   text,
					WebPage:    text,
				},
			}
		},
		"ICQ_0x07DA_0x00E6_DBQueryMetaReplyNotes": func(text string) reply {
			return &ICQ_0x07DA_0x00E6_DBQueryMetaReplyNotes{
				ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes: ICQ_0x07D0_0x0406_DBQueryMetaReqSetNotes{
					Notes: text,
				},
			}
		},
		"ICQ_0x07DA_0x00FA_DBQueryMetaReplyAffiliations": func(text string) reply {
			return &ICQ_0x07DA_0x00FA_DBQueryMetaReplyAffiliations{
				ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations: ICQ_0x07D0_0x041A_DBQueryMetaReqSetAffiliations{
					PastAffiliations: keywords(text),
					Affiliations:     keywords(text),
				},
			}
		},
	}
	for name, build := range build {
		t.Run(name, func(t *testing.T) {
			got := build("Кутаиси")
			got.ToLegacy(charmap.Windows1251)
			assert.Equal(t, build(kutaisi1251), got)
		})
	}
}
