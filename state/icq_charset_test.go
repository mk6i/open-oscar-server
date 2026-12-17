package state

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/text/encoding/charmap"
)

// kutaisi1251 is "Кутаиси" in Windows-1251.
const kutaisi1251 = "\xca\xf3\xf2\xe0\xe8\xf1\xe8"

func TestICQInfo_ToUTF8(t *testing.T) {
	build := func(text string) ICQInfo {
		return ICQInfo{
			Affiliations: ICQAffiliations{
				PastKeyword1:    text,
				PastKeyword2:    text,
				PastKeyword3:    text,
				CurrentKeyword1: text,
				CurrentKeyword2: text,
				CurrentKeyword3: text,
			},
			Interests: ICQInterests{
				Keyword1: text,
				Keyword2: text,
				Keyword3: text,
				Keyword4: text,
			},
			More: ICQMoreInfo{
				HomePageAddr: text,
			},
			Work: ICQWorkInfo{
				Address:    text,
				City:       text,
				Company:    text,
				Department: text,
				Fax:        text,
				Phone:      text,
				Position:   text,
				State:      text,
				WebPage:    text,
				ZIPCode:    text,
			},
			Notes: ICQUserNotes{
				Notes: text,
			},
			Basic: ICQBasicInfo{
				Address:             text,
				CellPhone:           text,
				City:                text,
				EmailAddress:        text,
				Fax:                 text,
				FirstName:           text,
				LastName:            text,
				Nickname:            text,
				Phone:               text,
				State:               text,
				ZIPCode:             text,
				OriginallyFromCity:  text,
				OriginallyFromState: text,
			},
			HomepageCategory: ICQHomepageCategory{
				Description: text,
			},
		}
	}

	got := build(kutaisi1251)
	got.ToUTF8(charmap.Windows1251)
	assert.Equal(t, build("Кутаиси"), got)
}

func TestICQUserSearchCriteria_ToUTF8(t *testing.T) {
	build := func(text string) ICQUserSearchCriteria {
		return ICQUserSearchCriteria{
			FirstName:                new(text),
			LastName:                 new(text),
			NickName:                 new(text),
			Email:                    new(text),
			City:                     new(text),
			State:                    new(text),
			Company:                  new(text),
			Position:                 new(text),
			DepartmentName:           new(text),
			AnyKeyword:               new(text),
			InterestsKeywords:        []string{text, "ascii"},
			AffiliationsKeywords:     []string{text, "ascii"},
			PastAffiliationsKeywords: []string{text, "ascii"},
			HomePageKeywords:         []string{text, "ascii"},
		}
	}

	got := build(kutaisi1251)
	got.ToUTF8(charmap.Windows1251)
	assert.Equal(t, build("Кутаиси"), got)

	t.Run("unset fields stay unset", func(t *testing.T) {
		var empty ICQUserSearchCriteria
		empty.ToUTF8(charmap.Windows1251)
		assert.Equal(t, ICQUserSearchCriteria{}, empty)
	})
}
