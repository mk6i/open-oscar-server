package icq_legacy

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
)

const (
	// profileNotEntered is the country or age of a user who has not entered one.
	profileNotEntered uint16 = 0xFFFF
	// profileTimeZoneUnknown is the time zone of a user who has not entered one.
	profileTimeZoneUnknown uint8 = 0x9C
	// zipNotEntered is the zip code of a user who has not entered one.
	zipNotEntered uint32 = 0xFFFFFFFF
)

// profileLimits are the longest profile fields in bytes that a client accepts.
type profileLimits struct {
	nickname, name, email, city, state, phone, homepage, about int
}

// zipNumber returns a zip code as a number, or zipNotEntered when it is not one.
func zipNumber(code string) uint32 {
	number, err := strconv.ParseUint(strings.TrimSpace(code), 10, 32)
	if err != nil {
		return zipNotEntered
	}
	return uint32(number)
}

// changedZIP returns the zip code to store when a client sends a number. The
// stored code is kept when it means the same number, because the number has no
// leading zeros.
func changedZIP(stored string, number uint32) string {
	switch number {
	case zipNumber(stored):
		return stored
	case zipNotEntered:
		return ""
	}
	return strconv.FormatUint(uint64(number), 10)
}

// userProfile returns the profile of a user in the code page of the client, or
// nil when there is no such user.
func (h *BaseHandler) userProfile(viewerUIN, uin uint32, charset encoding.Encoding, limits profileLimits) *LegacyUserInfo {
	user, err := h.service.GetFullUserInfo(context.Background(), viewerUIN, uin)
	if err != nil && !errors.Is(err, state.ErrNoUser) {
		h.logger.Error("failed to get user info", "uin", uin, "err", err)
	}
	if err != nil || user == nil {
		return nil
	}

	field := func(value string, maxLen int, name string) string {
		return truncateField(encodeLegacyText(charset, value), maxLen, h.logger, name, uin)
	}
	basic, more := user.ICQInfo.Basic, user.ICQInfo.More
	zip := zipNumber(basic.ZIPCode)
	info := &LegacyUserInfo{
		UIN:          uin,
		Nickname:     field(basic.Nickname, limits.nickname, "nickname"),
		FirstName:    field(basic.FirstName, limits.name, "first_name"),
		LastName:     field(basic.LastName, limits.name, "last_name"),
		Email:        field(basic.EmailAddress, limits.email, "email"),
		AuthRequired: user.ICQInfo.Permissions.AuthRequired,
		City:         field(basic.City, limits.city, "city"),
		State:        field(basic.State, limits.state, "state"),
		Country:      basic.CountryCode,
		TimeZone:     basic.GMTOffset,
		Phone:        field(basic.Phone, limits.phone, "phone"),
		Homepage:     field(more.HomePageAddr, limits.homepage, "homepage"),
		About:        field(user.ICQInfo.Notes.Notes, limits.about, "about"),
		Age:          user.Age(time.Now),
		Gender:       uint8(more.Gender),
		WebAware:     user.ICQInfo.Permissions.WebAware,
		ZIP:          &zip,
	}
	if info.Country == 0 {
		info.Country, info.TimeZone = profileNotEntered, profileTimeZoneUnknown
	}
	if info.Age == 0 {
		info.Age = profileNotEntered
	}
	return info
}

// storeBasicInfo stores the names and the email address of a user. A new
// address is made public, because these clients publish every detail that the
// user fills in and have no setting to hide one.
func (h *BaseHandler) storeBasicInfo(uin uint32, info LegacyUserInfo) error {
	ctx := context.Background()
	user, err := h.service.GetFullUserInfo(ctx, uin, uin)
	if err != nil {
		return err
	}
	basic := user.ICQInfo.Basic
	if info.Email != basic.EmailAddress {
		basic.PublishEmail = info.Email != ""
	}
	basic.Nickname, basic.FirstName = info.Nickname, info.FirstName
	basic.LastName, basic.EmailAddress = info.LastName, info.Email
	return h.service.UpdateBasicInfo(ctx, uin, basic)
}

// storePermissions stores whether other users need an authorization to add this
// user and whether the online presence is shown on the web.
func (h *BaseHandler) storePermissions(uin uint32, authRequired bool, webAware bool) error {
	ctx := context.Background()
	user, err := h.service.GetFullUserInfo(ctx, uin, uin)
	if err != nil {
		return err
	}
	permissions := user.ICQInfo.Permissions
	permissions.AuthRequired, permissions.WebAware = authRequired, webAware
	return h.service.UpdatePermissions(ctx, uin, permissions)
}

// storeExtInfo stores the extended profile of a user. A changed age replaces the
// date of birth with a year of birth.
func (h *BaseHandler) storeExtInfo(uin uint32, info LegacyUserInfo) error {
	ctx := context.Background()
	user, err := h.service.GetFullUserInfo(ctx, uin, uin)
	if err != nil {
		return err
	}
	if info.Country == profileNotEntered {
		info.Country, info.TimeZone = 0, 0
	}
	basic, more := user.ICQInfo.Basic, user.ICQInfo.More
	basic.City, basic.State, basic.Phone = info.City, info.State, info.Phone
	basic.CountryCode, basic.GMTOffset = info.Country, info.TimeZone
	if info.ZIP != nil {
		basic.ZIPCode = changedZIP(basic.ZIPCode, *info.ZIP)
	}
	more.HomePageAddr = info.Homepage
	if info.Gender <= ICQLegacyGenderMale {
		more.Gender = uint16(info.Gender)
	}
	if info.Age == profileNotEntered {
		info.Age = 0
	}
	if info.Age != user.Age(time.Now) {
		more.BirthYear, more.BirthMonth, more.BirthDay = 0, 0, 0
		if info.Age > 0 {
			more.BirthYear = uint16(time.Now().UTC().Year()) - info.Age
		}
	}
	// The country in the basic info can change the code page of the texts that
	// are stored already.
	return errors.Join(
		h.service.UpdateMoreInfo(ctx, uin, more),
		h.service.SetNotes(ctx, uin, info.About),
		h.service.UpdateBasicInfo(ctx, uin, basic),
	)
}
