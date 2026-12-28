package icq_legacy

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"

	"github.com/mk6i/open-oscar-server/config"
	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// countryCharsets holds the code page of the Windows versions sold in a country.
// ICQ numbers the countries by their dialling codes.
var countryCharsets = map[uint16]encoding.Encoding{}

func init() {
	for charset, countries := range map[encoding.Encoding][]uint16{
		charmap.Windows1250: {36, 40, 42, 4201, 48, 355, 373, 381, 385, 386, 387},
		charmap.Windows1251: {7, 705, 706, 708, 709, 711, 375, 359, 380, 389, 976, 994},
		charmap.Windows1253: {30, 357},
		charmap.Windows1254: {90},
		charmap.Windows1255: {972},
		charmap.Windows1256: {
			20, 212, 213, 216, 218, 222, 249, 961, 962, 963, 964, 965, 966, 967, 968, 971, 973, 974, 98, 92, 93,
		},
		charmap.Windows1257: {370, 371, 372},
		charmap.Windows1258: {84},
	} {
		for _, country := range countries {
			countryCharsets[country] = charset
		}
	}
}

// userCharset returns the code page of a user's legacy client: the one stored
// for the user, or that of the country in the profile. The result is nil when
// the server default applies.
func userCharset(info state.ICQInfo) encoding.Encoding {
	if charset, ok := config.LegacyCharset(info.Charset); ok {
		return charset
	}
	return countryCharsets[info.Basic.CountryCode]
}

// UserCharset returns the code page of a user's legacy client, or nil when the
// server default applies.
func (s *ICQLegacyService) UserCharset(ctx context.Context, uin uint32) encoding.Encoding {
	user, err := s.userManager.User(ctx, uinScreenName(uin))
	if err != nil && !errors.Is(err, state.ErrNoUser) {
		s.logger.Error("failed to get the code page of a user", "uin", uin, "err", err)
	}
	if err != nil || user == nil {
		return nil
	}
	return userCharset(user.ICQInfo)
}

// charsetFor returns the code page in which a user receives messages.
func (s *ICQLegacyService) charsetFor(ctx context.Context, uin uint32) encoding.Encoding {
	if session := s.legacySessionManager.GetSession(uin); session != nil {
		return session.textCharset(s.charset)
	}
	if charset := s.UserCharset(ctx, uin); charset != nil {
		return charset
	}
	return s.charset
}

// storeOption returns the TLV that lets the server store a message. Its value
// names the code page of the text when that is not the server default.
func storeOption(charset, serverDefault encoding.Encoding) wire.TLV {
	name := ""
	if charset != serverDefault {
		name = config.LegacyCharsetName(charset)
	}
	return wire.NewTLVBE(wire.ICBMTLVStore, []byte(name))
}

// messageCharset returns the code page that storeOption has written.
func messageCharset(message wire.TLVRestBlock) (encoding.Encoding, bool) {
	name, _ := message.Bytes(wire.ICBMTLVStore)
	return config.LegacyCharset(string(name))
}

// convertMessage converts the text of a message from one code page to another.
// The separators between the fields of a typed message and the data of a plugin
// message are not text and stay as they are.
func convertMessage(from, to encoding.Encoding, msgType uint16, text string) string {
	if from == to || isASCII(text) {
		return text
	}
	switch msgType &^ multiRecipientFlag {
	case ICQLegacyMsgText:
		return encodeLegacyText(to, decodeLegacyText(from, text))
	case ICQLegacyMsgPlugin:
		plain, plugin, found := strings.Cut(text, pluginSeparator)
		plain = convertFields(from, to, plain)
		if !found {
			return plain
		}
		return plain + pluginSeparator + string(convertPlugin(from, to, []byte(plugin)))
	}
	return convertFields(from, to, text)
}

// plainText converts the text of a plain message to a code page. Text that is
// not UTF-8 is in the server default.
func plainText(serverDefault, to encoding.Encoding, text string) string {
	if !utf8.ValidString(text) {
		text = decodeLegacyText(serverDefault, text)
	}
	return encodeLegacyText(to, text)
}

func convertFields(from, to encoding.Encoding, text string) string {
	fields := strings.Split(text, fieldSeparator)
	for i, field := range fields {
		fields[i] = encodeLegacyField(to, decodeLegacyText(from, field))
	}
	return strings.Join(fields, fieldSeparator)
}

// recodeProfile reads the texts of a profile again that were decoded with
// another code page than that of the client.
func recodeProfile(info *state.ICQInfo, from, to encoding.Encoding) {
	page := reflect.ValueOf(info).Elem()
	for _, fields := range page.Fields() {
		if fields.Kind() != reflect.Struct {
			continue
		}
		for _, field := range fields.Fields() {
			if field.Kind() != reflect.String || isASCII(field.String()) {
				continue
			}
			if text, err := from.NewEncoder().String(field.String()); err == nil {
				field.SetString(decodeLegacyText(to, text))
			}
		}
	}
}

// firstCountryCharset returns the code page of a country that a user of a legacy
// client enters for the first time, or nil when the code page does not change.
func (s *ICQLegacyService) firstCountryCharset(ctx context.Context, uin uint32, country uint16) (encoding.Encoding, error) {
	charset := countryCharsets[country]
	if charset == nil {
		return nil, nil
	}
	session := s.legacySessionManager.GetSession(uin)
	if session == nil || session.textCharset(s.charset) == charset {
		return nil, nil
	}
	user, err := s.userManager.User(ctx, uinScreenName(uin))
	if err != nil {
		return nil, err
	}
	if user == nil || user.ICQInfo.Charset != "" || user.ICQInfo.Basic.CountryCode != 0 {
		return nil, nil
	}
	return charset, nil
}

// changeCharset switches the session of a user to a code page and reads the
// stored profile with it. Clients send the names before the country.
func (s *ICQLegacyService) changeCharset(ctx context.Context, uin uint32, charset encoding.Encoding) error {
	session := s.legacySessionManager.GetSession(uin)
	user, err := s.userManager.User(ctx, uinScreenName(uin))
	if err != nil {
		return err
	}
	if session == nil || user == nil {
		return nil
	}
	recodeProfile(&user.ICQInfo, session.textCharset(s.charset), charset)
	if err := s.userUpdater.SetICQInfo(ctx, uinScreenName(uin), user.ICQInfo); err != nil {
		return err
	}
	session.setCharset(charset)
	return nil
}

// textCharset returns the code page of the client, or the server default when
// the user has none of their own.
func (s *LegacySession) textCharset(serverDefault encoding.Encoding) encoding.Encoding {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.charset == nil {
		return serverDefault
	}
	return s.charset
}

// setCharset sets the code page of the client. The OSCAR session of a user with
// a code page of their own asks for messages in Unicode, because messages in the
// server default have lost the characters that only the user's code page has.
func (s *LegacySession) setCharset(charset encoding.Encoding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.charset = charset
	if charset != nil && s.Instance != nil {
		s.Instance.SetCaps([][16]byte{wire.CapUTF8Messages})
	}
}
