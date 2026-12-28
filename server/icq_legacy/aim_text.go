package icq_legacy

import (
	"context"
	"fmt"
	"html"
	"strings"

	nethtml "golang.org/x/net/html"
	"golang.org/x/text/encoding"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// textFromHTML returns the text of a message of an AIM client, which is HTML. The
// address of a link follows its text unless the text contains it.
func textFromHTML(message string) string {
	var sb strings.Builder
	var href string
	var link int // position of the text of the current link
	tok := nethtml.NewTokenizer(strings.NewReader(message))
	for {
		switch tok.Next() {
		case nethtml.ErrorToken:
			return strings.TrimRight(sb.String(), "\r\n")
		case nethtml.TextToken:
			sb.Write(tok.Text())
		case nethtml.StartTagToken, nethtml.SelfClosingTagToken:
			switch tag := tok.Token(); tag.Data {
			case "br":
				sb.WriteString("\r\n")
			case "a":
				href, link = "", sb.Len()
				for _, attr := range tag.Attr {
					if attr.Key == "href" {
						href = attr.Val
					}
				}
			}
		case nethtml.EndTagToken:
			if tok.Token().Data == "a" && href != "" {
				if !strings.Contains(sb.String()[link:], href) {
					sb.WriteString(" (" + href + ")")
				}
				href = ""
			}
		}
	}
}

// htmlFromText returns a text as a message for an AIM client.
func htmlFromText(text string) string {
	text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	return strings.ReplaceAll(html.EscapeString(text), "\n", "<BR>")
}

// aimMessage returns the text of a message of a legacy client for an AIM client,
// which has no message types. The result is false for messages about
// authorization and contact lists, which AIM does not have.
func aimMessage(charset encoding.Encoding, msgType uint16, text string) (string, bool) {
	msgType, text, ok := oscarMessage(msgType, text)
	if !ok {
		return "", false
	}
	msgType &^= multiRecipientFlag
	if msgType == ICQLegacyMsgText {
		return decodeLegacyText(charset, text), text != ""
	}
	fields := strings.Split(text, fieldSeparator)
	for i, field := range fields {
		fields[i] = decodeLegacyText(charset, field)
	}
	switch msgType {
	case ICQLegacyMsgAuthReq, ICQLegacyMsgAuthDeny, ICQLegacyMsgAuthGrant, ICQLegacyMsgAdded:
		return "", false
	case ICQLegacyMsgWWP, ICQLegacyMsgEmailPager:
		text = gatewayText(fields)
	case ICQLegacyMsgContacts:
		text = contactsText(fields)
	default:
		text = joinNonEmpty(fields, "\r\n")
	}
	return text, text != ""
}

// sendToAIM sends a message to a user who has a screen name.
func (s *ICQLegacyService) sendToAIM(ctx context.Context, session *LegacySession, to state.IdentScreenName, req MessageRequest) error {
	text, ok := aimMessage(session.textCharset(s.charset), req.MsgType, req.Message)
	if !ok {
		return nil
	}
	frags, err := wire.ICBMFragmentList(htmlFromText(text))
	if err != nil {
		return fmt.Errorf("wire.ICBMFragmentList: %w", err)
	}
	return s.relayMessage(ctx, session, req, wire.SNAC_0x04_0x06_ICBMChannelMsgToHost{
		ChannelID:  wire.ICBMChannelIM,
		ScreenName: to.String(),
		TLVRestBlock: wire.TLVRestBlock{TLVList: wire.TLVList{
			wire.NewTLVBE(wire.ICBMTLVAOLIMData, frags),
			wire.NewTLVBE(wire.ICBMTLVStore, []byte{}),
		}},
	})
}

// shownUser changes the record of a user with a screen name to what legacy
// clients are shown: a user with a number, whose nickname is the screen name if
// the profile has none, and whom everyone may add, because AIM has no
// authorization.
func (s *ICQLegacyService) shownUser(uin uint32, user state.User) state.User {
	if user.IdentScreenName.UIN() != 0 {
		return user
	}
	if user.ICQInfo.Basic.Nickname == "" {
		user.ICQInfo.Basic.Nickname = user.DisplayScreenName.String()
	}
	user.ICQInfo.Permissions.AuthRequired = false
	user.IdentScreenName = uinScreenName(uin)
	return user
}
