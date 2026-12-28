package icq_legacy

import (
	"fmt"
	"slices"
	"strings"
	"sync"
)

// v5PalmRequest is an authorization request that a Palm user has not answered.
type v5PalmRequest struct {
	fromUIN uint32
	nick    string
	reason  string
}

// label returns the user who asks as the Palm client shows it.
func (r v5PalmRequest) label() string {
	return strings.TrimSpace(fmt.Sprintf("%s %d", r.nick, r.fromUIN))
}

// text returns the text of the request itself.
func (r v5PalmRequest) text() string {
	if r.reason == "" {
		return r.label()
	}
	return r.label() + ": " + r.reason
}

// v5PalmUsers knows the users of Palm clients and the authorization requests
// that they have not answered. The client answers a request without naming the
// user who asked, so only one request at a time is shown as such.
type v5PalmUsers struct {
	mu       sync.Mutex
	users    map[uint32]struct{}
	requests map[uint32][]v5PalmRequest // oldest first, by the UIN of the Palm user
}

func newV5PalmUsers() *v5PalmUsers {
	return &v5PalmUsers{users: map[uint32]struct{}{}, requests: map[uint32][]v5PalmRequest{}}
}

// setPalmUser records whether a user logged in with a Palm client.
func (p *v5PalmUsers) setPalmUser(uin uint32, isPalm bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if isPalm {
		p.users[uin] = struct{}{}
		return
	}
	delete(p.users, uin)
}

// isPalmUser reports whether the last login of a user came from a Palm client.
func (p *v5PalmUsers) isPalmUser(uin uint32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.users[uin]
	return ok
}

// addRequest records an authorization request to a Palm user and returns the
// message to show: the request, or a text while another request is open.
func (p *v5PalmUsers) addRequest(uin uint32, fromUIN uint32, message string) (msgType uint16, text string) {
	fields := strings.Split(message, fieldSeparator)
	request := v5PalmRequest{fromUIN: fromUIN, nick: fields[0]}
	if len(fields) > 5 {
		request.reason = strings.Join(fields[5:], " ")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	queue := p.requests[uin]
	position := slices.IndexFunc(queue, func(r v5PalmRequest) bool { return r.fromUIN == fromUIN })
	if position < 0 {
		position = len(queue)
		queue = append(queue, request)
	}
	queue[position] = request
	p.requests[uin] = queue
	if position == 0 {
		return ICQLegacyMsgAuthReq, request.text()
	}
	text = request.label() + " asks for authorization"
	if request.reason != "" {
		text += ": " + request.reason
	}
	return ICQLegacyMsgText, text
}

// answerRequest removes the request that a Palm user has answered. The client
// names no user (0) for the open request. It returns the user who asked and the
// request that is open next, or nil when there is none.
func (p *v5PalmUsers) answerRequest(uin uint32, targetUIN uint32) (fromUIN uint32, next *v5PalmRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	queue := p.requests[uin]
	position := 0
	if targetUIN != 0 {
		position = slices.IndexFunc(queue, func(r v5PalmRequest) bool { return r.fromUIN == targetUIN })
	}
	if position < 0 || len(queue) == 0 {
		return targetUIN, nil
	}
	fromUIN = queue[position].fromUIN
	queue = slices.Delete(queue, position, position+1)
	if len(queue) == 0 {
		delete(p.requests, uin)
		return fromUIN, nil
	}
	p.requests[uin] = queue
	if position == 0 {
		return fromUIN, &queue[0]
	}
	return fromUIN, nil
}

// handlePalmAnswer passes on the answer of a Palm user to an authorization
// request and shows the next request.
func (h *V5Handler) handlePalmAnswer(session *LegacySession, target uint32, msgType uint16, text string) error {
	requester, next := h.palm.answerRequest(session.UIN, target)
	if requester != 0 {
		h.routeMessage(session, requester, msgType, text)
	}
	if next == nil {
		return nil
	}
	return h.send(session, ICQLegacySrvSysMsgOnline,
		appendV5Message(v5UINBody(next.fromUIN), v5Message{msgType: ICQLegacyMsgAuthReq, text: next.text()}))
}
