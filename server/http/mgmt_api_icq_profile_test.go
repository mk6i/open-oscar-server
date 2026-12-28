package http

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
)

// icqProfileStore is an in-memory ICQProfileManager holding one ICQ user.
type icqProfileStore struct {
	user  *state.User
	basic *state.ICQBasicInfo
	saved *state.ICQInfo
}

func (s *icqProfileStore) User(_ context.Context, sn state.IdentScreenName) (*state.User, error) {
	if s.user.IdentScreenName != sn {
		return nil, nil
	}
	return s.user, nil
}

func (s *icqProfileStore) SetBasicInfo(_ context.Context, _ state.IdentScreenName, data state.ICQBasicInfo) error {
	s.basic = &data
	return nil
}

func (s *icqProfileStore) SetMoreInfo(context.Context, state.IdentScreenName, state.ICQMoreInfo) error {
	return nil
}

func (s *icqProfileStore) SetWorkInfo(context.Context, state.IdentScreenName, state.ICQWorkInfo) error {
	return nil
}

func (s *icqProfileStore) SetUserNotes(context.Context, state.IdentScreenName, state.ICQUserNotes) error {
	return nil
}

func (s *icqProfileStore) SetInterests(context.Context, state.IdentScreenName, state.ICQInterests) error {
	return nil
}

func (s *icqProfileStore) SetAffiliations(context.Context, state.IdentScreenName, state.ICQAffiliations) error {
	return nil
}

func (s *icqProfileStore) SetPermissions(context.Context, state.IdentScreenName, state.ICQPermissions) error {
	return nil
}

func (s *icqProfileStore) SetICQInfo(_ context.Context, _ state.IdentScreenName, info state.ICQInfo) error {
	s.saved = &info
	return nil
}

func TestPutICQProfileHandler_NicknameLength(t *testing.T) {
	cases := []struct {
		name     string
		nickname string
	}{
		{name: "cyrillic, 18 characters but 32 bytes", nickname: "<Деффачка в кедах>"},
		{name: "emoji", nickname: "Jimm 😎🔥"},
		{name: "longer than a client UI allows", nickname: strings.Repeat("a", 40)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sn := state.NewIdentScreenName("100003")
			store := &icqProfileStore{user: &state.User{IdentScreenName: sn, DisplayScreenName: "100003", IsICQ: true}}

			body, err := json.Marshal(map[string]any{"basic_info": map[string]any{"nickname": tc.nickname}})
			assert.NoError(t, err)
			r := httptest.NewRequest(http.MethodPut, "/user/100003/icq", strings.NewReader(string(body)))
			r.SetPathValue("screenname", "100003")
			w := httptest.NewRecorder()

			putICQProfileHandler(w, r, store, slog.Default())

			assert.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
			if assert.NotNil(t, store.basic) {
				assert.Equal(t, tc.nickname, store.basic.Nickname)
			}
		})
	}
}

func TestPutICQProfileHandler_OtherFieldsStillLimited(t *testing.T) {
	sn := state.NewIdentScreenName("100003")
	store := &icqProfileStore{user: &state.User{IdentScreenName: sn, DisplayScreenName: "100003", IsICQ: true}}

	body := `{"basic_info":{"first_name":"` + strings.Repeat("a", 65) + `"}}`
	r := httptest.NewRequest(http.MethodPut, "/user/100003/icq", strings.NewReader(body))
	r.SetPathValue("screenname", "100003")
	w := httptest.NewRecorder()

	putICQProfileHandler(w, r, store, slog.Default())

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, w.Body.String(), "basic_info.first_name")
	assert.Nil(t, store.basic)
}

func TestPutICQProfileHandler_Charset(t *testing.T) {
	cases := []struct {
		name string
		body string
		code int
		want string
	}{
		{name: "not sent", body: `{}`, code: http.StatusNoContent, want: "Windows1253"},
		{name: "changed", body: `{"charset":"windows1251"}`, code: http.StatusNoContent, want: "Windows1251"},
		{name: "removed", body: `{"charset":""}`, code: http.StatusNoContent, want: ""},
		{name: "unknown", body: `{"charset":"utf-8"}`, code: http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &icqProfileStore{user: &state.User{
				IdentScreenName: state.NewIdentScreenName("100003"), IsICQ: true,
				ICQInfo: state.ICQInfo{Charset: "Windows1253"},
			}}
			r := httptest.NewRequest(http.MethodPut, "/user/100003/icq", strings.NewReader(tc.body))
			r.SetPathValue("screenname", "100003")
			w := httptest.NewRecorder()

			putICQProfileHandler(w, r, store, slog.Default())

			assert.Equal(t, tc.code, w.Code, w.Body.String())
			if tc.code != http.StatusNoContent {
				assert.Nil(t, store.saved)
				return
			}
			assert.Equal(t, tc.want, store.saved.Charset)

			w = httptest.NewRecorder()
			store.user.ICQInfo = *store.saved
			getICQProfileHandler(w, r, store, slog.Default())
			assert.Contains(t, w.Body.String(), `"charset":"`+tc.want+`"`)
		})
	}
}

func (s *icqProfileStore) ICQDepartments(context.Context) (state.ICQDepartmentList, error) {
	return state.ICQDepartmentList{Departments: []state.ICQDepartment{{Code: 2, Name: "Sales"}}}, nil
}

func TestPutICQProfileHandler_OtherEmailsAndDepartment(t *testing.T) {
	stored := state.ICQInfo{
		Basic: state.ICQBasicInfo{SecondEmail: "b@test.lan", OldEmail: "c@test.lan"},
		Work:  state.ICQWorkInfo{Department: "Old", DepartmentCode: 1, Pager: "11"},
	}
	changed := stored
	changed.Basic.SecondEmail, changed.Basic.OldEmail = "d@test.lan", ""
	changed.CanBroadcast = true
	changed.Work = state.ICQWorkInfo{Department: "Sales", DepartmentCode: 2, Pager: "22"}
	for _, tc := range []struct {
		name string
		body string
		code int
		want state.ICQInfo
	}{
		{"not sent", `{}`, http.StatusNoContent, stored},
		{"changed", `{"basic_info":{"second_email":"d@test.lan","old_email":""},"work_info":{"department_code":2,"pager":"22"},"can_broadcast":true}`,
			http.StatusNoContent, changed},
		{"unknown department", `{"work_info":{"department_code":3}}`, http.StatusBadRequest, state.ICQInfo{}},
		{"long email", `{"basic_info":{"old_email":"` + strings.Repeat("a", 65) + `"}}`, http.StatusBadRequest, state.ICQInfo{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &icqProfileStore{user: &state.User{
				IdentScreenName: state.NewIdentScreenName("100003"), IsICQ: true, ICQInfo: stored,
			}}
			r := httptest.NewRequest(http.MethodPut, "/user/100003/icq", strings.NewReader(tc.body))
			r.SetPathValue("screenname", "100003")
			w := httptest.NewRecorder()
			putICQProfileHandler(w, r, store, slog.Default())
			assert.Equal(t, tc.code, w.Code, w.Body.String())
			if tc.code != http.StatusNoContent {
				assert.Nil(t, store.saved)
				return
			}
			assert.Equal(t, tc.want, *store.saved)
		})
	}
}
