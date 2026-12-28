package http

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/mk6i/open-oscar-server/state"
)

func testICQRegistrationRequest() state.ICQRegistrationRequest {
	return state.ICQRegistrationRequest{ID: 3, Received: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC), Address: "10.0.0.1",
		Reason: "please", Profile: state.ICQInfo{Basic: state.ICQBasicInfo{Nickname: "Oleh"},
			Work: state.ICQWorkInfo{Department: "Sales", DepartmentCode: 2}}}
}

func TestGetICQRegistrationsHandler(t *testing.T) {
	manager := newMockICQRegistrationManager(t)
	manager.EXPECT().ICQRegistrationRequests(matchContext()).Return([]state.ICQRegistrationRequest{testICQRegistrationRequest()}, nil)
	recorder := httptest.NewRecorder()
	getICQRegistrationsHandler(recorder, httptest.NewRequest(http.MethodGet, "/icq/registration", nil), manager, slog.Default())
	assert.Equal(t, http.StatusOK, recorder.Code)
	var got []icqRegistrationRequest
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &got))
	require.Len(t, got, 1)
	assert.Equal(t, int64(3), got[0].ID)
	assert.Equal(t, "10.0.0.1", got[0].Address)
	assert.Equal(t, "please", got[0].Reason)
	assert.Equal(t, "Oleh", got[0].Profile.BasicInfo.Nickname)
}

func TestAcceptICQRegistrationHandler(t *testing.T) {
	const body = `{"uin":100050,"password":"secret"}`
	for _, tc := range []struct {
		name, id, body string
		createErr      error
		storeErr       error
		statusCode     int
	}{
		{"accepted", "3", body, nil, nil, http.StatusCreated},
		{"number in use", "3", body, state.ErrDupUser, nil, http.StatusConflict},
		{"no such request", "4", body, nil, nil, http.StatusNotFound},
		{"no password", "3", `{"uin":100050}`, nil, nil, http.StatusBadRequest},
		{"wrong id", "x", body, nil, nil, http.StatusBadRequest},
		{"profile not stored", "3", body, nil, errors.New("db"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, activeLists := newMockICQRegistrationManager(t), newMockICQActiveListManager(t)
			if tc.id != "x" && tc.body == body {
				manager.EXPECT().ICQRegistrationRequests(matchContext()).
					Return([]state.ICQRegistrationRequest{testICQRegistrationRequest()}, nil)
			}
			if tc.id == "3" && tc.body == body {
				manager.EXPECT().ICQDepartments(matchContext()).Return(state.ICQDepartmentList{
					Departments: []state.ICQDepartment{{Code: 2, Name: "Trade"}}}, nil)
				activeLists.EXPECT().IsICQActiveListNumber(matchContext(), uint32(100050)).Return(false, nil)
			}
			if tc.id == "3" && tc.body == body && tc.createErr == nil {
				profile := testICQRegistrationRequest().Profile
				profile.MustChangePassword = true
				profile.Work.Department = "Trade"
				manager.EXPECT().SetICQInfo(matchContext(), state.NewIdentScreenName("100050"), profile).Return(tc.storeErr)
				if tc.storeErr == nil {
					manager.EXPECT().DeleteICQRegistrationRequest(matchContext(), int64(3)).Return(nil)
				} else {
					manager.EXPECT().DeleteUser(matchContext(), state.NewIdentScreenName("100050")).Return(nil)
				}
			}
			createAccount := func(_ context.Context, name state.DisplayScreenName, password string) error {
				assert.Equal(t, state.DisplayScreenName("100050"), name)
				assert.Equal(t, "secret", password)
				return tc.createErr
			}
			request := httptest.NewRequest(http.MethodPost, "/icq/registration/3/accept", strings.NewReader(tc.body))
			request.SetPathValue("id", tc.id)
			recorder := httptest.NewRecorder()
			acceptICQRegistrationHandler(recorder, request, manager, activeLists, createAccount, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
		})
	}
}

func TestDeleteICQRegistrationHandler(t *testing.T) {
	for _, tc := range []struct {
		id         string
		err        error
		statusCode int
	}{
		{"3", nil, http.StatusNoContent},
		{"3", state.ErrNoICQRegistrationRequest, http.StatusNotFound},
		{"3", errors.New("db"), http.StatusInternalServerError},
		{"x", nil, http.StatusBadRequest},
	} {
		manager := newMockICQRegistrationManager(t)
		if tc.id == "3" {
			manager.EXPECT().DeleteICQRegistrationRequest(matchContext(), int64(3)).Return(tc.err)
		}
		request := httptest.NewRequest(http.MethodDelete, "/icq/registration/"+tc.id, nil)
		request.SetPathValue("id", tc.id)
		recorder := httptest.NewRecorder()
		deleteICQRegistrationHandler(recorder, request, manager, slog.Default())
		assert.Equal(t, tc.statusCode, recorder.Code)
	}
}
