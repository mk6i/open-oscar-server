package http

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
)

func TestGetICQActiveListsHandler(t *testing.T) {
	list := state.ICQActiveList{
		UIN: 100101, Owner: 100001, Title: "Friends", Category: 101, Security: 3, Members: 2,
		Created: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC),
	}
	const body = `[{"uin":100101,"owner":100001,"title":"Friends","homepage":"","short_description":"","description":"",` +
		`"requirements":"","language1":0,"language2":0,"category":101,"keywords":"","security":3,"hidden":false,` +
		`"members":2,"members_online":0,"created":"2026-12-28T10:00:00Z"}]`
	tests := []struct {
		name       string
		lists      []state.ICQActiveList
		err        error
		statusCode int
		want       string
	}{
		{"lists", []state.ICQActiveList{list}, nil, http.StatusOK, body},
		{"no lists", nil, nil, http.StatusOK, "[]"},
		{"error", nil, errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQActiveListManager(t)
			manager.EXPECT().ICQActiveLists(matchContext()).Return(tc.lists, tc.err)
			recorder := httptest.NewRecorder()
			getICQActiveListsHandler(recorder, httptest.NewRequest(http.MethodGet, "/icq/activelist", nil), manager, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
			assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
		})
	}
}

func TestDeleteICQActiveListHandler(t *testing.T) {
	tests := []struct {
		name       string
		uin        string
		err        error
		statusCode int
	}{
		{"deleted", "100101", nil, http.StatusNoContent},
		{"unknown", "100101", state.ErrNoICQActiveList, http.StatusNotFound},
		{"error", "100101", errors.New("db"), http.StatusInternalServerError},
		{"invalid number", "x", nil, http.StatusBadRequest},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQActiveListManager(t)
			if tc.statusCode != http.StatusBadRequest {
				manager.EXPECT().DeleteICQActiveList(matchContext(), uint32(100101)).Return(tc.err)
			}
			request := httptest.NewRequest(http.MethodDelete, "/icq/activelist/"+tc.uin, nil)
			request.SetPathValue("uin", tc.uin)
			recorder := httptest.NewRecorder()
			deleteICQActiveListHandler(recorder, request, manager, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
		})
	}
}
