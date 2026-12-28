package http

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
)

const icqBroadcastJSON = `{"id":3,"sender":1,"department":2,"subject":"Lunch","text":"At noon","url":"http://a.lan",` +
	`"button":"Menu","sent":"2026-12-28T10:00:00Z"}`

func testICQBroadcast() state.ICQBroadcast {
	return state.ICQBroadcast{ID: 3, Sender: 1, Department: 2, Subject: "Lunch", Text: "At noon", URL: "http://a.lan",
		Button: "Menu", Sent: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)}
}

func TestGetICQBroadcastsHandler(t *testing.T) {
	for _, tc := range []struct {
		err        error
		statusCode int
		want       string
	}{
		{nil, http.StatusOK, "[" + icqBroadcastJSON + "]"},
		{errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
	} {
		manager := newMockICQBroadcastManager(t)
		manager.EXPECT().ICQBroadcasts(matchContext()).Return([]state.ICQBroadcast{testICQBroadcast()}, tc.err)
		recorder := httptest.NewRecorder()
		getICQBroadcastsHandler(recorder, httptest.NewRequest(http.MethodGet, "/icq/broadcast", nil), manager, slog.Default())
		assert.Equal(t, tc.statusCode, recorder.Code)
		assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
	}
}

func TestPostICQBroadcastHandler(t *testing.T) {
	const body = `{"department":2,"subject":"Lunch","text":"At noon","url":"http://a.lan","button":"Menu"}`
	for _, tc := range []struct {
		name, body string
		err        error
		statusCode int
		want       string
	}{
		{"stored", body, nil, http.StatusCreated, icqBroadcastJSON},
		{"not valid", body, fmt.Errorf("%w: no such department", state.ErrICQBroadcast), http.StatusBadRequest,
			`{"message":"invalid broadcast: no such department"}`},
		{"error", body, errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
		{"other sender", `{"sender":100001,"text":"a"}`, nil, http.StatusBadRequest, `{"message":"malformed input"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQBroadcastManager(t)
			if tc.body == body {
				input := testICQBroadcast()
				input.ID, input.Sent = 0, time.Time{}
				manager.EXPECT().SaveICQBroadcast(matchContext(), input).Return(testICQBroadcast(), tc.err)
			}
			recorder := httptest.NewRecorder()
			postICQBroadcastHandler(recorder, httptest.NewRequest(http.MethodPost, "/icq/broadcast", strings.NewReader(tc.body)), manager, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
			assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
		})
	}
}

func TestDeleteICQBroadcastHandler(t *testing.T) {
	for _, tc := range []struct {
		id         string
		err        error
		statusCode int
	}{
		{"3", nil, http.StatusNoContent},
		{"3", state.ErrNoICQBroadcast, http.StatusNotFound},
		{"3", errors.New("db"), http.StatusInternalServerError},
		{"x", nil, http.StatusBadRequest},
	} {
		manager := newMockICQBroadcastManager(t)
		if tc.id == "3" {
			manager.EXPECT().DeleteICQBroadcast(matchContext(), int64(3)).Return(tc.err)
		}
		request := httptest.NewRequest(http.MethodDelete, "/icq/broadcast/"+tc.id, nil)
		request.SetPathValue("id", tc.id)
		recorder := httptest.NewRecorder()
		deleteICQBroadcastHandler(recorder, request, manager, slog.Default())
		assert.Equal(t, tc.statusCode, recorder.Code)
	}
}
