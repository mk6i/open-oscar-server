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

func TestICQUsageHandler(t *testing.T) {
	first := time.Date(2026, 12, 27, 23, 0, 0, 0, time.UTC)
	reports := []state.ICQUsageReport{
		{UIN: 100001, Received: first, PeriodStart: time.Unix(0, 0).UTC(), Build: 115,
			Events: map[string]state.ICQUsageCounts{"message": {Opened: 1, Sent: 2, Received: 3, Seconds: 4}}},
		{UIN: 100001, Received: first.Add(time.Second), PeriodStart: first.Add(-time.Hour), Build: 122, Occupation: "retired"},
		{UIN: 100002, Received: first.Add(time.Minute), PeriodStart: first.Add(-time.Hour), Build: 160, ConnectedSeconds: 30,
			Events: map[string]state.ICQUsageCounts{"message": {Sent: 5}}},
		{UIN: 100001, Received: first.Add(2 * time.Hour), PeriodStart: first, Build: 115},
	}
	const (
		day1 = `{"day":"2026-12-27","users":2,"builds":{"122":1,"160":1},"occupations":{"retired":1},"used_at":{},` +
			`"events":{"message":{"opened":1,"sent":7,"received":3,"seconds":4}},` +
			`"chat_windows":0,"chat_seconds":0,"window_seconds":0,"connected_seconds":30}`
		day2 = `{"day":"2026-12-28","users":1,"builds":{"115":1},"occupations":{},"used_at":{},"events":{},` +
			`"chat_windows":0,"chat_seconds":0,"window_seconds":0,"connected_seconds":0}`
		user = `[{"received":"2026-12-27T23:01:00Z","period_start":"2026-12-27T22:00:00Z","build":160,` +
			`"events":{"message":{"opened":0,"sent":5,"received":0,"seconds":0}},"chat_windows":0,"chat_seconds":0,` +
			`"window_seconds":0,"contacts":0,"connected_seconds":30}]`
	)

	type handler func(http.ResponseWriter, *http.Request, ICQUsageReportManager, *slog.Logger)
	tests := []struct {
		name       string
		handler    handler
		uin        string
		reports    []state.ICQUsageReport
		err        error
		statusCode int
		want       string
	}{
		{"by day", getICQUsageHandler, "", reports, nil, http.StatusOK, "[" + day1 + "," + day2 + "]"},
		{"no reports", getICQUsageHandler, "", nil, nil, http.StatusOK, "[]"},
		{"error", getICQUsageHandler, "", nil, errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
		{"user", getICQUserUsageHandler, "100002", reports, nil, http.StatusOK, user},
		{"unknown user", getICQUserUsageHandler, "5", reports, nil, http.StatusOK, "[]"},
		{"user error", getICQUserUsageHandler, "5", nil, errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQUsageReportManager(t)
			manager.EXPECT().ICQUsageReports(matchContext()).Return(tc.reports, tc.err)
			request := httptest.NewRequest(http.MethodGet, "/icq/usage", nil)
			request.SetPathValue("uin", tc.uin)
			recorder := httptest.NewRecorder()
			tc.handler(recorder, request, manager, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
			assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
		})
	}

	t.Run("invalid UIN", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/icq/usage/x", nil)
		request.SetPathValue("uin", "x")
		recorder := httptest.NewRecorder()
		getICQUserUsageHandler(recorder, request, newMockICQUsageReportManager(t), slog.Default())
		assert.Equal(t, http.StatusBadRequest, recorder.Code)
	})
	for name, err := range map[string]error{"delete": nil, "delete error": errors.New("db")} {
		t.Run(name, func(t *testing.T) {
			manager := newMockICQUsageReportManager(t)
			manager.EXPECT().DeleteICQUsageReports(matchContext()).Return(err)
			recorder := httptest.NewRecorder()
			deleteICQUsageHandler(recorder, httptest.NewRequest(http.MethodDelete, "/icq/usage", nil), manager, slog.Default())
			want := http.StatusNoContent
			if err != nil {
				want = http.StatusInternalServerError
			}
			assert.Equal(t, want, recorder.Code)
		})
	}
}
