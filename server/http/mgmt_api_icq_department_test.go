package http

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
)

func TestGetICQDepartmentsHandler(t *testing.T) {
	list := state.ICQDepartmentList{Version: 2, Departments: []state.ICQDepartment{{Code: 1, Name: "Sales"}}}
	for _, tc := range []struct {
		err        error
		statusCode int
		want       string
	}{
		{nil, http.StatusOK, `{"version":2,"departments":[{"code":1,"name":"Sales"}]}`},
		{errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
	} {
		manager := newMockICQDepartmentManager(t)
		manager.EXPECT().ICQDepartments(matchContext()).Return(list, tc.err)
		recorder := httptest.NewRecorder()
		getICQDepartmentsHandler(recorder, httptest.NewRequest(http.MethodGet, "/icq/department", nil), manager, slog.Default())
		assert.Equal(t, tc.statusCode, recorder.Code)
		assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
	}
}

func TestPutICQDepartmentsHandler(t *testing.T) {
	const body = `[{"code":1,"name":"Sales"}]`
	for _, tc := range []struct {
		name, body string
		err        error
		statusCode int
	}{
		{"replaced", body, nil, http.StatusNoContent},
		{"not valid", body, fmt.Errorf("%w: codes", state.ErrICQDepartments), http.StatusBadRequest},
		{"error", body, errors.New("db"), http.StatusInternalServerError},
		{"malformed", "{", nil, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQDepartmentManager(t)
			if tc.body == body {
				manager.EXPECT().SetICQDepartments(matchContext(), []state.ICQDepartment{{Code: 1, Name: "Sales"}}).Return(tc.err)
			}
			recorder := httptest.NewRecorder()
			putICQDepartmentsHandler(recorder, httptest.NewRequest(http.MethodPut, "/icq/department", strings.NewReader(tc.body)), manager, slog.Default())
			assert.Equal(t, tc.statusCode, recorder.Code)
		})
	}
}
