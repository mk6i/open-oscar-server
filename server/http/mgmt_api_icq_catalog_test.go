package http

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
)

func TestICQCatalogHandler(t *testing.T) {
	server := state.ICQCatalogEntry{Host: "icq.test.lan", Port: 4000}
	stored := server
	stored.ID, stored.LastID = 3, 3

	tests := []struct {
		name, method, catalog, id, body string
		expect                          func(m *mockICQCatalogManager)
		statusCode                      int
		want                            string
	}{
		{
			name: "list without deleted entries", method: http.MethodGet, catalog: "servers",
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().ICQCatalogEntries(matchContext(), state.ICQCatalogServers).
					Return([]state.ICQCatalogEntry{{ID: 1, LastID: 1, DeletedID: 2, Host: "old", Port: 1}, stored}, nil)
			},
			statusCode: http.StatusOK, want: `[{"id":3,"host":"icq.test.lan","port":4000}]`,
		},
		{
			name: "empty list", method: http.MethodGet, catalog: "tips",
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().ICQCatalogEntries(matchContext(), state.ICQCatalogTips).Return(nil, nil)
			},
			statusCode: http.StatusOK, want: `[]`,
		},
		{
			name: "list error", method: http.MethodGet, catalog: "tips",
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().ICQCatalogEntries(matchContext(), state.ICQCatalogTips).Return(nil, errors.New("db"))
			},
			statusCode: http.StatusInternalServerError, want: `{"message":"internal server error"}`,
		},
		{
			name: "unknown catalog", method: http.MethodGet, catalog: "games",
			statusCode: http.StatusNotFound, want: `{"message":"catalog not found"}`,
		},
		{
			name: "add", method: http.MethodPost, catalog: "servers", body: `{"host":"icq.test.lan","port":4000}`,
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().AddICQCatalogEntry(matchContext(), state.ICQCatalogServers, server).Return(stored, nil)
			},
			statusCode: http.StatusCreated, want: `{"id":3,"host":"icq.test.lan","port":4000}`,
		},
		{
			name: "add invalid", method: http.MethodPost, catalog: "servers", body: `{"host":"icq.test.lan","port":4000}`,
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().AddICQCatalogEntry(matchContext(), state.ICQCatalogServers, server).
					Return(state.ICQCatalogEntry{}, state.ErrICQCatalogEntryInvalid)
			},
			statusCode: http.StatusBadRequest, want: `{"message":"invalid ICQ catalog entry"}`,
		},
		{
			name: "add existing group", method: http.MethodPost, catalog: "chat-groups", body: `{"group":20,"name":"Music"}`,
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().AddICQCatalogEntry(matchContext(), state.ICQCatalogChatGroups, state.ICQCatalogEntry{Group: 20, Name: "Music"}).
					Return(state.ICQCatalogEntry{}, state.ErrICQChatGroupExists)
			},
			statusCode: http.StatusConflict, want: `{"message":"chat group already exists"}`,
		},
		{
			name: "add with an unknown field", method: http.MethodPost, catalog: "servers", body: `{"hots":"a"}`,
			statusCode: http.StatusBadRequest, want: `{"message":"malformed input"}`,
		},
		{
			name: "delete", method: http.MethodDelete, catalog: "programs", id: "24",
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().DeleteICQCatalogEntry(matchContext(), state.ICQCatalogPrograms, uint16(24)).Return(nil)
			},
			statusCode: http.StatusNoContent,
		},
		{
			name: "delete missing", method: http.MethodDelete, catalog: "programs", id: "24",
			expect: func(m *mockICQCatalogManager) {
				m.EXPECT().DeleteICQCatalogEntry(matchContext(), state.ICQCatalogPrograms, uint16(24)).
					Return(state.ErrICQCatalogEntryNotFound)
			},
			statusCode: http.StatusNotFound, want: `{"message":"entry not found"}`,
		},
		{
			name: "delete with a bad ID", method: http.MethodDelete, catalog: "programs", id: "x",
			statusCode: http.StatusBadRequest, want: `{"message":"invalid entry ID"}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQCatalogManager(t)
			if tc.expect != nil {
				tc.expect(manager)
			}
			request := httptest.NewRequest(tc.method, "/icq/catalog/"+tc.catalog, strings.NewReader(tc.body))
			request.SetPathValue("catalog", tc.catalog)
			request.SetPathValue("id", tc.id)
			recorder := httptest.NewRecorder()

			handler := map[string]func(http.ResponseWriter, *http.Request, ICQCatalogManager, *slog.Logger){
				http.MethodGet: getICQCatalogHandler, http.MethodPost: postICQCatalogHandler, http.MethodDelete: deleteICQCatalogHandler,
			}[tc.method]
			handler(recorder, request, manager, slog.Default())

			assert.Equal(t, tc.statusCode, recorder.Code)
			assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
		})
	}
}

func TestPostOriginalICQCatalogHandler(t *testing.T) {
	tests := []struct {
		name, catalog string
		added         []state.ICQCatalogEntry
		err           error
		statusCode    int
		want          string
	}{
		{"chat groups", "chat-groups", []state.ICQCatalogEntry{{ID: 10, LastID: 10, Group: 2, Name: "Romance"}}, nil,
			http.StatusOK, `[{"id":10,"group":2,"name":"Romance"}]`},
		{"nothing to add", "programs", nil, nil, http.StatusOK, `[]`},
		{"no IDs left", "programs", nil, state.ErrICQCatalogFull, http.StatusConflict, `{"message":"catalog has no IDs left"}`},
		{"store error", "programs", nil, errors.New("db"), http.StatusInternalServerError, `{"message":"internal server error"}`},
		{"catalog without original entries", "tips", nil, nil, http.StatusNotFound, `{"message":"catalog has no original entries"}`},
		{"unknown catalog", "games", nil, nil, http.StatusNotFound, `{"message":"catalog not found"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := newMockICQCatalogManager(t)
			if tc.statusCode != http.StatusNotFound {
				manager.EXPECT().AddOriginalICQCatalog(matchContext(), state.ICQCatalog(tc.catalog)).Return(tc.added, tc.err)
			}
			request := httptest.NewRequest(http.MethodPost, "/icq/catalog/"+tc.catalog+"/original", nil)
			request.SetPathValue("catalog", tc.catalog)
			recorder := httptest.NewRecorder()

			postOriginalICQCatalogHandler(recorder, request, manager, slog.Default())

			assert.Equal(t, tc.statusCode, recorder.Code)
			assert.Equal(t, tc.want, strings.TrimSpace(recorder.Body.String()))
		})
	}
}
