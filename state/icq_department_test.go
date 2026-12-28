package state

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLiteUserStore_ICQDepartments(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	f, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := t.Context()
	olena, taras := NewIdentScreenName("100001"), NewIdentScreenName("100002")
	for _, name := range []DisplayScreenName{"100001", "100002"} {
		require.NoError(t, NewAccountCreator(f.InsertUser)(ctx, name, "secret"))
	}

	list, err := f.ICQDepartments(ctx)
	require.NoError(t, err)
	assert.Equal(t, ICQDepartmentList{Version: 1, Departments: []ICQDepartment{}}, list)

	sales, editorial := ICQDepartment{Code: 2, Name: "Sales"}, ICQDepartment{Code: 5, Name: "Редакція"}
	require.NoError(t, f.SetICQDepartments(ctx, []ICQDepartment{editorial, sales}))
	list, err = f.ICQDepartments(ctx)
	require.NoError(t, err)
	assert.Equal(t, ICQDepartmentList{Version: 2, Departments: []ICQDepartment{sales, editorial}}, list)
	name, ok := list.Name(5)
	assert.True(t, ok)
	assert.Equal(t, "Редакція", name)
	_, ok = list.Name(3)
	assert.False(t, ok)

	require.NoError(t, f.SetICQDepartment(ctx, olena, 2, "123"))
	require.NoError(t, f.SetICQDepartment(ctx, taras, 5, ""))
	assert.ErrorIs(t, f.SetICQDepartment(ctx, NewIdentScreenName("100009"), 2, ""), ErrNoUser)
	found, err := f.SearchICQDirectory(ctx, [][]ICQDirectoryCriterion{{{Field: ICQDirectoryDepartmentCode, Match: ICQDirectoryIs, Value: "2"}}}, 9)
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, olena, found[0].IdentScreenName)

	require.NoError(t, f.SetICQDepartments(ctx, []ICQDepartment{{Code: 2, Name: "Marketing"}}))
	user, err := f.User(ctx, olena)
	require.NoError(t, err)
	assert.Equal(t, ICQWorkInfo{Department: "Marketing", DepartmentCode: 2, Pager: "123"}, user.ICQInfo.Work)
	require.NoError(t, f.SetICQInfo(ctx, olena, user.ICQInfo))
	require.NoError(t, f.SetWorkInfo(ctx, olena, ICQWorkInfo{Department: "Other"}))
	user, err = f.User(ctx, olena)
	require.NoError(t, err)
	assert.Equal(t, ICQWorkInfo{Department: "Other", DepartmentCode: 2, Pager: "123"}, user.ICQInfo.Work)
	user, err = f.User(ctx, taras)
	require.NoError(t, err)
	assert.Empty(t, user.ICQInfo.Work)

	var long []ICQDepartment
	for code := range uint32(16) {
		long = append(long, ICQDepartment{Code: code + 1, Name: strings.Repeat("я", 35)})
	}
	for _, departments := range [][]ICQDepartment{
		{{Code: 0, Name: "None"}}, {{Code: 65536, Name: "Big"}}, {{Code: 1, Name: ""}}, {sales, sales},
		{{Code: 1, Name: strings.Repeat("x", 41)}}, long,
	} {
		assert.ErrorIs(t, f.SetICQDepartments(ctx, departments), ErrICQDepartments)
	}
	list, err = f.ICQDepartments(ctx)
	require.NoError(t, err)
	assert.Equal(t, uint32(3), list.Version)
}
