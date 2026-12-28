package state

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSQLiteUserStore_AssignICQNumber(t *testing.T) {
	defer func() { assert.NoError(t, os.Remove(testFile)) }()
	f, err := NewSQLiteUserStore(testFile)
	require.NoError(t, err)
	ctx := context.Background()

	for _, name := range []DisplayScreenName{"500001", "Cool Dude", "second", "third"} {
		require.NoError(t, NewAccountCreator(f.InsertUser)(ctx, name, "secret"))
	}
	require.NoError(t, f.CreateICQActiveList(ctx, 500002, 500001, "secret", "", time.Unix(1, 0)))

	for _, step := range []struct {
		name    string
		want    uint32
		wantErr error
	}{
		{name: "nobody", wantErr: ErrNoUser},
		{name: "Cool Dude", want: 500000},
		{name: "second", want: 500003},
		{name: "cooldude", want: 500000},
		{name: "third", wantErr: ErrNoFreeICQNumber},
	} {
		uin, err := f.AssignICQNumber(ctx, NewIdentScreenName(step.name), 500000, 500003)
		assert.ErrorIs(t, err, step.wantErr, step.name)
		assert.Equal(t, step.want, uin, step.name)
	}

	uin, err := f.AssignICQNumber(ctx, NewIdentScreenName("third"), 600000, 600001)
	require.NoError(t, err)
	assert.Equal(t, uint32(600000), uin)

	numbers, err := f.ICQScreenNameNumbers(ctx)
	require.NoError(t, err)
	assert.Equal(t, map[uint32]IdentScreenName{
		500000: NewIdentScreenName("cooldude"),
		500003: NewIdentScreenName("second"),
		600000: NewIdentScreenName("third"),
	}, numbers)
}
