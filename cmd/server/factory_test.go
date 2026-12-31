package main

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/joho/godotenv"
	"github.com/stretchr/testify/assert"

	"github.com/mk6i/open-oscar-server/state"
	"github.com/mk6i/open-oscar-server/wire"
)

// BUDDY_LIST_PICTURE_HASH must name the picture that the migrations add.
func TestDefaultBuddyListPicture(t *testing.T) {
	settings, err := godotenv.Read("../../config/settings.env")
	assert.NoError(t, err)
	hash := settings["BUDDY_LIST_PICTURE_HASH"]

	store, err := state.NewSQLiteUserStore(filepath.Join(t.TempDir(), "oscar.sqlite"))
	assert.NoError(t, err)

	items, err := store.ListBARTItems(t.Context(), wire.BARTTypesBuddylistImage)
	assert.NoError(t, err)
	assert.Equal(t, []state.BARTItem{{Hash: hash, Type: wire.BARTTypesBuddylistImage}}, items)

	hashBytes, err := hex.DecodeString(hash)
	assert.NoError(t, err)
	body, err := store.BARTItem(t.Context(), hashBytes)
	assert.NoError(t, err)
	assert.Equal(t, hash, fmt.Sprintf("%x", md5.Sum(body)))
}
