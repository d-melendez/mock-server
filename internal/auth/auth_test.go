package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIssueAndRefresh(t *testing.T) {
	c := require.New(t)
	manager := NewManager("secret", time.Minute, time.Hour)

	access, refresh, err := manager.Issue("alice")
	c.NoError(err)
	c.NotEmpty(access)
	c.NotEmpty(refresh)

	newAccess, newRefresh, err := manager.Refresh(refresh)
	c.NoError(err)
	c.NotEqual(access, newAccess)
	c.NotEqual(refresh, newRefresh)

	_, _, err = manager.Refresh(refresh)
	c.Error(err)
}
