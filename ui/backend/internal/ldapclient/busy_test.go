package ldapclient

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/dasomel/ldapium/ui/backend/internal/domain"
)

// LDAP busy (51) is how slapd refuses a write while its clock is behind
// (#541): it must reach the HTTP layer as its own retryable condition, on the
// shared mapping and on the two paths that layer their own cases over it.
func TestMapErr_BusyIsDirectoryBusy(t *testing.T) {
	busy := ldap.NewError(ldap.LDAPResultBusy, errors.New("the clock of this server is behind its own newest change, try again later"))
	for name, err := range map[string]error{
		"mapErr":          mapErr("update user", busy),
		"mapMemberErr":    mapMemberErr("add member", busy),
		"setPassword":     mapSetPasswordErr("old", busy),
		"machineLockUser": mapMachineLockErr(busy),
	} {
		if !errors.Is(err, domain.ErrDirectoryBusy) {
			t.Errorf("%s: err = %v, want ErrDirectoryBusy", name, err)
		}
		var le *ldap.Error
		if !errors.As(err, &le) || le.ResultCode != ldap.LDAPResultBusy {
			t.Errorf("%s: err = %v lost the LDAP result code", name, err)
		}
	}
}
