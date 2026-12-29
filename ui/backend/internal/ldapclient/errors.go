package ldapclient

import (
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/dasomel/ldapium/ui/backend/internal/domain"
)

// mapErr translates a go-ldap error into one of the domain sentinel errors
// where a clear mapping exists, so the HTTP layer never needs to import
// go-ldap to interpret a failure. Unrecognized errors are wrapped as-is.
func mapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultInvalidCredentials:
			// For a bind, the server deliberately sends no diagnostic text
			// here (to avoid user enumeration), so le.Err is empty and this
			// falls back to the generic message. 49 only occurs on a BIND
			// (wrong password, locked or expired account), where slapd may
			// add diagnostic text; the diagnostic is surfaced when present
			// rather than always discarded. It is NOT what a wrong old
			// password in a Password Modify returns: slapd answers that
			// with 53 "unwilling to verify old password" (see
			// mapSetPasswordErr, D264-1).
			if le.Err != nil && le.Err.Error() != "" {
				return fmt.Errorf("%w: %s", domain.ErrInvalidCredentials, le.Err)
			}
			return domain.ErrInvalidCredentials
		case ldap.LDAPResultNoSuchObject:
			return domain.ErrNotFound
		case ldap.LDAPResultEntryAlreadyExists:
			return domain.ErrAlreadyExists
		case ldap.LDAPResultInsufficientAccessRights:
			return domain.ErrPermissionDenied
		case ldap.LDAPResultAssertionFailed:
			// Only a write carrying an assertion control (If-Match, or the
			// create compensation) can produce this; the text is dropped so
			// no filter or DN reaches the caller. unavailableCriticalExtension
			// (12) deliberately stays unmapped: it falls through to the 500
			// path with the original error logged, never to an
			// unconditional write.
			return domain.ErrRevisionConflict

		case ldap.LDAPResultBusy:
			// Nothing was carried out; the clock guard (#541) refuses writes
			// this way. The server's answer stays in the chain, for its result
			// code; its text reaches the log only.
			return fmt.Errorf("%w: %w", domain.ErrDirectoryBusy, le)
		case ldap.LDAPResultSizeLimitExceeded:
			// The directory's own size limit (olcSizeLimit, counted over the
			// TOTAL of a paged search). Mapped so it stops falling through to
			// an opaque 500; callers never get a partial result with it.
			return domain.ErrSizeLimitExceeded
		case ldap.LDAPResultConstraintViolation, ldap.LDAPResultObjectClassViolation, ldap.LDAPResultInvalidAttributeSyntax:
			return fmt.Errorf("%w: %s", domain.ErrInvalidInput, le.Err)
		case ldap.LDAPResultNotAllowedOnNonLeaf:
			// ModifyDN (MoveEntry) on an entry that still has children:
			// the request itself is well-formed, but it conflicts with
			// the directory's current state (children must be moved or
			// removed first), which is what 409 -- not 400 -- means here.
			return fmt.Errorf("%w: %s", domain.ErrConflict, le.Err)
		case ldap.LDAPResultAffectsMultipleDSAs:
			// ModifyDN with a newSuperior that would move the entry
			// across naming contexts/backends: this deployment's directory
			// doesn't support that, so the requested newParentDn is
			// treated as invalid input rather than a state conflict.
			return fmt.Errorf("%w: %s", domain.ErrInvalidInput, le.Err)
		}
	}
	return fmt.Errorf("ldap %s: %w", op, err)
}

// mapMemberErr is mapErr plus the two group-member Modify results that only
// mean "client conflict" in that context: adding a DN already in `member`
// (TypeOrValueExists, 20) and deleting one that isn't (NoSuchAttribute, 16).
// Kept out of mapErr on purpose: code 16 on any other Modify means "the
// attribute you touched isn't there", which isn't a 404 in general (and
// Unlock avoids it altogether by using Replace, see unlockModify).
func mapMemberErr(op string, err error) error {
	var le *ldap.Error
	if errors.As(err, &le) {
		switch le.ResultCode {
		case ldap.LDAPResultAttributeOrValueExists:
			return fmt.Errorf("%w: %s", domain.ErrConflict, le.Err)
		case ldap.LDAPResultNoSuchAttribute:
			return fmt.Errorf("%w: %s", domain.ErrNotFound, le.Err)
		}
	}
	return mapErr(op, err)
}
