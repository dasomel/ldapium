package domain

import "errors"

// Sentinel errors the LDAP layer maps its provider-specific errors onto, so
// the HTTP layer can translate them to status codes without importing an
// LDAP library.
var (
	ErrNotFound           = errors.New("entry not found")
	ErrAlreadyExists      = errors.New("entry already exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrPermissionDenied   = errors.New("permission denied")
	ErrInvalidInput       = errors.New("invalid input")
	// ErrConflict is for operations that are individually valid but
	// conflict with the current state of the directory in a way that
	// isn't "already exists" -- e.g. moving a non-leaf entry, which
	// OpenLDAP rejects until its children are moved or removed first.
	ErrConflict = errors.New("operation conflicts with current directory state")
	// ErrDirectoryBusy: the server answered busy (51) and did not carry out the
	// request. The image's clock guard answers writes this way while a node's
	// clock is behind (#541), so it is retryable but may stay for a long time.
	ErrDirectoryBusy = errors.New("directory server busy")
)

// ErrCurrentPasswordRejected: a Password Modify that carried an old password
// came back "unwilling to perform" (D264-1). slapd sends that both when the old
// password does not verify (ppolicy pwdSafeModify) and when current-password
// verification is not enabled at all, so the text must not claim the password
// is wrong (D264-2). The text is fixed on purpose: it is sent to the client.
var ErrCurrentPasswordRejected = errors.New(
	"the current password was not accepted (or current-password verification is not enabled on the server)")

// Errors the keyset listing (ListUsersPage/ListGroupsPage) reports. They stay
// distinct so the HTTP layer can give each its own status and machine code
// instead of a generic 500.
var (
	// ErrSizeLimitExceeded: the directory's own size limit (olcSizeLimit,
	// counted over the TOTAL of a paged search) stopped the scan. Never a
	// partial page.
	ErrSizeLimitExceeded = errors.New("directory size limit reached")
	// ErrScanLimitExceeded: the scan examined more than the per-request
	// candidate ceiling.
	ErrScanLimitExceeded = errors.New("scan limit exceeded")
	// ErrScanTimeout: the per-request or per-chunk deadline ran out.
	ErrScanTimeout = errors.New("scan timed out")
	// ErrBusy: another listing on the same session still holds the single
	// paged-search slot, and this request's deadline ran out waiting.
	ErrBusy = errors.New("another listing is in progress on this session")
)
