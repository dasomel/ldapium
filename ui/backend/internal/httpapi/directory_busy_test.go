package httpapi

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/dasomel/ldapium/ui/backend/internal/domain"
)

// A refused write (#541) is a retryable 503 that says nothing was carried out,
// and it is definitive: an Idempotency-Key must be released, not kept as
// outcome_unknown.
func TestRespondErr_DirectoryBusy(t *testing.T) {
	c, rec := envelopeContext("PATCH", "/api/users")
	err := fmt.Errorf("%w: cn=secret,dc=example,dc=org is refused", domain.ErrDirectoryBusy)
	if err := respondErr(c, err); err != nil {
		t.Fatal(err)
	}
	var env errorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 503 || env.Code != "directory_busy" || !env.Retryable {
		t.Errorf("got %d %q retryable=%v, want 503 directory_busy true", rec.Code, env.Code, env.Retryable)
	}
	if got := rec.Header().Get("Retry-After"); got != "5" {
		t.Errorf("Retry-After = %q, want 5", got)
	}
	if !strings.Contains(env.Error, "clock") || strings.Contains(env.Error, "cn=secret") {
		t.Errorf("error text = %q", env.Error)
	}
	if definitive, _ := c.Get(definitiveKey).(bool); !definitive {
		t.Error("a busy answer must be marked definitive: nothing was applied")
	}
}
