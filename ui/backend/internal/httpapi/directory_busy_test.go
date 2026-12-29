package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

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

// The machine setPassword path classifies the exop error into a closed list
// of classes before answering: busy must survive it, the log must keep the
// result code, and the same Idempotency-Key must work afterwards.
func TestPasswordPipeline_DirectoryBusyReleasesTheKey(t *testing.T) {
	w := credHarness(t, nil)
	w.dir.err = fmt.Errorf("%w: %w", domain.ErrDirectoryBusy,
		ldap.NewError(ldap.LDAPResultBusy, errors.New("the clock of this server is behind")))
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	k, pw := key(), sentinel(t)
	wantCode(t, w.send(pwReq(credBob, pw, hdr(k))), 503, "directory_busy")
	if !strings.Contains(logged.String(), "ldap result 51") {
		t.Errorf("log lost the LDAP result code: %s", logged.String())
	}
	w.dir.err = nil
	if rec := w.send(pwReq(credBob, pw, hdr(k))); rec.Code != 200 {
		t.Fatalf("same key after the refusal: %d %s", rec.Code, rec.Body)
	}
}

// The busy text says nothing was carried out. A user creation whose password
// step is refused shows it only when the new entry was removed again; if it
// stayed, the answer is partial_failure.
func TestRespondCreateFailure_DirectoryBusy(t *testing.T) {
	for state, want := range map[domain.CreateState]string{
		domain.CreateRolledBack: "directory_busy",
		domain.CreatePartial:    "partial_failure",
	} {
		c, rec := envelopeContext("POST", "/api/users")
		ce := &domain.CreateError{State: state, DN: "uid=u,dc=example,dc=org", Err: domain.ErrDirectoryBusy}
		if err := respondCreateFailure(c, ce, "u"); err != nil {
			t.Fatal(err)
		}
		var env errorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if env.Code != want {
			t.Errorf("%s: code = %q, want %q", state, env.Code, want)
		}
	}
}
