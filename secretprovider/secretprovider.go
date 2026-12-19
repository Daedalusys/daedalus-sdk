// Package secretprovider pins the first SecretProvider slot contract; consumers are
// blueprint secret sources (KWallet / systemd-creds integration).
//
// Responsibility boundary (contract seam, zero runtime, mirroring internal/controller):
//   - this package holds only the interface, reference shape, redacted value type, and
//     sentinel errors, **with no implementation** and no registry; provider wiring belongs
//     to consumers' cmd/daemon construction.
//   - the single semantic source of truth is docs/provider-slot.md §2 in-repo; changing
//     interface shape = SDK public surface change, requiring doc sync and review.
//
// Reference model: callers hold only `secret://<scheme>/<path>` references, and plaintext
// exists on the L0 call stack only at resolution time. User-mode (KWallet) and service-mode
// (LoadCredential/credstore) share the same Ref vocabulary without copying each other's implementation.
//
// Framework-level hard constraints (not left to implementer discipline): Secret's
// String/GoString always redact and MarshalJSON errors outright — plaintext cannot reach
// audit lines, log lines, or any JSON serialization path at the type level; error strings
// must not embed value contents (contract obligation, review gate).
package secretprovider

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/Daedalusys/daedalus-sdk/slot"
)

// Sentinel errors: implementations wrapping underlying details must preserve sentinels
// with %w so consumers can test with errors.Is. ErrNotFound's design obligation: it is
// indistinguishable from "exists but access denied" (prevents enumeration probing).
var (
	// ErrRefInvalid means the reference failed the Ref shape gate.
	ErrRefInvalid = errors.New("secretprovider: 引用形状非法")
	// ErrSchemeMismatch means the provider received a reference for another scheme (read and write both refused).
	ErrSchemeMismatch = errors.New("secretprovider: 引用 scheme 与本 provider 不符")
	// ErrNotFound means the reference does not exist (or its existence is not exposed to the caller).
	ErrNotFound = errors.New("secretprovider: 引用不存在")
	// ErrLocked means the backend is locked/not unlocked (e.g. a KWallet collection is locked).
	ErrLocked = errors.New("secretprovider: 后端未解锁")
	// ErrUnavailable means the backend is unreachable; same stance as blueprint's
	// ErrSecretSourceUnavailable: resolution failure ≠ returning an empty string.
	ErrUnavailable = errors.New("secretprovider: 后端不可用")
)

// refPattern pins the reference shape: `secret://<scheme>/<path>`. scheme starts with a
// lowercase letter and continues [a-z0-9_-]*; path is non-empty and contains no null bytes
// or whitespace (whitespace tears log lines, null bytes are path-injection material; both
// rejected at the shape gate).
var refPattern = regexp.MustCompile(`^secret://[a-z][a-z0-9_-]*/[^\x00\s]+$`)

// Ref is an opaque reference to a credential — callers hold only it, never plaintext.
type Ref string

// Validate enforces the shape gate. Passing only means syntactically valid, not that the reference exists or resolves.
func (r Ref) Validate() error {
	if !refPattern.MatchString(string(r)) {
		return fmt.Errorf("%w: %q", ErrRefInvalid, r)
	}
	return nil
}

// Scheme returns the reference's provider segment (`secret://<scheme>/...`); defined only
// for references that passed Validate.
func (r Ref) Scheme() string {
	body := string(r)[len("secret://"):]
	for i := 0; i < len(body); i++ {
		if body[i] == '/' {
			return body[:i]
		}
	}
	return body
}

// Secret is the plaintext credential value type. Every serialization surface is pinned to
// redact: String/GoString always return a placeholder and MarshalJSON errors (framework-level redline).
type Secret []byte

// String always redacts (Secret never leaks into logs via %v/%s).
func (s Secret) String() string { return "<redacted>" }

// GoString always redacts (%#v is blocked too).
func (s Secret) GoString() string { return `secretprovider.Secret("<redacted>")` }

// MarshalJSON refuses serialization: plaintext must never appear in JSON output (audit
// lines, tool replies, snapshots). What gets persisted or returned is Ref, not Secret.
func (s Secret) MarshalJSON() ([]byte, error) {
	return nil, errors.New("secretprovider: 拒绝序列化明文凭据(序列化对象应为 Ref)")
}

// Zeroize clears in place; the after-use obligation of Get (callers should hold it as briefly as possible).
func (s Secret) Zeroize() {
	for i := range s {
		s[i] = 0
	}
}

// Provider is the stable SecretProvider slot contract; its methods map one-to-one to the
// secret tool surface (collections/list/get/set/delete). Implementer obligations:
//   - errors must carry this package's sentinels via %w and must not embed value contents;
//   - a Ref for another Scheme must always return ErrSchemeMismatch (both read and write);
//   - audit logs (action side) may record only Ref, never Secret.
type Provider interface {
	// Scheme returns the reference segment this provider claims (e.g. "kwallet", "credstore").
	Scheme() string
	// Swappability declares the replacement ceiling; the platform promises never to exceed it (see slot.Level).
	Swappability() slot.Level
	// Collections lists addressable containers (secrets_collections).
	Collections(ctx context.Context) ([]string, error)
	// List lists references by container + prefix (secrets_list).
	List(ctx context.Context, collection, prefix string) ([]Ref, error)
	// Get resolves a reference to plaintext (secrets_get; plaintext lives only on the L0 call stack).
	Get(ctx context.Context, ref Ref) (Secret, error)
	// Set writes a credential (secrets_set; confirmation tokens belong to the tool surface, not this layer).
	Set(ctx context.Context, ref Ref, value Secret) error
	// Delete deletes a credential (secrets_delete).
	Delete(ctx context.Context, ref Ref) error
}
