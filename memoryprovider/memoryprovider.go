// Package memoryprovider pins the first MemoryProvider slot contract (persistent memory).
//
// Responsibility boundary (contract seam, zero runtime, same stance as secretprovider):
//   - only interfaces, entry shape, scope enum, and sentinel errors; no implementation
//     or registry; provider wiring belongs to consumers' cmd/daemon construction.
//   - single semantic source of truth is docs/provider-slot.md §3 in-repo.
//
// Division of labor with state.jsonl: state is an **observation cache** (what actually
// happened on the system, append-only); memory is **declarative knowledge**
// (preferences/facts/decisions, mutable and deletable) — the two are semantically
// orthogonal, and this package does not migrate state consumers.
//
// Cross-slot iron rule: memory values must never store plaintext secrets; only
// `secret://` references. Write-side substitution / read-side resolution belongs to
// the assembly layer; this package carries values as json.RawMessage and neither
// promises nor can it enforce this at the type level — documented + review gate.
package memoryprovider

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/Daedalusys/daedalus-sdk/slot"
)

// Sentinel errors: implementations wrapping underlying details must preserve sentinels with %w so consumers can test with errors.Is.
var (
	// ErrKeyNotFound means the key is absent or expired (expired counts as absent, no tombstone).
	ErrKeyNotFound = errors.New("memoryprovider: 记忆键不存在")
	// ErrScopeDenied means the caller has no governance permission for this scope
	// (consumer translates the policy `[memory]` section verdict into this sentinel).
	ErrScopeDenied = errors.New("memoryprovider: scope 越权")
	// ErrSearchUnavailable means semantic search is not enabled — not an empty result;
	// consumers must distinguish it from "searched and found nothing".
	ErrSearchUnavailable = errors.New("memoryprovider: 检索后端不可用")
)

// Scope is the governance domain of memory, a closed enum (scope=user|system).
type Scope string

const (
	ScopeUser   Scope = "user"
	ScopeSystem Scope = "system"
)

// Valid reports whether scope is in the universe.
func (s Scope) Valid() bool {
	switch s {
	case ScopeUser, ScopeSystem:
		return true
	default:
		return false
	}
}

// Entry is one memory item. Value carries structured values as json.RawMessage (to avoid
// free text smuggling); TTL=0 means forever, expired entries read as ErrKeyNotFound, and
// cleanup is done by the provider.
type Entry struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value"`
	Scope Scope           `json:"scope"`
	TTL   time.Duration   `json:"ttl_ns,omitempty"`
}

// Provider is the stable MemoryProvider slot contract; its methods map to the memory
// tool surface (get/set/delete/list/search). Implementer obligations:
//   - Key is non-empty and contains no whitespace (flat namespace, shape unified by provider);
//   - disabled Search must return ErrSearchUnavailable, never silently return an empty set;
//   - values must not embed plaintext secrets (cross-slot iron rule, see package doc).
type Provider interface {
	// Swappability declares the replacement ceiling; the builtin file backend pins L1, L3 is decided separately.
	Swappability() slot.Level
	// Get retrieves one item by scope+key (memory_get).
	Get(ctx context.Context, scope Scope, key string) (Entry, error)
	// Set writes one item (memory_set; confirm_token belongs to the tool surface, not this layer).
	Set(ctx context.Context, e Entry) error
	// Delete deletes one item (memory_delete).
	Delete(ctx context.Context, scope Scope, key string) error
	// List lists keys by scope + prefix (memory_list; keys only, no values).
	List(ctx context.Context, scope Scope, prefix string) ([]string, error)
	// Search semantic search (memory_search; embeddings disabled → ErrSearchUnavailable).
	Search(ctx context.Context, query string, limit int) ([]Entry, error)
}
