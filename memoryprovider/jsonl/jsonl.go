// Package jsonl is the JSONL file backend for MemoryProvider (swappability=L1).
//
// On disk: one JSON per line, pure append; deletes write tombstones and never edit in
// place. Opening replays into an in-memory index and compacts along the way (tombstones /
// expired / truncated tail line folded away); a crash can only corrupt the last line.
// Semantic boundary see README: serves ScopeUser only, Search always unavailable, one
// instance per file.
package jsonl

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Daedalusys/daedalus-sdk/memoryprovider"
	"github.com/Daedalusys/daedalus-sdk/slot"
)

// ErrInvalidKey means the key violates the flat namespace constraint (non-empty, no whitespace).
var ErrInvalidKey = errors.New("memoryprovider/jsonl: 记忆键非法(不能为空且不能含空白)")

// ErrInvalidValue means the value is not valid JSON: writing an empty value (or partial
// JSON) would replay as an unreadable record — rejecting at the write entry beats planting a time bomb.
var ErrInvalidValue = errors.New("memoryprovider/jsonl: 记忆值必须是合法 JSON")

// Options are construction switches. Now lets tests inject a clock; nil in production means time.Now.
type Options struct {
	Now func() time.Time
}

// record is one persisted line. Deleted=true means a tombstone, Value is meaningless.
type record struct {
	Key     string               `json:"key"`
	Value   json.RawMessage      `json:"value"`
	Scope   memoryprovider.Scope `json:"scope"`
	TTL     time.Duration        `json:"ttl_ns,omitempty"`
	SetAt   time.Time            `json:"set_at"`
	Deleted bool                 `json:"deleted,omitempty"`
}

// Provider is the JSONL file backend.
//
// Concurrency: writes are serialized within one instance. **One instance per file** — the
// index is per-instance; opening two instances on the same path gives each a stale index
// (no cross-process/cross-instance lock).
//
// Durability boundary: writes do not fsync. A process crash (including SIGKILL) can at
// worst corrupt the last line, folded away on next open; a power loss may lose some lines
// still in page cache. Callers needing "return nil means already on disk" call Close
// explicitly (it Syncs).
type Provider struct {
	path string
	now  func() time.Time

	mu      sync.Mutex
	file    *os.File
	entries map[string]record // scope\x00key → latest record
}

var _ memoryprovider.Provider = (*Provider)(nil)

// New opens (creating if absent) path and replays into an in-memory index, compacting the file if needed.
func New(path string, opts Options) (*Provider, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	p := &Provider{path: path, now: now, entries: map[string]record{}}
	if err := p.load(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("memoryprovider/jsonl: 打开 %s 失败: %w", path, err)
	}
	p.file = f
	return p, nil
}

// load replays the file and decides whether to compact.
func (p *Provider) load() error {
	recs, truncated, err := readRecords(p.path)
	if err != nil {
		return err
	}
	for _, r := range recs {
		k := indexKey(r.Scope, r.Key)
		if r.Deleted {
			delete(p.entries, k)
			continue
		}
		if p.expired(r) {
			// Later records overwrite earlier ones: if this one is expired ⇒ the key no longer exists.
			delete(p.entries, k)
			continue
		}
		p.entries[k] = r
	}
	// Compaction condition: truncated tail, or persisted line count differs from live entry count (tombstone / expired / duplicate Set).
	if truncated || len(recs) != len(p.entries) {
		return p.rewrite()
	}
	return nil
}

// readRecords tolerates only an incomplete **last line** (killed mid-write / power loss):
// that is the only place an append-only write can corrupt. Corruption in a middle line is
// fail-closed — silently skipping would disguise "file got corrupted" as "memory lost itself".
func readRecords(path string) ([]record, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("memoryprovider/jsonl: 读取 %s 失败: %w", path, err)
	}
	lines := strings.Split(string(raw), "\n")
	last := -1
	for i, ln := range lines {
		if strings.TrimSpace(ln) != "" {
			last = i
		}
	}
	var out []record
	for i, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			if i == last {
				return out, true, nil
			}
			return nil, false, fmt.Errorf("memoryprovider/jsonl: %s 第 %d 行损坏: %w", path, i+1, err)
		}
		out = append(out, r)
	}
	return out, false, nil
}

// rewrite writes live records to a new file then atomically replaces. Caller already holds p.mu or p is not shared yet.
func (p *Provider) rewrite() error {
	tmp, err := os.CreateTemp(filepath.Dir(p.path), ".memory-*.tmp")
	if err != nil {
		return fmt.Errorf("memoryprovider/jsonl: 建临时文件失败: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // after successful rename this cleanup failure is ignored
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("memoryprovider/jsonl: 设置临时文件权限失败: %w", err)
	}
	w := bufio.NewWriter(tmp)
	keys := make([]string, 0, len(p.entries))
	for k := range p.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b, err := json.Marshal(p.entries[k])
		if err != nil {
			tmp.Close()
			return fmt.Errorf("memoryprovider/jsonl: 序列化记录失败: %w", err)
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			tmp.Close()
			return fmt.Errorf("memoryprovider/jsonl: 写临时文件失败: %w", err)
		}
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return fmt.Errorf("memoryprovider/jsonl: flush 临时文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("memoryprovider/jsonl: sync 临时文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("memoryprovider/jsonl: 关闭临时文件失败: %w", err)
	}
	if err := os.Rename(name, p.path); err != nil {
		return fmt.Errorf("memoryprovider/jsonl: 替换 %s 失败: %w", p.path, err)
	}
	return nil
}

// Close flushes to disk and releases the fd. Safe to call repeatedly. Writing after close errors.
func (p *Provider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil {
		return nil
	}
	err := p.file.Sync()
	if cerr := p.file.Close(); err == nil {
		err = cerr
	}
	p.file = nil
	return err
}

func indexKey(scope memoryprovider.Scope, key string) string {
	return string(scope) + "\x00" + key
}

// Swappability declares the replacement ceiling: the builtin file backend is L1 (replaced on restart).
func (p *Provider) Swappability() slot.Level { return slot.LevelRestart }

// Get retrieves one item by scope+key; absent or expired both return ErrKeyNotFound.
// The returned Entry.TTL is the **original value set at write time**, not remaining lifetime.
func (p *Provider) Get(_ context.Context, scope memoryprovider.Scope, key string) (memoryprovider.Entry, error) {
	if err := checkScope(scope); err != nil {
		return memoryprovider.Entry{}, err
	}
	if err := checkKey(key); err != nil {
		return memoryprovider.Entry{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.entries[indexKey(scope, key)]
	if !ok || p.expired(r) {
		return memoryprovider.Entry{}, memoryprovider.ErrKeyNotFound
	}
	return r.entry(), nil
}

// Set appends one record.
func (p *Provider) Set(_ context.Context, e memoryprovider.Entry) error {
	if err := checkScope(e.Scope); err != nil {
		return err
	}
	if err := checkKey(e.Key); err != nil {
		return err
	}
	if !json.Valid(e.Value) {
		return ErrInvalidValue
	}
	r := record{Key: e.Key, Value: e.Value, Scope: e.Scope, TTL: e.TTL, SetAt: p.now()}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.append(r); err != nil {
		return err
	}
	p.entries[indexKey(r.Scope, r.Key)] = r
	return nil
}

// Delete writes a tombstone; absent or expired returns ErrKeyNotFound (same criterion as Get).
func (p *Provider) Delete(_ context.Context, scope memoryprovider.Scope, key string) error {
	if err := checkScope(scope); err != nil {
		return err
	}
	if err := checkKey(key); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	k := indexKey(scope, key)
	r, ok := p.entries[k]
	if !ok || p.expired(r) {
		return memoryprovider.ErrKeyNotFound
	}
	tomb := record{Key: key, Scope: scope, SetAt: p.now(), Deleted: true}
	if err := p.append(tomb); err != nil {
		return err
	}
	delete(p.entries, k)
	return nil
}

// List lists keys by scope + prefix (keys only, no values); expired entries excluded.
func (p *Provider) List(_ context.Context, scope memoryprovider.Scope, prefix string) ([]string, error) {
	if err := checkScope(scope); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var keys []string
	for _, r := range p.entries {
		if r.Scope != scope || p.expired(r) || !strings.HasPrefix(r.Key, prefix) {
			continue
		}
		keys = append(keys, r.Key)
	}
	sort.Strings(keys)
	return keys, nil
}

// Search always returns ErrSearchUnavailable: this backend has no semantic search; an empty result does not mean "no match".
func (p *Provider) Search(_ context.Context, _ string, _ int) ([]memoryprovider.Entry, error) {
	return nil, fmt.Errorf("%w: JSONL 文件后端不支持语义检索", memoryprovider.ErrSearchUnavailable)
}

// append writes one line. On write failure the memory index is unchanged; the caller sees a complete failure.
func (p *Provider) append(r record) error {
	if p.file == nil {
		return errors.New("memoryprovider/jsonl: provider 已关闭")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("memoryprovider/jsonl: 序列化记录失败: %w", err)
	}
	if _, err := p.file.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("memoryprovider/jsonl: 写 %s 失败: %w", p.path, err)
	}
	return nil
}

func (p *Provider) expired(r record) bool {
	return r.TTL > 0 && p.now().Sub(r.SetAt) >= r.TTL
}

func (r record) entry() memoryprovider.Entry {
	return memoryprovider.Entry{Key: r.Key, Value: r.Value, Scope: r.Scope, TTL: r.TTL}
}

// checkScope permits only user scope: cross-user/system sharing is outside this implementation.
func checkScope(s memoryprovider.Scope) error {
	if !s.Valid() || s != memoryprovider.ScopeUser {
		return memoryprovider.ErrScopeDenied
	}
	return nil
}

func checkKey(k string) error {
	if k == "" || strings.ContainsFunc(k, unicode.IsSpace) {
		return ErrInvalidKey
	}
	return nil
}
