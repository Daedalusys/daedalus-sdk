// Package state implements host state memory: state.jsonl append-only observation cache.
//
// Responsibilities are separate from the audit chain: audit = evidence layer (hash chain,
// tamper-evident, per-step trail); state = derived cache (tolerant reads; corruption/loss
// only means rebuilding the cache, not an evidence gap). Path resolution delegates solely
// to dirs.StateFile() without copying; v1 known limits are in the dirs package doc.
// Concurrency protocol matches audit.LogAudit: O_APPEND → flock(LOCK_EX) → append write →
// Sync → LOCK_UN (defer LIFO unlocks then closes), lock held on the file's own fd,
// guaranteeing whole-line appends without interleaved loss.
package state

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"time"

	"github.com/Daedalusys/daedalus-sdk/dirs"
)

// Threshold resolution priority: SetMaxSizeBytes (explicit) > env DAEDALUS_STATE_MAX_SIZE_MB (MB)
// > default 64 MiB. SetMaxSizeBytes(0) resets to env/default (for tests).
const (
	EnvMaxSizeMB        = "DAEDALUS_STATE_MAX_SIZE_MB"
	defaultMaxSizeBytes = 64 * 1024 * 1024
)

var (
	maxSizeBytes int64 = defaultMaxSizeBytes
	maxSizeSet   bool
)

// SetMaxSizeBytes explicitly sets the rotation limit (bytes); n<=0 resets to env/default.
// Not concurrency safe; call at startup or in tests.
func SetMaxSizeBytes(n int64) {
	if n <= 0 {
		maxSizeSet = false
		return
	}
	maxSizeBytes = n
	maxSizeSet = true
}

// MaxSizeBytes returns the currently effective threshold (bytes).
func MaxSizeBytes() int64 {
	if maxSizeSet {
		return maxSizeBytes
	}
	if v := os.Getenv(EnvMaxSizeMB); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n * 1024 * 1024
		}
	}
	return defaultMaxSizeBytes
}

// prevGenPath returns the previous-generation path beside the active file (<active>.1).
func prevGenPath(active string) string { return active + ".1" }

// StateEntry is one state observation record, one JSON line in state.jsonl.
// ObservedAt is filled by the caller (e.g. the observation time of service.query);
// Payload is the provider's own serialized payload (e.g. objectmodel.ServiceState);
// this package neither understands nor validates its content — payload schema belongs to the provider.
type StateEntry struct {
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	ObservedAt time.Time       `json:"observed_at"` // on disk always UTC RFC3339Nano
	Payload    json.RawMessage `json:"payload"`
}

// DefaultPath resolves where state.jsonl lives: fully delegated to dirs.StateFile()
// (DAEDALUS_STATE_PATH env override → /var/lib/daedalus/state.jsonl →
// $HOME/.local/share/daedalus/state.jsonl → explicit error, never a silent fallback).
func DefaultPath() (string, error) {
	return dirs.StateFile()
}

// Log appends one state observation: compact JSON + trailing newline, one write per line;
// ObservedAt is always converted to UTC (RFC3339Nano); payload is not HTML-escaped and is
// persisted compactly as RawMessage.
func Log(entry StateEntry) error {
	path, err := DefaultPath()
	if err != nil {
		return fmt.Errorf("state: 解析状态文件路径失败: %w", err)
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	entry.ObservedAt = entry.ObservedAt.UTC()
	if err := enc.Encode(entry); err != nil {
		return fmt.Errorf("state: 序列化条目失败: %w", err)
	}

	// Best-effort create the dir if missing; failures are silent (left for the open below to report).
	if dir := filepath.Dir(path); dir != "" {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			_ = os.MkdirAll(dir, 0o755)
		}
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("state: 打开状态文件失败: %w", err)
	}
	// Double-close guard: the defer closure captures the variable pointer; after manual
	// close f = nil, so the defer skips (otherwise the fd f points to would be reused by
	// rotateStateFile's os.OpenFile and wrongly closed as the new file, silently losing writes).
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("state: flock(LOCK_EX) 失败: %w", err)
	}
	defer func() {
		if f != nil {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		}
	}()

	// Under O_APPEND writes always append and the kernel keeps the offset atomic; one Write per line, no defensive Seek.
	if _, err := f.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("state: 写入状态行失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("state: flush 失败: %w", err)
	}
	// Cache rotation: after exceeding the threshold rename active to .1 and recreate an
	// empty active. Happens inside the same EX lock window; flock is held on the old inode
	// so rename does not matter; readers taking SH lock (see Read) are blocked by this EX,
	// so .1 cannot change meanwhile and the snapshot is consistent.
	if lim := MaxSizeBytes(); lim > 0 {
		if fi, serr := f.Stat(); serr == nil && fi.Size() > lim {
			// Release explicitly: the defer closure sees f=nil and skips, avoiding a later
			// rotateStateFile os.OpenFile reusing this fd and closing the new file by mistake.
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
			f = nil
			if rerr := rotateStateFile(path); rerr != nil {
				return fmt.Errorf("state: 轮转失败: %w", rerr)
			}
		}
	}
	return nil
}

// rotateStateFile: rename active → active.1, create fresh empty active 0640. Overwrites old .1.
func rotateStateFile(path string) error {
	if err := os.Rename(path, prevGenPath(path)); err != nil {
		return err
	}
	nf, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	return nf.Close()
}

// Read sequentially parses all observations (previous generation .1 + active), returning
// only entries with ObservedAt >= since. Tolerant reader (state is a cache, not evidence):
// missing file → (nil, nil); bad lines silently skipped; only real I/O failures return error.
//
// Lock protocol: first open active + LOCK_SH (excludes Log's LOCK_EX), blocking rotation
// in between, then read .1 (old) and active (new) in turn for a consistent snapshot
// across one rotation; avoids the "read old .1 then fresh empty active" window where
// written entries vanish.
func Read(since time.Time) ([]StateEntry, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, fmt.Errorf("state: 解析状态文件路径失败: %w", err)
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		// Active missing (fresh start / just rotated): fall back to reading .1 only.
		if pf, perr := os.Open(prevGenPath(path)); perr == nil {
			out := scanEntries(pf, since)
			_ = pf.Close()
			return out, nil
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("state: 打开状态文件失败: %w", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("state: flock(LOCK_SH) 失败: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	var out []StateEntry
	if pf, perr := os.Open(prevGenPath(path)); perr == nil {
		out = append(out, scanEntries(pf, since)...)
		_ = pf.Close()
	}
	out = append(out, scanEntries(f, since)...)
	return out, nil
}

// scanEntries sequentially parses r and filters by ObservedAt (zero value does not filter); bad lines silently skipped.
func scanEntries(r io.Reader, since time.Time) []StateEntry {
	var out []StateEntry
	br := bufio.NewReader(r)
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) > 0 {
			var e StateEntry
			if json.Unmarshal(bytes.TrimSpace(line), &e) == nil {
				if since.IsZero() || !e.ObservedAt.Before(since) {
					out = append(out, e)
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	return out
}

// LatestByKind returns the latest observation for each resource name of the given kind.
// The file is append-only so "later write is newer"; the last occurrence of a Name is
// the latest observation. Output is sorted by (kind, name) for determinism.
func LatestByKind(kind string) ([]StateEntry, error) {
	entries, err := Read(time.Time{})
	if err != nil {
		return nil, err
	}
	latest := make(map[string]StateEntry)
	for _, e := range entries {
		if e.Kind == kind {
			latest[e.Name] = e
		}
	}
	out := make([]StateEntry, 0, len(latest))
	for _, e := range latest {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}
