package audit

// allow: SIZE_OK — lastNonTxRecord must live in this file: it, the LogAudit
// hash dispatch and the tx fields of Record/Entry are three pieces of the same
// conditional extension; the independently movable payloadFor /
// ComputeEntryHashRecord / recordFromValue live in hashtx.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Hash-chain and default-value constants, one-to-one with audit-log.py.
const (
	// GenesisHash is the genesis prev_hash (used for an empty file or no valid
	// tail line), Python GENESIS_HASH = "0"*64.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// DefaultPolicyVersion matches Python POLICY_VERSION = "1.0".
	DefaultPolicyVersion = "1.0"
	// EnvLogPath is the env-var override matching Python AUDIT_LOG_PATH.
	EnvLogPath = "DAEDALUS_AUDIT_LOG_PATH"
	// systemLogPath matches Python's /var/log/daedalus/audit.jsonl default.
	systemLogPath = "/var/log/daedalus/audit.jsonl"
	// tailChunkSize matches buffer_size = 4096 in Python get_last_entry_hash.
	tailChunkSize = 4096
)

// DefaultLogPath reproduces audit-log.py's logic: environment variable first,
// otherwise the system default path. (The --log-path argparse default is that
// same constant; an explicit flag still overrides the environment.)
func DefaultLogPath() string {
	if v := os.Getenv(EnvLogPath); v != "" {
		return v
	}
	return systemLogPath
}

// ComputeEntryHash computes the audit entry hash, equivalent to audit-log.py's
// compute_entry_hash.
//
// The args parameter takes the **canonicalized** args_str (produced by
// Value.ArgsString, semantically equivalent to the Python side's internal
// json.dumps canonicalization of the received args); the payload concatenation
// order must never change:
//
//	payload = timestamp + identity + tool + args_str + outcome + prev_hash
//	entry_hash = SHA-256(payload.encode("utf-8")).hexdigest()   # lowercase hex
func ComputeEntryHash(timestamp, identity, tool, args, outcome, prevHash string) string {
	payload := timestamp + identity + tool + args + outcome + prevHash
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// Record is one complete audit record, with fields matching audit-log.py's
// record dict; the tx triple is an optional extension: only a non-empty TxID
// persists it (tx_id/tx_step/tx_prev_hash) and includes it in the hash payload
// (see payloadFor), so non-tx records stay byte-identical to the golden sample.
type Record struct {
	Timestamp     string
	Identity      string
	Tool          string
	Args          *Value
	PolicyVersion string
	Outcome       string
	PrevHash      string
	EntryHash     string
	TxID          string // transaction ID; "" means a non-tx entry (both emission and hashing key off this)
	TxStep        int    // step number within the tx (begin=0, increments on apply/rollback)
	TxPrevHash    string // entry_hash of the previous step in the same tx (genesis = hash of the latest non-tx entry)
}

// toValue assembles the record object in Python dict insertion order (stdout
// depends on that field order).
//
// The first 8 keys always go through set() (the byte-exact golden anchor); the
// tx triple is appended conditionally via setIfNonEmpty **only when TxID is
// non-empty**. Non-tx records therefore add no new keys, so their on-disk lines
// stay byte-identical to the existing golden sample.
func (r *Record) toValue() *Value {
	v := NewObject()
	v.set("timestamp", NewString(r.Timestamp))
	v.set("identity", NewString(r.Identity))
	v.set("tool", NewString(r.Tool))
	v.set("args", r.Args)
	v.set("policy_version", NewString(r.PolicyVersion))
	v.set("outcome", NewString(r.Outcome))
	v.set("prev_hash", NewString(r.PrevHash))
	v.set("entry_hash", NewString(r.EntryHash))
	if r.TxID != "" {
		v.setIfNonEmpty("tx_id", NewString(r.TxID))
		v.setIfNonEmpty("tx_step", NewInt64(int64(r.TxStep)))
		v.setIfNonEmpty("tx_prev_hash", NewString(r.TxPrevHash))
	}
	return v
}

// Line returns one log-file line (without the newline), equivalent to
// json.dumps(record, sort_keys=True).
func (r *Record) Line() string {
	return encodeValue(r.toValue(), modeLine).String()
}

// IndentJSON returns the formatted record for CLI stdout, equivalent to
// json.dumps(record, indent=2): unsorted (insertion order preserved), with
// nested args keeping the input document's key order.
func (r *Record) IndentJSON() string {
	return encodeValue(r.toValue(), modeStdout).String()
}

// Entry is the input to LogAudit (fields beyond the first three args are
// grouped into a typed value object).
type Entry struct {
	Identity      string // caller ID (the CLI fills "cli" by default)
	Tool          string // tool name, required
	Args          *Value // nil is treated as {}
	Outcome       string // "" is treated as "success"
	PolicyVersion string // "" is treated as DefaultPolicyVersion
	LogPath       string // "" is resolved via ResolveLogPath(); a non-empty value is used verbatim
	TxID          string // transaction ID; non-empty triggers the conditional emission and hash extension
	TxStep        int    // step number within the tx (meaningful only when TxID is non-empty; begin=0)
	TxPrevHash    string // entry_hash of the previous step in the same tx (persisted and hashed only when TxID is non-empty)
}

// LogAudit appends one hash-chained audit entry, equivalent to audit-log.py's
// log_audit. An empty Entry.LogPath is resolved by ResolveLogPath (env
// override verbatim, otherwise the system path with a per-user fallback when
// the system path is not writable; the fallback decision is cached per
// process).
//
// Concurrency protocol: open (a+, i.e. O_RDWR|O_CREATE|O_APPEND) → flock(LOCK_EX)
// → read the tail line's prev_hash → write the line → flush → LOCK_UN (released
// by defer before Close). The lock sits on the fd of the **log file itself**,
// matching Python's fcntl.flock(f.fileno(), LOCK_EX), so it excludes external
// Python writers and keeps chain computation race-free.
func LogAudit(e Entry) (*Record, error) {
	return logAudit(e, processPathResolver)
}

// logAudit is LogAudit with an injected path resolver.
func logAudit(e Entry, r *auditPathResolver) (*Record, error) {
	if e.Args == nil {
		e.Args = NewObject()
	}
	if e.Outcome == "" {
		e.Outcome = "success"
	}
	if e.PolicyVersion == "" {
		e.PolicyVersion = DefaultPolicyVersion
	}
	if e.LogPath == "" {
		resolved, err := r.resolve()
		if err != nil {
			return nil, err
		}
		e.LogPath = resolved
	}

	// Create the directory best-effort if absent; failures are ignored silently
	// (open reports the error).
	if dir := filepath.Dir(e.LogPath); dir != "" {
		if _, err := os.Stat(dir); os.IsNotExist(err) {
			_ = os.MkdirAll(dir, 0o755)
		}
	}

	f, err := openLocked(e.LogPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	// Cross-segment seeding: when the active file is empty (rotation just
	// happened), prev comes from the previous segment's tail hash in
	// <logPath>.tail; missing/invalid yields "", which falls back to
	// lastEntryHash below (empty file → GenesisHash).
	var prevHash string
	if fi, ferr := f.Stat(); ferr == nil && fi.Size() == 0 {
		prevHash = readChainSeed(e.LogPath)
	}
	if prevHash == "" {
		prevHash = lastEntryHash(f)
	}

	// Tx genesis seeding: when an entry carries TxID without an explicit
	// tx_prev_hash, reuse lastNonTxRecord under the **same LOCK_EX** to take the
	// entry_hash of the latest non-tx record from the log tail just walked
	// (nothing back to BOE → 64-zero GenesisHash). Seeding happens **before**
	// hash computation so both the tx payload extension (payloadFor) and the
	// persisted key (tx_prev_hash) see the seeded value, sharing Verify's
	// forward-walk lastNonTxHash snapshot criterion (deterministic, race-free).
	// An explicitly passed TxPrevHash (the apply/rollback in-tx step chain) is
	// always honored verbatim and never overwritten.
	// The gate is `TxID != ""`, so non-tx entries never enter this branch →
	// zero-regression byte compatibility with the golden sample.
	if e.TxID != "" && e.TxPrevHash == "" {
		rec, found, err := lastNonTxRecord(f)
		if err != nil {
			return nil, err
		}
		if found {
			e.TxPrevHash = rec.EntryHash
		} else if fi, ferr := f.Stat(); ferr == nil && fi.Size() == 0 {
			// Empty active file after rotation: the previous segment's last
			// non-tx record is in the archive, seeded from the .tail second
			// line; missing falls back to Genesis (the normal path on a fresh
			// deployment with no .tail).
			if seed := readLastNonTxSeed(e.LogPath); seed != "" {
				e.TxPrevHash = seed
			} else {
				e.TxPrevHash = GenesisHash
			}
		} else {
			e.TxPrevHash = GenesisHash
		}
	}

	timestamp := FormatTimestamp(time.Now())
	// Hash dispatch: a non-empty TxID takes the record form (with the tx payload
	// extension), otherwise the 6-arg constant path → non-tx entry hashes stay
	// byte-identical to the old implementation.
	argsStr := e.Args.ArgsString()
	var entryHash string
	if e.TxID != "" {
		entryHash = ComputeEntryHashRecord(Record{
			Timestamp: timestamp, Identity: e.Identity, Tool: e.Tool,
			Args: e.Args, Outcome: e.Outcome, PrevHash: prevHash,
			TxID: e.TxID, TxStep: e.TxStep, TxPrevHash: e.TxPrevHash,
		})
	} else {
		entryHash = ComputeEntryHash(timestamp, e.Identity, e.Tool, argsStr, e.Outcome, prevHash)
	}

	rec := &Record{
		Timestamp:     timestamp,
		Identity:      e.Identity,
		Tool:          e.Tool,
		Args:          e.Args,
		PolicyVersion: e.PolicyVersion,
		Outcome:       e.Outcome,
		PrevHash:      prevHash,
		EntryHash:     entryHash,
		TxID:          e.TxID,
		TxStep:        e.TxStep,
		TxPrevHash:    e.TxPrevHash,
	}

	// In a+ mode writes always append; this defensive seek is equivalent to
	// Python's f.seek(0, SEEK_END).
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return nil, fmt.Errorf("audit: 定位文件末尾失败: %w", err)
	}
	if _, err := f.WriteString(rec.Line() + "\n"); err != nil {
		return nil, fmt.Errorf("audit: 写入日志行失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("audit: flush 失败: %w", err)
	}
	return rec, nil
}

// openLocked opens the active file holding LOCK_EX and re-verifies the inode to
// defend against the rotation race:
//
// The writer protocol is "open → flock(the file itself)". If rotation renames
// the active file after the writer's open, the writer holds the old inode and
// its writes would land in the archived segment. After flock succeeds,
// openLocked compares fstat with stat(path): a mismatch (or a briefly missing
// path) unlocks, closes and reopens, with bounded retries. O_NOFOLLOW refuses
// symlink redirection, and files are always created 0640.
func openLocked(path string) (*os.File, error) {
	for attempt := 0; attempt < 5; attempt++ {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
		if err != nil {
			return nil, fmt.Errorf("audit: 打开日志文件失败: %w", err)
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: flock(LOCK_EX) 失败: %w", err)
		}
		fi, ferr := f.Stat()
		pi, perr := os.Stat(path)
		if ferr == nil && perr == nil && os.SameFile(fi, pi) {
			return f, nil
		}
		// Mismatch: the file was rotated away between open and flock. Unlock,
		// close, retry.
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return nil, fmt.Errorf("audit: 日志文件 %s inode 复验重试耗尽(持续被轮转)", path)
}

// FormatTimestamp reproduces
// datetime.datetime.now(datetime.timezone.utc).isoformat().
//
// Output is "YYYY-MM-DDTHH:MM:SS.ffffff+00:00"; **when microseconds are 0,
// Python omits the whole fractional-seconds part** (an implicit contract with
// audit-log.py and a frequent chain-break source, so it lives in its own
// function to test that quirk). Nanoseconds truncate toward zero to
// microseconds as Python does, without rounding.
func FormatTimestamp(t time.Time) string {
	t = t.UTC()
	base := t.Format("2006-01-02T15:04:05")
	if us := t.Nanosecond() / 1000; us != 0 {
		base += fmt.Sprintf(".%06d", us)
	}
	return base + "+00:00"
}

// lastEntryHash mirrors audit-log.py's get_last_entry_hash(f): walk back from
// the end of the file in 4096-byte chunks, collect the lines inside the "last
// newline-bounded chunk", and scan in reverse for the first non-empty line that
// parses as an object carrying entry_hash; if none, return GenesisHash.
//
// The walk reproduces line for line (including the Python-side behavior of
// skipping a chunk's first line when it is truncated and unparseable), so both
// sides agree on prev_hash for malformed or oversized tail lines.
func lastEntryHash(f *os.File) string {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil || size == 0 {
		return GenesisHash
	}

	offset := size
	var lines []string
	residual := ""

	for offset > 0 && len(lines) < 2 {
		readSize := int64(tailChunkSize)
		if readSize > offset {
			readSize = offset
		}
		offset -= readSize
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return GenesisHash
		}
		chunk := make([]byte, readSize)
		n, err := io.ReadFull(f, chunk)
		if err != nil && n == 0 {
			return GenesisHash
		}
		chunkCombined := string(chunk[:n]) + residual
		if split := pySplitLines(chunkCombined); len(split) > 1 {
			lines = split
			break
		}
		residual = chunkCombined
	}
	if len(lines) == 0 && residual != "" {
		lines = []string{residual}
	}

	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		v, err := ParseValue(line)
		if err != nil {
			continue
		}
		if !v.IsObject() {
			continue
		}
		// Python: return str(data["entry_hash"]) — only the string kind matches
		// the hash-chain reality; any other type is treated as corrupt and the
		// scan continues to earlier lines.
		if eh, ok := v.LookupString("entry_hash"); ok {
			return eh
		}
	}
	return GenesisHash
}

// lastNonTxRecord walks back **without bound** from the end of the file to the
// latest fully parsed record whose TxID is empty (non-tx).
//
// Relation to and difference from lastEntryHash (key design):
//   - lastEntryHash stops at the "last newline-bounded chunk" (a ≤2-line
//     window); if the tail carries an arbitrarily long in-tx segment it returns
//     that segment's hash or the genesis value, so it cannot answer "who is the
//     last non-tx entry";
//   - this function keeps widening the window by tailChunkSize chunks toward
//     BOE; its line-boundary rule and its tolerance for "a truncated chunk's
//     first line is skipped this round and scanned once completed next round"
//     share lastEntryHash's source (pySplitLines), but the scan is unbounded:
//     the count of already delimited and scanned lines (done) avoids re-parsing;
//     unparseable / corrupt / non-object / in-tx lines are all skipped.
//
// Returns (record, true, nil) on a hit; (zero value, false, nil) means the walk
// reached BOE with no non-tx record (empty file included), which the caller
// (daedalus-tx begin) replaces with the 64-zero genesis hash; an I/O failure
// returns an error.
//
// Side effect: on exit f's read offset sits before the hit line's offset; the
// caller (LogAudit) already seeks explicitly to (0, io.SeekEnd) before writing
// and does not rely on this state.
func lastNonTxRecord(f *os.File) (Record, bool, error) {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return Record{}, false, fmt.Errorf("audit: 定位文件末尾失败: %w", err)
	}
	if size == 0 {
		return Record{}, false, nil
	}

	offset := size
	var buf []byte // tail text read so far [offset, size)
	seen := 0      // trailing complete lines in buf already scanned (widening only prepends to the head, so the tail split is stable)

	for {
		readSize := int64(tailChunkSize)
		if readSize > offset {
			readSize = offset
		}
		next := offset - readSize
		if _, err := f.Seek(next, io.SeekStart); err != nil {
			return Record{}, false, fmt.Errorf("audit: 回溯定位失败: %w", err)
		}
		chunk := make([]byte, readSize)
		n, err := io.ReadFull(f, chunk)
		if n == 0 {
			if err == nil {
				err = io.ErrNoProgress
			}
			return Record{}, false, fmt.Errorf("audit: 回溯读取失败: %w", err)
		}
		buf = append(chunk[:n:n], buf...)
		lines := pySplitLines(string(buf))
		// This round's new lines = the head additions (including lines[0] left
		// truncated last round); the trailing seen lines are skipped.
		// When next > 0 the head's first line may still be cut by the chunk
		// boundary → not scanned this round, left for completion (the same
		// tolerance as lastEntryHash's truncation skip, but with an unbounded
		// window that crosses arbitrarily long in-tx tail segments).
		lower := 0
		if next > 0 {
			lower = 1
		}
		for i := len(lines) - seen - 1; i >= lower; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			v, perr := ParseValue(line)
			if perr != nil || !v.IsObject() {
				continue
			}
			rec, ok := recordFromValue(v)
			if !ok || rec.TxID != "" {
				continue // corrupt lines are skipped / in-tx lines: keep walking back
			}
			return rec, true, nil
		}
		seen = len(lines) - lower
		if next == 0 {
			break // reached BOE with no non-tx record
		}
		offset = next
	}
	return Record{}, false, nil
}

// pySplitLines approximates Python's str.splitlines: splits on \n / \r\n / \r
// and emits no trailing empty line.
func pySplitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != '\n' && s[i] != '\r' {
			continue
		}
		out = append(out, s[start:i])
		if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
