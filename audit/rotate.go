package audit

// rotate.go — audit.jsonl rotation: write .tail first, then rename, then
// compress the archive.
//
// The crash-safe ordering: the new segment's tail hash must reach disk before
// the "active file becomes empty" step, otherwise the first entry of the empty
// file would be seeded from a stale source and the chain would break. All
// critical steps run inside the active file's flock(LOCK_EX); gzip and
// reconcile happen outside the lock.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// RotateOptions is the input to Rotate.
type RotateOptions struct {
	LogPath    string
	ArchiveDir string
	MaxSizeMB  int64
	Force      bool
	Attrs      AppendOnlyOps // nil → CurrentAppendOnlyOps()
	Now        time.Time     // zero value → time.Now().UTC()
}

// Rotate takes the "size reached the threshold → rotate" path:
//  1. below the threshold and not Force → (false, nil), no archive directory;
//  2. flock(LOCK_EX) the active file;
//  3. scan the tail info (last entry_hash / last non-tx / last timestamp);
//  4. atomically write <logPath>.tail (must happen before the file empties);
//  5. clear attrs (unsupported → skip; failure → abort without touching data);
//  6. rename the active file → archive/<ts>.jsonl;
//  7. create an empty active file 0640 + set attrs (best effort);
//  8. unlock;
//  9. reconcile the archive (gzip the uncompressed items + drop duplicates).
//
// Returns whether a rotation actually happened.
func Rotate(opts RotateOptions) (bool, error) {
	if opts.Attrs == nil {
		opts.Attrs = CurrentAppendOnlyOps()
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.ArchiveDir == "" {
		opts.ArchiveDir = filepath.Join(filepath.Dir(opts.LogPath), "archive")
	}

	fi, err := os.Stat(opts.LogPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("audit: 轮转 stat 活跃文件失败: %w", err)
	}
	if !opts.Force && opts.MaxSizeMB > 0 {
		if fi.Size() < opts.MaxSizeMB*1024*1024 {
			// Below the threshold: only reclaim (reconcile), no rotation.
			return false, reconcileArchive(opts.ArchiveDir)
		}
	}

	// Open and hold the lock.
	f, err := os.OpenFile(opts.LogPath, os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return false, fmt.Errorf("audit: 轮转打开活跃文件失败: %w", err)
	}
	// Double-release guard: the defer closure captures the variable, not the
	// fd; after a manual close f = nil so the defer skips it (otherwise it
	// would close the wrong file once the fd is reused by a later open).
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return false, fmt.Errorf("audit: 轮转 flock 失败: %w", err)
	}
	defer func() {
		if f != nil {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		}
	}()

	seg, err := scanSegmentFileHandle(f)
	if err != nil {
		return false, err
	}
	if seg.Entries == 0 {
		// Empty active file: no rotation needed, only reclaim.
		return false, reconcileArchive(opts.ArchiveDir)
	}

	// 4. Write the tail first (before the active file empties). Two lines: the
	// global chain tail + the last non-tx entry (for tx begin seeding).
	if err := writeFileAtomic(TailPath(opts.LogPath), []byte(seg.Last+"\n"+seg.LastNonTx+"\n")); err != nil {
		return false, fmt.Errorf("audit: 写 .tail 失败: %w", err)
	}

	if err := os.MkdirAll(opts.ArchiveDir, 0o750); err != nil {
		return false, fmt.Errorf("audit: 建归档目录失败: %w", err)
	}

	// 5. Clear attrs (only when they are actually set).
	if has, herr := opts.Attrs.HasAppend(opts.LogPath); herr == nil && has {
		if cerr := opts.Attrs.ClearAppend(opts.LogPath); cerr != nil {
			return false, fmt.Errorf("audit: 清除 append-only 失败(中止轮转): %w", cerr)
		}
	} else if herr != nil && !isAttrsUnsupported(herr) {
		return false, fmt.Errorf("audit: 探测 append-only 失败(中止轮转): %w", herr)
	}

	// 6. rename into the archive (uncompressed, using the final name). The
	// segment name is <active base>.<UTC timestamp>.jsonl, matching
	// listArchiveSegments' prefix filter and segmentTime's parsing contract.
	name := filepath.Base(opts.LogPath) + "." + archiveSegmentName(seg.LastTimestamp, opts.Now)
	dest := filepath.Join(opts.ArchiveDir, name+".jsonl")
	dest = uniquePath(dest)
	if err := os.Rename(opts.LogPath, dest); err != nil {
		return false, fmt.Errorf("audit: rename 活跃文件到归档失败: %w", err)
	}
	if err := syncDir(opts.ArchiveDir); err != nil {
		return false, fmt.Errorf("audit: fsync 归档目录失败: %w", err)
	}

	// 7. Create an empty active file + restore attrs best effort.
	nf, err := os.OpenFile(opts.LogPath, os.O_RDWR|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return false, fmt.Errorf("audit: 新建活跃文件失败: %w", err)
	}
	_ = nf.Close()
	if err := opts.Attrs.SetAppend(opts.LogPath); err != nil && !isAttrsUnsupported(err) {
		// Best effort: a rotation that already completed is not rolled back; the
		// failure is only made visible to the caller (the CLI logs it on stderr).
		fmt.Fprintf(os.Stderr, "audit: 警告: 恢复 append-only 失败: %v\n", err)
	}

	// Release explicitly: the defer closure sees f=nil and skips, so the fd is
	// not closed by mistake after reconcileArchive's open reuses it.
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	_ = f.Close()
	f = nil

	// 9. Compress the archive (allowed outside the lock; still inside it here,
	// but the active file is no longer touched).
	return true, reconcileArchive(opts.ArchiveDir)
}

// PruneOptions is the input to Prune.
type PruneOptions struct {
	ArchiveDir string
	LogPath    string // active audit log path; empty → default base "audit.jsonl"
	RetainDays int64
	Now        time.Time
}

// Prune deletes the oldest prefix of segments older than now-retainDays
// (rotated_at taken from the filename timestamp) and writes their chain bones
// into <archive>/pruned.jsonl (append-only) so VerifyChain can still anchor.
// Returns the number of deleted segments.
func Prune(opts PruneOptions) (int, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	if opts.RetainDays <= 0 {
		return 0, nil
	}
	logBase := "audit.jsonl"
	if opts.LogPath != "" {
		logBase = filepath.Base(opts.LogPath)
	}
	segs, err := listArchiveSegments(opts.ArchiveDir, logBase)
	if err != nil {
		return 0, err
	}
	cutoff := opts.Now.Add(-time.Duration(opts.RetainDays) * 24 * time.Hour)

	// Select the oldest continuous prefix that exceeded the retention period.
	var pruneFiles []string
	for _, p := range segs {
		if _, ok := segmentTime(p); !ok {
			break // timestamp parsing failed: stop conservatively
		}
		ts, _ := segmentTime(p)
		if ts.After(cutoff) {
			break
		}
		pruneFiles = append(pruneFiles, p)
	}
	if len(pruneFiles) == 0 {
		return 0, nil
	}

	// Accumulate the bones and tx tails of the pruned prefix.
	var pruned []PrunedSegment
	prefixTx := map[string]string{}
	for _, p := range pruneFiles {
		sc, err := scanSegment(p)
		if err != nil {
			return 0, err
		}
		pruned = append(pruned, sc.bones(filepath.Base(p)))
		for id, h := range sc.TxLast {
			prefixTx[id] = h
		}
	}

	// Find the first retained segment and compute inherited_tx (prefix ∩
	// retained segment).
	inherited := []InheritedTx{}
	for _, p := range segs {
		if containsString(pruneFiles, p) {
			continue
		}
		sc, err := scanSegment(p)
		if err != nil {
			return 0, err
		}
		for id := range sc.TxLast {
			if h, ok := prefixTx[id]; ok {
				inherited = append(inherited, InheritedTx{ID: id, Hash: h})
			}
		}
		break
	}

	lastPruned := pruned[len(pruned)-1]
	rec := PruneRecord{
		Pruned:        pruned,
		AnchorPrev:    lastPruned.LastEntryHash,
		LastNonTxHash: lastPruned.LastNonTxHash,
		InheritedTx:   inherited,
		At:            opts.Now.UTC().Format(time.RFC3339Nano),
	}
	line, err := encodePruneRecord(rec)
	if err != nil {
		return 0, err
	}
	ledger := filepath.Join(opts.ArchiveDir, "pruned.jsonl")
	lf, err := os.OpenFile(ledger, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return 0, fmt.Errorf("audit: 打开 prune 账本失败: %w", err)
	}
	if _, err := lf.Write(line); err != nil {
		_ = lf.Close()
		return 0, fmt.Errorf("audit: 写 prune 账本失败: %w", err)
	}
	if err := lf.Sync(); err != nil {
		_ = lf.Close()
		return 0, fmt.Errorf("audit: fsync prune 账本失败: %w", err)
	}
	_ = lf.Close()

	for _, p := range pruneFiles {
		if err := os.Remove(p); err != nil {
			return len(pruneFiles), fmt.Errorf("audit: 删除归档段 %s 失败: %w", p, err)
		}
	}
	return len(pruneFiles), nil
}

func isAttrsUnsupported(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrAttrsUnsupported.Error())
}
