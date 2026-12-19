// Grant usage log: append-only accounting; the consumer folds counts by grant id.
//
// The service treats the grant directory as read-only, so one-shot enforcement depends
// entirely on this ledger; writes must be exclusive (O_APPEND → flock(LOCK_EX) → whole
// line in one write → Sync), or concurrency loses counts or interleaves lines. The read
// side takes a shared lock too, to avoid reading half a line.
package grant

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Daedalusys/daedalus-sdk/dirs"
)

// UsageFilePrefix / UsageFileSuffix define the usage log file name shape (under dirs.TxRoot()).
// Ledgers are **per executor**: with one file per node, the first creator owns the file
// and a second user cannot open it ⇒ accounting fails ⇒ fail-closed ⇒ their second tier
// stays forever unavailable. Per-file ledgers keep everyone out of others' books and also
// close "borrow someone else's grant" (accounting must write into the grant owner's ledger).
const (
	UsageFilePrefix = "usage-"
	UsageFileSuffix = ".jsonl"
)

// UsageRecord is one usage entry: which grant, used when.
// This struct is the log line format: renaming fields breaks downstream readers; only
// adding fields stays backward compatible.
type UsageRecord struct {
	GrantID string    `json:"grant_id"`
	UsedAt  time.Time `json:"used_at"`
}

// UsageFileNameFor builds the usage ledger file name for an executor.
// Exposed separately so callers (consumer side, CLI, tests) do not each build their own
// string: a drift in naming would silently "write A's ledger, read B's ledger".
func UsageFileNameFor(uid uint32) string {
	return fmt.Sprintf("%s%d%s", UsageFilePrefix, uid, UsageFileSuffix)
}

// UsageLogPathFor resolves the usage log path for an executor: tx root + usage-<uid>.jsonl.
// uid is the executor's uid (not the signer's): the ledger belongs to the one recording use.
func UsageLogPathFor(uid uint32) (string, error) {
	root, err := dirs.TxRoot()
	if err != nil {
		return "", fmt.Errorf("grant: 解析用量日志根目录失败: %w", err)
	}
	return filepath.Join(root, UsageFileNameFor(uid)), nil
}

// RecordUse appends one usage entry: whole line in one write + exclusive flock, so
// concurrency never interleaves or loses counts. Accounting failure must make the caller
// fail-closed and refuse execution (acting before recording allows unlimited grant use).
func RecordUse(path, grantID string, now time.Time) error {
	if path == "" {
		return fmt.Errorf("grant: 用量日志路径为空")
	}
	if grantID == "" {
		return fmt.Errorf("grant: 用量记账的条子 id 为空")
	}
	line, err := json.Marshal(UsageRecord{GrantID: grantID, UsedAt: now.UTC()})
	if err != nil {
		return fmt.Errorf("grant: 序列化用量记账失败: %w", err)
	}
	line = append(line, '\n')

	// The parent dir is created when dirs.TxRoot() resolves; this only writes, without
	// duplicating mkdir logic, so the two packages do not each keep their own permission mode.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("grant: 打开用量日志失败: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("grant: flock(LOCK_EX) 失败: %w", err)
	}
	// Deferred calls run LIFO: the unlock runs before the file close.
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	// Under O_APPEND writes always append and the kernel keeps the offset atomic; one Write for the whole line, no defensive Seek.
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("grant: 写入用量记账失败: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("grant: flush 用量记账失败: %w", err)
	}
	return nil
}

// UsedCounts folds counts: number of uses per grant id. Missing file ⇒ empty map;
// bad line ⇒ error (fail-closed: silently skipping bad lines under-counts and quietly widens the cap).
func UsedCounts(path string) (map[string]int, error) {
	counts := make(map[string]int)
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return counts, nil
	}
	if err != nil {
		return nil, fmt.Errorf("grant: 打开用量日志失败: %w", err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		return nil, fmt.Errorf("grant: flock(LOCK_SH) 失败: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var rec UsageRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("grant: 用量日志存在损坏行: %w", err)
		}
		if rec.GrantID == "" {
			return nil, fmt.Errorf("grant: 用量日志存在无条子 id 的行")
		}
		counts[rec.GrantID]++
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("grant: 读用量日志失败: %w", err)
	}
	return counts, nil
}
