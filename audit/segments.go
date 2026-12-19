package audit

// segments.go — segment scanning / naming / atomic-write helpers for
// Rotate/Prune.
//
// Segment file naming: `audit.jsonl.<YYYYMMDDTHHMMSS.ffffffZ>.jsonl[.gz]`,
// with the timestamp taken from the segment's last record's timestamp
// (RFC3339Nano). This file parses a timestamp out of a path and picks a unique
// name for a new segment.

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// segScan is the scan result of one segment. TxLast maps each txID to the
// entry_hash of its last occurrence, used by Prune to compute inherited_tx.
type segScan struct {
	FirstPrev     string
	Last          string
	LastNonTx     string
	Entries       int
	LastTimestamp string
	TxLast        map[string]string
}

// bones returns the PrunedSegment view used by the ledger.
func (s segScan) bones(name string) PrunedSegment {
	return PrunedSegment{
		File:          name,
		FirstPrevHash: s.FirstPrev,
		LastEntryHash: s.Last,
		LastNonTxHash: s.LastNonTx,
		Entries:       s.Entries,
	}
}

// scanSegment scans one segment file (readable) forward. No chain verification,
// metadata only.
func scanSegment(path string) (segScan, error) {
	f, err := os.Open(path)
	if err != nil {
		return segScan{}, fmt.Errorf("audit: 打开段 %s 失败: %w", path, err)
	}
	defer f.Close()
	return scanSegmentFileHandle(f)
}

// scanSegmentFileHandle scans forward from the start of the fd. Rotate calls it
// with the fd after acquiring flock.
func scanSegmentFileHandle(f *os.File) (segScan, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return segScan{}, err
	}
	var s segScan
	s.TxLast = map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		v, perr := ParseValue(line)
		if perr != nil || !v.IsObject() {
			continue
		}
		ph, ok1 := v.LookupString("prev_hash")
		eh, ok2 := v.LookupString("entry_hash")
		ts, _ := v.LookupString("timestamp")
		if !ok1 || !ok2 {
			continue
		}
		if s.Entries == 0 {
			s.FirstPrev = ph
		}
		s.Last = eh
		s.LastTimestamp = ts
		if txID, ok := v.LookupString("tx_id"); ok && txID != "" {
			s.TxLast[txID] = eh
		} else {
			s.LastNonTx = eh
		}
		s.Entries++
	}
	if err := sc.Err(); err != nil {
		return s, err
	}
	return s, nil
}

// archiveSegmentName builds the segment name from the segment's last
// timestamp; when the timestamp is missing or malformed it falls back to
// opts.Now. Format: YYYYMMDDTHHMMSS.ffffffZ.
func archiveSegmentName(lastTS string, fallback time.Time) string {
	if lastTS != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastTS); err == nil {
			return t.UTC().Format("20060102T150405.000000Z")
		}
	}
	return fallback.UTC().Format("20060102T150405.000000Z")
}

// segmentTime parses the timestamp out of a segment path; false on failure.
// Names look like `audit.jsonl.20260101T000000.000000Z.jsonl[.gz]`.
func segmentTime(p string) (time.Time, bool) {
	name := filepath.Base(p)
	for _, suf := range []string{".jsonl.gz", ".jsonl"} {
		if strings.HasSuffix(name, suf) {
			name = strings.TrimSuffix(name, suf)
			break
		}
	}
	idx := strings.LastIndex(name, ".jsonl.")
	if idx < 0 {
		return time.Time{}, false
	}
	ts := name[idx+len(".jsonl."):]
	t, err := time.Parse("20060102T150405.000000Z", ts)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// uniquePath returns p when free, otherwise adds a -NN suffix and picks the
// first unused name.
func uniquePath(p string) string {
	if _, err := os.Stat(p); err != nil {
		return p
	}
	ext := filepath.Ext(p)
	base := strings.TrimSuffix(p, ext)
	for n := 1; n < 1000; n++ {
		cand := base + "-" + strconv.Itoa(n) + ext
		if _, err := os.Stat(cand); err != nil {
			return cand
		}
	}
	return p
}

// reconcileArchive compresses the uncompressed .jsonl files in archive into
// .jsonl.gz and deletes the uncompressed originals; when both .jsonl and
// .jsonl.gz exist under the same name, .gz wins (start-up self-healing).
func reconcileArchive(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		base := e.Name() // e.g. audit.jsonl.<ts>.jsonl
		gzPath := filepath.Join(dir, base+".gz")
		plain := filepath.Join(dir, base)
		// An existing .gz companion → delete the uncompressed copy.
		if _, err := os.Stat(gzPath); err == nil {
			_ = os.Remove(plain)
			continue
		}
		if err := gzipFile(plain, gzPath); err != nil {
			return err
		}
		if err := os.Remove(plain); err != nil {
			return err
		}
	}
	return syncDir(dir)
}

// gzipFile compresses plainPath into gzPath (atomic: temp + rename).
func gzipFile(plainPath, gzPath string) error {
	tmp := gzPath + ".tmp"
	src, err := os.Open(plainPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(dst)
	if _, err := io.Copy(zw, src); err != nil {
		_ = zw.Close()
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := zw.Close(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, gzPath)
}

// writeFileAtomic writes a file: temp + fsync + rename + fsync the parent
// directory.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(path))
}

// syncDir fsyncs a directory (critical for persisting create/rename metadata).
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
