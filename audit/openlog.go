package audit

// openlog.go — read-only iterator across the "active file + archive directory".
//
// Rotation renames old segments into <dir(logPath)>/archive/ and (asynchronously)
// gzips them. Read-side consumers (daedalus-tx's scanTxTail, daedalus-trace's
// replay, VerifyChain) must be able to read across segments transparently;
// otherwise they would see no history once rotation goes live.
//
// Segment ordering convention: archive files are named
// `audit.jsonl.<UTC timestamp>.jsonl[.gz]`. OpenLog orders by filename
// lexicographic order only (zero-padded timestamps → same as write order);
// VerifyChain orders by the content chain (see verifychain.go). The two do not
// depend on each other.

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LogOrder selects OpenLog's traversal direction.
type LogOrder int

const (
	// OldestFirst: oldest archive segment → newest archive segment → active
	// file. For replay/verification.
	OldestFirst LogOrder = iota
	// NewestFirst: active file → newest archive segment → oldest archive
	// segment. For tx chain-tail lookups (short-circuits at the newest segment).
	NewestFirst
)

// LogReader is a cross-segment record iterator. Next returns the next record;
// io.EOF when the stream is exhausted.
// An unparseable non-empty line returns a (non-EOF) error but the cursor has
// advanced, so a tolerant caller may continue.
type LogReader interface {
	Next() (Record, error)
	Close() error
}

// maxLogLineBytes shares Verify's limit: an audit line may carry long args, so
// the per-line cap is 4 MiB.
const maxLogLineBytes = 4 * 1024 * 1024

// OpenLog returns a record iterator for logPath that automatically includes the
// archive segments under <dir(logPath)>/archive/.
// When the archive directory is absent or empty it iterates the active file only.
func OpenLog(logPath string, order LogOrder) (LogReader, error) {
	base := filepath.Base(logPath) // e.g. "audit.jsonl"
	segs, err := listArchiveSegments(filepath.Join(filepath.Dir(logPath), "archive"), base)
	if err != nil {
		return nil, err
	}
	if len(segs) == 0 {
		// No archive: the active file must exist (otherwise fail like the old
		// single-file reader rather than silently returning nothing).
		if _, serr := os.Stat(logPath); serr != nil {
			return nil, fmt.Errorf("audit: 打开日志失败: %w", serr)
		}
	}
	var paths []string
	switch order {
	case OldestFirst:
		paths = append(paths, segs...)
		paths = append(paths, logPath)
	default: // NewestFirst
		paths = append(paths, logPath)
		for i := len(segs) - 1; i >= 0; i-- {
			paths = append(paths, segs[i])
		}
	}
	return &multiReader{paths: paths}, nil
}

// listArchiveSegments lists archive segments ascending by base name; when both
// .jsonl and .jsonl.gz exist for the same segment it takes the .gz (the
// finished compression). A missing directory yields (nil, nil). Only files
// starting with logBase+"." are accepted (e.g. "audit.jsonl.2026...jsonl.gz"),
// excluding any ledger / state / random file — the old filter matched the
// ".jsonl." substring and misclassified "pruned.jsonl.gz" as a segment.
func listArchiveSegments(dir string, logBase string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit: 读取归档目录 %s 失败: %w", dir, err)
	}
	byBase := map[string]string{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasPrefix(name, logBase+".") {
			continue
		}
		var base string
		switch {
		case strings.HasSuffix(name, ".jsonl.gz"):
			base = strings.TrimSuffix(name, ".gz")
		case strings.HasSuffix(name, ".jsonl"):
			base = name
		default:
			continue
		}
		// Same base: prefer .gz; once .gz is stored, never fall back to .jsonl.
		if prev, ok := byBase[base]; ok && strings.HasSuffix(prev, ".gz") {
			continue
		}
		byBase[base] = filepath.Join(dir, name)
	}
	bases := make([]string, 0, len(byBase))
	for b := range byBase {
		bases = append(bases, b)
	}
	sort.Strings(bases)
	out := make([]string, 0, len(bases))
	for _, b := range bases {
		out = append(out, byBase[b])
	}
	return out, nil
}

// openSegment opens one archive segment (auto-detecting .gz) and returns a
// readable stream.
func openSegment(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("audit: 打开段 %s 失败: %w", path, err)
	}
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("audit: 解压段 %s 失败: %w", path, err)
		}
		return &gzSegment{f: f, gz: gz}, nil
	}
	return f, nil
}

type gzSegment struct {
	f  *os.File
	gz *gzip.Reader
}

func (g *gzSegment) Read(p []byte) (int, error) { return g.gz.Read(p) }
func (g *gzSegment) Close() error {
	_ = g.gz.Close()
	return g.f.Close()
}

// multiReader reads the segments in paths in order; one bufio.Scanner per segment.
type multiReader struct {
	paths   []string
	idx     int
	curPath string
	cur     io.ReadCloser
	sc      *bufio.Scanner
}

func (m *multiReader) Next() (Record, error) {
	for {
		if m.sc == nil {
			if m.idx >= len(m.paths) {
				return Record{}, io.EOF
			}
			p := m.paths[m.idx]
			m.idx++
			rc, err := openSegment(p)
			if err != nil {
				return Record{}, err
			}
			m.closeCur()
			m.cur, m.curPath = rc, p
			m.sc = bufio.NewScanner(rc)
			m.sc.Buffer(make([]byte, 0, 64*1024), maxLogLineBytes)
		}
		if !m.sc.Scan() {
			err := m.sc.Err()
			m.closeCur()
			m.sc = nil
			if err != nil {
				return Record{}, fmt.Errorf("audit: 读段 %s 失败: %w", m.curPath, err)
			}
			continue
		}
		line := strings.TrimSpace(m.sc.Text())
		if line == "" {
			continue
		}
		v, perr := ParseValue(line)
		if perr != nil || !v.IsObject() {
			return Record{}, fmt.Errorf("audit: 段 %s 损坏: 非法 JSON 行", m.curPath)
		}
		rec, ok := recordFromValue(v)
		if !ok {
			return Record{}, fmt.Errorf("audit: 段 %s 损坏: 记录字段不完整", m.curPath)
		}
		return rec, nil
	}
}

func (m *multiReader) closeCur() {
	if m.cur != nil {
		_ = m.cur.Close()
		m.cur = nil
	}
}

func (m *multiReader) Close() error {
	m.closeCur()
	m.sc = nil
	return nil
}
