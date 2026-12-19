package audit

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// recordLine builds one valid audit JSON line with the real Record.Line()
// (no chain constraints; only the iteration order is verified).
func recordLine(ts, prev, hash string) string {
	return (&Record{
		Timestamp: ts, Identity: "i", Tool: "t", Args: NewObject(),
		PolicyVersion: "1.0", Outcome: "success", PrevHash: prev, EntryHash: hash,
	}).Line() + "\n"
}

func hashN(n int) string { return fmt.Sprintf("%064d", n) }

func writeArchiveGz(t *testing.T, dir, base, content string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, base))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	if _, err := zw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func collectOpenLog(t *testing.T, r LogReader) []string {
	t.Helper()
	var got []string
	for {
		rec, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		got = append(got, rec.EntryHash)
	}
	return got
}

func setupThreeSegments(t *testing.T) (logPath, archiveDir string) {
	t.Helper()
	dir := t.TempDir()
	logPath = filepath.Join(dir, "audit.jsonl")
	archiveDir = filepath.Join(dir, "archive")
	if err := os.MkdirAll(archiveDir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeArchiveGz(t, archiveDir, "audit.jsonl.20260101T000000.000000Z.jsonl.gz",
		recordLine("2026-01-01T00:00:00+00:00", hashN(0), hashN(1)))
	writeArchiveGz(t, archiveDir, "audit.jsonl.20260102T000000.000000Z.jsonl.gz",
		recordLine("2026-01-02T00:00:00+00:00", hashN(1), hashN(2)))
	if err := os.WriteFile(logPath, []byte(recordLine("2026-01-03T00:00:00+00:00", hashN(2), hashN(3))), 0o640); err != nil {
		t.Fatal(err)
	}
	return logPath, archiveDir
}

// TestOpenLog_OldestFirst_IteratesAcrossArchives: archives (old → new) plus the
// active file last.
func TestOpenLog_OldestFirst_IteratesAcrossArchives(t *testing.T) {
	logPath, _ := setupThreeSegments(t)
	r, err := OpenLog(logPath, OldestFirst)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := collectOpenLog(t, r)
	want := []string{hashN(1), hashN(2), hashN(3)}
	if len(got) != len(want) {
		t.Fatalf("got %d records %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("顺序错: got[%d]=%s want %s (全部 %v)", i, got[i], want[i], got)
		}
	}
}

// TestOpenLog_NewestFirst_ActiveFirst: the active file first, archives
// (new → old) after it, so a tx scan can short-circuit.
func TestOpenLog_NewestFirst_ActiveFirst(t *testing.T) {
	logPath, _ := setupThreeSegments(t)
	r, err := OpenLog(logPath, NewestFirst)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := collectOpenLog(t, r)
	want := []string{hashN(3), hashN(2), hashN(1)}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("顺序错: got[%d]=%s want %s (全部 %v)", i, got[i], want[i], got)
		}
	}
}

// TestOpenLog_NoArchiveDir iterates the active file only (no archive
// directory).
func TestOpenLog_NoArchiveDir(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(logPath, []byte(recordLine("2026-01-03T00:00:00+00:00", hashN(2), hashN(3))), 0o640); err != nil {
		t.Fatal(err)
	}
	r, err := OpenLog(logPath, OldestFirst)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if got := collectOpenLog(t, r); len(got) != 1 || got[0] != hashN(3) {
		t.Fatalf("got %v, want [%s]", got, hashN(3))
	}
}

// TestOpenLog_ExcludesPrunedJSONLFromSegments: ledger files (same-named .jsonl /
// .jsonl.gz) contain the ".jsonl." substring and must not be misread as archive
// segments. OpenLog walks dir(logPath)/archive, so the filter has to key on
// the active base name ("audit.jsonl.") as a prefix.
func TestOpenLog_ExcludesPrunedJSONLFromSegments(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")
	ar := filepath.Join(dir, "archive")
	os.MkdirAll(ar, 0o750)
	// Write one real archive segment.
	writeArchiveGz(t, ar, "audit.jsonl.20260101T000000.000000Z.jsonl.gz",
		recordLine("2026-01-01T00:00:00+00:00", hashN(0), hashN(1)))
	// Poison: ledger file + same-named .jsonl.gz (both contain the ".jsonl."
	// substring, which the old filter misread as a segment)
	for _, poison := range []string{"pruned.jsonl", "pruned.jsonl.gz"} {
		os.WriteFile(filepath.Join(ar, poison), []byte("a\n"), 0o640)
	}
	// OpenLog allows a missing active file when the archive is not empty; add an
	// empty active file so the NoneActive error does not fire.
	os.WriteFile(logPath, nil, 0o640)
	r, err := OpenLog(logPath, OldestFirst)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// Only the real segment's 1 record may show up; neither poison file may be
	// parsed as a segment (nor raise a corruption error)
	got := collectOpenLog(t, r)
	if len(got) != 1 || got[0] != hashN(1) {
		t.Fatalf("pruned*.jsonl 被误判为段,got %v", got)
	}
}
