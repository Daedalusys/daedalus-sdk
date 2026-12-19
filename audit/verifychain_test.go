package audit

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// manualRotateForTest is the test-time helper that "manually simulates one
// rotation": read the active file's last entry_hash, write .tail, rename the
// active file to archive/<name>.jsonl and create an empty active file. Returns
// the last hash.
// The segment stays uncompressed (VerifyChain accepts both .jsonl and .jsonl.gz).
func manualRotateForTest(t *testing.T, active, archiveDir, name string) string {
	t.Helper()
	f, err := os.Open(active)
	if err != nil {
		t.Fatal(err)
	}
	h := lastEntryHash(f)
	_ = f.Close()
	if h == "" {
		t.Fatal("活跃文件无有效记录,无法轮转")
	}
	if err := os.MkdirAll(archiveDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(TailPath(active), []byte(h+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(active, filepath.Join(archiveDir, name+".jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	return h
}

// scanSegmentFile reads one .jsonl segment (no chain verification) and returns
// the first prev / last entry_hash / last non-tx / record count.
func scanSegmentFile(t *testing.T, path string) (firstPrev, last, lastNonTx string, entries int) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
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
		if !ok1 || !ok2 {
			continue
		}
		if entries == 0 {
			firstPrev = ph
		}
		last = eh
		if _, isTx := v.LookupString("tx_id"); !isTx {
			lastNonTx = eh
		}
		entries++
	}
	return
}

// TestVerifyChain_NoLedger_TwoArchivesPlusActive spans two archive segments
// plus the active file with no ledger, starting from genesis; the whole-chain
// count must be right (6).
func TestVerifyChain_NoLedger_TwoArchivesPlusActive(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	archiveDir := filepath.Join(dir, "archive")

	// Segment A: 3 records.
	for i := 0; i < 3; i++ {
		if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
			t.Fatal(err)
		}
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260101T000000.000000Z")

	// Segment B: 2 records.
	for i := 0; i < 2; i++ {
		if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
			t.Fatal(err)
		}
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260102T000000.000000Z")

	// Active file: 1 record.
	if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
		t.Fatal(err)
	}

	n, err := VerifyChain(active, archiveDir)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	if n != 6 {
		t.Fatalf("want 6, got %d", n)
	}
}

// TestVerifyChain_WithPrunedLedger_PassesAfterMiddleArchiveDeleted deletes the
// oldest segment and anchors the chain bones with the prune ledger;
// VerifyChain still passes and counts the records correctly.
func TestVerifyChain_WithPrunedLedger_PassesAfterMiddleArchiveDeleted(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	archiveDir := filepath.Join(dir, "archive")

	for i := 0; i < 3; i++ {
		if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
			t.Fatal(err)
		}
	}
	segA := filepath.Join(archiveDir, "audit.jsonl.20260101T000000.000000Z.jsonl")
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260101T000000.000000Z")
	for i := 0; i < 2; i++ {
		if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
			t.Fatal(err)
		}
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260102T000000.000000Z")
	if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
		t.Fatal(err)
	}

	// Read segment A's bones, then delete it.
	firstPrevA, lastA, lastNonTxA, entriesA := scanSegmentFile(t, segA)
	if firstPrevA != GenesisHash {
		t.Fatalf("段 A 首 prev 应为 Genesis, got %s", firstPrevA)
	}
	if err := os.Remove(segA); err != nil {
		t.Fatal(err)
	}
	// Build the ledger: the pruned prefix's segment bones plus the anchor
	// (AnchorPrev = segment A's last = segment B's first prev).
	rec := PruneRecord{
		Pruned: []PrunedSegment{{
			File:          filepath.Base(segA),
			FirstPrevHash: firstPrevA,
			LastEntryHash: lastA,
			LastNonTxHash: lastNonTxA,
			Entries:       entriesA,
		}},
		AnchorPrev:    lastA,
		LastNonTxHash: lastNonTxA,
		InheritedTx:   nil,
		At:            "2026-01-03T00:00:00+00:00",
	}
	ledger, err := encodePruneRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "pruned.jsonl"), ledger, 0o640); err != nil {
		t.Fatal(err)
	}

	n, err := VerifyChain(active, archiveDir)
	if err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	// Segment A (3) is carried by the ledger skeleton, so segment B (2) + active
	// (1) are counted for real = 3.
	if n != 3 {
		t.Fatalf("want 3 (实算), got %d", n)
	}
}

// TestVerifyChain_NoArchiveNoLedger_EqualsVerify is the degenerate path: no
// archive and no ledger → the single-file Verify runs.
func TestVerifyChain_NoArchiveNoLedger_EqualsVerify(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	for i := 0; i < 3; i++ {
		if _, err := LogAudit(Entry{Tool: "t", LogPath: active}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := VerifyChain(active, filepath.Join(dir, "archive"))
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("want 3, got %d", n)
	}
}

// TestVerifyChain_MiddleArchiveDeleted_NoLedger_Errors deletes a middle
// segment with no ledger → chain break.
func TestVerifyChain_MiddleArchiveDeleted_NoLedger_Errors(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	archiveDir := filepath.Join(dir, "archive")
	for i := 0; i < 2; i++ {
		LogAudit(Entry{Tool: "t", LogPath: active})
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260101T000000.000000Z")
	for i := 0; i < 2; i++ {
		LogAudit(Entry{Tool: "t", LogPath: active})
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260102T000000.000000Z")
	LogAudit(Entry{Tool: "t", LogPath: active})
	// Delete the middle segment.
	entries, _ := os.ReadDir(archiveDir)
	for _, e := range entries {
		if e.Name() == "audit.jsonl.20260101T000000.000000Z.jsonl" {
			os.Remove(filepath.Join(archiveDir, e.Name()))
		}
	}
	_, err := VerifyChain(active, archiveDir)
	if err == nil {
		t.Fatal("删中间段无 ledger 应报链断裂, got nil")
	}
}

// TestVerifyChain_HeadArchiveDeleted_NoLedger_Errors deletes the oldest segment
// with no ledger → the start is no longer genesis, so the chain breaks.
func TestVerifyChain_HeadArchiveDeleted_NoLedger_Errors(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	archiveDir := filepath.Join(dir, "archive")
	for i := 0; i < 2; i++ {
		LogAudit(Entry{Tool: "t", LogPath: active})
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260101T000000.000000Z")
	for i := 0; i < 2; i++ {
		LogAudit(Entry{Tool: "t", LogPath: active})
	}
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260102T000000.000000Z")
	// Delete the oldest segment.
	os.Remove(filepath.Join(archiveDir, "audit.jsonl.20260101T000000.000000Z.jsonl"))
	_, err := VerifyChain(active, archiveDir)
	if err == nil {
		t.Fatal("删最老段无 ledger 应报起点非创世, got nil")
	}
}

// TestVerifyChain_LedgerTampered_Errors tampers with the ledger's AnchorPrev →
// seedFromPrune rejects it.
func TestVerifyChain_LedgerTampered_Errors(t *testing.T) {
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.jsonl")
	archiveDir := filepath.Join(dir, "archive")
	for i := 0; i < 2; i++ {
		LogAudit(Entry{Tool: "t", LogPath: active})
	}
	segA := filepath.Join(archiveDir, "audit.jsonl.20260101T000000.000000Z.jsonl")
	manualRotateForTest(t, active, archiveDir, "audit.jsonl.20260101T000000.000000Z")
	firstPrevA, lastA, lastNonTxA, entriesA := scanSegmentFile(t, segA)
	os.Remove(segA)
	// AnchorPrev is deliberately written as a wrong value.
	rec := PruneRecord{
		Pruned:        []PrunedSegment{{File: filepath.Base(segA), FirstPrevHash: firstPrevA, LastEntryHash: lastA, LastNonTxHash: lastNonTxA, Entries: entriesA}},
		AnchorPrev:    "deadbeef" + lastA[8:],
		LastNonTxHash: lastNonTxA,
		At:            "2026-01-03T00:00:00+00:00",
	}
	b, _ := encodePruneRecord(rec)
	os.WriteFile(filepath.Join(archiveDir, "pruned.jsonl"), b, 0o640)
	_, err := VerifyChain(active, archiveDir)
	if err == nil {
		t.Fatal("ledger anchor 不符末段 last_entry 应报断链, got nil")
	}
}
