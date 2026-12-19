package audit

// verifychain.go — whole-chain verification across "active file + archive
// segments + pruned-prefix ledger".
//
// Archive segments are self-describing (each segment's first prev_hash equals
// the previous segment's last entry_hash), so retained segments replay naturally
// along the content chain. The oldest prefix deleted by the retention policy
// has its chain bones written to <archive>/pruned.jsonl; VerifyChain first seeds
// the verifier's prev / lastNonTxHash / inTx / seen from the ledger up to the
// "expected starting point of the first retained segment", then replays the
// retained segments and the active file.
//
// Threat boundary: once a segment outside the retention window is legitimately
// deleted, its hashes can only come from the ledger and can no longer be
// recomputed — deletions, edits or reordering inside the window are detected,
// deletion of the out-of-window prefix is not (the inherent cost of the
// retention policy).

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// PrunedSegment holds the chain bones of one pruned archive segment.
type PrunedSegment struct {
	File          string `json:"file"`
	FirstPrevHash string `json:"first_prev_hash"`
	LastEntryHash string `json:"last_entry_hash"`
	LastNonTxHash string `json:"last_non_tx_hash"`
	Entries       int    `json:"entries"`
}

// InheritedTx is a transaction that appears both in the pruned prefix and in
// the first retained segment; it records that transaction's last in-tx
// entry_hash inside the prefix, so the verifier can seed inTx/seen.
type InheritedTx struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
}

// PruneRecord is one line of pruned.jsonl (one retention prune operation).
type PruneRecord struct {
	Pruned        []PrunedSegment `json:"pruned"`
	AnchorPrev    string          `json:"anchor_prev_hash"` // = last_entry_hash of the pruned prefix's last segment = expected prev of the first retained segment's first record
	LastNonTxHash string          `json:"last_non_tx_hash"` // = last_non_tx_hash of the pruned prefix's last segment
	InheritedTx   []InheritedTx   `json:"inherited_tx"`
	At            string          `json:"at"`
}

// readPruneLedger reads <dir>/pruned.jsonl (missing → nil, nil). A bad line →
// error (the evidence layer tolerates nothing).
func readPruneLedger(dir string) ([]PruneRecord, error) {
	path := filepath.Join(dir, "pruned.jsonl")
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit: 打开 prune 账本失败: %w", err)
	}
	defer f.Close()
	var out []PruneRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxLogLineBytes)
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec PruneRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("audit: prune 账本第 %d 行损坏: %w", lineNo, err)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("audit: 读取 prune 账本失败: %w", err)
	}
	return out, nil
}

// seedFromPrune advances v's state with one prune record up to "the expected
// starting point of the first retained segment".
// It checks the ledger's internal consistency: the first segment's first_prev ==
// v.prev (continuing the previous round), and segments link head to tail.
func (v *verifier) seedFromPrune(rec PruneRecord) error {
	if len(rec.Pruned) == 0 {
		return errors.New("audit: prune 账本记录为空(无 pruned 段)")
	}
	if rec.Pruned[0].FirstPrevHash != v.prev {
		return fmt.Errorf("audit: prune 账本断链: %s first_prev=%s, 期望 %s",
			rec.Pruned[0].File, rec.Pruned[0].FirstPrevHash, v.prev)
	}
	for i := 1; i < len(rec.Pruned); i++ {
		if rec.Pruned[i].FirstPrevHash != rec.Pruned[i-1].LastEntryHash {
			return fmt.Errorf("audit: prune 账本段间断链: %s", rec.Pruned[i].File)
		}
	}
	if rec.Pruned[len(rec.Pruned)-1].LastEntryHash != rec.AnchorPrev {
		return fmt.Errorf("audit: prune 账本 anchor 不符: 末段 last=%s, anchor=%s",
			rec.Pruned[len(rec.Pruned)-1].LastEntryHash, rec.AnchorPrev)
	}
	v.prev = rec.AnchorPrev
	v.lastNonTxHash = rec.LastNonTxHash
	for _, it := range rec.InheritedTx {
		v.inTx[it.ID] = it.Hash
		v.seen[it.ID] = true
	}
	return nil
}

// VerifyChain verifies the whole chain of "active file + all retained segments
// under archiveDir + prune ledger".
// No ledger and no archive segments → equivalent to Verify(activePath)
// (single file, genesis anchor).
func VerifyChain(activePath, archiveDir string) (int, error) {
	if archiveDir == "" {
		archiveDir = filepath.Join(filepath.Dir(activePath), "archive")
	}
	ledger, err := readPruneLedger(archiveDir)
	if err != nil {
		return 0, err
	}
	segs, err := listArchiveSegments(archiveDir, filepath.Base(activePath))
	if err != nil {
		return 0, err
	}
	if len(ledger) == 0 && len(segs) == 0 {
		return Verify(activePath)
	}

	v := newVerifier()
	for _, rec := range ledger {
		if err := v.seedFromPrune(rec); err != nil {
			return v.count, err
		}
	}
	for _, p := range segs {
		rc, err := openSegment(p)
		if err != nil {
			return v.count, err
		}
		_, ferr := v.feed(rc)
		_ = rc.Close()
		if ferr != nil {
			return v.count, fmt.Errorf("audit: 段 %s: %w", filepath.Base(p), ferr)
		}
	}
	f, err := os.Open(activePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// The active file may be missing (just rotated, nothing written
			// yet); the retained segments already replayed are all the evidence.
			return v.count, nil
		}
		return v.count, fmt.Errorf("audit: 打开日志失败: %w", err)
	}
	defer f.Close()
	if _, err := v.feed(f); err != nil {
		return v.count, err
	}
	return v.count, nil
}

// Guarantees that io is used (openSegment returns an io.ReadCloser).
var _ io.Reader = (*os.File)(nil)

// encodePruneRecord serializes one record as a single JSON line (with a
// trailing \n), for retention pruning or tests writing pruned.jsonl.
func encodePruneRecord(rec PruneRecord) ([]byte, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
