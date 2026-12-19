package audit

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// requiredFields are the fields a valid record must contain and must carry as
// strings (args is handled separately: any JSON type is valid).
var requiredFields = []string{
	"timestamp", "identity", "tool", "policy_version",
	"outcome", "prev_hash", "entry_hash",
}

// segSeg holds the stats and boundary hashes of one segment (single file or
// archive segment).
type segSeg struct {
	FirstPrev string // prev_hash of the first record ("" for an empty segment)
	Last      string // entry_hash of the last record ("" for an empty segment)
	LastNonTx string // entry_hash of the last non-tx record ("" if none)
	Entries   int
}

// verifier is the single-pass hash-chain state machine shared across segments.
// The four walkers prev / lastNonTxHash / inTx / seen carry over between
// segments so "active file + archive segments" replay as one continuous chain.
type verifier struct {
	prev          string
	lastNonTxHash string
	inTx          map[string]string
	seen          map[string]bool
	count         int
}

// newVerifier returns the genesis state (prev = lastNonTxHash = GenesisHash).
func newVerifier() *verifier {
	return &verifier{
		prev:          GenesisHash,
		lastNonTxHash: GenesisHash,
		inTx:          map[string]string{},
		seen:          map[string]bool{},
	}
}

// feed reads all of r (one segment), verifies it line by line while advancing
// v's state, and returns this segment's stats.
//
// Semantics (stricter than the append path's get_last_entry_hash, as befits the
// evidence layer):
//  1. per line: skip blank lines; any non-empty line that is unparseable or
//     missing fields or has a mistyped field → report corruption;
//  2. each record's prev_hash must equal v.prev (carried across segments);
//  3. each record's entry_hash must equal the hash recomputed from the
//     payloadFor payload (tamper evidence);
//  4. dual chain: in-tx records also follow a per-tx chain; the tx_prev_hash of
//     a tx's first sighting must equal v.lastNonTxHash's snapshot, and later
//     records of the same tx must equal that tx's previous entry_hash.
//
// Line numbers are 1-based within the segment (the file line number under the
// single-file Verify); a cross-segment caller adds the segment name to errors.
// An empty segment (no valid lines) returns the zero segSeg.
func (v *verifier) feed(r io.Reader) (segSeg, error) {
	var seg segSeg
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024) // an audit line may carry long args; cap 4 MiB
	for lineNo := 1; sc.Scan(); lineNo++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		val, perr := ParseValue(line)
		if perr != nil {
			return seg, fmt.Errorf("audit: 第 %d 行损坏: 非法 JSON", lineNo)
		}
		if !val.IsObject() {
			return seg, fmt.Errorf("audit: 第 %d 行损坏: 记录不是 JSON 对象", lineNo)
		}
		fields := make(map[string]string, len(requiredFields))
		for _, name := range requiredFields {
			s, ok := val.LookupString(name)
			if !ok {
				return seg, fmt.Errorf("audit: 第 %d 行损坏: 字段 %s 缺失或非字符串", lineNo, name)
			}
			fields[name] = s
		}
		args, ok := val.Lookup("args")
		if !ok {
			return seg, fmt.Errorf("audit: 第 %d 行损坏: 字段 args 缺失", lineNo)
		}
		if fields["prev_hash"] != v.prev {
			return seg, fmt.Errorf(
				"audit: 第 %d 行链断裂: prev_hash=%s, 期望 %s", lineNo, fields["prev_hash"], v.prev)
		}
		// Hash dispatch + record-form readback: non-tx lines take the original
		// 6-arg constant path (golden bytes unchanged); in-tx lines take the
		// record form so tx_id/tx_step/tx_prev_hash enter the recomputation
		// (tampering becomes visible).
		var rec Record
		isTx := false
		var recomputed string
		if txID, ok := val.LookupString("tx_id"); ok && txID != "" {
			r, ok := recordFromValue(val)
			if !ok {
				return seg, fmt.Errorf("audit: 第 %d 行损坏: in-tx 记录字段不完整或 tx_step 非整数", lineNo)
			}
			rec, isTx = r, true
			recomputed = ComputeEntryHashRecord(r)
		} else {
			recomputed = ComputeEntryHash(
				fields["timestamp"], fields["identity"], fields["tool"],
				args.ArgsString(), fields["outcome"], fields["prev_hash"])
		}
		if recomputed != fields["entry_hash"] {
			return seg, fmt.Errorf(
				"audit: 第 %d 行哈希不符: entry_hash=%s, 重算=%s", lineNo, fields["entry_hash"], recomputed)
		}
		// Tx chain assertion: check the chain first, then refresh all four
		// walkers together once everything passes.
		if isTx {
			wantTx := v.lastNonTxHash
			if v.seen[rec.TxID] {
				wantTx = v.inTx[rec.TxID]
			}
			if rec.TxPrevHash != wantTx {
				return seg, fmt.Errorf(
					"audit: 第 %d 行 tx %s step %d 链断裂: tx_prev_hash=%s, 期望 %s",
					lineNo, rec.TxID, rec.TxStep, rec.TxPrevHash, wantTx)
			}
		}
		if seg.Entries == 0 {
			seg.FirstPrev = fields["prev_hash"]
		}
		seg.Last = fields["entry_hash"]
		if isTx {
			v.inTx[rec.TxID] = fields["entry_hash"]
			v.seen[rec.TxID] = true
		} else {
			v.lastNonTxHash = fields["entry_hash"]
			seg.LastNonTx = fields["entry_hash"]
		}
		v.prev = fields["entry_hash"]
		v.count++
		seg.Entries++
	}
	if err := sc.Err(); err != nil {
		return seg, fmt.Errorf("audit: 读取日志失败: %w", err)
	}
	return seg, nil
}

// Verify recomputes the whole hash chain of logPath; it is the integrity-proof
// entry point of the evidence boundary.
// Single-file semantics: the first valid record's prev_hash must be GenesisHash.
// Returns the number of verified records; any failure returns an error carrying
// the line number.
func Verify(logPath string) (int, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return 0, fmt.Errorf("audit: 打开日志失败: %w", err)
	}
	defer f.Close()
	v := newVerifier()
	if _, err := v.feed(f); err != nil {
		return v.count, err
	}
	return v.count, nil
}
