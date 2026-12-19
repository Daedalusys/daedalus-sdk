package audit

// genesis_seed_test.go — LogAudit tx genesis seeding:
// while holding the same flock, a tx genesis entry (tx_begin) with "non-empty
// TxID and empty TxPrevHash" automatically seeds tx_prev_hash = the entry_hash
// of the nearest **non-tx** record found walking back (or the 64-zero genesis
// if none). Seeding happens before hash computation → both the tx payload
// extension and the persisted key see the seeded value.
// An explicitly passed TxPrevHash is always honored verbatim (the CLI chains
// apply/rollback steps itself).
//
// Anti-faking discipline: this test pins both "unbounded backtracking" (a begin
// after a 5-record in-tx tail must walk past them and hit the earlier original
// non-tx record) and "verify accepts the whole chain".

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestAudit_TxGenesisSeedInLogAudit pins LogAudit seeding:
//   - original non-tx record → 5 consecutive in-tx records (tx-A) → another
//     begin (tx-B): tx-A's begin (step0, empty prev) seeds with the original
//     non-tx record's hash; tx-B's begin (step0, empty prev) seeds with **the
//     same original non-tx record's hash** (walking past tx-A's 5 in-tx tail
//     records — proof of unbounded backtracking, and both begins can share one
//     genesis);
//   - verify() accepts the whole mixed log.
func TestAudit_TxGenesisSeedInLogAudit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "seed.jsonl")

	// 1) Original non-tx record: every later begin's genesis should point to it.
	orig, err := LogAudit(Entry{Identity: "cli", Tool: "shell_exec",
		Args: mustParse(t, `{"cmd": "df -h"}`), LogPath: p})
	if err != nil {
		t.Fatal(err)
	}

	// 2) tx-A begin (step 0, empty TxPrevHash) → seeding should = orig.EntryHash.
	aBegin, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "daedalus_tx_begin",
		Args: mustParse(t, `{"adapter": "noop"}`), TxID: "a1b2c3d4e5f60718",
		TxStep: 0, LogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	if aBegin.TxPrevHash != orig.EntryHash {
		t.Fatalf("tx-A begin 播种 = %s, 期望原始非 tx 哈希 %s", aBegin.TxPrevHash, orig.EntryHash)
	}

	// 3) Four in-tx steps of tx-A (step 1..4, explicitly chained) — an in-tx
	// tail for the next begin to walk past.
	prev := aBegin.EntryHash
	for step := 1; step <= 4; step++ {
		rec, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "daedalus_tx_apply",
			Args: mustParse(t, `{"op": "apply", "seq": 1}`), TxID: "a1b2c3d4e5f60718",
			TxStep: step, TxPrevHash: prev, LogPath: p})
		if err != nil {
			t.Fatal(err)
		}
		prev = rec.EntryHash
	}

	// 4) Another tx-B begin (step 0, empty TxPrevHash): seeding must walk past
	//    tx-A's 5 in-tx records and hit the earlier original non-tx record —
	//    proof of unbounded backtracking (the old 2-line window would fail here).
	bBegin, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "daedalus_tx_begin",
		Args: mustParse(t, `{"adapter": "noop"}`), TxID: "beefcafe00112233",
		TxStep: 0, LogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	if bBegin.TxPrevHash != orig.EntryHash {
		t.Fatalf("tx-B begin 播种 = %s, 期望越过 5 条 in-tx 后仍指向原始非 tx 哈希 %s",
			bBegin.TxPrevHash, orig.EntryHash)
	}

	// 5) The whole log (1 non-tx + 5 in-tx-A + 1 in-tx-B = 7 records) must pass
	// dual-chain verification.
	if n, err := Verify(p); err != nil || n != 7 {
		t.Fatalf("Verify = (n=%d, err=%v), 期望 7 条全过", n, err)
	}
	// The seeded key really hits disk (not just memory): the last begin line's
	// tx_prev_hash == the original hash.
	v, err := ParseValue(bBegin.Line())
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := v.LookupString("tx_prev_hash"); s != orig.EntryHash {
		t.Fatalf("落盘 tx_prev_hash = %s, 期望 %s", s, orig.EntryHash)
	}
}

// TestAudit_TxExplicitPrevHashHonored pins "explicit prev honored verbatim":
// when a begin carries a non-empty TxPrevHash (even a hash from some other
// valid entry), LogAudit never overwrites it.
func TestAudit_TxExplicitPrevHashHonored(t *testing.T) {
	p := filepath.Join(t.TempDir(), "explicit.jsonl")
	if _, err := LogAudit(Entry{Identity: "cli", Tool: "x", Args: mustParse(t, `{}`), LogPath: p}); err != nil {
		t.Fatal(err)
	}
	manual := strings.Repeat("f", 64)
	rec, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "daedalus_tx_begin",
		Args: mustParse(t, `{}`), TxID: "1234abcd5678ef90", TxStep: 0,
		TxPrevHash: manual, LogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	if rec.TxPrevHash != manual {
		t.Fatalf("显式 TxPrevHash 被覆盖: got %s want %s", rec.TxPrevHash, manual)
	}
}
