package audit

// lastnontxrecord_test.go — unbounded backtracking: when an arbitrarily long
// in-tx segment hangs off the tail, lastNonTxRecord must keep widening the
// window until it hits the nearest non-tx record before it (the old 2-line
// window of lastEntryHash sees only the tail tx lines on this fixture → this
// test is the regression guard against that mis-specification).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastNonTxRecord_UnboundedWalkPastLongTxTail(t *testing.T) {
	// Unbounded-backtracking fixture: the tail carries **5 consecutive in-tx
	// records** (each with ~1200 bytes of args, >4096 in total, spanning several
	// backtrack chunks) — the old 2-line window of lastEntryHash sees only the
	// last two tx lines and must return the genesis; lastNonTxRecord has to
	// keep widening the window until it hits the non-tx record before them.
	p := filepath.Join(t.TempDir(), "mixed.jsonl")
	big := strings.Repeat("x", 1200)
	if _, err := LogAudit(Entry{Identity: "cli", Tool: "early", Args: mustParse(t, `{}`), LogPath: p}); err != nil {
		t.Fatal(err)
	}
	want, err := LogAudit(Entry{Identity: "cli", Tool: "lastNonTx",
		Args: mustParse(t, `{"k": "v"}`), Outcome: "denied", LogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	for step := 0; step <= 4; step++ {
		if _, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "tx_apply",
			Args: mustParse(t, `{"blob": "`+big+`"}`), TxID: "cafe0000cafe0001",
			TxStep: step, TxPrevHash: strings.Repeat("a", 64), LogPath: p}); err != nil {
			t.Fatal(err)
		}
	}
	// Precondition self-check: the 5 tx tail lines together must exceed one
	// backtrack chunk, otherwise this test cannot pin "unbounded".
	txTail := 5 * (1200 + 100)
	if txTail <= tailChunkSize {
		t.Fatal("夹具尾部 tx 段未超过 tailChunkSize, 无法证明无界回溯")
	}

	f, err := os.OpenFile(p, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, ok, err := lastNonTxRecord(f)
	if err != nil {
		t.Fatalf("lastNonTxRecord 报错: %v", err)
	}
	if !ok {
		t.Fatal("lastNonTxRecord 未找到非 tx 记录(回溯被尾部 tx 段耗尽 → 无界性失效)")
	}
	if got.EntryHash != want.EntryHash || got.Tool != "lastNonTx" || got.Outcome != "denied" {
		t.Fatalf("回溯返回错记录: tool=%s outcome=%s hash=%s, 期望 lastNonTx/denied/%s",
			got.Tool, got.Outcome, got.EntryHash, want.EntryHash)
	}
}

func TestLastNonTxRecord_ExhaustsToGenesisFalse(t *testing.T) {
	// BOE reached with no tx record anywhere: both an empty file and a
	// "pure tx file" must return (zero value, false, nil), which the caller
	// (daedalus-tx begin) replaces with the 64-zero genesis.
	t.Run("空文件", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty.jsonl")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if rec, ok, err := lastNonTxRecord(f); err != nil || ok || rec != (Record{}) {
			t.Fatalf("空文件 = (%+v, %v, %v), 期望 (零值, false, nil)", rec, ok, err)
		}
	})
	t.Run("全tx日志", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "alltx.jsonl")
		for step := 0; step < 3; step++ {
			if _, err := LogAudit(Entry{Identity: "daedalus-tx", Tool: "tx_apply",
				Args: mustParse(t, `{}`), TxID: "beef0000beef0002", TxStep: step,
				TxPrevHash: strings.Repeat("b", 64), LogPath: p}); err != nil {
				t.Fatal(err)
			}
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, ok, err := lastNonTxRecord(f); err != nil || ok {
			t.Fatalf("纯 tx 日志 = (ok=%v, err=%v), 期望 (false, nil)", ok, err)
		}
	})
}
