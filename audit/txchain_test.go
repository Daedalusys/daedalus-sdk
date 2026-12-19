package audit

// txchain_test.go — dual-chain verification:
//   - a clean log of 5 transactions × 2-3 steps of begin/apply/rollback
//     interleaved with non-tx (propose/status/host/shell) records → Verify
//     passes;
//   - tamper class (a) tx_id text / (b) in-tx args: a bare edit (no relinking) →
//     the global chain catches it as a hash mismatch; after a self-consistent
//     relink (global chain complete, old single-chain walk all green) → the
//     named tx chain break is caught — the two chains bite independently;
//   - tamper class (c) tx_begin genesis tx_prev_hash rewritten to another valid
//     hash (self-consistent relink) → named tx chain;
//   - load-bearing proof: swap the tx_prev_hash of two adjacent tx step records
//     + relink globally → singleChainOld (the pre-upgrade algorithm) passes the
//     whole file, while dual-chain Verify must report a named tx break (proving
//     the new assertion is load-bearing, not a tautology);
//   - the golden non-tx byte-level semantics are guarded by the existing
//     TestVerify_GoldenFile and not repeated here;
//   - CLI end-to-end fixture export: see TestAudit_Verify_TxChain_CLI.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Transaction ID constants (hex form matching the tx-id shape; D/E are
// fixture-only, so they stay inline).
const (
	txA        = "aaaa1111bbbb2222"
	txB        = "bbbb2222cccc3333"
	txC        = "cccc3333dddd4444"
	txTampered = "ffff9999eeee8888"
)

// txChainFix is the fixture's mirror tracker following the seeding rule:
// begin genesis = the latest non-tx entry's entry_hash (initial genesis = 64
// zeros), and a step record's tx_prev = the previous entry_hash of the same
// tx. Verify's read side must be the inverse of this write-side algorithm → a
// clean log always passes.
type txChainFix struct {
	t       *testing.T
	path    string
	lastNon string            // write-side mirror of lastNonTxHash
	inTx    map[string]string // txID -> latest entry_hash of that tx
	next    map[string]int    // txID -> tx_step of the next record
	recs    []*Record         // records in on-disk line order (index = line number - 1)
}

func newChainFix(t *testing.T, path string) *txChainFix {
	return &txChainFix{t: t, path: path, lastNon: GenesisHash, inTx: map[string]string{}, next: map[string]int{}}
}

func (c *txChainFix) log(e Entry) *Record {
	c.t.Helper()
	e.LogPath = c.path
	rec, err := LogAudit(e)
	if err != nil {
		c.t.Fatalf("LogAudit(%s) 失败: %v", e.Tool, err)
	}
	if e.TxID == "" {
		c.lastNon = rec.EntryHash
	} else {
		c.inTx[e.TxID] = rec.EntryHash
		c.next[e.TxID] = e.TxStep + 1
	}
	c.recs = append(c.recs, rec)
	return rec
}

// nonTx appends one non-tx entry (propose/status/host/shell class, TxID always
// empty).
func (c *txChainFix) nonTx(identity, tool, args string) {
	c.log(Entry{Identity: identity, Tool: tool, Args: mustParse(c.t, args)})
}

// begin appends a tx_begin (step 0, genesis = current lastNonTxHash) and
// returns the persisted record.
func (c *txChainFix) begin(txID, args string) *Record {
	return c.log(Entry{Identity: "daedalus-tx", Tool: "tx_begin", Args: mustParse(c.t, args),
		TxID: txID, TxStep: 0, TxPrevHash: c.lastNon})
}

// step appends a later in-tx step (apply/rollback, TxStep increments per tx).
func (c *txChainFix) step(txID, tool, args string) *Record {
	return c.log(Entry{Identity: "daedalus-tx", Tool: tool, Args: mustParse(c.t, args),
		TxID: txID, TxStep: c.next[txID], TxPrevHash: c.inTx[txID]})
}

// buildMainFixture is the main fixture layout (1-based line numbers are fixed;
// tamper tests locate lines by number):
//
//	 1 propose(non-tx)  2 A.begin  3 A.apply  4 A.rollback  5 status(non-tx)
//	 6 B.begin  7 C.begin(shares genesis h5 with B, pinning "two begins can share one genesis")
//	 8 B.apply  9 C.apply 10 C.rollback 11 host_list(non-tx)
//	12 D.begin 13 D.apply 14 shell_exec(non-tx) 15 E.begin 16 E.apply 17 E.rollback
func buildMainFixture(t *testing.T, path string) *txChainFix {
	t.Helper()
	c := newChainFix(t, path)
	c.nonTx("copilot", "propose", `{"cmd": "df -h"}`)
	c.begin(txA, `{"adapter": "service.set"}`)
	c.step(txA, "tx_apply", `{"op": "apply", "seq": 1}`)
	c.step(txA, "tx_rollback", `{"op": "rollback", "seq": 2}`)
	c.nonTx("daedalus-tx", "daedalus_tx_status", fmt.Sprintf(`{"tx_id": %q}`, txA))
	c.begin(txB, `{"adapter": "service.set", "unit": "nginx"}`)
	c.begin(txC, `{"adapter": "service.set", "unit": "redis"}`)
	c.step(txB, "tx_apply", `{"op": "apply", "seq": 1}`)
	c.step(txC, "tx_apply", `{"op": "apply", "seq": 1}`)
	c.step(txC, "tx_rollback", `{"op": "rollback", "seq": 2}`)
	c.nonTx("daedalus-host", "host_list", `{}`)
	c.begin("dddd4444eeee5555", `{"adapter": "service.set", "unit": "sshd"}`)
	c.step("dddd4444eeee5555", "tx_apply", `{"op": "apply", "seq": 1}`)
	c.nonTx("cli", "shell_exec", `{"cmd": "free"}`)
	c.begin("eeee5555ffff6666", `{"adapter": "service.set", "unit": "cron"}`)
	c.step("eeee5555ffff6666", "tx_apply", `{"op": "apply", "seq": 1}`)
	c.step("eeee5555ffff6666", "tx_rollback", `{"op": "rollback", "seq": 2}`)
	return c
}

// buildSwapFixture is the small fixture for the swap load-bearing proof (5
// lines): 1 propose(non-tx) / 2 A.begin / 3 B.begin / 4 A.apply / 5 B.apply.
// The two begins A/B share genesis h1 (valid), and 4/5's tx_prev point to h2/h3
// respectively → they can be swapped.
func buildSwapFixture(t *testing.T, path string) *txChainFix {
	t.Helper()
	c := newChainFix(t, path)
	c.nonTx("cli", "propose", `{"cmd": "df"}`)
	c.begin(txA, `{"unit": "a"}`)
	c.begin(txB, `{"unit": "b"}`)
	c.step(txA, "tx_apply", `{"seq": 1}`)
	c.step(txB, "tx_apply", `{"seq": 1}`)
	return c
}

// swapTamper applies "swap the two tx steps' tx_prev_hash + self-consistent
// relink" to buildSwapFixture's output: line 4 points at B's begin hash and
// line 5 at A's, with payload/entry_hash/global prev all recomputed
// self-consistently. The fixture args differ → the two begin hashes must
// differ → the swap is distinguishable (asserted as a backstop).
func swapTamper(t *testing.T, c *txChainFix) {
	hA, hB := c.recs[1].EntryHash, c.recs[2].EntryHash // the two begins on lines 2 and 3
	if hA == hB {
		t.Fatal("夹具失效: 两 begin 哈希相同, 互换无区分度")
	}
	rewrite(t, c.path, 4, func(no int, r Record) Record {
		if no == 4 {
			r.TxPrevHash = hB
		} else {
			r.TxPrevHash = hA
		}
		return r
	})
}

// logLines returns the log lines with blank lines removed (fixtures in this
// file have no blank lines, so index+1 is the on-disk line number).
func logLines(data []byte) []string {
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// rewrite applies "self-consistent tamper + global relink" from line `from`
// on: mk rewrites the target line's payload, and every later line's prev_hash
// hangs off the previous line's new entry_hash while its entry_hash is
// recomputed from the payload (tx fields kept verbatim → in-tx cross references
// are freed from the tampered point). The resulting log is fully valid for the
// **old single chain** (hashes self-consistent + global prev_hash progression
// holds); only the dual chain's tx_prev assertion can see through it.
func rewrite(t *testing.T, path string, from int, mk func(lineNo int, r Record) Record) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := logLines(data)
	prev := GenesisHash
	out := make([]string, 0, len(lines))
	for i, line := range lines {
		no := i + 1
		rec, ok := recordFromValue(mustParse(t, line))
		if !ok {
			t.Fatalf("重写第 %d 行: recordFromValue 拒绝", no)
		}
		if no >= from {
			rec = mk(no, rec)
			rec.PrevHash = prev
			rec.EntryHash = ComputeEntryHashRecord(rec)
		}
		out = append(out, rec.Line())
		prev = rec.EntryHash
	}
	if err := os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// singleChainOld replicates the old single-chain walk from before the dual
// chain: global prev_hash progression + entry_hash recomputation (keeping the tx
// payload dispatch), but **never** asserting tx_prev_hash. Used for the
// load-bearing proof: on a self-consistently tampered log the old chain is all
// green while the new dual chain must report a named tx break — this assertion
// runs before Verify, so if the old chain already fails, the "slipped through"
// premise does not hold and the test turns red on the spot.
func singleChainOld(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prev := GenesisHash
	for i, line := range logLines(data) {
		rec, ok := recordFromValue(mustParse(t, line))
		if !ok || rec.PrevHash != prev || ComputeEntryHashRecord(rec) != rec.EntryHash {
			t.Fatalf("旧链本应全绿: 第 %d 行", i+1)
		}
		prev = rec.EntryHash
	}
}

// namedBreakMsg pins the named diagnostic format (line number, tx id, step).
func namedBreakMsg(lineNo int, txID string, step int) string {
	return fmt.Sprintf("第 %d 行 tx %s step %d 链断裂", lineNo, txID, step)
}

// evilArgsRewrite rewrites line 3 (A.apply) of the main fixture's args —
// shared by the args tamper class.
func evilArgsRewrite(t *testing.T) func(no int, r Record, c *txChainFix) Record {
	return func(no int, r Record, _ *txChainFix) Record {
		if no == 3 {
			r.Args = mustParse(t, `{"op": "evi!", "seq": 1}`)
		}
		return r
	}
}

// relinkFn is the tamper rewriter: rewrites a record by line number (lines it
// does not target are returned unchanged).
type relinkFn = func(no int, r Record, c *txChainFix) Record

// relinkCase is one self-consistent-relink tamper class: relink from line
// `from`, mk rewrites the target line, want is the named diagnostic.
type relinkCase struct {
	name string
	from int
	mk   relinkFn
	want string
}

// expectTxBreak requires the old chain to be all green first (the load-bearing
// premise, preventing a tautology) → dual-chain Verify must report the named tx
// break.
func expectTxBreak(t *testing.T, p, want string) {
	singleChainOld(t, p)
	if _, err := Verify(p); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("双链应报 %q, 实得 %v", want, err)
	}
}

// relinkAndExpectTxBreak asserts the named tx break after a self-consistent
// relink. The log stays at c.path for reuse by the CLI end-to-end test.
func relinkAndExpectTxBreak(t *testing.T, c *txChainFix, tc relinkCase) {
	rewrite(t, c.path, tc.from, func(no int, r Record) Record { return tc.mk(no, r, c) })
	expectTxBreak(t, c.path, tc.want)
}

// replaceInLine does a string replacement on line lineNo of the file (a bare
// tamper without relinking → the hash must mismatch).
func replaceInLine(t *testing.T, path string, lineNo int, old, new string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	got := strings.Replace(lines[lineNo-1], old, new, 1)
	if got == lines[lineNo-1] {
		t.Fatalf("第 %d 行未含 %q, 篡改未生效", lineNo, old)
	}
	lines[lineNo-1] = got
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAudit_Verify_TxChain(t *testing.T) {
	t.Run("干净5事务日志全过", func(t *testing.T) {
		c := buildMainFixture(t, filepath.Join(t.TempDir(), "chain.jsonl"))
		if n, err := Verify(c.path); err != nil || n != 17 {
			t.Fatalf("干净夹具应通过 17 条, 实得 n=%d err=%v", n, err)
		}
	})

	// Bare tamper (entry_hash untouched): both tx_id and args join the hash
	// payload → the global chain catches it as a hash mismatch.
	for _, tc := range []struct{ name, old, nw string }{
		{"tx_id", fmt.Sprintf(`"tx_id": %q`, txA), fmt.Sprintf(`"tx_id": %q`, txTampered)},
		{"in-tx_args", `"op": "apply"`, `"op": "evi!"`},
	} {
		t.Run("篡改"+tc.name+"_全局链以哈希不符捕获", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "chain.jsonl")
			buildMainFixture(t, p)
			replaceInLine(t, p, 3, tc.old, tc.nw)
			if _, err := Verify(p); err == nil || !strings.Contains(err.Error(), "第 3 行哈希不符") {
				t.Fatalf("裸改 %s 应致第 3 行哈希不符(全局链), 实得 %v", tc.name, err)
			}
		})
	}

	// After a self-consistent relink (global chain complete, old chain all
	// green), the dual chain must report a named tx chain break for each:
	//  tx_id rewritten → new id seen for the first time, the genesis assertion
	//    compares against lastNonTxHash (h1) and the recorded h2 mismatches;
	//  args rewritten → the next step of the same tx (line 4, rollback) still
	//    references the pre-tamper A.apply hash;
	//  begin genesis rewritten to line 2's (A.begin) valid hash → C.begin's
	//    first-sighting genesis assertion mismatches (expects h5).
	for _, tc := range []relinkCase{
		{"tx_id", 3, func(no int, r Record, _ *txChainFix) Record {
			if no == 3 {
				r.TxID = txTampered
			}
			return r
		}, namedBreakMsg(3, txTampered, 1)},
		{"in-tx_args", 3, evilArgsRewrite(t), namedBreakMsg(4, txA, 2)},
		{"begin创世有效错值", 7, func(no int, r Record, c *txChainFix) Record {
			if no == 7 {
				r.TxPrevHash = c.recs[1].EntryHash
			}
			return r
		}, namedBreakMsg(7, txC, 0)},
	} {
		t.Run("篡改"+tc.name+"_自洽重链后具名tx链捕获", func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "chain.jsonl")
			relinkAndExpectTxBreak(t, buildMainFixture(t, p), tc)
		})
	}

	t.Run("互换tx_prev_hash_旧链漏网新链必获", func(t *testing.T) {
		c := buildSwapFixture(t, filepath.Join(t.TempDir(), "swap.jsonl"))
		swapTamper(t, c) // the whole file passes the old single chain — only the dual chain's tx assertion sees through it (the new assertion is load-bearing)
		expectTxBreak(t, c.path, namedBreakMsg(4, txA, 1))
	})
}

// TestAudit_Verify_TxChain_CLI exports three fixtures only when
// DAEDALUS_TX_FIXTURE=<dir> is set (a clean 17-line main log / swap-tampered /
// self-consistently relinked args-tampered), for bash to assert the real CLI's
// exit codes 0/1 and the named diagnostics; under normal go test it is skipped
// and stays off the CI critical path.
func TestAudit_Verify_TxChain_CLI(t *testing.T) {
	dir := os.Getenv("DAEDALUS_TX_FIXTURE")
	if dir == "" {
		t.Skip("未设置 DAEDALUS_TX_FIXTURE, 跳过 CLI 夹具导出")
	}
	buildMainFixture(t, filepath.Join(dir, "clean.jsonl"))
	swapTamper(t, buildSwapFixture(t, filepath.Join(dir, "swap.jsonl")))
	relinkAndExpectTxBreak(t, buildMainFixture(t, filepath.Join(dir, "args.jsonl")),
		relinkCase{from: 3, mk: evilArgsRewrite(t), want: namedBreakMsg(4, txA, 2)})
}
