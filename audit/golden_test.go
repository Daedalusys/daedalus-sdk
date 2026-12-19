package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goldenFile = "testdata/golden.jsonl"

// sha256Hex is an independent reference implementation (for test assertions
// only).
func sha256Hex(t *testing.T, payload string) string {
	t.Helper()
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// readGolden returns the non-empty lines of the golden file.
func readGolden(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", goldenFile, err)
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// TestGolden_ReplayEachEntryHash replays the golden vectors one by one:
// Go's ComputeEntryHash(timestamp, identity, tool, args_str, outcome, prev_hash)
// must equal the entry_hash in the file byte for byte; it also asserts that
// re-serializing the whole line yields identical bytes.
func TestGolden_ReplayEachEntryHash(t *testing.T) {
	lines := readGolden(t)
	if len(lines) < 10 {
		t.Fatalf("金样至少 10 条, 实得 %d", len(lines))
	}
	for i, line := range lines {
		v, err := ParseValue(line)
		if err != nil {
			t.Fatalf("第 %d 行解析失败: %v", i+1, err)
		}
		ts, _ := v.LookupString("timestamp")
		id, _ := v.LookupString("identity")
		tool, _ := v.LookupString("tool")
		outcome, _ := v.LookupString("outcome")
		prev, _ := v.LookupString("prev_hash")
		wantHash, _ := v.LookupString("entry_hash")
		args, ok := v.Lookup("args")
		if !ok {
			t.Fatalf("第 %d 行缺 args", i+1)
		}
		got := ComputeEntryHash(ts, id, tool, args.ArgsString(), outcome, prev)
		if got != wantHash {
			t.Fatalf("第 %d 行 entry_hash 不符:\n  python=%s\n  go    =%s\n  args_str=%s",
				i+1, wantHash, got, args.ArgsString())
		}
		// The whole line (default separators, sort_keys) must be byte-identical
		// to the Python original → proof that the serializer is compatible.
		if re := encodeValue(v, modeLine).String(); re != line {
			t.Fatalf("第 %d 行重序列化不符:\n  文件=%s\n  Go  =%s", i+1, line, re)
		}
	}
}

// TestGolden_HashChainContinuity asserts the prev_hash progression and the
// "0"*64 genesis.
func TestGolden_HashChainContinuity(t *testing.T) {
	lines := readGolden(t)
	prev := GenesisHash
	for i, line := range lines {
		v, err := ParseValue(line)
		if err != nil {
			t.Fatal(err)
		}
		gotPrev, _ := v.LookupString("prev_hash")
		entryHash, _ := v.LookupString("entry_hash")
		if gotPrev != prev {
			t.Fatalf("第 %d 行链断裂: prev_hash=%s 期望=%s", i+1, gotPrev, prev)
		}
		prev = entryHash
	}
}

// TestVerify_GoldenFile is the end-to-end check: Verify passes on the whole
// golden chain and reports the right record count.
func TestVerify_GoldenFile(t *testing.T) {
	n, err := Verify(goldenFile)
	if err != nil {
		t.Fatalf("Verify(golden) 失败: %v", err)
	}
	if want := len(readGolden(t)); n != want {
		t.Fatalf("Verify 报告 %d 条, 期望 %d", n, want)
	}
}

// TestVerify_DetectsTamperAndChainBreak: a tampered field and a cut link must
// both raise an error.
func TestVerify_DetectsTamperAndChainBreak(t *testing.T) {
	t.Run("篡改第2行outcome", func(t *testing.T) {
		p := copyGoldenToTemp(t)
		data, _ := os.ReadFile(p)
		lines := strings.Split(string(data), "\n")
		lines[1] = strings.Replace(lines[1], `"outcome": "success"`, `"outcome": "denied"`, 1)
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(p); err == nil || !strings.Contains(err.Error(), "第 2 行") {
			t.Fatalf("应报第 2 行哈希不符, 实得 %v", err)
		}
	})
	t.Run("删除首行致链断裂", func(t *testing.T) {
		p := copyGoldenToTemp(t)
		data, _ := os.ReadFile(p)
		rest := strings.SplitN(string(data), "\n", 2)[1]
		if err := os.WriteFile(p, []byte(rest), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(p); err == nil || !strings.Contains(err.Error(), "链断裂") {
			t.Fatalf("应报链断裂, 实得 %v", err)
		}
	})
}

func copyGoldenToTemp(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "seeded.jsonl")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestGolden_HashComparisonTable prints a per-record comparison table of the
// Python-produced entry_hash and the Go-recomputed value (covering at least 3
// records, including a CJK line) as a visual cross-check of the evidence chain.
func TestGolden_HashComparisonTable(t *testing.T) {
	for i, line := range readGolden(t) {
		v, err := ParseValue(line)
		if err != nil {
			t.Fatal(err)
		}
		ts, _ := v.LookupString("timestamp")
		id, _ := v.LookupString("identity")
		tool, _ := v.LookupString("tool")
		outcome, _ := v.LookupString("outcome")
		prev, _ := v.LookupString("prev_hash")
		pyHash, _ := v.LookupString("entry_hash")
		args, _ := v.Lookup("args")
		goHash := ComputeEntryHash(ts, id, tool, args.ArgsString(), outcome, prev)
		t.Logf("#%-2d tool=%-14s identity=%-10s\n    python: %s\n    go    : %s\n    match : %v",
			i+1, tool, id, pyHash, goHash, pyHash == goHash)
		if pyHash != goHash {
			t.Fatalf("第 %d 行两侧哈希不一致", i+1)
		}
	}
}
