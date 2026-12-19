package audit

// logaudit_test.go — write side: reverse verification of Go's LogAudit output
// replayed by real Python, chain integrity under concurrent flock, and the
// tail-line backtracking boundaries of get_last_entry_hash.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestLogAudit_PythonReplayReverseVerification is the reverse verification (the
// core gate): Go's LogAudit writes 3 records (CJK, nested, raw-string args),
// then **real Python** recomputes the hashes inline, checks the chain and the
// line format; all assertions must agree.
func TestLogAudit_PythonReplayReverseVerification(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("环境缺少 python3, 跳过反向验证")
	}
	logPath := filepath.Join(t.TempDir(), "go-written.jsonl")

	for _, e := range []Entry{
		{Identity: "cli", Tool: "fs.read_file",
			Args: mustParse(t, `{"文件": "测试", "路径": "/home/用户/x.txt"}`)},
		{Identity: "mcp-client", Tool: "shell_exec",
			Args:    mustParse(t, `{"cmd": "df", "flags": ["-h", "--output=人机"], "n": 3}`),
			Outcome: "denied"},
		{Identity: "cli", Tool: "raw_tool", Args: NewString("不是 JSON { 原文"),
			PolicyVersion: "9.9"},
	} {
		rec, err := LogAudit(Entry{
			Identity:      e.Identity,
			Tool:          e.Tool,
			Args:          e.Args,
			Outcome:       e.Outcome,
			PolicyVersion: e.PolicyVersion,
			LogPath:       logPath,
		})
		if err != nil {
			t.Fatalf("LogAudit(%s) 失败: %v", e.Tool, err)
		}
		if rec.PrevHash == "" || rec.EntryHash == "" {
			t.Fatal("记录哈希字段为空")
		}
	}

	out, err := exec.Command(py, "-c", pythonReplayScript, logPath).CombinedOutput()
	t.Logf("python3 反向验证输出:\n%s", out)
	if err != nil {
		t.Fatalf("Python 重放 Go 产出失败: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "PYTHON REPLAY OK 3") {
		t.Fatalf("Python 重放未见成功标记, 输出: %s", out)
	}
}

func mustParse(t *testing.T, s string) *Value {
	t.Helper()
	v, err := ParseValue(s)
	if err != nil {
		t.Fatalf("测试夹具 JSON 非法: %v", err)
	}
	return v
}

// TestLogAudit_ConcurrentFlockKeepsChainIntact covers the flock race: 20
// concurrent LogAudit calls are all serialized by the exclusive lock, and the
// chain must stay intact (every writer reads the tail line while holding the
// lock).
func TestLogAudit_ConcurrentFlockKeepsChainIntact(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		argsFixture := mustParse(t, fmt.Sprintf(`{"i": %d}`, i))
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := LogAudit(Entry{
				Identity: fmt.Sprintf("agent-%d", i),
				Tool:     "concurrent",
				Args:     argsFixture,
				LogPath:  logPath,
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("并发写入失败: %v", err)
	}
	got, err := Verify(logPath)
	if err != nil {
		t.Fatalf("并发后链校验失败: %v", err)
	}
	if got != n {
		t.Fatalf("链上 %d 条, 期望 %d", got, n)
	}
}

// TestLastEntryHash_EdgeCases aligns the tail-line backtracking semantics with
// get_last_entry_hash.
func TestLastEntryHash_EdgeCases(t *testing.T) {
	t.Run("空文件创世", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty.jsonl")
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if got := lastEntryHash(f); got != GenesisHash {
			t.Fatalf("空文件 prev_hash = %s", got)
		}
	})
	t.Run("尾行非法JSON回退上一有效行", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "mixed.jsonl")
		content := `{"entry_hash": "abc"}

GARBAGE NOT JSON

`
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if got := lastEntryHash(f); got != "abc" {
			t.Fatalf("回退结果 = %q, 期望 abc", got)
		}
	})
	t.Run("无entry_hash键创世", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "nohash.jsonl")
		if err := os.WriteFile(p, []byte(`{"foo": "bar"}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(p, os.O_RDWR, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if got := lastEntryHash(f); got != GenesisHash {
			t.Fatalf("无 entry_hash 文件 prev = %s, 期望创世", got)
		}
	})
}

// pythonReplayScript uses the same formula as the Python integration test: for
// every line Go wrote it recomputes the hash, advances the chain, and checks the
// canonical line form and the timestamp format.
const pythonReplayScript = `
import json, hashlib, re, sys

GEN = "0" * 64
TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{6})?\+00:00$")

with open(sys.argv[1], "r", encoding="utf-8") as f:
    raw_lines = [l for l in f.read().splitlines() if l.strip()]

prev = GEN
for i, raw in enumerate(raw_lines, 1):
    r = json.loads(raw)
    # 1) 行规范形: 整行必须等于 json.dumps(record, sort_keys=True) 原文
    assert raw == json.dumps(r, sort_keys=True), f"line {i}: 行字节不一致"
    # 2) 时间戳形制(Python isoformat 两种分支)
    assert TS.match(r["timestamp"]), f"line {i}: 时间戳形制异常 {r['timestamp']}"
    # 3) 哈希重算(与 audit-log.py 同式)
    args = r["args"]
    args_str = args if isinstance(args, str) else json.dumps(args, sort_keys=True, separators=(",", ":"))
    payload = f"{r['timestamp']}{r['identity']}{r['tool']}{args_str}{r['outcome']}{r['prev_hash']}"
    h = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    assert h == r["entry_hash"], f"line {i}: entry_hash 不一致"
    assert r["prev_hash"] == prev, f"line {i}: 链断裂"
    prev = h

print("PYTHON REPLAY OK", len(raw_lines))
`

// TestLogAudit_FirstAppendAfterRotationSeedsFromTail verifies that when the
// active file is empty after rotation, the first append takes its prev_hash
// from <logPath>.tail (the previous segment's tail hash) instead of
// GenesisHash, keeping the chain continuous across segments.
func TestLogAudit_FirstAppendAfterRotationSeedsFromTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	// Simulate "after rotation": the active file exists but is empty, with a .tail
	// beside it holding the previous segment's tail hash.
	if f, err := os.Create(p); err != nil {
		t.Fatal(err)
	} else if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	const prevTail = "1111111111111111111111111111111111111111111111111111111111111111"
	if err := os.WriteFile(p+".tail", []byte(prevTail+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	rec, err := LogAudit(Entry{Tool: "x", LogPath: p})
	if err != nil {
		t.Fatal(err)
	}
	if rec.PrevHash != prevTail {
		t.Fatalf("空文件首条应从 .tail 播种: prev=%s want %s", rec.PrevHash, prevTail)
	}
	if rec.EntryHash == "" || rec.PrevHash == GenesisHash {
		t.Fatalf("不应退回 GenesisHash")
	}
}

// TestLogAudit_CreatesFileMode0640 verifies that an audit file created inside
// the rotation window is always 0640 and never degrades to 0644 through
// O_CREATE.
func TestLogAudit_CreatesFileMode0640(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	if _, err := LogAudit(Entry{Tool: "x", LogPath: p}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o640 {
		t.Fatalf("新建审计文件权限 = %o, want 640", got)
	}
}

// TestLogAudit_RejectsSymlink verifies O_NOFOLLOW: opening is refused when the
// active path is a symlink, so a "symlink redirection" cannot divert the audit
// elsewhere.
func TestLogAudit_RejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(target, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "audit.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LogAudit(Entry{Tool: "x", LogPath: link}); err == nil {
		t.Fatal("符号链接应被 O_NOFOLLOW 拒绝, got nil")
	}
}

// TestLogAudit_TxBeginAfterRotation_SeedsFromArchiveLastNonTx: when the active
// file is empty after rotation, a new tx begin must take its tx_prev_hash from
// the last non-tx record in the archive (not GenesisHash).
func TestLogAudit_TxBeginAfterRotation_SeedsFromArchiveLastNonTx(t *testing.T) {
	// This case exercises the chain seeding logic, not the real attrs; injecting
	// noop keeps the rotation from leaving FS_APPEND_FL on the active file —
	// otherwise cleanup of t.TempDir under root would fail because a +a file
	// cannot be unlinked.
	// The real attrs path is covered by TestRotate_RealAppendOnlyInode.
	withFakeAttrs(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "audit.jsonl")
	ar := filepath.Join(dir, "archive")
	// Write one non-tx record.
	if _, err := LogAudit(Entry{Tool: "shell", LogPath: p}); err != nil {
		t.Fatal(err)
	}
	// Force a rotation (through Rotate's real path; the produced .tail carries the
	// segment tail info)
	if _, err := Rotate(RotateOptions{LogPath: p, ArchiveDir: ar, Force: true}); err != nil {
		t.Fatal(err)
	}
	// The new active file is empty; write one more tx begin.
	rec, err := LogAudit(Entry{
		Tool: "daedalus_tx_begin", LogPath: p, TxID: "abcdef01", TxStep: 0,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.TxPrevHash == GenesisHash {
		t.Fatalf("tx begin 在轮转后首条应从归档最后非 tx 种子,非 Genesis")
	}
	// It must be the entry_hash of the archive's last record (the archive's only
	// non-tx record)
	if rec.TxPrevHash == "" {
		t.Fatal("tx_prev_hash 不应为空")
	}
	// The whole chain must pass.
	if _, err := VerifyChain(p, ar); err != nil {
		t.Fatalf("跨归档+tx begin 后整链应过, got %v", err)
	}
}
