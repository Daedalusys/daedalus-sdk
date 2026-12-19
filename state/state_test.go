// Package state tests: all isolated via t.Setenv(DAEDALUS_STATE_PATH, temp dir), never
// touching the real /var/lib/daedalus. The one exception is the fallback test, which
// verifies dirs' resolution chain landing at $HOME when env/system candidates are
// unwritable; its fixture carries a root DAC bypass skip guard.
package state

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Daedalusys/daedalus-sdk/dirs"
)

var baseTime = time.Date(2026, 9, 6, 12, 0, 0, 0, time.UTC)

// newStateFile pins the state file to a private temp dir for tests (env override is the first chain candidate).
func newStateFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state.jsonl")
	t.Setenv(dirs.EnvStatePath, p)
	return p
}

// mustLog writes one service observation; helpers may be called from concurrent goroutines,
// so use Errorf (not Fatalf), with failures caught by later assertions.
func mustLog(t *testing.T, kind, name string, at time.Time, payload string) {
	t.Helper()
	err := Log(StateEntry{Kind: kind, Name: name, ObservedAt: at, Payload: json.RawMessage(payload)})
	if err != nil {
		t.Errorf("Log(%s/%s) 失败: %v", kind, name, err)
	}
}

func TestState_DefaultPathDelegatesEnv(t *testing.T) {
	// Given: env override points at a temp file. When: DefaultPath. Then: pass through dirs.StateFile() verbatim.
	p := newStateFile(t)
	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath 报错: %v", err)
	}
	if got != p {
		t.Fatalf("DefaultPath 应透传 env 路径 %q,实得 %q", p, got)
	}
}

func TestState_RoundTrip(t *testing.T) {
	newStateFile(t)
	// Given: append 5 observations in ascending time order.
	want := make([]StateEntry, 0, 5)
	for i := 0; i < 5; i++ {
		e := StateEntry{
			Kind: "service", Name: fmt.Sprintf("u%d.service", i),
			ObservedAt: baseTime.Add(time.Duration(i) * time.Second),
			Payload:    json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)),
		}
		mustLog(t, e.Kind, e.Name, e.ObservedAt, string(e.Payload))
		want = append(want, e)
	}

	// When: zero-value since reads everything.
	got, err := Read(time.Time{})
	if err != nil {
		t.Fatalf("Read 报错: %v", err)
	}

	// Then: count, fields, and ObservedAt ascending order match one by one.
	if len(got) != 5 {
		t.Fatalf("应读到 5 条,实得 %d", len(got))
	}
	for i := range want {
		if got[i].Kind != want[i].Kind || got[i].Name != want[i].Name {
			t.Fatalf("第 %d 条键值不符: %+v vs %+v", i, got[i], want[i])
		}
		if !got[i].ObservedAt.Equal(want[i].ObservedAt) {
			t.Fatalf("第 %d 条 ObservedAt 不符: %v vs %v", i, got[i].ObservedAt, want[i].ObservedAt)
		}
		if string(got[i].Payload) != string(want[i].Payload) {
			t.Fatalf("第 %d 条载荷不符: %s vs %s", i, got[i].Payload, want[i].Payload)
		}
		if i > 0 && got[i].ObservedAt.Before(got[i-1].ObservedAt) {
			t.Fatalf("读回顺序未按 ObservedAt 递增: 第 %d 条 %v", i, got[i].ObservedAt)
		}
	}
}

func TestState_LogLineShape(t *testing.T) {
	p := newStateFile(t)
	// Given: non-UTC timezone + nanoseconds + payload with HTML-sensitive characters.
	loc := time.FixedZone("CST", 8*60*60)
	at := time.Date(2026, 9, 6, 12, 5, 6, 123456789, loc)
	mustLog(t, "service", "x.service", at, `{"tag":"<b>&","i": 1}`)

	// Then: single line = compact JSON + \n; ObservedAt normalized to UTC RFC3339Nano;
	// payload compact and without secondary HTML escaping (SetEscapeHTML(false)).
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读原始文件失败: %v", err)
	}
	want := `{"kind":"service","name":"x.service","observed_at":"2026-09-06T04:05:06.123456789Z","payload":{"tag":"<b>&","i":1}}` + "\n"
	if string(raw) != want {
		t.Fatalf("落盘行不符:\n实得 %q\n期望 %q", string(raw), want)
	}
}

func TestState_ReadSince(t *testing.T) {
	newStateFile(t)
	for i := 0; i < 5; i++ {
		mustLog(t, "service", fmt.Sprintf("u%d.service", i), baseTime.Add(time.Duration(i)*time.Second), `{}`)
	}

	// Given: since = 3rd entry (t+2s). When: Read(since).
	got, err := Read(baseTime.Add(2 * time.Second))
	if err != nil {
		t.Fatalf("Read 报错: %v", err)
	}

	// Then: >= since is inclusive, filtered result is u2..u4, 3 entries.
	if len(got) != 3 || got[0].Name != "u2.service" {
		t.Fatalf("since 过滤结果不符: %d 条,首条 %+v", len(got), got)
	}
}

func TestState_LatestByKindNewestWins(t *testing.T) {
	newStateFile(t)
	// Given: append-only out-of-order fixture — a observed twice (later is newer), b once,
	// package/a shares name with a under a different kind (must not interfere).
	mustLog(t, "service", "a.service", baseTime, `{"v":1}`)
	mustLog(t, "service", "b.service", baseTime.Add(time.Second), `{"v":1}`)
	mustLog(t, "package", "a.service", baseTime.Add(2*time.Second), `{"v":9}`)
	mustLog(t, "service", "a.service", baseTime.Add(3*time.Second), `{"v":2}`)

	got, err := LatestByKind("service")
	if err != nil {
		t.Fatalf("LatestByKind 报错: %v", err)
	}
	// Then: keep newest per Name, sorted lexically by name, package entry absent.
	if len(got) != 2 || got[0].Name != "a.service" || got[1].Name != "b.service" {
		t.Fatalf("结果集不符: %+v", got)
	}
	if string(got[0].Payload) != `{"v":2}` || !got[0].ObservedAt.Equal(baseTime.Add(3*time.Second)) {
		t.Fatalf("a.service 未取最新观测: %+v", got[0])
	}

	empty, err := LatestByKind("nonexistent")
	if err != nil || len(empty) != 0 {
		t.Fatalf("未知 kind 应返回空,实得 %d 条, err=%v", len(empty), err)
	}
}

func TestState_TolerantReaderSkipsMalformed(t *testing.T) {
	p := newStateFile(t)
	mustLog(t, "service", "ok1", baseTime, `{}`)
	// Given: inject every kind of bad line in the middle of the file (invalid JSON /
	// truncated object / empty line / valid JSON non-object / wrong time field type);
	// all must be tolerated and skipped.
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("追加夹具失败: %v", err)
	}
	for _, junk := range []string{
		"not-json\n",
		`{"kind":"broken` + "\n", // truncated object (newline-delimited)
		"\n",                     // empty line
		"[1,2]\n",                // valid JSON, non-object
		`{"kind":"svc","observed_at":"nope"}` + "\n", // wrong field type
	} {
		if _, err := f.WriteString(junk); err != nil {
			t.Fatalf("写入夹具失败: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("关闭夹具失败: %v", err)
	}
	mustLog(t, "service", "ok2", baseTime.Add(time.Second), `{}`)
	// Final line valid but **without trailing newline** (EOF-delimited; ReadBytes EOF branch).
	tail, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("追加末行夹具失败: %v", err)
	}
	if _, err := tail.WriteString(`{"kind":"service","name":"ok-tail","observed_at":"2026-09-06T12:00:00Z","payload":{}}`); err != nil {
		t.Fatalf("追加末行夹具失败: %v", err)
	}
	if err := tail.Close(); err != nil {
		t.Fatalf("关闭末行夹具失败: %v", err)
	}

	// When: tolerant read. Then: only the 3 valid entries present, in order.
	got, err := Read(time.Time{})
	if err != nil {
		t.Fatalf("单行损坏绝不应让 Read 报错: %v", err)
	}
	if len(got) != 3 || got[0].Name != "ok1" || got[1].Name != "ok2" || got[2].Name != "ok-tail" {
		names := make([]string, 0, len(got))
		for _, e := range got {
			names = append(names, e.Name)
		}
		t.Fatalf("容错读取结果不符: %v", names)
	}
}

// systemStateUsable probes whether the host system-state candidate (/var/lib/daedalus)
// is writable. On a normal non-root host it must be false; if writable, the fallback
// fixture is invalid → caller skips.
func systemStateUsable() bool {
	dir := filepath.Dir(dirs.StateSystemFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".daedalus-state-probe-*")
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(f.Name())
	return true
}

func TestState_FallbackToHomeWhenPrimaryUnwritable(t *testing.T) {
	// Given: root bypasses DAC (chmod fixture ineffective) → skip; host system-state candidate unexpectedly writable → skip.
	if os.Geteuid() == 0 {
		t.Skip("root 绕过 DAC 权限位,不可写夹具不适用")
	}
	if systemStateUsable() {
		t.Skip("/var/lib/daedalus 在本宿主可写,fallback 前提不成立")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	ro := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(ro, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ro, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ro, 0o700) }) // restore perms so TempDir cleanup can remove it
	// env primary candidate exists but parent dir unwritable → dirs chain probes system candidate (unwritable) → lands at $HOME.
	t.Setenv(dirs.EnvStatePath, filepath.Join(ro, "state.jsonl"))

	// When: path resolution + one real write and read back.
	want := filepath.Join(home, dirs.StateHomeRel)
	got, err := DefaultPath()
	if err != nil {
		t.Fatalf("DefaultPath 报错: %v", err)
	}
	if got != want {
		t.Fatalf("应兜底到 $HOME 路径 %q,实得 %q", want, got)
	}
	mustLog(t, "service", "fb.service", baseTime, `{}`)
	entries, err := Read(time.Time{})
	if err != nil {
		t.Fatalf("Read 报错: %v", err)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("状态文件应已落在 $HOME: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("兜底路径应可读写回 1 条,实得 %d", len(entries))
	}
}

func TestState_ConcurrentWrites(t *testing.T) {
	p := newStateFile(t)
	// Given: 10 goroutines concurrently Log distinct entries (flock LOCK_EX serializes writes).
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			mustLog(t, "service", fmt.Sprintf("c%d.service", i),
				baseTime.Add(time.Duration(i)*time.Millisecond), fmt.Sprintf(`{"g":%d}`, i))
		}(i)
	}
	wg.Wait()

	// Then: all 10 entries present, no loss, no interleaved corrupt lines (flock no-lost-write proof).
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("读文件失败: %v", err)
	}
	if n := strings.Count(string(raw), "\n"); n != 10 {
		t.Fatalf("文件应恰有 10 行,实得 %d(存在交错/丢失写)", n)
	}
	entries, err := Read(time.Time{})
	if err != nil {
		t.Fatalf("Read 报错: %v", err)
	}
	if len(entries) != 10 {
		t.Fatalf("应读到全部 10 条,实得 %d", len(entries))
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name, "c") || !strings.HasSuffix(e.Name, ".service") || seen[e.Name] {
			t.Fatalf("出现意外/重复条目: %+v", e)
		}
		seen[e.Name] = true
	}
}

func stEntry(i int) StateEntry {
	return StateEntry{
		Kind:       "k",
		Name:       fmt.Sprintf("n%d", i),
		ObservedAt: time.Now(),
		Payload:    json.RawMessage(`{"x":"y"}`),
	}
}

// TestStateLog_RotatesAndReadCrossesGenerations deterministically triggers one rotation
// (rename to .1 once size>cap), then verifies Read spans .1 + active continuously,
// with no "written but unreadable" window.
func TestStateLog_RotatesAndReadCrossesGenerations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")
	t.Setenv("DAEDALUS_STATE_PATH", path)
	SetMaxSizeBytes(0) // reset to default large threshold (4 entries do not trigger)
	t.Cleanup(func() { SetMaxSizeBytes(0) })

	for i := 0; i < 4; i++ {
		if err := Log(stEntry(i)); err != nil {
			t.Fatal(err)
		}
	}
	SetMaxSizeBytes(1) // next write triggers rotation
	if err := Log(stEntry(4)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(prevGenPath(path)); err != nil {
		t.Fatalf(".1 应存在: %v", err)
	}
	entries, err := Read(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 5 {
		t.Fatalf("want 5 跨代, got %d", len(entries))
	}
}

// TestStateRead_ActiveMissingWithPrevGen: when active is missing (just-rotated window) and
// .1 exists, Read degrades to reading only .1 and does not return empty (avoids a drift false positive).
func TestStateRead_ActiveMissingWithPrevGen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.jsonl")
	t.Setenv("DAEDALUS_STATE_PATH", path)
	if err := Log(stEntry(0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, prevGenPath(path)); err != nil {
		t.Fatal(err)
	}
	entries, err := Read(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("活跃缺失时应从 .1 读到 1 条, got %d", len(entries))
	}
}
