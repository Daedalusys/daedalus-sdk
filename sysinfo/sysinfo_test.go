// sysinfo behavior tests: file-read root redirected to testdata, command execution and
// disk usage fully injected, for deterministic assertions without rpm/dnf/ip on dev machines.
package sysinfo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// testRoot returns the absolute path of the named root under testdata (e.g. "root", "emptyroot").
func testRoot(t *testing.T, name string) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("无法定位本测试文件")
	}
	p := filepath.Join(filepath.Dir(thisFile), "testdata", name)
	return p
}

// fakeExec records calls and returns scripted results (repeats the last step after exhaustion).
type fakeExec struct {
	calls [][]string
	steps []fakeStep
	idx   int
}

type fakeStep struct {
	stdout, stderr string
	code           int
	err            error
}

func (f *fakeExec) run(_ context.Context, name string, args []string) (string, string, int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	s := f.steps[f.idx]
	if f.idx < len(f.steps)-1 {
		f.idx++
	}
	return s.stdout, s.stderr, s.code, s.err
}

func (f *fakeExec) wantCommands(t *testing.T, want ...[]string) {
	t.Helper()
	if !slices.EqualFunc(f.calls, want, slices.Equal) {
		t.Errorf("调用序列 = %v,\nwant       %v", f.calls, want)
	}
}

// —— os_release ——

func TestOSRelease_ParsesQuotesCommentsAndSkipsMalformed(t *testing.T) {
	svc := NewService(nil, testRoot(t, "root"), nil)
	got := svc.OSRelease()

	wants := map[string]string{
		"NAME":           "Daedalus OS",
		"VERSION":        "0.1.0 (beta)", // double quotes stripped
		"ID":             "daedalus",     // unquoted left as-is
		"ID_LIKE":        "almalinux fedora",
		"VERSION_ID":     "42",
		"BUILD_ID":       "single-quoted", // single quotes stripped
		"PRETTY_NAME":    "Daedalus OS 0.1.0",
		"NOQUOTE":        "simple",
		"EMPTY":          "",
		"DANGLING_QUOTE": "",     // dangling single quote: Python v[1:-1] slices to empty (quirk replicated verbatim)
		"ANSI_COLOR":     "0;35", // unquoted value with ';' is not this tool's responsibility
	}
	for k, want := range wants {
		if got[k] != want {
			t.Errorf("%s = %q, want %q", k, got[k], want)
		}
	}
	// Comment lines and lines without '=' must be skipped.
	if _, ok := got["#"]; ok {
		t.Error("注释行未被跳过")
	}
	for k := range got {
		if strings.HasPrefix(k, "这一行") {
			t.Errorf("无等号行未被跳过: key=%q", k)
		}
	}
	if _, ok := got["error"]; ok {
		t.Errorf("正常样本不应有 error 键: %v", got["error"])
	}
}

func TestOSRelease_NoTargetReturnsErrorKey(t *testing.T) {
	svc := NewService(nil, testRoot(t, "emptyroot"), nil)
	got := svc.OSRelease()
	// Error string matches Python verbatim.
	if want := "Neither /etc/os-release nor /usr/lib/os-release found"; got["error"] != want {
		t.Errorf("error = %v, want %q", got["error"], want)
	}
	if len(got) != 1 {
		t.Errorf("error 之外不应有其他键: %v", got)
	}
}

func TestOSRelease_FallsBackToUsrLib(t *testing.T) {
	root := t.TempDir()
	mkdirUsrLibRelease(t, root)
	svc := NewService(nil, root, nil)
	got := svc.OSRelease()
	if got["ID"] != "fallback-os" {
		t.Errorf("未回退到 /usr/lib/os-release: %v", got)
	}
}

// mkdirUsrLibRelease creates only /usr/lib/os-release under the given root (no /etc version).
func mkdirUsrLibRelease(t *testing.T, root string) {
	t.Helper()
	dir := filepath.Join(root, "usr", "lib")
	if err := writeFile(dir, "os-release", "ID=fallback-os\nNAME=\"Fallback\"\n"); err != nil {
		t.Fatal(err)
	}
}

func writeFile(dir, name, content string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
}

// —— hardware_info ——

func TestHardwareInfo_CpuMemoryDiskFromInjectedFixtures(t *testing.T) {
	fakeDisk := func(path string) (DiskUsage, error) {
		if path != "/" {
			t.Errorf("磁盘统计路径 = %q, want %q", path, "/")
		}
		return DiskUsage{
			Total: 100 * 1024 * 1024 * 1024, // exactly 100 GiB
			Used:  31.25 * 1024 * 1024 * 1024,
			Free:  68.75 * 1024 * 1024 * 1024,
		}, nil
	}
	svc := NewService(nil, testRoot(t, "root"), fakeDisk)
	got := svc.HardwareInfo()

	cpu, ok := got["cpu"].(map[string]any)
	if !ok {
		t.Fatalf("cpu 结构异常: %T", got["cpu"])
	}
	// First model name wins; "processor" lines count cores (testdata has 3 processors).
	if cpu["model"] != "Fake Test CPU @ 3.50GHz" || cpu["cores"] != 3 {
		t.Errorf("cpu = %v, want model=Fake Test CPU @ 3.50GHz cores=3", cpu)
	}

	mem, ok := got["memory"].(map[string]any)
	if !ok {
		t.Fatalf("memory 结构异常: %T", got["memory"])
	}
	// Five-key allowlist; Buffers/SwapCached/Dirty/HugePages_Total must be filtered out.
	wantKeys := []string{"MemAvailable", "MemFree", "MemTotal", "SwapFree", "SwapTotal"}
	keys := make([]string, 0, len(mem))
	for k := range mem {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, wantKeys) {
		t.Errorf("memory 键集 = %v, want %v", keys, wantKeys)
	}
	if mem["MemTotal"] != "16384000 kB" {
		t.Errorf("MemTotal = %v, want %q", mem["MemTotal"], "16384000 kB")
	}

	disk, ok := got["disk"].(map[string]any)
	if !ok {
		t.Fatalf("disk 结构异常: %T", got["disk"])
	}
	if disk["path"] != "/" ||
		disk["total_bytes"] != int64(100*1024*1024*1024) ||
		disk["used_bytes"] != int64(31.25*1024*1024*1024) ||
		disk["free_bytes"] != int64(68.75*1024*1024*1024) ||
		disk["total_gb"] != 100.0 || disk["used_gb"] != 31.25 || disk["free_gb"] != 68.75 {
		t.Errorf("disk = %v, want path=/ + 上面注入值的字节/GB 双形态", disk)
	}
}

func TestHardwareInfo_MissingProcFilesYieldErrorKeys(t *testing.T) {
	svc := NewService(nil, testRoot(t, "emptyroot"), okDisk(0, 0, 0))
	got := svc.HardwareInfo()
	cpu := got["cpu"].(map[string]any)
	mem := got["memory"].(map[string]any)
	// Error text matches Python verbatim.
	if cpu["error"] != "/proc/cpuinfo not available" {
		t.Errorf("cpu.error = %v", cpu["error"])
	}
	if mem["error"] != "/proc/meminfo not available" {
		t.Errorf("memory.error = %v", mem["error"])
	}
}

func TestHardwareInfo_DiskErrorIsolated(t *testing.T) {
	// Disk failure only taints the disk sub-dict; cpu/memory proceed as usual (matches Python's local except).
	svc := NewService(nil, testRoot(t, "root"), func(string) (DiskUsage, error) {
		return DiskUsage{}, errors.New("statfs /: no such file or directory")
	})
	got := svc.HardwareInfo()
	disk := got["disk"].(map[string]any)
	if _, ok := disk["error"]; !ok {
		t.Errorf("disk 应含 error 键: %v", disk)
	}
	cpu := got["cpu"].(map[string]any)
	if cpu["model"] != "Fake Test CPU @ 3.50GHz" {
		t.Errorf("disk 失败串扰 cpu: %v", cpu)
	}
}

func TestRound2_BankerSemantics(t *testing.T) {
	// Compare point by point with CPython round(x, 2) (including binary-error quirks).
	cases := []struct{ in, want float64 }{
		{2.675, 2.67}, // double is really 2.67499... → rounds down
		{2.125, 2.12}, // exactly .5 → even
		{2.135, 2.13}, // double is 2.134999999...978 → down (CPython measured 2.13)
		{0.125, 0.12}, // .5 with even lower digit
		{0.135, 0.14},
		{100.0, 100.0},
		{31.25499999, 31.25},
	}
	for _, tc := range cases {
		if got := round2(tc.in); got != tc.want {
			t.Errorf("round2(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// okDisk returns a constant usage injection (zero disk means all zeros).
func okDisk(total, used, free int64) DiskUsageFunc {
	return func(string) (DiskUsage, error) {
		return DiskUsage{Total: total, Used: used, Free: free}, nil
	}
}

// —— network_status ——

func TestNetworkStatus_JsonLevelHit(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{{stdout: `[{"ifname":"lo","addr_info":[]}]`, code: 0}}}
	svc := NewService(fe.run, testRoot(t, "root"), nil)
	got := svc.NetworkStatus(context.Background())
	if _, ok := got["error"]; ok {
		t.Fatalf("不应出错: %v", got)
	}
	list, ok := got["interfaces"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("interfaces 结构异常: %v", got["interfaces"])
	}
	if m := list[0].(map[string]any); m["ifname"] != "lo" {
		t.Errorf("interfaces[0] = %v", m)
	}
	fe.wantCommands(t, []string{"ip", "-j", "addr", "show"}) // hit stops the fallback; no level 2/3
}

func TestNetworkStatus_JsonDecodeFailFallsToRawText(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{
		{stdout: "not json at all", code: 0}, // JSONDecodeError → pass
		{stdout: "1: lo: <LOOPBACK>\n", code: 0},
	}}
	svc := NewService(fe.run, testRoot(t, "emptyroot"), nil)
	got := svc.NetworkStatus(context.Background())
	if want := "1: lo: <LOOPBACK>"; got["raw_output"] != want {
		t.Errorf("raw_output = %v, want %q", got["raw_output"], want)
	}
	if _, ok := got["interfaces"]; ok {
		t.Error("raw 回退层不应有 interfaces 键")
	}
	fe.wantCommands(t,
		[]string{"ip", "-j", "addr", "show"},
		[]string{"ip", "addr", "show"},
	)
}

func TestNetworkStatus_SpawnErrorFallsThroughAllLevels(t *testing.T) {
	// Level-1 "command not found" exception (except pass) → level 2 also fails → level 3 /proc/net/dev.
	fe := &fakeExec{steps: []fakeStep{{err: errors.New(`exec: "ip": executable file not found in $PATH`)}}}
	svc := NewService(fe.run, testRoot(t, "root"), nil)
	got := svc.NetworkStatus(context.Background())
	if _, ok := got["error"]; ok {
		t.Fatalf("应回退到 /proc/net/dev 而非报错: %v", got)
	}
	// All three fallback levels occur: two ip calls then lands on the testdata sample.
	fe.wantCommands(t,
		[]string{"ip", "-j", "addr", "show"},
		[]string{"ip", "addr", "show"},
	)
	// Column positions: rx=stats[0], tx=stats[8]; veth-short has fewer columns so tx defaults to 0.
	ifaces := got["interfaces"].(map[string]any)
	lo := ifaces["lo"].(map[string]any)
	if lo["rx_bytes"] != int64(11111) || lo["tx_bytes"] != int64(22222) {
		t.Errorf("lo = %v, want rx=11111 tx=22222", lo)
	}
	eth := ifaces["eth0"].(map[string]any)
	if eth["rx_bytes"] != int64(3333333333) || eth["tx_bytes"] != int64(4444444444) {
		t.Errorf("eth0 = %v", eth)
	}
	short := ifaces["veth-short"].(map[string]any)
	if short["rx_bytes"] != int64(999) || short["tx_bytes"] != int64(0) {
		t.Errorf("veth-short = %v, want rx=999 tx=0", short)
	}
}

func TestNetworkStatus_NonZeroIpExitFallsToProcNetDev(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{
		{stderr: "RTNETLINK answers: Operation not permitted", code: 2},
		{stderr: "RTNETLINK answers: Operation not permitted", code: 2},
	}}
	svc := NewService(fe.run, testRoot(t, "root"), nil)
	got := svc.NetworkStatus(context.Background())
	if _, ok := got["interfaces"].(map[string]any); !ok {
		t.Fatalf("非零退出应逐级回退到 /proc/net/dev: %v", got)
	}
}

func TestNetworkStatus_AllLevelsFailYieldsSentinelError(t *testing.T) {
	fe := &fakeExec{steps: []fakeStep{{code: 127, stderr: "command not found"}}}
	svc := NewService(fe.run, testRoot(t, "emptyroot"), nil)
	got := svc.NetworkStatus(context.Background())
	// Fallback error string matches Python verbatim.
	if want := "Unable to determine network status"; got["error"] != want {
		t.Errorf("error = %v, want %q", got["error"], want)
	}
}

func TestNetworkStatus_BadIntInNetDevYieldsPrefixedError(t *testing.T) {
	root := t.TempDir()
	body := "Inter-| Receive | Transmit\n face |bytes |bytes\n bad0: not-a-number 1 2 3 4 5 6 7 8\n"
	if err := os.MkdirAll(filepath.Join(root, "proc", "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc", "net", "dev"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fe := &fakeExec{steps: []fakeStep{{err: execNotFound}}}
	svc := NewService(fe.run, root, nil)
	got := svc.NetworkStatus(context.Background())
	// Go equivalent wrapper of f"Failed reading /proc/net/dev: {e}".
	msg, _ := got["error"].(string)
	if !strings.HasPrefix(msg, "Failed reading /proc/net/dev: ") {
		t.Errorf("坏整数 error = %q, want 前缀 %q", msg, "Failed reading /proc/net/dev: ")
	}
}

var execNotFound = errors.New(`exec: "ip": executable file not found in $PATH`)
