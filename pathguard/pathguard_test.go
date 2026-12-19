// Table-driven tests for package pathguard: pin path validation semantics case by case (this package is authoritative).
package pathguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAllowedDirs pins the allowlist constant contents and order (any drift requires changing this test first).
func TestAllowedDirs(t *testing.T) {
	want := []string{"/home", "/var/log", "/tmp"}
	if len(AllowedDirs) != len(want) {
		t.Fatalf("ALLOWED_DIRS 数量漂移: got %d, want %d (%v)", len(AllowedDirs), len(want), AllowedDirs)
	}
	for i := range want {
		if AllowedDirs[i] != want[i] {
			t.Errorf("ALLOWED_DIRS[%d] = %q, want %q", i, AllowedDirs[i], want[i])
		}
	}
}

// TestNormalizePath covers lexical normalization (dotdot pop, dropping empty
// segments and '.'; pop on empty stack is a no-op and never crosses root).
func TestNormalizePath(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"/home/./foo", "/home/foo"},
		{"/home/bar/../foo", "/home/foo"},
		{"/tmp//a///b", "/tmp/a/b"},
		{"/home/../etc/shadow", "/etc/shadow"},
		{"/a/b/../../c", "/c"},
		{"/a/../../b", "/b"},
		{"/tmp", "/tmp"},
		{"/tmp/", "/tmp"},
		{"/", "/"},
		{"/..", "/"},
	}
	for _, tc := range tests {
		if got := normalizePath(tc.in); got != tc.want {
			t.Errorf("normalizePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidatePath_Rejections(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		wantError string // substring the error message must contain
	}{
		{"空字符串", "", "non-empty string"},
		{"空字节", "/tmp/a\x00b", "null bytes are forbidden"},
		{"相对路径", "etc/passwd", "only absolute paths are permitted"},
		{"点开头相对路径", "./tmp/x", "only absolute paths are permitted"},
		{"dotdot 穿越到 /etc", "/home/../etc/shadow", "outside allowed directories"},
		{"dotdot 穿越到根", "/tmp/../../etc/passwd", "outside allowed directories"},
		// Prefix matching requires a '/' boundary: /home2 is not a child of /home.
		{"home2 前缀边界", "/home2", "outside allowed directories"},
		{"home2 深层", "/home2/x/y", "outside allowed directories"},
		{"tmp2 前缀边界", "/tmp2", "outside allowed directories"},
		{"var 本身不在白名单", "/var", "outside allowed directories"},
		{"var/logx 前缀边界", "/var/logx", "outside allowed directories"},
		{"proc 不在 fs 白名单", "/proc/self/cmdline", "outside allowed directories"},
		{"系统目录", "/etc/passwd", "outside allowed directories"},
		{"根目录", "/", "outside allowed directories"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Both write branches must execute the same rules (TS ignores _write).
			for _, write := range []bool{false, true} {
				got, err := ValidatePath(tc.path, write)
				if err == nil {
					t.Fatalf("ValidatePath(%q, write=%v) 意外成功: %q", tc.path, write, got)
				}
				if !strings.Contains(err.Error(), tc.wantError) {
					t.Errorf("ValidatePath(%q, write=%v) 错误消息 %q 不含 %q", tc.path, write, err, tc.wantError)
				}
			}
		})
	}
}

func TestValidatePath_AllowlistAccess(t *testing.T) {
	// Host fact premise: /tmp and /var/log are real directories (/var/log/daedalus is lexical only).
	requireRealPath(t, "/tmp", "/tmp")
	requireRealPath(t, "/var/log", "/var/log")

	tests := []struct {
		name string
		path string
		want string // expected canonical return value
	}{
		{"tmp 精确匹配", "/tmp", "/tmp"},
		{"home 精确匹配", "/home", "/home"},
		{"var/log 精确匹配", "/var/log", "/var/log"},
		{"var/log 子路径", "/var/log/daedalus/audit.jsonl", "/var/log/daedalus/audit.jsonl"},
		{"点段规范化", "/tmp/./x", "/tmp/x"},
		{"白名单内 dotdot", "/tmp/a/../b", "/tmp/b"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidatePath(tc.path, false)
			if err != nil {
				t.Fatalf("ValidatePath(%q) 失败: %v", tc.path, err)
			}
			if got != tc.want {
				t.Errorf("ValidatePath(%q) = %q, want %q", tc.path, got, tc.want)
			}
		})
	}
}

// TestValidatePath_SymlinkEscape verifies symlink resolution blocks two escapes:
//  1. link target exists (/etc/shadow);
//  2. link target leaf does not exist (/etc/daedalus_missing) — only step-by-step
//     parent resolution detects the escape; pure lexical normalization would let it through.
func TestValidatePath_SymlinkEscape(t *testing.T) {
	base := mustMkdirTempUnderTmp(t)
	link := filepath.Join(base, "escape")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}

	for _, path := range []string{link + "/shadow", link + "/daedalus_missing_target"} {
		got, err := ValidatePath(path, true)
		if err == nil {
			t.Errorf("symlink 逃逸 %q 被放行(解析为 %q)", path, got)
			continue
		}
		if !strings.Contains(err.Error(), "outside allowed directories") {
			t.Errorf("symlink 逃逸 %q 错误消息异常: %v", path, err)
		}
	}
}

// TestValidatePath_SymlinkInsideAllowlist: legitimate symlinks inside the allowlist must pass.
func TestValidatePath_SymlinkInsideAllowlist(t *testing.T) {
	base := mustMkdirTempUnderTmp(t)
	realFile := filepath.Join(base, "real.txt")
	if err := os.WriteFile(realFile, []byte("hi"), 0o644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}
	link := filepath.Join(base, "link.txt")
	if err := os.Symlink(realFile, link); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}
	got, err := ValidatePath(link, false)
	if err != nil {
		t.Fatalf("白名单内符号链接被误拒: %v", err)
	}
	if got != realFile {
		t.Errorf("ValidatePath(%q) = %q, want 解析后 %q", link, got, realFile)
	}
}

// TestValidatePath_MissingNestedWrite verifies the write_file fallback for a path whose
// whole chain is missing: when deep parent dirs do not exist, lexically normalize and
// allow if still inside the allowlist.
func TestValidatePath_MissingNestedWrite(t *testing.T) {
	base := mustMkdirTempUnderTmp(t)
	deep := filepath.Join(base, "missing", "deeper", "newfile.txt")
	got, err := ValidatePath(deep, true)
	if err != nil {
		t.Fatalf("不存在的白名单内路径被误拒: %v", err)
	}
	if got != deep {
		t.Errorf("ValidatePath(%q) = %q, want %q", deep, got, deep)
	}
}

// TestValidateWritePath_RejectsProc verifies writes to the /proc pseudo filesystem are rejected.
func TestValidateWritePath_RejectsProc(t *testing.T) {
	got, err := ValidateWritePath("/proc/self/cmdline")
	if err == nil {
		t.Fatalf("写入 /proc/self/cmdline 被放行(解析为 %q)", got)
	}
	if !strings.Contains(err.Error(), "read-only system dir") {
		t.Errorf("错误消息应指出只读系统目录,实得: %v", err)
	}
}

// TestValidateWritePath_RejectsEtcShadow verifies writes to sensitive files under /etc
// are rejected. (/etc as a whole is in the read-only system dir list, so defense in
// depth hits it before forbiddenWritePatterns; both achieve the "reject" security goal.)
func TestValidateWritePath_RejectsEtcShadow(t *testing.T) {
	got, err := ValidateWritePath("/etc/shadow")
	if err == nil {
		t.Fatalf("写入 /etc/shadow 被放行(解析为 %q)", got)
	}
	if !strings.Contains(err.Error(), "write denied") {
		t.Errorf("错误消息应含 write denied,实得: %v", err)
	}
}

// TestValidateWritePath_ForbiddenPatternsIndependent verifies forbiddenWritePatterns
// works independently of readOnlySystemDirs: temporarily empty the read-only list and
// set AllowedDirs to /etc to simulate "allowlist misconfigured wider", /etc/shadow must
// still be rejected at the forbiddenWritePatterns layer.
func TestValidateWritePath_ForbiddenPatternsIndependent(t *testing.T) {
	savedRO := readOnlySystemDirs
	savedAllowed := AllowedDirs
	readOnlySystemDirs = nil
	AllowedDirs = []string{"/etc"}
	t.Cleanup(func() {
		readOnlySystemDirs = savedRO
		AllowedDirs = savedAllowed
	})

	got, err := ValidateWritePath("/etc/shadow")
	if err == nil {
		t.Fatalf("白名单放宽后 /etc/shadow 仍应被 forbiddenWritePatterns 拒绝,实得放行 %q", got)
	}
	if !strings.Contains(err.Error(), "forbidden write") {
		t.Errorf("错误消息应指出 forbidden write,实得: %v", err)
	}
}

// TestValidateWritePath_RejectsSymlinkEscape verifies a symlink inside the allowlist
// pointing to a sensitive file is rejected (write paths force full realpath resolution,
// landing on /etc/shadow).
func TestValidateWritePath_RejectsSymlinkEscape(t *testing.T) {
	base := mustMkdirTempUnderTmp(t)
	link := filepath.Join(base, "escape-shadow")
	if err := os.Symlink("/etc/shadow", link); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}
	got, err := ValidateWritePath(link)
	if err == nil {
		t.Fatalf("symlink 逃逸 %q 被放行(解析为 %q)", link, got)
	}
	if !strings.Contains(err.Error(), "write denied") {
		t.Errorf("symlink 逃逸错误消息异常: %v", err)
	}
}

// TestValidateWritePath_RejectsNonexistentTarget verifies write paths require full
// realpath: a missing leaf (with missing parent) must be rejected, no lexical fallback.
func TestValidateWritePath_RejectsNonexistentTarget(t *testing.T) {
	got, err := ValidateWritePath("/home/pathguard_missing_parent_zzz/file.txt")
	if err == nil {
		t.Fatalf("不存在的写目标被放行(解析为 %q)", got)
	}
	if !strings.Contains(err.Error(), "cannot resolve realpath") {
		t.Errorf("错误消息应指出 realpath 无法解析,实得: %v", err)
	}
}

// TestValidateWritePath_AllowsWhitelistedTarget verifies a real existing file under /tmp is writable.
func TestValidateWritePath_AllowsWhitelistedTarget(t *testing.T) {
	f, err := os.CreateTemp("/tmp", "pathguard-write-*")
	if err != nil {
		t.Fatalf("创建 /tmp 临时文件失败: %v", err)
	}
	name := f.Name()
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(name) })

	got, err := ValidateWritePath(name)
	if err != nil {
		t.Fatalf("白名单内真实文件被误拒: %v", err)
	}
	want, _ := filepath.EvalSymlinks(name)
	if got != want {
		t.Errorf("ValidateWritePath(%q) = %q, want %q", name, got, want)
	}
}

// TestValidateWritePath_AllowsAllowedDirSubpath verifies an allowlisted dir itself and
// its subpaths pass when they really exist.
func TestValidateWritePath_AllowsAllowedDirSubpath(t *testing.T) {
	requireRealPath(t, "/home", "/home")
	got, err := ValidateWritePath("/home")
	if err != nil {
		t.Fatalf("白名单目录 /home 被误拒: %v", err)
	}
	if got != "/home" {
		t.Errorf("ValidateWritePath(/home) = %q, want /home", got)
	}
}

// requireRealPath pins a host realpath fact and skips when unmet (rather than a false failure).
func requireRealPath(t *testing.T, p, want string) {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Skipf("无法解析 %s: %v", p, err)
	}
	if r != want {
		t.Skipf("%s 不是真实目录(realpath=%s),跳过依赖该事实的用例", p, r)
	}
}

// mustMkdirTempUnderTmp creates a temp dir under /tmp (an fs allowlist dir) and registers cleanup.
func mustMkdirTempUnderTmp(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pathguard-test-*")
	if err != nil {
		t.Fatalf("创建 /tmp 临时目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}
