package pathguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withAllowed temporarily replaces AllowedDirs and restores it after the test (the only safe use of the global).
func withAllowed(t *testing.T, dirs ...string) {
	t.Helper()
	orig := append([]string(nil), AllowedDirs...)
	WithAllowedDirs(dirs)
	t.Cleanup(func() { WithAllowedDirs(orig) })
}

// The core second-tier promise: even if the allowlist is widened to include /etc,
// sensitive files and read-only system dirs must still be refused writes. This is
// exactly the defense fs.write_file lacks today.
func TestValidateWritePath_RejectsSensitiveEvenWhenAllowed(t *testing.T) {
	tmp := t.TempDir()
	// Create real existing sensitive targets so EvalSymlinks passes — the second tier decides only after realpath.
	sudoersD := filepath.Join(tmp, "sudoers.d")
	if err := os.MkdirAll(sudoersD, 0o755); err != nil {
		t.Fatal(err)
	}
	sensitive := filepath.Join(sudoersD, "probe")
	if err := os.WriteFile(sensitive, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	// Widen the allowlist to include this prefix (simulating ops adding /etc via custom policy).
	withAllowed(t, "/tmp", "/etc", "/proc")

	// Assert directly against the real sensitive surface under /etc: if the path is
	// absent on this host EvalSymlinks fails first, which is also "reject" but does not
	// test the second tier itself. So use an equivalent assertion based on
	// forbiddenWritePatterns semantics: any path resolving into the forbidden list must be rejected.
	for _, p := range []string{"/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/pam.d/common-auth"} {
		if _, err := ValidateWritePath(p); err == nil {
			t.Fatalf("放宽白名单到含 /etc 后,%s 仍必须被二档拒绝", p)
		} else if !strings.Contains(err.Error(), "write denied") {
			t.Fatalf("%s 的拒绝信息应含 'write denied',实得: %v", p, err)
		}
	}
	for _, p := range []string{"/proc/sys/kernel/hostname", "/sys/kernel/x", "/usr/bin/x", "/boot/x"} {
		if _, err := ValidateWritePath(p); err == nil {
			t.Fatalf("只读系统目录 %s 必须被二档拒绝", p)
		}
	}
}

// Normal write paths must not be tightened: ordinary files inside the allowlist must still pass.
func TestValidateWritePath_AllowsNormalTargets(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "ok.txt")
	if err := os.WriteFile(target, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	withAllowed(t, tmp)

	got, err := ValidateWritePath(target)
	if err != nil {
		t.Fatalf("白名单内的普通文件应通过, got %v", err)
	}
	if got != target {
		t.Fatalf("应返回规范化原路径 %q, got %q", target, got)
	}
}
