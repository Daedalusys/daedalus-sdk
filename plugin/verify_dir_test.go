// Tests for VerifyDir (installed plugin directory verification): the host's
// verify/list depends on it sharing the verification core with Verify, and this
// file locks that a tampered install directory must be rejected.
package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// installPlugin runs the full build-time install chain: source directory ->
// Pack into a zip -> ExtractZip into the install directory, returning the
// install directory path (the equivalent of /opt/daedalus/plugins/<id>/ in the image).
func installPlugin(t *testing.T, srcDir string) string {
	t.Helper()
	zipPath := filepath.Join(t.TempDir(), "plugin.daedalus")
	if _, err := Pack(srcDir, zipPath); err != nil {
		t.Fatalf("Pack 失败: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "installed")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractZip(zipPath, dest); err != nil {
		t.Fatalf("ExtractZip 失败: %v", err)
	}
	return dest
}

func TestVerifyDir_RoundTrip(t *testing.T) {
	// Given: a plugin directory normally installed by the packager.
	src := writeMinimalPlugin(t, "")
	dest := installPlugin(t, src)

	// When: run VerifyDir on the install directory.
	m, err := VerifyDir(dest)

	// Then: verification passes and the returned manifest is complete.
	if err != nil {
		t.Fatalf("VerifyDir 应通过: %v", err)
	}
	if m.ID != "daedalus.copilot" || m.Executable != "bin/main" {
		t.Errorf("返回 manifest 不符: %+v", m)
	}
}

func TestVerifyDir_Rejections(t *testing.T) {
	tests := []struct {
		name    string
		tamper  func(t *testing.T, dest string)
		wantSub string
	}{
		{
			// Tampered file bytes: same checksum-mismatch error as zip verification.
			name: "file_tampered",
			tamper: func(t *testing.T, dest string) {
				writeFileAt(t, filepath.Join(dest, "share", "notes.txt"), []byte("evil\n"), 0o644)
			},
			wantSub: "checksum 不匹配",
		},
		{
			// Injected extra file: file without digest -> reject (no relaxation).
			name: "extra_file",
			tamper: func(t *testing.T, dest string) {
				writeFileAt(t, filepath.Join(dest, "inject.sh"), []byte("#!/bin/sh\n"), 0o755)
			},
			wantSub: "checksum 缺失",
		},
		{
			// Removed file: digest without file -> also rejected.
			name: "file_removed",
			tamper: func(t *testing.T, dest string) {
				if err := os.Remove(filepath.Join(dest, "share", "notes.txt")); err != nil {
					t.Fatal(err)
				}
			},
			wantSub: "checksum 多余",
		},
		{
			// Lost executable bit: mode&0o111 check matches the zip side.
			name: "exec_bit_lost",
			tamper: func(t *testing.T, dest string) {
				if err := os.Chmod(filepath.Join(dest, "bin", "main"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			wantSub: "缺少可执行位",
		},
		{
			// Symlink planted in the directory: installed directories allow no escape path either.
			name: "symlink_injected",
			tamper: func(t *testing.T, dest string) {
				if err := os.Symlink("/etc/passwd", filepath.Join(dest, "escape")); err != nil {
					t.Fatal(err)
				}
			},
			wantSub: "符号链接",
		},
		{
			// Rewritten manifest (without injected checksums): canonical self-digest must fail.
			name: "manifest_rewritten",
			tamper: func(t *testing.T, dest string) {
				manifest := filepath.Join(dest, ManifestFileName)
				m := validManifest()
				m.Executable = "bin/main"
				// The installed manifest is read-only 0444 (packager mode),
				// so a tamperer (or build accident) must gain write permission first.
				if err := os.Chmod(manifest, 0o644); err != nil {
					t.Fatal(err)
				}
				writeFileAt(t, manifest, []byte(marshalManifestJSON(t, m)), 0o444)
			},
			wantSub: "checksums",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := writeMinimalPlugin(t, "")
			dest := installPlugin(t, src)
			tc.tamper(t, dest)

			_, err := VerifyDir(dest)
			if err == nil {
				t.Fatalf("篡改后 VerifyDir 应失败,却通过了")
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("错误原因 = %q, want 含 %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestVerifyDir_MissingDir(t *testing.T) {
	// Given: the directory does not exist at all (fallback path when the host passes a malformed id).
	_, err := VerifyDir(filepath.Join(t.TempDir(), "nope"))
	if err == nil || !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("应报目录不存在,实得: %v", err)
	}
}
