// Adversarial integrity tests for verify.go: checksum tampering (file bytes or
// digest values), zip bomb limits, and bidirectional entry-set vs checksums-set
// mismatch. Malicious zip builders live in the same package's test files.
package plugin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tamper rewrites entry name in a packed zip to content (leaving the rest
// unchanged), simulating tampering in transit or at rest.
func tamper(t *testing.T, zipPath, name string, content []byte) {
	t.Helper()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		hdr := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		hdr.SetMode(f.Mode())
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if f.Name == name {
			if _, err := w.Write(content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, rc); err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestVerify_ChecksumTamper proves tamper detection is real (not always-green):
//   - changed file bytes -> entry digest mismatch;
//   - changed digest value in the manifest -> manifest self-digest mismatch;
//   - checksum declaring a missing entry -> rejected.
func TestVerify_ChecksumTamper(t *testing.T) {
	src := writeMinimalPlugin(t, "")
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	if _, err := Pack(src, zipPath); err != nil {
		t.Fatal(err)
	}

	t.Run("文件内容被篡改", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "pkg.zip")
		if _, err := Pack(src, p); err != nil {
			t.Fatal(err)
		}
		tamper(t, p, "bin/main", []byte("#!/bin/sh\necho backdoor\n"))
		_, err := Verify(p, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "checksum 不匹配") ||
			!strings.Contains(err.Error(), "bin/main") {
			t.Fatalf("篡改未被发现: %v", err)
		}
	})

	t.Run("manifest 摘要值被篡改", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "pkg.zip")
		if _, err := Pack(src, p); err != nil {
			t.Fatal(err)
		}
		// Read the in-package manifest, flip the last hex digit of one digest, and rewrite the archive.
		zr, err := zip.OpenReader(p)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		for _, f := range zr.File {
			if f.Name == ManifestFileName {
				rc, _ := f.Open()
				raw, err = io.ReadAll(rc)
				rc.Close()
				if err != nil {
					zr.Close()
					t.Fatal(err)
				}
			}
		}
		zr.Close()
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		target := m.Checksums[ManifestFileName]
		m.Checksums[ManifestFileName] = target[:len(target)-1] + flipHex(target[len(target)-1])
		fixed, err := json.MarshalIndent(&m, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		tamper(t, p, ManifestFileName, append(fixed, '\n'))
		if _, err := Verify(p, t.TempDir()); err == nil ||
			!strings.Contains(err.Error(), "checksum 不匹配") {
			t.Fatalf("manifest 摘要篡改未被发现: %v", err)
		}
	})
}

func flipHex(c byte) string {
	if c == '0' {
		return "1"
	}
	return "0"
}

// TestVerify_ZipBomb locks the per-entry limit: both declared and actual size paths must reject.
func TestVerify_ZipBomb(t *testing.T) {
	src := writeMinimalPlugin(t, "")
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	if _, err := Pack(src, zipPath); err != nil {
		t.Fatal(err)
	}

	orig := maxEntrySize
	t.Cleanup(func() { maxEntrySize = orig })
	maxEntrySize = 8 // lower the limit to 8 bytes so a normal package triggers rejection immediately.

	if _, err := Verify(zipPath, t.TempDir()); err == nil ||
		!strings.Contains(err.Error(), "zip bomb 拒绝") {
		t.Fatalf("超限条目未被拦截: %v", err)
	}
}

// TestVerify_CollectionMismatch locks bidirectional consistency between the entry set and the checksums set.
func TestVerify_CollectionMismatch(t *testing.T) {
	src := writeMinimalPlugin(t, "")

	t.Run("包内多塞文件", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "pkg.zip")
		if _, err := Pack(src, p); err != nil {
			t.Fatal(err)
		}
		appendEntry(t, p, "bin/extra", []byte("surprise"), 0o755)
		_, err := Verify(p, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "checksum 缺失") {
			t.Fatalf("额外条目未被拒绝: %v", err)
		}
	})

	t.Run("checksum 声明幽灵条目", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "pkg.zip")
		if _, err := Pack(src, p); err != nil {
			t.Fatal(err)
		}
		zr, err := zip.OpenReader(p)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		for _, f := range zr.File {
			if f.Name == ManifestFileName {
				rc, _ := f.Open()
				raw, _ = io.ReadAll(rc)
				rc.Close()
			}
		}
		zr.Close()
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		m.Checksums["share/ghost.txt"] = "sha256:" + strings.Repeat("0", 64)
		fixed, _ := json.MarshalIndent(&m, "", "  ")
		tamper(t, p, ManifestFileName, append(fixed, '\n'))
		if _, err := Verify(p, t.TempDir()); err == nil ||
			!strings.Contains(err.Error(), "checksum 多余") {
			t.Fatalf("幽灵摘要未被拒绝: %v", err)
		}
	})
}

// appendEntry appends an entry to an existing zip (simulating a file injected while bypassing the packager).
func appendEntry(t *testing.T, zipPath, name string, content []byte, mode fs.FileMode) {
	t.Helper()
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range zr.File {
		h := &zip.FileHeader{Name: f.Name, Method: zip.Deflate}
		h.SetMode(f.Mode())
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(w, rc); err != nil {
			t.Fatal(err)
		}
		rc.Close()
	}
	zr.Close()
	h := &zip.FileHeader{Name: name, Method: zip.Deflate}
	h.SetMode(mode)
	w, err := zw.CreateHeader(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}
