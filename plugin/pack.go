// pack.go: directory -> daedalus-plugin zip packager.
//
// Pack flow: read and validate srcDir/daedalus.plugin.json -> recursively
// collect package files (rejecting symlinks and non-regular files) -> compute
// each entry's sha256 and inject it into the manifest's checksums field (the
// manifest hashes its own canonical JSON with checksums removed, breaking the
// self-reference) -> write the zip in deterministic order, preserving exec bits.
package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	archivezip "archive/zip"
)

// zipEpoch is the fixed modification timestamp for all entries (the MS-DOS
// epoch lower bound), so packing the same input directory twice yields a
// byte-identical zip.
var zipEpoch = time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)

// MaxManifestSize is the manifest read limit (1 MiB): prevents a malicious or
// runaway manifest from exhausting memory (zip entries are not decompressed
// during packing, so they add no extraction amplification surface).
const MaxManifestSize = 1 << 20

var checksumPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func validChecksum(sum string) bool { return checksumPattern.MatchString(sum) }

// Sha256Hex returns the "sha256:<hex>" digest of data bytes (shared by packager and verifier).
func Sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// readFileLimited reads at most limit bytes; exceeding it errors (never silently truncates).
func readFileLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("无法读取 %s: %w", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("无法读取 %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s 超过大小上限 %d 字节,拒绝加载", path, limit)
	}
	return data, nil
}

type packEntry struct {
	name string // POSIX relative path inside the zip
	path string // absolute path on disk
	mode os.FileMode
}

// manifestSelfHash computes the manifest's canonical self-digest: set Checksums
// to nil, marshal with encoding/json (Go emits struct fields in declaration
// order and map keys in sorted order, so output is deterministic), then sha256.
// The verifier reconstructs it with the same rule.
func manifestSelfHash(m *Manifest) (string, error) {
	clone := *m
	clone.Checksums = nil
	// Empty slices and nil for Entrypoint/Tools collapse under omitempty, so canonicalization is unaffected.
	clone.Permissions = normalizePermissions(clone.Permissions)
	data, err := json.Marshal(&clone)
	if err != nil {
		return "", fmt.Errorf("manifest 规范化失败: %w", err)
	}
	return Sha256Hex(data), nil
}

// normalizePermissions collapses empty slices to nil so canonical JSON is
// stable (a [] written by pack and a [] from verified re-parse hash the same).
func normalizePermissions(p *Permissions) *Permissions {
	if p == nil {
		return nil
	}
	out := *p
	if len(out.Read) == 0 {
		out.Read = nil
	}
	if len(out.Write) == 0 {
		out.Write = nil
	}
	if len(out.Run) == 0 {
		out.Run = nil
	}
	if out.Read == nil && out.Write == nil && out.Run == nil {
		return nil
	}
	return &out
}

// Pack packages srcDir into a daedalus-plugin zip at outPath and returns the
// final manifest with checksums injected, for the CLI to print a summary.
func Pack(srcDir, outPath string) (*Manifest, error) {
	m, err := LoadManifestFile(filepath.Join(srcDir, ManifestFileName))
	if err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("manifest 校验失败: %w", err)
	}

	entries, err := collectEntries(srcDir)
	if err != nil {
		return nil, err
	}

	found := false
	for _, e := range entries {
		if e.name == m.Executable {
			found = true
			if e.mode&0o111 == 0 {
				return nil, fmt.Errorf("字段 executable 非法:%q 在 %s 缺少可执行位", m.Executable, e.path)
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("字段 executable 非法:%q 在输入目录 %s 中不存在", m.Executable, srcDir)
	}

	checksums := make(map[string]string, len(entries)+1)
	for _, e := range entries {
		data, err := os.ReadFile(e.path)
		if err != nil {
			return nil, fmt.Errorf("无法读取 %s: %w", e.path, err)
		}
		checksums[e.name] = Sha256Hex(data)
	}
	self, err := manifestSelfHash(m)
	if err != nil {
		return nil, err
	}
	final := *m
	final.Checksums = checksums
	final.Checksums[ManifestFileName] = self

	if err := writeZip(outPath, entries, &final); err != nil {
		return nil, err
	}
	return &final, nil
}

// collectEntries recursively collects regular files under srcDir (excluding the
// manifest itself), sorted by name for deterministic zip output; rejects
// symlinks and special files such as devices or pipes.
func collectEntries(srcDir string) ([]packEntry, error) {
	info, err := os.Stat(srcDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("输入目录 %s 不存在或不是目录", srcDir)
	}
	var entries []packEntry
	err = filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return fmt.Errorf("无法计算 %s 相对 %s 的路径: %w", path, srcDir, err)
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			// Directories are not zip entries: entry names carry their prefix directories, avoiding empty-dir ambiguity.
			return nil
		}
		if rel == ManifestFileName {
			return nil // manifest is written separately after checksum injection.
		}
		fi, err := d.Info()
		if err != nil {
			return fmt.Errorf("无法 stat %s: %w", path, err)
		}
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("包内容 %s 是符号链接,拒绝打包(防止解压逃逸)", rel)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("包内容 %s 不是普通文件,拒绝打包", rel)
		}
		if err := ValidateRelativePath("包条目名", rel); err != nil {
			return err
		}
		entries = append(entries, packEntry{name: rel, path: path, mode: fi.Mode().Perm()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, nil
}

// writeZip writes the zip: content files in sorted order, manifest last, with
// file modes preserved as-is (so the executable's exec bit enters the package).
func writeZip(outPath string, entries []packEntry, m *Manifest) error {
	out, err := os.Create(outPath)
	if err != nil {
		return fmt.Errorf("无法创建 %s: %w", outPath, err)
	}
	zw := archivezip.NewWriter(out)

	writeFile := func(name string, mode os.FileMode, content func(io.Writer) error) error {
		hdr := &archivezip.FileHeader{
			Name:     name,
			Method:   archivezip.Deflate,
			Modified: zipEpoch, // fixed timestamp for identical input -> identical output (reproducible package).
		}
		hdr.SetMode(mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return fmt.Errorf("写入 zip 条目 %s 失败: %w", name, err)
		}
		return content(w)
	}

	for _, e := range entries {
		src := e.path
		if err := writeFile(e.name, e.mode, func(w io.Writer) error {
			f, err := os.Open(src)
			if err != nil {
				return fmt.Errorf("无法读取 %s: %w", src, err)
			}
			defer f.Close()
			// TOCTOU defense: checksums were computed in an earlier disk pass; if a
			// file changes between digesting and writing the zip, the zip would
			// carry new content while the manifest records the old digest,
			// producing a package outside its own promise. Hash while copying and
			// fail on mismatch with the manifest (fail-closed: never emit an
			// inconsistent package).
			h := sha256.New()
			if _, err := io.Copy(io.MultiWriter(w, h), f); err != nil {
				return fmt.Errorf("写入 zip 条目 %s 失败: %w", e.name, err)
			}
			if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != m.Checksums[e.name] {
				return fmt.Errorf("%s 在打包期间被修改(摘要 %s,现值 %s),拒绝产出不一致的包", src, m.Checksums[e.name], got)
			}
			return nil
		}); err != nil {
			out.Close()
			return err
		}
	}

	manifestData, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		out.Close()
		return fmt.Errorf("序列化 manifest 失败: %w", err)
	}
	manifestData = append(manifestData, '\n')
	if err := writeFile(ManifestFileName, 0o444, func(w io.Writer) error {
		_, err := w.Write(manifestData)
		return err
	}); err != nil {
		out.Close()
		return err
	}

	if err := zw.Close(); err != nil {
		out.Close()
		return fmt.Errorf("收尾 zip 失败: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("关闭 %s 失败: %w", outPath, err)
	}
	return nil
}
