// verify.go: daedalus-plugin package verifier. Any failure in the chain rejects
// the whole package. Verify targets zip archives and VerifyDir targets installed
// directories; both share the same core steps 2-5.
//  1. (zip) ExtractZip safe extraction / (dir) collectEntries safe collection,
//     rejecting zip-slip, symlinks, zip bombs, special files and path escapes;
//  2. parse and validate the root daedalus.plugin.json field by field;
//  3. checksums exists and its key set equals the actual entry set in both
//     directions;
//  4. per-entry sha256 matches checksums, and the manifest matches its
//     canonical self-digest with checksums removed;
//  5. executable exists on disk and carries the executable bit.
package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Verify verifies the plugin zip at zipPath, safely extracting into destDir
// (which must be an empty directory), and returns the final manifest for the
// caller to print a summary.
func Verify(zipPath, destDir string) (*Manifest, error) {
	entries, err := ExtractZip(zipPath, destDir)
	if err != nil {
		return nil, err
	}
	return verifyExtracted(destDir, entries)
}

// VerifyDir verifies an installed (extracted on disk) plugin directory: it
// recomputes sha256 for every file and compares against the manifest checksums,
// sharing the core steps 2-5 with Verify. The daedalus-host verify/list path
// depends on this function and must not reimplement digest comparison on the
// host side. Directory traversal reuses the packager's safe collection rules:
// symlinks, non-regular files and path names containing '..' or absolute forms
// are all rejected (installed directories allow no escape paths either).
func VerifyDir(dir string) (*Manifest, error) {
	entries, err := collectEntries(dir)
	if err != nil {
		return nil, err
	}
	// collectEntries intentionally skips the manifest itself; directory
	// verification must include it in the actual entry set (the bidirectional
	// checksum equality rule requires the manifest in the set).
	manifestPath := filepath.Join(dir, ManifestFileName)
	fi, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("校验失败:目录 %s 缺少 %s:%w", dir, ManifestFileName, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("校验失败:%s 必须是普通文件(当前 mode=%v)", ManifestFileName, fi.Mode())
	}
	manifestSHA, err := sha256File(manifestPath)
	if err != nil {
		return nil, err
	}
	extracted := make([]ExtractedEntry, 0, len(entries)+1)
	for _, e := range entries {
		sha, err := sha256File(e.path)
		if err != nil {
			return nil, err
		}
		extracted = append(extracted, ExtractedEntry{Name: e.name, SHA: sha})
	}
	extracted = append(extracted, ExtractedEntry{Name: ManifestFileName, SHA: manifestSHA})
	return verifyExtracted(dir, extracted)
}

// verifyExtracted is the shared verification core (steps 2-5) for Verify and VerifyDir.
func verifyExtracted(destDir string, entries []ExtractedEntry) (*Manifest, error) {
	hasManifest := false
	for _, e := range entries {
		if e.Name == ManifestFileName {
			hasManifest = true
		}
	}
	if !hasManifest {
		return nil, fmt.Errorf("校验失败:包根目录缺少 %s", ManifestFileName)
	}
	data, err := readFileLimited(filepath.Join(destDir, ManifestFileName), MaxManifestSize)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestFileName, err)
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("manifest 校验失败: %w", err)
	}

	if len(m.Checksums) == 0 {
		return nil, fmt.Errorf("校验失败:manifest 缺少 checksums 字段(包未经打包器注入,拒绝信任)")
	}
	extracted := make(map[string]string, len(entries))
	for _, e := range entries {
		extracted[e.Name] = e.SHA
	}
	for name := range extracted {
		if _, ok := m.Checksums[name]; !ok {
			return nil, fmt.Errorf("checksum 缺失:条目 %q 没有对应摘要(疑似包被注入额外文件)", name)
		}
	}
	for name := range m.Checksums {
		if name == ManifestFileName {
			continue // compared separately via the canonical self-digest.
		}
		if _, ok := extracted[name]; !ok {
			return nil, fmt.Errorf("checksum 多余:摘要声明了条目 %q,但包内不存在该文件", name)
		}
	}

	for name, actual := range extracted {
		if name == ManifestFileName {
			continue
		}
		if expected := m.Checksums[name]; expected != actual {
			return nil, fmt.Errorf("checksum 不匹配:条目 %q 期望 %s,实际 %s", name, expected, actual)
		}
	}
	self, err := manifestSelfHash(m)
	if err != nil {
		return nil, err
	}
	if expected := m.Checksums[ManifestFileName]; expected != self {
		return nil, fmt.Errorf("checksum 不匹配:manifest %s 期望 %s,实际 %s", ManifestFileName, expected, self)
	}

	execPath := filepath.Join(destDir, filepath.FromSlash(m.Executable))
	fi, err := os.Stat(execPath)
	if err != nil {
		return nil, fmt.Errorf("校验失败:可执行文件 %s 不存在:%w", m.Executable, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("校验失败:可执行文件 %s 不是普通文件", m.Executable)
	}
	if fi.Mode()&0o111 == 0 {
		return nil, fmt.Errorf("校验失败:可执行文件 %s 缺少可执行位", m.Executable)
	}
	return m, nil
}

// sha256File streams a single file's "sha256:<hex>" digest, rejecting anything
// above the per-entry limit (maxEntrySize) instead of reading it all into memory.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("无法读取 %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxEntrySize+1))
	if err != nil {
		return "", fmt.Errorf("无法读取 %s: %w", path, err)
	}
	if n > maxEntrySize {
		return "", fmt.Errorf("文件 %s 超过单条目上限 %d 字节,拒绝校验", path, maxEntrySize)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
