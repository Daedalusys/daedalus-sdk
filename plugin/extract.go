// extract.go: safe extraction engine with zip-slip protection (for the verifier).
//
// Threat model and defenses:
//  1. Entry name contains a '..' segment          -> reject;
//  2. Entry name is an absolute path (leading '/') -> reject;
//  3. Entry name contains backslash (Windows/UNC)  -> reject;
//  4. Entry name contains a NUL byte               -> reject;
//  5. Symlink/hardlink/device entries              -> always reject (plugin
//     packages allow regular files only; any symlink can be an escape path);
//  6. Before writing, lstat each parent directory level: if an existing entry
//     is a symlink or non-directory -> reject (blocks the two-step attack of
//     first dropping a symlink directory, then writing outside through it);
//  7. Files are created with O_CREAT|O_EXCL|O_NOFOLLOW: an existing path or
//     symlink fails, and no existing link is ever followed;
//  8. Duplicate entry names -> reject (prevents overwriting a prior entry's
//     validated result);
//  9. Zip bombs: three limits (declared entry size, actual entry bytes, total
//     extracted bytes); exceeding any rejects. Declared size is checked before
//     opening the data so a bomb is never fed.
package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	archivezip "archive/zip"
)

// Extraction size limits: 256 MiB per entry, 1 GiB per archive. Normal Daedalus
// plugins (Deno scripts or static binaries) are far smaller; tests overwrite
// these variables with smaller limits to exercise rejection paths.
var (
	maxEntrySize int64 = 256 << 20
	maxTotalSize int64 = 1 << 30
)

// ExtractedEntry describes one regular-file entry successfully written to disk.
type ExtractedEntry struct {
	Name string // in-package relative path (validated safe)
	SHA  string // "sha256:<hex>", computed while extracting
}

// safeEntryName validates and classifies a zip entry name, returning a rejection reason on any zip-slip rule violation.
func safeEntryName(name string) (rel string, isDir bool, err error) {
	if name == "" {
		return "", false, fmt.Errorf("zip-slip 拒绝:存在空条目名")
	}
	if strings.IndexByte(name, 0) >= 0 {
		return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 含空字节", name)
	}
	if strings.Contains(name, `\`) {
		return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 含反斜杠路径分隔符", name)
	}
	if strings.HasPrefix(name, "/") || path.IsAbs(name) {
		return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 是绝对路径", name)
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 疑似 Windows 盘符路径", name)
	}
	isDir = strings.HasSuffix(name, "/")
	trimmed := strings.TrimSuffix(name, "/")
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 含 '..' 穿越段", name)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false, fmt.Errorf("zip-slip 拒绝:条目 %q 规范化后逃逸解压根", name)
	}
	return cleaned, isDir, nil
}

// ensureSafeDir checks/creates the parent directory chain of rel level by
// level. If a level exists, it must be a real directory and not a symlink (from
// lstat), otherwise reject; if missing, create it with mode 0755.
func ensureSafeDir(destDir, rel string) error {
	dir := filepath.Dir(rel)
	if dir == "." {
		return nil
	}
	var built string
	for _, seg := range strings.Split(dir, "/") {
		if built == "" {
			built = seg
		} else {
			built = built + "/" + seg
		}
		full := filepath.Join(destDir, filepath.FromSlash(built))
		fi, err := os.Lstat(full)
		switch {
		case os.IsNotExist(err):
			if mkErr := os.Mkdir(full, 0o755); mkErr != nil {
				return fmt.Errorf("创建解压目录 %s 失败: %w", full, mkErr)
			}
		case err != nil:
			return fmt.Errorf("检查解压目录 %s 失败: %w", full, err)
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("zip-slip 拒绝:解压路径 %s 途经符号链接,可能逃逸出目标目录", full)
		case !fi.IsDir():
			return fmt.Errorf("zip-slip 拒绝:解压路径 %s 已存在同名非目录条目", full)
		}
	}
	return nil
}

// ExtractZip safely extracts the zip at srcPath into destDir (which must exist
// and be empty) and returns all written file entries with sha256 values. Any
// zip-slip, size-limit or type violation fails the whole extraction.
func ExtractZip(srcPath, destDir string) ([]ExtractedEntry, error) {
	zr, err := archivezip.OpenReader(srcPath)
	if err != nil {
		return nil, fmt.Errorf("无法打开 zip %s: %w", srcPath, err)
	}
	defer zr.Close()

	seen := make(map[string]bool, len(zr.File))
	var out []ExtractedEntry
	var total int64

	for _, f := range zr.File {
		rel, isDir, err := safeEntryName(f.Name)
		if err != nil {
			return nil, err
		}
		mode := f.Mode()
		if isDir {
			if err := ensureSafeDir(destDir, rel+"/x"); err != nil {
				return nil, err
			}
			continue
		}
		if mode&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("zip-slip 拒绝:条目 %q 是符号链接,插件包只允许普通文件", rel)
		}
		if !mode.IsRegular() && mode != 0 {
			// mode==0 means the zip carried no unix mode bits; treat as a regular file.
			return nil, fmt.Errorf("zip 拒绝:条目 %q 不是普通文件(mode=%v)", rel, mode)
		}
		if seen[rel] {
			return nil, fmt.Errorf("zip 拒绝:条目 %q 重复出现", rel)
		}
		seen[rel] = true
		if int64(f.UncompressedSize64) > maxEntrySize {
			return nil, fmt.Errorf("zip bomb 拒绝:条目 %q 声明尺寸 %d 超过单条目上限 %d",
				rel, f.UncompressedSize64, maxEntrySize)
		}
		if err := ensureSafeDir(destDir, rel); err != nil {
			return nil, err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o444 // no unix mode bits in the zip: write as a read-only regular file.
		}
		entry, size, err := extractOneFile(f, filepath.Join(destDir, filepath.FromSlash(rel)), rel, perm)
		if err != nil {
			return nil, err
		}
		total += size
		if total > maxTotalSize {
			return nil, fmt.Errorf("zip bomb 拒绝:累计解压尺寸 %d 超过整包上限 %d 字节", total, maxTotalSize)
		}
		out = append(out, *entry)
	}
	return out, nil
}

// extractOneFile writes one entry exclusively with O_EXCL|O_NOFOLLOW, computes
// sha256 while streaming and enforces the actual size limit (ignoring the
// declared value), returning the digest and actual byte count.
func extractOneFile(f *archivezip.File, destPath, rel string, perm fs.FileMode) (*ExtractedEntry, int64, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, 0, fmt.Errorf("无法读取 zip 条目 %q: %w", rel, err)
	}
	defer rc.Close()

	fd, err := syscall.Open(destPath,
		syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, uint32(perm))
	if err != nil {
		return nil, 0, fmt.Errorf("无法创建解压文件 %s: %w", destPath, err)
	}
	dst := os.NewFile(uintptr(fd), destPath)
	defer dst.Close()

	// Read at most maxEntrySize+1 bytes: an oversized bomb is stopped during the write phase.
	shaStr, n, err := hashCopyN(dst, io.LimitReader(rc, maxEntrySize+1))
	if err != nil {
		return nil, 0, fmt.Errorf("解压条目 %q 失败: %w", rel, err)
	}
	if n > maxEntrySize {
		return nil, 0, fmt.Errorf("zip bomb 拒绝:条目 %q 实际解压超过单条目上限 %d 字节", rel, maxEntrySize)
	}
	if err := dst.Close(); err != nil {
		return nil, 0, fmt.Errorf("关闭解压文件 %s 失败: %w", destPath, err)
	}
	// Explicit chmod after writing: ensure permission bits match the zip mode regardless of umask.
	if err := os.Chmod(destPath, perm); err != nil {
		return nil, 0, fmt.Errorf("设置 %s 权限位失败: %w", destPath, err)
	}
	return &ExtractedEntry{Name: rel, SHA: shaStr}, n, nil
}

// hashCopyN copies src into dst while computing sha256, returning "sha256:<hex>" and the byte count.
func hashCopyN(dst io.Writer, src io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), src)
	if err != nil {
		return "", n, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}
