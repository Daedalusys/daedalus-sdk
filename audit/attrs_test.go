package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// fakeAttrs is a test AppendOnlyOps implementation; injectable without root to
// verify replaceability.
type fakeAttrs struct {
	on  bool
	err error
}

func (f fakeAttrs) HasAppend(string) (bool, error) { return f.on, f.err }
func (f fakeAttrs) ClearAppend(string) error       { return f.err }
func (f fakeAttrs) SetAppend(string) error         { return f.err }

// TestAppendOnlyOps_Injectable verifies the SetAppendOnlyOps /
// CurrentAppendOnlyOps replacement semantics: production code can inject a
// fake (eradicating chattr tests' dependency on root).
func TestAppendOnlyOps_Injectable(t *testing.T) {
	orig := CurrentAppendOnlyOps()
	t.Cleanup(func() { SetAppendOnlyOps(orig) })

	SetAppendOnlyOps(fakeAttrs{on: true})
	on, err := CurrentAppendOnlyOps().HasAppend("anything")
	if err != nil || !on {
		t.Fatalf("want (true, nil), got (%v, %v)", on, err)
	}

	SetAppendOnlyOps(fakeAttrs{err: errors.New("boom")})
	if _, err := CurrentAppendOnlyOps().HasAppend("anything"); err == nil {
		t.Fatalf("fake err 应透传, got nil")
	}
}

// TestXattrOps_HasAppend_UnsupportedFS verifies that xattrOps returns
// ErrAttrsUnsupported (wrapping ENOTTY/EOPNOTSUPP/ENOSYS) on a filesystem that
// does not support attrs (tmpfs).
// A real ioctl under root is required to trigger it; otherwise skip.
func TestXattrOps_HasAppend_UnsupportedFS(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("xattr 需要 root;CI root 跑过,本地 skip")
	}
	dir := t.TempDir()
	// tmpfs (/dev/shm) does not support FS_APPEND_FL; on ext4 the actual
	// behavior depends on the environment. This asserts only "returns
	// ErrAttrsUnsupported when unsupported", as a root-path smoke check.
	p := filepath.Join(dir, "x")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := xattrOps{}.HasAppend(p)
	if err != nil && !errors.Is(err, ErrAttrsUnsupported) {
		t.Fatalf("want ErrAttrsUnsupported (or nil if fs 支持), got %v", err)
	}
}

// TestXattrOps_ClearAppend_RealInode runs Set→Clear on a **real inode**,
// pinning the kernel constraint "clearing append-only must open with O_APPEND".
//
// Pure fake injection cannot cover this: the defect is precisely that the
// default implementation opened the +a file with O_RDWR and no O_APPEND, got
// EPERM from may_open, and rotation aborted forever. Without a real-inode case
// this path would only be covered by fakes, and the defect would stay latent
// on real machines until the log grows.
func TestXattrOps_ClearAppend_RealInode(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("FS_APPEND_FL 需要 CAP_LINUX_IMMUTABLE(root);non-root 环境 skip")
	}
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(p, []byte("x\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	var ops xattrOps
	if err := ops.SetAppend(p); err != nil {
		if errors.Is(err, ErrAttrsUnsupported) {
			t.Skipf("当前 fs 不支持 FS_APPEND_FL: %v", err)
		}
		t.Fatalf("SetAppend 失败: %v", err)
	}
	t.Cleanup(func() { _ = ops.ClearAppend(p) })

	has, err := ops.HasAppend(p)
	if err != nil {
		t.Fatalf("HasAppend 失败: %v", err)
	}
	if !has {
		t.Fatalf("SetAppend 后 HasAppend 仍为 false")
	}
	// Regression point: the old implementation's os.OpenFile(p, O_RDWR) gets
	// EPERM right here.
	if err := ops.ClearAppend(p); err != nil {
		t.Fatalf("ClearAppend 在真 +a inode 上失败(内核要求带 O_APPEND 打开): %v", err)
	}
	has, err = ops.HasAppend(p)
	if err != nil {
		t.Fatalf("ClearAppend 后 HasAppend 失败: %v", err)
	}
	if has {
		t.Fatalf("ClearAppend 后 FS_APPEND_FL 仍在")
	}
}
