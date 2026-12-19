// dirs resolution chain tests: env (must be absolute) → system probe → $HOME fallback →
// explicit error. All system candidates are injected via t.TempDir(), never touching the
// real /var/lib/daedalus (safe on fresh checkouts).
package dirs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// requireNoErr is a stdlib-style error assertion helper.
func requireNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("预期无错误,实得: %v", err)
	}
}

// mustExist asserts a path exists (file or directory).
func mustExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("路径 %s 应已存在: %v", path, err)
	}
}

// unwritableDir creates a mode 0500 (unwritable) temp dir and restores perms in cleanup
// so TempDir cleanup works. root bypasses DAC; skip when the fixture cannot hold.
func unwritableDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root 绕过 DAC 权限位,不可写夹具不适用")
	}
	d := filepath.Join(t.TempDir(), "ro")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(d, 0o700); err != nil {
			t.Errorf("恢复权限失败: %v", err)
		}
	})
	return d
}

func TestDirs_Dir_EnvWinsWhenAbsolute(t *testing.T) {
	// Given: env points at a not-yet-existing absolute path and the system candidate is also usable (proves priority).
	envDir := filepath.Join(t.TempDir(), "chosen")
	sysDir := filepath.Join(t.TempDir(), "sys")
	t.Setenv("TEST_DIRS_DIR", envDir)

	// When
	got, err := Dir("TEST_DIRS_DIR", sysDir, "rel/fallback")

	// Then: env returned verbatim, and the probe created the dir; system candidate not chosen.
	requireNoErr(t, err)
	if got != envDir {
		t.Fatalf("应返回 env 值 %q,实得 %q", envDir, got)
	}
	mustExist(t, envDir)
	if _, err := os.Stat(sysDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("env 命中时不应触碰系统候选,实得 stat err=%v", err)
	}
}

func TestDirs_Dir_EnvRelativeRejected(t *testing.T) {
	t.Setenv("TEST_DIRS_DIR", "relative/path")
	got, err := Dir("TEST_DIRS_DIR", filepath.Join(t.TempDir(), "sys"), "rel")
	if !errors.Is(err, ErrEnvNotAbsolute) {
		t.Fatalf("相对 env 应报 ErrEnvNotAbsolute,实得: %v", err)
	}
	if got != "" {
		t.Fatalf("出错时必须返回空串,实得 %q", got)
	}
}

func TestDirs_Dir_EnvEmptyRejected(t *testing.T) {
	// Given: variable present but value empty ("value present but not absolute").
	t.Setenv("TEST_DIRS_DIR", "")
	if _, err := Dir("TEST_DIRS_DIR", filepath.Join(t.TempDir(), "sys"), "rel"); !errors.Is(err, ErrEnvNotAbsolute) {
		t.Fatalf("空值 env 应报 ErrEnvNotAbsolute,实得: %v", err)
	}
}

func TestDirs_Dir_SystemProbeFailFallsBackToHome(t *testing.T) {
	// Given: system candidate unwritable, HOME points at a clean temp dir.
	sys := unwritableDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	// When
	got, err := Dir("TEST_DIRS_DIR_MISSING", sys, ".local/share/daedalus/tx")

	// Then: lands in $HOME joined dir, and the dir was created by probing.
	requireNoErr(t, err)
	want := filepath.Join(home, ".local/share/daedalus/tx")
	if got != want {
		t.Fatalf("应返回 %q,实得 %q", want, got)
	}
	mustExist(t, got)
}

func TestDirs_Dir_SystemAbsentCreated(t *testing.T) {
	// Given: system candidate writable (temp parent) but absent itself → MkdirAll should create it.
	sys := filepath.Join(t.TempDir(), "lib/daedalus/tx")

	// When
	got, err := Dir("TEST_DIRS_DIR_MISSING", sys, "rel")

	// Then
	requireNoErr(t, err)
	if got != sys {
		t.Fatalf("应返回系统候选 %q,实得 %q", sys, got)
	}
	mustExist(t, got)
}

func TestDirs_Dir_HomeEmptyYieldsExplicitError(t *testing.T) {
	// Given: system candidate unwritable + HOME set empty (repro fixture frozen by Failure QA).
	sys := unwritableDir(t)
	t.Setenv("HOME", "")

	// When
	got, err := Dir("TEST_DIRS_DIR_MISSING", sys, "rel/tx")

	// Then: explicit error, never silent fallback to "/".
	if !errors.Is(err, ErrNoUsablePath) {
		t.Fatalf("应报 ErrNoUsablePath,实得: %v", err)
	}
	if got == "/" || got == filepath.Join("/", "rel/tx") {
		t.Fatalf("绝不允许回落到 / 派生路径,实得 %q", got)
	}
}

func TestDirs_Dir_BothUnwritableYieldsError(t *testing.T) {
	// Given: system unwritable, HOME also points at an unwritable dir.
	sys := unwritableDir(t)
	t.Setenv("HOME", unwritableDir(t))

	// When
	_, err := Dir("TEST_DIRS_DIR_MISSING", sys, "rel/tx")

	// Then
	if !errors.Is(err, ErrNoUsablePath) {
		t.Fatalf("双候选皆不可写应报 ErrNoUsablePath,实得: %v", err)
	}
}

func TestDirs_Dir_EnvUnusableFallsThroughChain(t *testing.T) {
	// Given: env is absolute but unwritable (its parent chmod 0500) → chain continues to the system candidate.
	parent := unwritableDir(t)
	t.Setenv("TEST_DIRS_DIR", filepath.Join(parent, "want"))
	sys := filepath.Join(t.TempDir(), "sys")

	// When
	got, err := Dir("TEST_DIRS_DIR", sys, "rel")

	// Then
	requireNoErr(t, err)
	if got != sys {
		t.Fatalf("env 不可用时应落系统候选 %q,实得 %q", sys, got)
	}
}

func TestDirs_File_EnvWinsWhenAbsolute(t *testing.T) {
	// Given: env points at a file path under a new dir; the parent dir does not exist yet (probing needs parent MkdirAll).
	dir := filepath.Join(t.TempDir(), "sub")
	envFile := filepath.Join(dir, "state.jsonl")
	t.Setenv("TEST_DIRS_FILE", envFile)

	// When
	got, err := File("TEST_DIRS_FILE", filepath.Join(t.TempDir(), "sys/state.jsonl"), "rel/state.jsonl")

	// Then: returned verbatim; the file itself is not created (content belongs to the caller), only the parent dir is probed/created.
	requireNoErr(t, err)
	if got != envFile {
		t.Fatalf("应返回 env 值 %q,实得 %q", envFile, got)
	}
	mustExist(t, dir)
	if _, err := os.Stat(envFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("File 探测不得创建文件本体,实得 stat err=%v", err)
	}
}

func TestDirs_File_EnvRelativeRejected(t *testing.T) {
	t.Setenv("TEST_DIRS_FILE", "state.jsonl")
	if _, err := File("TEST_DIRS_FILE", "/tmp/x/state.jsonl", "rel"); !errors.Is(err, ErrEnvNotAbsolute) {
		t.Fatalf("相对 env 应报 ErrEnvNotAbsolute,实得: %v", err)
	}
}

func TestDirs_File_SystemParentUnwritableFallsBackToHome(t *testing.T) {
	// Given: parent dir of the system file is unwritable.
	home := t.TempDir()
	t.Setenv("HOME", home)

	// When
	got, err := File("TEST_DIRS_FILE_MISSING", filepath.Join(unwritableDir(t), "state.jsonl"), ".local/share/daedalus/state.jsonl")

	// Then
	requireNoErr(t, err)
	want := filepath.Join(home, ".local/share/daedalus/state.jsonl")
	if got != want {
		t.Fatalf("应返回 %q,实得 %q", want, got)
	}
	mustExist(t, filepath.Dir(want))
}

func TestDirs_File_AllUnusableYieldsError(t *testing.T) {
	sysFile := filepath.Join(unwritableDir(t), "state.jsonl")
	t.Run("HOME未设", func(t *testing.T) {
		t.Setenv("HOME", "")
		_, err := File("TEST_DIRS_FILE_MISSING", sysFile, "rel/state.jsonl")
		if !errors.Is(err, ErrNoUsablePath) {
			t.Fatalf("应报 ErrNoUsablePath,实得: %v", err)
		}
	})
	t.Run("HOME不可写", func(t *testing.T) {
		t.Setenv("HOME", unwritableDir(t))
		_, err := File("TEST_DIRS_FILE_MISSING", sysFile, "rel/state.jsonl")
		if !errors.Is(err, ErrNoUsablePath) {
			t.Fatalf("应报 ErrNoUsablePath,实得: %v", err)
		}
	})
}

func TestDirs_TxRoot_HappyChain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tx")
	t.Setenv(EnvTxDir, dir)

	got, err := TxRoot()
	requireNoErr(t, err)
	if got != dir {
		t.Fatalf("TxRoot 应返回 env 目录 %q,实得 %q", dir, got)
	}
	mustExist(t, got)

	// Constant consistency: TxRoot and explicit Dir(constants) are byte-identical under the same env.
	viaConst, err := Dir(EnvTxDir, TxSystemDir, TxHomeRel)
	requireNoErr(t, err)
	if viaConst != got {
		t.Fatalf("TxRoot 与 Dir(常量) 不一致: %q vs %q", got, viaConst)
	}
}

func TestDirs_StateFile_HappyChain(t *testing.T) {
	file := filepath.Join(t.TempDir(), "state.jsonl")
	t.Setenv(EnvStatePath, file)

	got, err := StateFile()
	requireNoErr(t, err)
	if got != file {
		t.Fatalf("StateFile 应返回 env 路径 %q,实得 %q", file, got)
	}

	viaConst, err := File(EnvStatePath, StateSystemFile, StateHomeRel)
	requireNoErr(t, err)
	if viaConst != got {
		t.Fatalf("StateFile 与 File(常量) 不一致: %q vs %q", got, viaConst)
	}
}

func TestDirs_TxRoot_EnvRelativeRejected(t *testing.T) {
	t.Setenv(EnvTxDir, "tx/relative")
	if _, err := TxRoot(); !errors.Is(err, ErrEnvNotAbsolute) {
		t.Fatalf("TxRoot 相对 env 应报 ErrEnvNotAbsolute,实得: %v", err)
	}
}
