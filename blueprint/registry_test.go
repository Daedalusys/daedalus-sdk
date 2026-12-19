package blueprint

import (
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// fakeManifest builds complete test manifest.json content (valid id matching the directory name).
func fakeManifest(id, version, tmpl string, tools []string) string {
	return `{
  "id": "` + id + `",
  "display_name": "` + id + `",
  "version": "` + version + `",
  "description": "测试蓝图",
  "category": "test",
  "output_path_template": "` + tmpl + `",
  "reload_service": "test-svc",
  "required_tools": ["` + strings.Join(tools, `", "`) + `"]
}`
}

// fakeDir adds a blueprint directory entry to MapFS (dir marker + manifest file).
func fakeDir(mfs *fstest.MapFS, name string, manifest string) {
	(*mfs)[name+"/."] = &fstest.MapFile{Mode: fs.ModeDir}
	(*mfs)[name+"/manifest.json"] = &fstest.MapFile{Data: []byte(manifest)}
}

// TestRegistry_Load_Happy verifies loading 3 valid blueprints from MapFS returns
// all 3 sorted lexicographically by manifest id (stable order).
func TestRegistry_Load_Happy(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "charlie", fakeManifest("charlie", "1.0.0", "/etc/c/{x}.conf", []string{"c", "systemctl"}))
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a", "systemctl"}))
	fakeDir(&mfs, "bravo", fakeManifest("bravo", "1.0.0", "/etc/b/{x}.conf", []string{"b", "systemctl"}))

	bs, err := Load(mfs)
	if err != nil {
		t.Fatalf("Load 返回错误,期望 nil: %v", err)
	}
	if len(bs) != 3 {
		t.Fatalf("加载蓝图数 = %d,期望 3", len(bs))
	}
	// MapFS is backed by a map with random iteration order; assert the returned order is stable by id.
	got := []string{bs[0].ID, bs[1].ID, bs[2].ID}
	want := []string{"alpha", "bravo", "charlie"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("返回顺序 = %v,期望按 id 字典序 %v", got, want)
		}
	}
}

// TestRegistry_Load_SkipsPlainFiles verifies regular files at the root are skipped (not blueprint directories).
func TestRegistry_Load_SkipsPlainFiles(t *testing.T) {
	mfs := fstest.MapFS{}
	mfs["README.md"] = &fstest.MapFile{Data: []byte("not a blueprint")}
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a"}))

	bs, err := Load(mfs)
	if err != nil {
		t.Fatalf("Load 返回错误,期望 nil: %v", err)
	}
	if len(bs) != 1 || bs[0].ID != "alpha" {
		t.Fatalf("加载结果 = %v,期望仅 alpha", bs)
	}
}

// TestRegistry_Load_MissingManifest verifies a directory missing manifest.json returns an overall error.
func TestRegistry_Load_MissingManifest(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a"}))
	mfs["broken/."] = &fstest.MapFile{Mode: fs.ModeDir} // directory exists without manifest.json

	if _, err := Load(mfs); err == nil {
		t.Fatal("Load 返回 nil 错误,期望因缺 manifest.json 失败")
	}
}

// TestRegistry_Load_InvalidManifest verifies invalid manifest.json JSON returns an overall error.
func TestRegistry_Load_InvalidManifest(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a"}))
	fakeDir(&mfs, "broken", `{"id": `) // truncated JSON

	if _, err := Load(mfs); err == nil {
		t.Fatal("Load 返回 nil 错误,期望因非法 JSON 失败")
	}
}

// TestRegistry_Load_InvalidBlueprint verifies a valid manifest with invalid
// fields (e.g. empty version, id matching directory name so the consistency
// check passes) returns an overall error via New validation.
func TestRegistry_Load_InvalidBlueprint(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a"}))
	fakeDir(&mfs, "bad", fakeManifest("bad", "", "/etc/b/{x}.conf", []string{"b"})) // empty version

	if _, err := Load(mfs); err == nil {
		t.Fatal("Load 返回 nil 错误,期望因蓝图校验失败")
	}
}

// TestRegistry_Load_DirNameMismatch verifies directory name != manifest id
// returns an overall error (consistency check).
func TestRegistry_Load_DirNameMismatch(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "alpha", fakeManifest("beta", "1.0.0", "/etc/b/{x}.conf", []string{"b"})) // directory alpha, id beta

	if _, err := Load(mfs); err == nil {
		t.Fatal("Load 返回 nil 错误,期望因目录名与 id 不一致失败")
	}
}

// TestRegistry_Load_AggregatesAllProblems verifies multiple broken blueprints all
// aggregate into one error (not just the first), matching fail-closed policy.
func TestRegistry_Load_AggregatesAllProblems(t *testing.T) {
	mfs := fstest.MapFS{}
	mfs["bad-a/."] = &fstest.MapFile{Mode: fs.ModeDir}                                  // missing manifest
	fakeDir(&mfs, "bad-b", `{invalid`)                                                  // invalid JSON
	fakeDir(&mfs, "bad-c", fakeManifest("bad-c", "", "/etc/c/{x}.conf", []string{"c"})) // empty version

	_, err := Load(mfs)
	if err == nil {
		t.Fatal("Load 返回 nil 错误,期望聚合报错")
	}
	for _, name := range []string{"bad-a", "bad-b", "bad-c"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("聚合错误缺少缺陷 %q: %v", name, err)
		}
	}
}

// TestRegistry_MustLoad_Panic verifies MustLoad panics on load failure.
func TestRegistry_MustLoad_Panic(t *testing.T) {
	mfs := fstest.MapFS{}
	mfs["broken/."] = &fstest.MapFile{Mode: fs.ModeDir} // no manifest.json -> failure

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("MustLoad 未 panic,期望加载失败时 panic")
		}
	}()
	MustLoad(mfs)
}

// TestRegistry_MustLoad_Happy verifies MustLoad returns normally on success (no panic).
func TestRegistry_MustLoad_Happy(t *testing.T) {
	mfs := fstest.MapFS{}
	fakeDir(&mfs, "alpha", fakeManifest("alpha", "1.0.0", "/etc/a/{x}.conf", []string{"a"}))

	bs := MustLoad(mfs) // a panic fails this test directly
	if len(bs) != 1 || bs[0].ID != "alpha" {
		t.Fatalf("MustLoad 结果 = %v,期望仅 alpha", bs)
	}
}

// TestRegistry_Load_RealBlueprints runs an integration test against real
// blueprint data.
//
// The relative path ../../daedalus-plugins/blueprint/blueprints goes up from
// this package directory (daedalus-sdk/blueprint, go test's cwd) to the real
// blueprint directory in the sibling plugin repo. In a standalone SDK clone the
// directory is absent (blueprint data and //go:embed live in
// daedalus-plugins/blueprint/cmd/daedalus-blueprint), so the test skips
// instead of failing.
func TestRegistry_Load_RealBlueprints(t *testing.T) {
	const dir = "../../daedalus-plugins/blueprint/blueprints"
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("真实蓝图目录 %s 不可达(%v);SDK 单仓 clone 属预期,蓝图数据归 daedalus-plugins/blueprint", dir, err)
	}
	bs, err := Load(os.DirFS(dir))
	if err != nil {
		t.Fatalf("Load 真实蓝图失败: %v", err)
	}
	if len(bs) != 6 {
		t.Fatalf("真实蓝图数 = %d,期望 6", len(bs))
	}
	// All 6 real blueprints appear in id lexicographic order matching the expected order below.
	wantIDs := []string{
		"haproxy-backend", "nginx-reverse-proxy", "nginx-vhost",
		"postgres-db", "postgres-user", "redis-acl",
	}
	for i, want := range wantIDs {
		if bs[i].ID != want {
			t.Errorf("第 %d 个蓝图 id = %q,期望 %q(顺序须稳定)", i, bs[i].ID, want)
		}
	}
}
