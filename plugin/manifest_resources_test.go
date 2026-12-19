// Tests for the manifest.go resources field: acceptance, rejection, JSON
// boundaries, and a hard backward-compatibility assertion for official plugin
// manifest source files in sibling repos.
package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// TestManifest_Resources_Accepts locks acceptance: valid resources entries
// (including "*" wildcards and empty desired_state) and missing/empty arrays
// behave exactly as before (official manifests without this field must still pass).
func TestManifest_Resources_Accepts(t *testing.T) {
	tests := []struct {
		name string
		mut  func(*Manifest)
	}{
		{"省略 resources(向后兼容)", func(m *Manifest) {}},
		{"空数组", func(m *Manifest) { m.Resources = []*objectmodel.Resource{} }},
		{"service 通配声明", func(m *Manifest) {
			m.Resources = []*objectmodel.Resource{{Kind: objectmodel.KindService, Name: "*", DesiredState: ""}}
		}},
		{"含期望状态的条目", func(m *Manifest) {
			m.Resources = []*objectmodel.Resource{{Kind: objectmodel.KindService, Name: "sshd", DesiredState: "active"}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := validManifest()
			tc.mut(m)
			if err := m.Validate(); err != nil {
				t.Fatalf("合法 resources 被拒绝: %v", err)
			}
		})
	}
}

// TestManifest_Resources_Rejects locks rejection: every malformed input is
// rejected and the error carries the resources[i] field path (same style as tools[1]).
func TestManifest_Resources_Rejects(t *testing.T) {
	tests := []struct {
		name      string
		res       []*objectmodel.Resource
		wantInMsg string
	}{
		{"未知 kind", []*objectmodel.Resource{{Kind: "machine", Name: "*"}}, "resources[0]"},
		{"kind 大小写变体(线协议 token 严格小写)", []*objectmodel.Resource{{Kind: "Service", Name: "*"}}, "resources[0]"},
		{"kind 为空", []*objectmodel.Resource{{Kind: "", Name: "*"}}, "resources[0]"},
		{"name 为空", []*objectmodel.Resource{{Kind: objectmodel.KindService, Name: ""}}, "resources[0]"},
		{"name 含空字节", []*objectmodel.Resource{{Kind: objectmodel.KindService, Name: "a\x00b"}}, "resources[0]"},
		{"name 含路径分隔符", []*objectmodel.Resource{{Kind: objectmodel.KindService, Name: "etc/passwd"}}, "resources[0]"},
		{"数组元素为 null", []*objectmodel.Resource{nil}, "resources[0]"},
		{"第二个元素非法(索引路径)", []*objectmodel.Resource{
			{Kind: objectmodel.KindService, Name: "*"},
			{Kind: "bogus", Name: "*"},
		}, "resources[1]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := validManifest()
			m.Resources = tc.res
			err := m.Validate()
			if err == nil {
				t.Fatalf("非法 resources 被接受(期望错误包含 %q)", tc.wantInMsg)
			}
			if !strings.Contains(err.Error(), tc.wantInMsg) {
				t.Errorf("错误消息缺少字段路径: got %q, want 包含 %q", err.Error(), tc.wantInMsg)
			}
		})
	}
}

// TestParseManifest_Resources locks resources JSON boundaries: valid arrays
// parse into the field; unknown keys inside entries and at top level are both
// rejected by DisallowUnknownFields (mistyped declaration keys must not be
// silently dropped); an absent field stays nil (omitempty round trip).
func TestParseManifest_Resources(t *testing.T) {
	const base = `{"id":"a.b","name":"N","version":"1.0.0","type":"capability","runtime":"native","executable":"bin/x","api_version":"0.1.0","license":"MIT","maintainer":"dev@example.io"`

	t.Run("合法数组解析", func(t *testing.T) {
		m, err := ParseManifest([]byte(base + `,"resources":[{"kind":"service","name":"*","desired_state":""}]}`))
		if err != nil {
			t.Fatalf("解析失败: %v", err)
		}
		if len(m.Resources) != 1 {
			t.Fatalf("resources 未解析进字段: %#v", m.Resources)
		}
		if m.Resources[0].Kind != objectmodel.KindService || m.Resources[0].Name != "*" {
			t.Errorf("resources 字段值错误: %+v", *m.Resources[0])
		}
	})
	t.Run("null 元素解析后可被 Validate 拒绝", func(t *testing.T) {
		m, err := ParseManifest([]byte(base + `,"resources":[null]}`))
		if err != nil {
			t.Fatalf("解析失败: %v", err)
		}
		if err := m.Validate(); err == nil || !strings.Contains(err.Error(), "resources[0]") {
			t.Fatalf("null 元素未被拒绝: %v", err)
		}
	})
	t.Run("条目内未知字段", func(t *testing.T) {
		_, err := ParseManifest([]byte(base + `,"resources":[{"kind":"service","name":"*","vendor":"evil"}]}`))
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("resources 条目内未知字段未被拒绝: %v", err)
		}
	})
	t.Run("字段缺席时为 nil", func(t *testing.T) {
		m, err := ParseManifest([]byte(base + `}`))
		if err != nil {
			t.Fatalf("解析失败: %v", err)
		}
		if m.Resources != nil {
			t.Errorf("字段缺席应得 nil,得 %#v", m.Resources)
		}
	})
}

// TestValidate_OfficialPluginManifests is a backward-compatibility assertion:
// official plugin manifest source files (capability plugins under
// daedalus-plugins/, copilot under daedalus-core/plugin/copilot/) must parse
// via ParseManifest and pass Validate; all use the current schema with
// api_version/license/maintainer and runtime populated.
//
// It runs outside standalone SDK CI: the relative path ../../daedalus-plugins
// lies outside GITHUB_WORKSPACE, so Actions cannot check it out and the sibling
// root is absent. A missing sibling root skips explicitly; the real execution
// point is the daedalus-core test job with all repos checked out side by side.
// Only the plugins root is optional: a missing copilot root must still fail
// this subtest, because a half layout must not count as passing.
func TestValidate_OfficialPluginManifests(t *testing.T) {
	pluginsRoot := filepath.Join("..", "..", "daedalus-plugins")
	if _, err := os.Stat(pluginsRoot); err != nil {
		t.Skipf("兄弟仓未检出(%s 不存在);本校验由 daedalus-core test job 执行", pluginsRoot)
	}
	ids := []struct{ id, dir string }{
		{"fs", filepath.Join(pluginsRoot, "fs")},
		{"shell", filepath.Join(pluginsRoot, "shell")},
		{"pkg", filepath.Join(pluginsRoot, "pkg")},
		{"sysinfo", filepath.Join(pluginsRoot, "sysinfo")},
		{"service", filepath.Join(pluginsRoot, "service")},
		{"blueprint", filepath.Join(pluginsRoot, "blueprint")},
		{"dupe", filepath.Join(pluginsRoot, "dupe")},
		{"diskclean", filepath.Join(pluginsRoot, "diskclean")},
		{"organize", filepath.Join(pluginsRoot, "organize")},
		{"trace", filepath.Join(pluginsRoot, "trace")},
		{"proc", filepath.Join(pluginsRoot, "proc")},
		{"copilot", filepath.Join("..", "..", "daedalus-core", "plugin", "copilot")},
	}
	for _, tc := range ids {
		t.Run("daedalus."+tc.id, func(t *testing.T) {
			path := filepath.Join(tc.dir, ManifestFileName)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("读取 %s 失败: %v", path, err)
			}
			m, err := ParseManifest(data)
			if err != nil {
				t.Fatalf("官方 manifest 解析失败: %v", err)
			}
			// Legacy string runtime must remain readable (UnmarshalJSON compatibility).
			if m.Runtime.Name == "" {
				t.Fatalf("官方 manifest runtime 未解析: %+v", m.Runtime)
			}
			if err := m.Validate(); err != nil {
				t.Fatalf("官方 manifest 应通过校验: %v", err)
			}
		})
	}
}
