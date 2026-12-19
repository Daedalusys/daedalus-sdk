// Registry implementation: an embedded blueprint registry. Load reads from an
// injected fs.FS (tests inject fstest.MapFS, production injects embed.FS; the
// embed directive lives in blueprints_embed.go).
package blueprint

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

const manifestFileName = "manifest.json"

// Load loads all blueprints from directories under dirFS root: for each
// subdirectory <name> it reads <name>/manifest.json, verifies directory name ==
// manifest id, then constructs and validates via New; non-directory entries are
// skipped. Fail-closed: a missing/corrupt manifest, id mismatch or validation
// failure in any directory is aggregated into one error and nothing is
// returned — never a partially loaded registry. The returned slice is sorted by
// manifest id.
func Load(dirFS fs.FS) ([]*Blueprint, error) {
	entries, err := fs.ReadDir(dirFS, ".")
	if err != nil {
		return nil, fmt.Errorf("blueprint: 读取注册表根目录失败: %w", err)
	}

	var problems []string
	blueprints := make([]*Blueprint, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue // regular files at the root are not blueprint directories
		}
		name := e.Name()
		b, err := loadOne(dirFS, name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		blueprints = append(blueprints, b)
	}

	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("blueprint: 注册表加载失败,共 %d 处缺陷: %s",
			len(problems), strings.Join(problems, "; "))
	}

	sort.Slice(blueprints, func(i, j int) bool { return blueprints[i].ID < blueprints[j].ID })
	return blueprints, nil
}

func loadOne(dirFS fs.FS, name string) (*Blueprint, error) {
	data, err := fs.ReadFile(dirFS, path.Join(name, manifestFileName))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 失败: %w", manifestFileName, err)
	}
	var m BlueprintManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s 解析失败(非法 JSON): %w", manifestFileName, err)
	}
	if m.ID != name {
		return nil, fmt.Errorf("目录名 %q 与 manifest id %q 不一致", name, m.ID)
	}
	b, err := New(&m)
	if err != nil {
		return nil, fmt.Errorf("蓝图校验失败: %w", err)
	}
	return b, nil
}

// MustLoad is the panicking form of Load for cmd init. Blueprints are static
// build-time embedded assets, so a runtime load failure is an unrecoverable
// initialization incident; panicking exposes the fault better than silent
// degradation.
func MustLoad(dirFS fs.FS) []*Blueprint {
	bs, err := Load(dirFS)
	if err != nil {
		panic(fmt.Sprintf("blueprint: 注册表加载失败(初始化必需): %v", err))
	}
	return bs
}
