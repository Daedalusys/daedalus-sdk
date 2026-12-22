// version_test.go locks two things: release tag and version.Version agree (the gate
// exists), and the target version of this release. The constant and tag drifted once
// (at v0.5.0 release the constant was still 0.4.0), so the gate itself is tested. The
// target version is pinned in TestVersionConstantPinsReleaseTarget, so normal pre-release
// CI catches a missed bump.
package version

import (
	"os"
	"strings"
	"testing"
)

// TestVersionConstantPinsReleaseTarget pins "the version to release" in the test. The
// release.yml comparison only runs on tag push, so a missed constant bump would wait
// until the tag blows up; this assertion turns pre-release CI red immediately.
func TestVersionConstantPinsReleaseTarget(t *testing.T) {
	const want = "0.10.0"
	if Version != want {
		t.Errorf("version.Version=%q,期望 %q", Version, want)
	}
}

func TestReleaseWorkflowGuardsTagAgainstVersionConstant(t *testing.T) {
	data, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatalf("读 release.yml 失败: %v", err)
	}
	text := string(data)
	for _, needle := range []string{"version/version.go", "GITHUB_REF_NAME"} {
		if !strings.Contains(text, needle) {
			t.Errorf("release.yml 缺少版本一致性门禁的关键内容 %q", needle)
		}
	}
}
