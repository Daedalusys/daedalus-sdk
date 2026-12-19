// Shared fixtures for the policy package test suite.
//
// internal/policy 的行为测试:policy.toml 的解析优先级、fail-closed 校验、
// ALLOW_COMMANDS REPLACE 语义、Default() 与既有硬编码常量的逐项一致性,
// 以及 WithPolicy/WithAllowedDirs 注入缝的真实生效证明。
package policy_test

import (
	"path/filepath"
	"testing"
)

// testdataPath 返回测试夹具的绝对路径。
func testdataPath(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
