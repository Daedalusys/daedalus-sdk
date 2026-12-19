// Package blueprint tests: types, registry, secret reference resolution and the
// confirm_token contract.
//
// Security invariant (framework-level): plaintext secrets never enter audit
// logs. This package and the daedalus.blueprint plugin both promise that no
// real secret value (plaintext password, token, key) is written to the audit
// log. Before KWallet / LoadCredential retrieval is wired (issue #033),
// params accept only secret:// references and reject plaintext; post_check
// subprocess stdout/stderr stays out of audit unless explicitly opted in.
//
// Enforcement path: every tool implementation (render / apply) must validate
// secret references through ResolveSecret before building audit args; valid
// references alone may resolve values, while non-secret:// input errors in
// ResolveSecret and never reaches rendered output or audit args. The guard
// test TestResolveSecret_FailClosed_NoPlaintext locks this line: if an
// implementation bypasses ResolveSecret and puts plaintext into audit args,
// that test still passes while the framework constraint is violated, so this
// comment is the review anchor.
package blueprint

import "testing"

// Minimal valid manifest for tests (only fields required to pass validation).
func validManifest() *BlueprintManifest {
	return &BlueprintManifest{
		ID:             "nginx-vhost",
		DisplayName:    "Nginx VHost",
		Version:        "1.0.0",
		Description:    "为指定域名添加一个 nginx vhost",
		Category:       "web",
		OutputPathTmpl: "/etc/nginx/conf.d/{domain}.conf",
		ReloadService:  "nginx",
		RequiredTools:  []string{"nginx", "systemctl"},
	}
}

// TestBlueprint_New_Happy verifies construction from a valid manifest succeeds
// and RequiredTools does not share the manifest backing array (defensive copy).
func TestBlueprint_New_Happy(t *testing.T) {
	m := validManifest()

	b, err := New(m)
	if err != nil {
		t.Fatalf("New 返回错误,期望 nil: %v", err)
	}
	if b.ID != "nginx-vhost" {
		t.Errorf("ID = %q,期望 %q", b.ID, "nginx-vhost")
	}
	if b.DisplayName != "Nginx VHost" {
		t.Errorf("DisplayName = %q,期望 %q", b.DisplayName, "Nginx VHost")
	}
	if b.Version != "1.0.0" {
		t.Errorf("Version = %q,期望 %q", b.Version, "1.0.0")
	}
	if b.Description != "为指定域名添加一个 nginx vhost" {
		t.Errorf("Description = %q,与输入不符", b.Description)
	}
	if b.Category != "web" {
		t.Errorf("Category = %q,期望 %q", b.Category, "web")
	}
	if b.OutputPathTmpl != "/etc/nginx/conf.d/{domain}.conf" {
		t.Errorf("OutputPathTmpl = %q,与输入不符", b.OutputPathTmpl)
	}
	if b.ReloadService != "nginx" {
		t.Errorf("ReloadService = %q,期望 %q", b.ReloadService, "nginx")
	}
	if len(b.RequiredTools) != 2 || b.RequiredTools[0] != "nginx" || b.RequiredTools[1] != "systemctl" {
		t.Fatalf("RequiredTools = %v,期望 [nginx systemctl]", b.RequiredTools)
	}

	// Mutating the manifest's RequiredTools must not affect the constructed instance (independent copy).
	m.RequiredTools[0] = "mutated"
	if b.RequiredTools[0] == "mutated" {
		t.Error("RequiredTools 与 manifest 共享底层数组,期望独立拷贝")
	}
}

// TestBlueprint_New_EmptyID verifies an empty ID is rejected.
func TestBlueprint_New_EmptyID(t *testing.T) {
	m := validManifest()
	m.ID = ""

	if _, err := New(m); err == nil {
		t.Fatal("New 返回 nil 错误,期望因空 ID 失败")
	}
}

// TestBlueprint_New_EmptyVersion verifies an empty version is rejected.
func TestBlueprint_New_EmptyVersion(t *testing.T) {
	m := validManifest()
	m.Version = ""

	if _, err := New(m); err == nil {
		t.Fatal("New 返回 nil 错误,期望因空版本失败")
	}
}

// TestBlueprint_New_MissingRequiredTools verifies an empty tool list is rejected.
func TestBlueprint_New_MissingRequiredTools(t *testing.T) {
	m := validManifest()
	m.RequiredTools = nil

	if _, err := New(m); err == nil {
		t.Fatal("New 返回 nil 错误,期望因缺少必需工具失败")
	}
}

// TestBlueprint_New_NoPlaceholder verifies an output path template without a {param} placeholder is rejected.
func TestBlueprint_New_NoPlaceholder(t *testing.T) {
	m := validManifest()
	m.OutputPathTmpl = "/etc/nginx/conf.d/site.conf"

	if _, err := New(m); err == nil {
		t.Fatal("New 返回 nil 错误,期望因模板缺占位符失败")
	}
}

// TestBlueprint_New_EmptyPlaceholder verifies the empty placeholder "{}" is
// not valid (no parameter name to substitute) and construction is rejected.
func TestBlueprint_New_EmptyPlaceholder(t *testing.T) {
	m := validManifest()
	m.OutputPathTmpl = "/etc/nginx/conf.d/{}.conf"

	if _, err := New(m); err == nil {
		t.Fatal("New 返回 nil 错误,期望因空占位符失败")
	}
}
