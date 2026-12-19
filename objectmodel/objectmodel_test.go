package objectmodel

// Table-driven tests for package objectmodel: cover the full Kind enum,
// every accept/reject branch of Resource.Validate, the nil entry of
// ValidateResource, and the JSON key contracts of Resource/ServiceState (so
// consumers lock the serialized shape).

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Daedalusys/daedalus-sdk/policy"
)

// TestResource_Validate proves valid Resources (all eight defined Kinds with a
// clean Name) pass validation; empty DesiredState and wildcard "*" Name are
// also valid (the daedalus.service manifest declares resources: [{kind:
// service, name: "*"}]).
func TestResource_Validate(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		res  Resource
	}{
		{"service 全字段", Resource{Kind: KindService, Name: "sshd.service", DesiredState: "active"}},
		{"package 保留 kind", Resource{Kind: KindPackage, Name: "nginx", DesiredState: "installed"}},
		{"container 保留 kind", Resource{Kind: KindContainer, Name: "db01", DesiredState: "running"}},
		{"capability 保留 kind", Resource{Kind: KindCapability, Name: "fs.read", DesiredState: "enabled"}},
		{"task 保留 kind", Resource{Kind: KindTask, Name: "reindex", DesiredState: "pending"}},
		{"transaction 保留 kind", Resource{Kind: KindTransaction, Name: "0123456789abcdef", DesiredState: "applied"}},
		{"policy 保留 kind", Resource{Kind: KindPolicy, Name: "shell", DesiredState: "enforced"}},
		{"通配 Name 合法", Resource{Kind: KindService, Name: "*"}},
		{"空 DesiredState 合法", Resource{Kind: KindService, Name: "crond.service"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := tc.res
			if err := res.Validate(); err != nil {
				t.Fatalf("合法资源被拒绝: %v", err)
			}
		})
	}
}

// TestResource_Validate_Rejects covers all rejection branches: empty Kind,
// unknown Kind, empty Name, Name containing NUL, '/', or ".."; also proves
// multiple defects aggregate into one error (mirroring policy aggregation).
func TestResource_Validate_Rejects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		res     Resource
		wantSub string // field the error must name
	}{
		{"空 Kind", Resource{Name: "a"}, "kind"},
		{"未知 Kind", Resource{Kind: Kind("machine"), Name: "a"}, "kind"},
		{"Kind 大写变体未知", Resource{Kind: Kind("Service"), Name: "a"}, "kind"},
		{"空 Name", Resource{Kind: KindService}, "name"},
		{"Name 含空字节", Resource{Kind: KindService, Name: "ng\ting\x00in"}, "name"},
		{"Name 含斜杠", Resource{Kind: KindService, Name: "etc/passwd"}, "name"},
		{"Name 含路径回溯", Resource{Kind: KindService, Name: "../sshd.service"}, "name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := tc.res
			err := res.Validate()
			if err == nil {
				t.Fatalf("非法资源被接受: %+v", tc.res)
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.wantSub) {
				t.Errorf("错误消息未点名 %q 字段: %v", tc.wantSub, err)
			}
		})
	}
}

// TestResource_Validate_Aggregates proves empty Kind + invalid Name defects are
// all listed at once (aggregated error, not first-error return).
func TestResource_Validate_Aggregates(t *testing.T) {
	t.Parallel()
	res := Resource{Kind: Kind("nope"), Name: "a/b"}
	err := res.Validate()
	if err == nil {
		t.Fatal("非法资源被接受")
	}
	msg := strings.ToLower(err.Error())
	for _, want := range []string{"kind", "name"} {
		if !strings.Contains(msg, want) {
			t.Errorf("聚合错误缺 %q 条目: %v", want, err)
		}
	}
}

// TestKind_Values locks the eight constants to lowercase literal values (wire
// contract: manifest JSON and policy.toml enabled_kinds both use lowercase tokens).
func TestKind_Values(t *testing.T) {
	t.Parallel()
	cases := []struct {
		got  Kind
		want string
	}{
		{KindService, "service"},
		{KindPackage, "package"},
		{KindContainer, "container"},
		{KindCapability, "capability"},
		{KindTask, "task"},
		{KindTransaction, "transaction"},
		{KindPolicy, "policy"},
		{KindFile, "file"},
	}
	for _, tc := range cases {
		if string(tc.got) != tc.want {
			t.Errorf("Kind 常量值漂移: got %q, want %q", string(tc.got), tc.want)
		}
	}
	all := AllKinds()
	if len(all) != len(cases) {
		t.Fatalf("AllKinds 数量 = %d, want %d", len(all), len(cases))
	}
	for _, tc := range cases {
		if !slices.Contains(all, tc.got) {
			t.Errorf("AllKinds 缺 %q", tc.got)
		}
	}
	// The return value must be a copy: caller mutation must not pollute the registry.
	all[0] = Kind("tampered")
	if AllKinds()[0] != KindService {
		t.Error("AllKinds 返回了内部切片的别名")
	}
}

// TestValidateResource_Nil proves nil entries are rejected (manifest arrays
// may contain JSON null; a decoded nil pointer must be blocked at the entry).
func TestValidateResource_Nil(t *testing.T) {
	t.Parallel()
	if err := ValidateResource(nil); err == nil {
		t.Fatal("nil 资源条目被接受")
	}
}

// TestResource_JSONRoundTrip locks Resource's JSON key contract
// (kind / name / desired_state), on which manifest parsing depends.
func TestResource_JSONRoundTrip(t *testing.T) {
	t.Parallel()
	raw := `{"kind":"service","name":"*","desired_state":"active"}`
	var res Resource
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if res.Kind != KindService || res.Name != "*" || res.DesiredState != "active" {
		t.Fatalf("解析结果不符: %+v", res)
	}
	out, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if string(out) != raw {
		t.Errorf("序列化漂移:\ngot  %s\nwant %s", out, raw)
	}
}

// TestServiceState_JSONContract locks ServiceState's four-key serialization
// contract (kind / name / desired_state / properties) used for persisted and
// wire status payloads (Properties keys are verbatim systemctl property names).
func TestServiceState_JSONContract(t *testing.T) {
	t.Parallel()
	st := ServiceState{
		Kind:         "service",
		Name:         "sshd.service",
		DesiredState: "active",
		Properties:   map[string]string{"ActiveState": "inactive", "SubState": "dead"},
	}
	out, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("回解失败: %v", err)
	}
	for _, key := range []string{"kind", "name", "desired_state", "properties"} {
		if _, ok := got[key]; !ok {
			t.Errorf("ServiceState JSON 缺键 %q: %s", key, out)
		}
	}
	props, _ := got["properties"].(map[string]any)
	if props["ActiveState"] != "inactive" {
		t.Errorf("Properties 键必须是 systemctl 属性名原文: %s", out)
	}
}

// ===== Three-point object-model drift pin =====
//
// TestObjectModel_Drift asserts three locks:
//  (a) every value in policy.Default().ObjectModel.EnabledKinds must be a valid
//      Kind in the objectmodel constant set (AllKinds());
//  (b) enabled_kinds decoded by policy.Load from the real policy.toml is also
//      valid item by item and equals Default()'s set (zero drift);
//  (c) canary: the frozen literal []string{"service", "package"} must match
//      both sets exactly — any change on either side (constant values,
//      Default(), policy.toml) lights the canary, and enabling a new kind must
//      explicitly update this test (deliberately high friction, isomorphic to
//      the shellpolicy three-point drift chain; see AGENTS.md CONVENTIONS).
//
// Path resolution: policy package tests walk up policy.ResolvePath()'s
// DevRelPaths candidates from cwd (its package testdata/ hits at level 1); this
// test (cwd = daedalus-sdk/objectmodel) has no package testdata candidate and
// walk-up cannot hit the policy package's testdata, so it points directly at
// ../policy/testdata/policy.toml via a relative path (a production-identical
// copy synced by sync-policy-testdata.sh with
// daedalus/files/system/opt/daedalus/shared/policy.toml; bound to go test's
// package directory mechanism without runtime.Caller, so behavior is deterministic).
//
// Import-cycle check: internal/policy depends only on stdlib + BurntSushi/toml
// and does not import internal/objectmodel; this is an in-package test file of
// objectmodel, so the test-only one-way import (objectmodel test -> policy)
// forms no cycle.

// driftTriplet bundles all inputs for the three-point drift assertion, keeping
// helper parameters bounded. Callers inject every field and compareDriftTriplet
// does pure comparison — negative demonstrations and positive cases share the
// same comparator, proving the comparator is real.
type driftTriplet struct {
	registry     []Kind   // objectmodel constant set (AllKinds() snapshot)
	defaultKinds []string // policy.Default() enabled_kinds
	tomlKinds    []string // real policy.toml enabled_kinds
	canary       []string // frozen literal canary
}

// compareDriftTriplet performs comparisons (a)(b)(c) and names each drift.
func compareDriftTriplet(t *testing.T, trip driftTriplet) {
	t.Helper()

	// (a) Default() subset of constant set: every enabled value must be a defined Kind constant.
	for _, k := range trip.defaultKinds {
		if !slices.Contains(trip.registry, Kind(k)) {
			t.Errorf("(a) Default().enabled_kinds 含非法 Kind %q(不在 AllKinds() 常量集内)", k)
		}
	}
	// (b1) policy.toml subset of constant set.
	for _, k := range trip.tomlKinds {
		if !slices.Contains(trip.registry, Kind(k)) {
			t.Errorf("(b) policy.toml enabled_kinds 含非法 Kind %q(不在 AllKinds() 常量集内)", k)
		}
	}

	// Set equality sorts first (independent of written order; the canary leg uses exact order).
	sorted := func(s []string) []string { out := slices.Clone(s); slices.Sort(out); return out }

	// (b2) policy.toml == Default(): zero drift.
	if !slices.Equal(sorted(trip.tomlKinds), sorted(trip.defaultKinds)) {
		t.Errorf("(b) policy.toml 与 Default() 的 enabled_kinds 漂移: %v vs %v",
			trip.tomlKinds, trip.defaultKinds)
	}

	// (c) Canary: both sets must equal the frozen literal verbatim (ordered exact comparison).
	if !slices.Equal(trip.defaultKinds, trip.canary) {
		t.Errorf("(c) 金丝雀点亮:Default().enabled_kinds 偏离冻结字面量: got %v, want %v",
			trip.defaultKinds, trip.canary)
	}
	if !slices.Equal(sorted(trip.tomlKinds), sorted(trip.canary)) {
		t.Errorf("(c) 金丝雀点亮:policy.toml 的 enabled_kinds 偏离冻结字面量: got %v, want %v",
			trip.tomlKinds, trip.canary)
	}
}

func TestObjectModel_Drift(t *testing.T) {
	// --- (b) leg input: load the production-identical policy.toml copy (policy
	// package testdata, direct relative path; see the path note above) ---
	policyPath := filepath.Join("..", "policy", "testdata", "policy.toml")
	loaded, err := policy.Load(policyPath)
	if err != nil {
		t.Fatalf("生产一致副本 policy.toml 未通过自身校验: %v", err)
	}

	// --- Three-point positive case: constant set / Default() / policy.toml / frozen literal ---
	compareDriftTriplet(t, driftTriplet{
		registry:     AllKinds(),
		defaultKinds: policy.Default().ObjectModel.EnabledKinds,
		tomlKinds:    loaded.ObjectModel.EnabledKinds,
		canary:       []string{"service", "package", "file", "task", "container", "policy"}, // frozen literal: six enabled kinds (file enabled 2026-11: rollback point is the agent's built-in per-file copy, not a host provider)
	})

	// --- Negative extensions: cover every case variant ---
	// The validator rejects every case variant of enabled/canary values: Kind is
	// a lowercase wire token, so "Service"/"SERVICE" etc. must not enter the
	// constant-set comparison channel.
	for _, base := range policy.Default().ObjectModel.EnabledKinds {
		variants := []string{
			strings.ToUpper(base),                // uppercase variant (SERVICE)
			strings.ToUpper(base[:1]) + base[1:], // title-case variant (Service)
			base + " ",                           // trailing space (exact match, not tolerated)
		}
		for _, variant := range variants {
			res := Resource{Kind: Kind(variant), Name: "*"}
			if err := res.Validate(); err == nil {
				t.Errorf("Kind 变体 %q 应被校验器拒绝(未知即拒,大小写敏感)", variant)
			}
		}
	}
}

func TestKind_FileRegistered(t *testing.T) {
	all := AllKinds()
	if len(all) != 8 {
		t.Fatalf("AllKinds 数量 = %d, want 8", len(all))
	}
	if all[len(all)-1] != KindFile {
		t.Errorf("AllKinds 末尾 = %q, want %q(新 kind 追加到末尾,不打乱既有顺序)", all[len(all)-1], KindFile)
	}
	if !validKind(KindFile) {
		t.Error("validKind(KindFile) = false, want true")
	}
}

func TestResource_Validate_FileKindAccepted(t *testing.T) {
	// Name still follows the single-segment no-path-semantics contract; file
	// path resolution belongs to the agent side. This only proves file is in the
	// closed enum and not rejected by the kind branch.
	r := Resource{Kind: KindFile, Name: "nginx.conf"}
	if err := r.Validate(); err != nil {
		t.Fatalf("file kind 应被校验器接受, got %v", err)
	}
}

// TestHasRollbackPoint pins the built-in rollback point table: only file has a
// host-independent built-in rollback point (agent per-file copy); other kinds
// change host state, so their rollback point depends on node-provided snapshot
// mechanisms and is not answered here.
func TestHasRollbackPoint(t *testing.T) {
	if !HasRollbackPoint(KindFile) {
		t.Error("file kind 应当有回滚点")
	}
	for _, k := range []Kind{KindService, KindPackage, KindContainer, KindCapability, KindTask, KindTransaction, KindPolicy} {
		if HasRollbackPoint(k) {
			t.Errorf("kind %q 不应有内建回滚点", k)
		}
	}
}

// TestAdmitsHighRisk pins the table answering whether a high-risk change has a
// promisable restore mechanism: file has a host-independent built-in snapshot;
// package/service restore via a handle the executor writes into the
// transaction after apply (dnf history / apt before-state); all other kinds
// have neither.
//
// This table must be the single source of truth shared by control-plane
// admission and agent admission — duplicating it causes drift where the control
// plane rejects more than the executor: in real acceptance, package high-risk
// was always rejected at the agent node even though the agent could accept it.
func TestAdmitsHighRisk(t *testing.T) {
	if !AdmitsHighRisk(KindFile) {
		t.Error("file:内建快照,应可下发高危")
	}
	for _, k := range []Kind{KindPackage, KindService} {
		if !HasRollbackHandle(k) {
			t.Errorf("kind %q:应登记为可产回滚凭据", k)
		}
		if !AdmitsHighRisk(k) {
			t.Errorf("kind %q:执行器能产回滚凭据,应可下发高危", k)
		}
	}
	for _, k := range []Kind{KindContainer, KindCapability, KindTask, KindTransaction, KindPolicy} {
		if HasRollbackHandle(k) {
			t.Errorf("kind %q:不应登记为可产回滚凭据", k)
		}
		if AdmitsHighRisk(k) {
			t.Errorf("kind %q:既无内建快照也无回滚凭据,不得下发高危", k)
		}
	}
	// Counter-example: the two tables cannot substitute for each other — file has a rollback point before apply, package has
	// a handle only after apply. Merging either into the other breaks both assertions above.
	if HasRollbackHandle(KindFile) {
		t.Error("file 不该被算成凭据型(它 apply 之前就有回滚点)")
	}
	if HasRollbackPoint(KindPackage) {
		t.Error("package 不该被算成有内建回滚点(凭据只有 apply 之后才知道)")
	}
}
