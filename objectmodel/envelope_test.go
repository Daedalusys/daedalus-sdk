// Envelope tests: byte-level golden locking of the Object wire contract,
// projection shapes for both payload kinds, condition write-back and label
// selector semantics.
package objectmodel

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// TestObject_GoldenRoundTrip locks the byte-level JSON shape of Object with all
// fields (key order = field declaration order), same source and values as the
// golden sample on the daedalus-core controller side.
func TestObject_GoldenRoundTrip(t *testing.T) {
	t.Parallel()
	obj := Object{
		APIVersion: "v1",
		Kind:       KindService,
		Metadata: Metadata{
			Name:        "sshd.service",
			Labels:      map[string]string{"app": "sshd", "tier": "system"},
			Annotations: map[string]string{"owner": "daedalus", "policy": "default"},
			Generation:  7,
		},
		Spec: json.RawMessage(`{"desired":"active"}`),
		Status: Status{
			ObservedGeneration: 7,
			Conditions: []Condition{{
				Type:               "Ready",
				Status:             ConditionTrue,
				Reason:             "AsExpected",
				Message:            "unit active",
				LastTransitionTime: time.Date(2026, 9, 13, 0, 0, 0, 0, time.UTC),
			}},
			Properties: map[string]string{"ActiveState": "active"},
		},
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"api_version":"v1","kind":"service","metadata":{"name":"sshd.service","labels":{"app":"sshd","tier":"system"},"annotations":{"owner":"daedalus","policy":"default"},"generation":7},"spec":{"desired":"active"},"status":{"observed_generation":7,"conditions":[{"type":"Ready","status":"True","reason":"AsExpected","message":"unit active","last_transition_time":"2026-09-13T00:00:00Z"}],"properties":{"ActiveState":"active"}}}`
	if string(b) != want {
		t.Fatalf("Object JSON 漂移:\n got %s\nwant %s", b, want)
	}

	var back Object
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(obj, back) {
		t.Fatalf("往返不等:\n got %#v\nwant %#v", back, obj)
	}
}

// TestObject_OmitEmpty locks the zero-value shape: unfilled labels/conditions/
// properties are absent; api_version has no versioning need but always appears
// (no omitempty, keeping the core-side wire contract byte-identical), and
// generation / observed_generation always appear as counters (zero is valid info).
func TestObject_OmitEmpty(t *testing.T) {
	t.Parallel()
	obj := Resource{Kind: KindService, Name: "sshd", DesiredState: "active"}.Object()
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"api_version":"","kind":"service","metadata":{"name":"sshd","generation":0},"spec":{"desired_state":"active"},"status":{"observed_generation":0}}`
	if string(b) != want {
		t.Fatalf("声明投影形态漂移:\n got %s\nwant %s", b, want)
	}
}

// TestResource_Object_Projection asserts declaration projection moves only
// kind/name/desired_state and never pre-populates Labels/Annotations/Generation.
func TestResource_Object_Projection(t *testing.T) {
	t.Parallel()
	obj := Resource{Kind: KindPackage, Name: "nginx", DesiredState: "latest"}.Object()
	if obj.Kind != KindPackage || obj.Metadata.Name != "nginx" {
		t.Fatalf("kind/name 投影错误: %#v", obj)
	}
	if obj.Metadata.Labels != nil || obj.Metadata.Annotations != nil || obj.Metadata.Generation != 0 {
		t.Fatalf("声明投影不得造 metadata 值: %#v", obj.Metadata)
	}
	var spec ResourceSpec
	if err := json.Unmarshal(obj.Spec, &spec); err != nil {
		t.Fatalf("spec 回解失败: %v", err)
	}
	if spec.DesiredState != "latest" {
		t.Fatalf("desired_state 未进 spec: %s", obj.Spec)
	}
}

// TestServiceState_Object_Projection asserts lossless observation projection:
// all Properties and Conditions land in status, with no dropped keys.
func TestServiceState_Object_Projection(t *testing.T) {
	t.Parallel()
	cond := Condition{Type: "Ready", Status: ConditionTrue, LastTransitionTime: time.Date(2026, 9, 13, 0, 0, 0, 0, time.UTC)}
	st := ServiceState{
		Kind:         "service",
		Name:         "sshd.service",
		DesiredState: "active",
		Properties:   map[string]string{"ActiveState": "active", "SubState": "running"},
		Conditions:   []Condition{cond},
	}
	obj := st.Object()
	if obj.Kind != KindService || obj.Metadata.Name != "sshd.service" {
		t.Fatalf("定位维度投影错误: %#v", obj.Metadata)
	}
	if !reflect.DeepEqual(obj.Status.Properties, st.Properties) {
		t.Fatalf("Properties 丢失: %#v", obj.Status.Properties)
	}
	if !reflect.DeepEqual(obj.Status.Conditions, st.Conditions) {
		t.Fatalf("Conditions 丢失: %#v", obj.Status.Conditions)
	}
	// The return value must not share backing arrays with the source, or consumer condition edits would write back into the observation payload.
	obj.Status.Conditions[0].Status = ConditionFalse
	if st.Conditions[0].Status != ConditionTrue {
		t.Fatal("Conditions 投影与源共享底层数组")
	}
	obj.Status.Properties["ActiveState"] = "failed"
	if st.Properties["ActiveState"] != "active" {
		t.Fatal("Properties 投影与源共享映射")
	}
}

// TestStatus_UpsertCondition locks condition write-back semantics: same Status
// with only a reason change must not refresh LastTransitionTime, a Status change
// must refresh it, and a new type appends as a transition.
func TestStatus_UpsertCondition(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2026, 9, 13, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	var s Status

	if !s.UpsertCondition(Condition{Type: "Ready", Status: ConditionTrue, Reason: "Started", LastTransitionTime: t0}) {
		t.Fatal("新类型首次写入应判为转换")
	}
	if s.UpsertCondition(Condition{Type: "Ready", Status: ConditionTrue, Reason: "StillUp", LastTransitionTime: t1}) {
		t.Fatal("同 Status 的重复写回不得判为转换")
	}
	c, ok := s.GetCondition("Ready")
	if !ok || c.Reason != "StillUp" || !c.LastTransitionTime.Equal(t0) {
		t.Fatalf("同 Status 应更新 reason 并保留原转换时刻: %#v", c)
	}
	if !s.UpsertCondition(Condition{Type: "Ready", Status: ConditionFalse, Reason: "Stopped", LastTransitionTime: t1}) {
		t.Fatal("Status 变化应判为转换")
	}
	c, _ = s.GetCondition("Ready")
	if !c.LastTransitionTime.Equal(t1) {
		t.Fatalf("Status 变化必须刷新转换时刻: %#v", c)
	}
	if n := len(s.Conditions); n != 1 {
		t.Fatalf("同 Type 覆盖后条件数应为 1,得 %d", n)
	}
	s.UpsertCondition(Condition{Type: "Available", Status: ConditionUnknown, LastTransitionTime: t1})
	if n := len(s.Conditions); n != 2 {
		t.Fatalf("异 Type 应追加,条件数应为 2,得 %d", n)
	}
	if _, ok := s.GetCondition("Absent"); ok {
		t.Fatal("GetCondition 命中了不存在的类型")
	}
}

// TestMetadata_LabelSelectors locks the label read API: missing keys and value
// mismatches both reject, and an empty selector is always true (no filtering).
func TestMetadata_LabelSelectors(t *testing.T) {
	t.Parallel()
	m := Metadata{Name: "sshd.service", Labels: map[string]string{"app": "sshd", "tier": "system"}}
	if v, ok := m.Label("app"); !ok || v != "sshd" {
		t.Fatalf("Label 读取失败: %q %v", v, ok)
	}
	if _, ok := m.Label("missing"); ok {
		t.Fatal("Label 命中了不存在的键")
	}
	if !m.MatchLabels(map[string]string{"tier": "system"}) {
		t.Fatal("子集选择器应命中")
	}
	if m.MatchLabels(map[string]string{"tier": "user"}) {
		t.Fatal("值不符的选择器不得命中")
	}
	if m.MatchLabels(map[string]string{"missing": "x"}) {
		t.Fatal("缺键的选择器不得命中")
	}
	if !m.MatchLabels(nil) {
		t.Fatal("空选择器应恒真")
	}
}

// TestServiceState_JSONBackwardCompat asserts legacy persisted lines (without
// a conditions key) still unmarshal under the new schema, so state.jsonl needs
// zero migration.
func TestServiceState_JSONBackwardCompat(t *testing.T) {
	t.Parallel()
	const legacy = `{"kind":"service","name":"sshd.service","desired_state":"","properties":{"ActiveState":"inactive"}}`
	var st ServiceState
	if err := json.Unmarshal([]byte(legacy), &st); err != nil {
		t.Fatalf("旧行回解失败: %v", err)
	}
	if len(st.Conditions) != 0 || st.Properties["ActiveState"] != "inactive" {
		t.Fatalf("旧行回解结果错误: %#v", st)
	}
}

// TestMetadata_BumpGeneration locks that BumpGeneration increments the desired
// version and returns the new value; covers zero, positive and large values.
func TestMetadata_BumpGeneration(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		init int64
		want int64
	}{
		{"零值递增", 0, 1},
		{"正数递增", 7, 8},
		{"大数递增", 1<<62 - 1, 1 << 62},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := &Metadata{Name: "x", Generation: tc.init}
			got := m.BumpGeneration()
			if got != tc.want {
				t.Fatalf("返回值 = %d, want %d", got, tc.want)
			}
			if m.Generation != tc.want {
				t.Fatalf("Generation 字段未更新: got %d, want %d", m.Generation, tc.want)
			}
		})
	}
}

// BumpGeneration must not touch ResourceVersion (incremented by the version
// reconciler after setting spec; BumpGeneration is the tx apply "I expect v+1"
// signal).
func TestMetadata_BumpGeneration_DoesNotTouchResourceVersion(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x", Generation: 5, ResourceVersion: "rv-7"}
	m.BumpGeneration()
	if m.ResourceVersion != "rv-7" {
		t.Fatalf("ResourceVersion 被改: got %q, want %q", m.ResourceVersion, "rv-7")
	}
}

// SetLabel must lazily initialize a nil map and never panic.
func TestMetadata_SetLabel_NilMap(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x"} // Labels == nil
	m.SetLabel("app", "sshd")
	if m.Labels["app"] != "sshd" {
		t.Fatalf("SetLabel 未生效: %#v", m.Labels)
	}
}

func TestMetadata_SetLabel(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x", Labels: map[string]string{"old": "v"}}
	m.SetLabel("app", "sshd")
	if m.Labels["app"] != "sshd" || m.Labels["old"] != "v" {
		t.Fatalf("SetLabel 覆盖语义错误: %#v", m.Labels)
	}
}

func TestMetadata_SetLabel_EmptyKeyPanics(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x"}
	defer func() {
		if recover() == nil {
			t.Fatal("空 key 必须 panic")
		}
	}()
	m.SetLabel("", "v")
}

func TestMetadata_SetAnnotation_NilMap(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x"}
	m.SetAnnotation("owner", "ops")
	if m.Annotations["owner"] != "ops" {
		t.Fatalf("SetAnnotation 未生效: %#v", m.Annotations)
	}
}

func TestMetadata_HasLabel(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x", Labels: map[string]string{"app": "sshd"}}
	if !m.HasLabel("app") {
		t.Fatal("存在的 key 必须命中")
	}
	if m.HasLabel("missing") {
		t.Fatal("不存在的 key 不得命中")
	}
	// Must not panic on a nil map.
	var nilMap Metadata
	if nilMap.HasLabel("any") {
		t.Fatal("nil Labels 必须返回 false")
	}
}

// Empty UID / ResourceVersion do not appear in JSON (omitempty); existing zero-value bytes stay unchanged.
func TestMetadata_UID_ResourceVersion_OmitEmpty(t *testing.T) {
	t.Parallel()
	m := Metadata{Name: "x"}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"x","generation":0}`
	if string(b) != want {
		t.Fatalf("零值形态漂移:\n got %s\nwant %s", b, want)
	}
}

// Non-empty UID / ResourceVersion appear in JSON as uid / resource_version,
// after generation (field declaration order).
func TestMetadata_UID_ResourceVersion_RoundTrip(t *testing.T) {
	t.Parallel()
	m := Metadata{
		Name:            "sshd.service",
		Generation:      7,
		UID:             "abc-123",
		ResourceVersion: "rv-9",
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"sshd.service","generation":7,"uid":"abc-123","resource_version":"rv-9"}`
	if string(b) != want {
		t.Fatalf("序列化漂移:\n got %s\nwant %s", b, want)
	}
	var back Metadata
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m, back) {
		t.Fatalf("往返不等: got %#v want %#v", back, m)
	}
}

// FilterByLabels: subset match, empty selector always true, order preserved, empty input, non-nil empty output.
func TestFilterByLabels(t *testing.T) {
	t.Parallel()
	objs := []Object{
		{Kind: KindService, Metadata: Metadata{Name: "a", Labels: map[string]string{"app": "sshd", "tier": "system"}}},
		{Kind: KindService, Metadata: Metadata{Name: "b", Labels: map[string]string{"app": "nginx", "tier": "system"}}},
		{Kind: KindService, Metadata: Metadata{Name: "c", Labels: map[string]string{"app": "sshd", "tier": "user"}}},
	}

	t.Run("子集匹配", func(t *testing.T) {
		t.Parallel()
		got := FilterByLabels(objs, map[string]string{"app": "sshd"})
		if len(got) != 2 || got[0].Metadata.Name != "a" || got[1].Metadata.Name != "c" {
			t.Fatalf("子集匹配错误: %#v", got)
		}
	})

	t.Run("空选择器恒真", func(t *testing.T) {
		t.Parallel()
		got := FilterByLabels(objs, nil)
		if len(got) != 3 {
			t.Fatalf("空选择器应返回全部: got %d", len(got))
		}
	})

	// An empty selector must return a copy, never sharing the original backing array.
	t.Run("空选择器返回副本", func(t *testing.T) {
		t.Parallel()
		got := FilterByLabels(objs, nil)
		got[0].Metadata.Name = "tampered"
		if objs[0].Metadata.Name == "tampered" {
			t.Fatal("空选择器返回了原切片别名")
		}
	})

	t.Run("空入参", func(t *testing.T) {
		t.Parallel()
		got := FilterByLabels(nil, map[string]string{"app": "x"})
		if got == nil {
			t.Fatal("空入参不得返回 nil 切片(消费方 range 安全)")
		}
		if len(got) != 0 {
			t.Fatalf("空入参应返回空切片: got %d", len(got))
		}
	})
}

// TestOwnerReference_RoundTrip locks OwnerReference field order and omitempty
// semantics: api_version / uid / controller / block_owner_deletion are
// omitempty; kind / name are required and always emitted.
func TestOwnerReference_RoundTrip(t *testing.T) {
	t.Parallel()
	obj := Object{
		Kind: KindService,
		// Spec is explicitly set to json.RawMessage("null") so the marshal+unmarshal
		// round trip satisfies DeepEqual (nil json.RawMessage unmarshals to
		// []byte("null"), which is not DeepEqual to nil — stdlib behavior outside
		// this test's control).
		Spec: json.RawMessage("null"),
		Metadata: Metadata{
			Name: "child",
			OwnerReferences: []OwnerReference{{
				APIVersion:         "v1",
				Kind:               KindService,
				Name:               "parent",
				UID:                "parent-uid-1",
				Controller:         true,
				BlockOwnerDeletion: true,
			}},
		},
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"api_version":"","kind":"service","metadata":{"name":"child","generation":0,"owner_references":[{"api_version":"v1","kind":"service","name":"parent","uid":"parent-uid-1","controller":true,"block_owner_deletion":true}]},"spec":null,"status":{"observed_generation":0}}`
	if string(b) != want {
		t.Fatalf("OwnerReference 序列化漂移:\n got %s\nwant %s", b, want)
	}
	var back Object
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(obj, back) {
		t.Fatalf("往返不等: got %#v want %#v", back, obj)
	}
}

// TestObject_GoldenRoundTrip_FullMetadata locks the byte shape with all fields
// (UID / ResourceVersion / OwnerReferences / Finalizers). The same want literal
// is referenced by daedalus-core/internal/controller/types_test.go, so drift on
// either side fails compilation on the other.
func TestObject_GoldenRoundTrip_FullMetadata(t *testing.T) {
	t.Parallel()
	obj := Object{
		APIVersion: "v1",
		Kind:       KindService,
		Metadata: Metadata{
			Name:            "sshd.service",
			Labels:          map[string]string{"app": "sshd"},
			Annotations:     map[string]string{"owner": "daedalus"},
			Generation:      7,
			UID:             "sshd-uid-1",
			ResourceVersion: "rv-9",
			OwnerReferences: []OwnerReference{{Kind: KindService, Name: "parent.service"}},
			Finalizers:      []Finalizer{"daedalus.core/protect"},
		},
		Spec: json.RawMessage(`{"desired_state":"active"}`),
		Status: Status{
			ObservedGeneration: 6,
			Conditions: []Condition{{
				Type:               "Ready",
				Status:             ConditionTrue,
				Reason:             "AsExpected",
				Message:            "unit active",
				LastTransitionTime: time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC),
			}},
			Properties: map[string]string{"ActiveState": "active"},
		},
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"api_version":"v1","kind":"service","metadata":{"name":"sshd.service","labels":{"app":"sshd"},"annotations":{"owner":"daedalus"},"generation":7,"uid":"sshd-uid-1","resource_version":"rv-9","owner_references":[{"kind":"service","name":"parent.service"}],"finalizers":["daedalus.core/protect"]},"spec":{"desired_state":"active"},"status":{"observed_generation":6,"conditions":[{"type":"Ready","status":"True","reason":"AsExpected","message":"unit active","last_transition_time":"2026-10-10T00:00:00Z"}],"properties":{"ActiveState":"active"}}}`
	if string(b) != want {
		t.Fatalf("Envelope 全字段金样漂移:\n got %s\nwant %s", b, want)
	}

	var back Object
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(obj, back) {
		t.Fatalf("往返不等:\n got %#v\nwant %#v", back, obj)
	}
}

// TestUpsertCondition_SameStatusDoesNotRefreshTime pins that writing back the
// same status does not refresh the transition time, ensuring controller code
// cannot silently refresh it later.
func TestUpsertCondition_SameStatusDoesNotRefreshTime(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	st := Status{Conditions: []Condition{{
		Type: "Ready", Status: ConditionTrue, Reason: "R1", Message: "M1", LastTransitionTime: base,
	}}}
	st.UpsertCondition(Condition{
		Type: "Ready", Status: ConditionTrue, Reason: "R2", Message: "M2", LastTransitionTime: time.Now().UTC(),
	})
	if !st.Conditions[0].LastTransitionTime.Equal(base) {
		t.Fatalf("同状态写回刷了 LastTransitionTime: got %v, want %v",
			st.Conditions[0].LastTransitionTime, base)
	}
	if st.Conditions[0].Reason != "R2" || st.Conditions[0].Message != "M2" {
		t.Fatalf("同状态写回应更新 reason/message: got %#v", st.Conditions[0])
	}
}

// TestFinalizer_AddRemoveHas locks finalizer add/remove/contains semantics:
// first add returns true, duplicate returns false; remove returns true if
// present and false if absent; Has only checks presence.
func TestFinalizer_AddRemoveHas(t *testing.T) {
	t.Parallel()
	m := &Metadata{Name: "x"}

	if !m.AddFinalizer("protect.example.com/cleanup") {
		t.Fatal("首次 AddFinalizer 应返回 true")
	}
	if m.AddFinalizer("protect.example.com/cleanup") {
		t.Fatal("重复 AddFinalizer 应返回 false")
	}
	if !m.HasFinalizer("protect.example.com/cleanup") {
		t.Fatal("已添加 finalizer 必须命中 HasFinalizer")
	}

	if !m.RemoveFinalizer("protect.example.com/cleanup") {
		t.Fatal("存在的 finalizer Remove 必须返回 true")
	}
	if m.RemoveFinalizer("protect.example.com/cleanup") {
		t.Fatal("不存在的 finalizer Remove 必须返回 false")
	}
	if m.HasFinalizer("protect.example.com/cleanup") {
		t.Fatal("移除后不得命中")
	}
}
