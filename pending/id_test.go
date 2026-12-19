package pending

import "testing"

// The id derivation rule matches existing plugins pendingIDFor verbatim: changing join
// order or byte count changes all historical ids, so signed approvals all stop matching.
// Golden values pin this.
func TestDeriveID_Golden(t *testing.T) {
	const (
		kind        = "service"
		unit        = "web.service"
		desired     = "restarted"
		scope       = "systemd:user:restart:web.service"
		stopDesired = "stopped"
		stopScope   = "systemd:user:stop:web.service"
	)

	cases := []struct {
		name         string
		desiredState string
		scope        string
		executorUID  uint32
		want         string
	}{
		{"普通用户", desired, scope, 1000, "p-517e2253edd4d4a9"},
		{"另一个用户", desired, scope, 1001, "p-74cbd221436f0ade"},
		{"root 自己", desired, scope, 0, "p-08e7d2815da59af7"},
		{"停止意图", stopDesired, stopScope, 1000, "p-0cdfaf10d33702f4"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DeriveID(kind, unit, tc.desiredState, tc.scope, tc.executorUID)
			if got != tc.want {
				t.Errorf("DeriveID(...) = %q, want %q", got, tc.want)
			}
			if err := ValidateID(got); err != nil {
				t.Errorf("派生出的 id %q 没过形状门: %v", got, err)
			}
		})
	}
}

// The same input must always yield the same id: the AI's second call for the same intent relies on it to find the human-approved entry.
func TestDeriveID_Stable(t *testing.T) {
	first := DeriveID("service", "web.service", "restarted", "systemd:user:restart:web.service", 1000)
	for i := 0; i < 3; i++ {
		if got := DeriveID("service", "web.service", "restarted", "systemd:user:restart:web.service", 1000); got != first {
			t.Fatalf("同输入第 %d 次派生出不同 id: %q != %q", i+2, got, first)
		}
	}
}

// The executor must be part of the derivation input: without uid, two users on the same
// intent collide on one id and one root approval would approve it for everyone.
func TestDeriveID_SeparatesExecutors(t *testing.T) {
	a := DeriveID("service", "web.service", "restarted", "systemd:user:restart:web.service", 1000)
	b := DeriveID("service", "web.service", "restarted", "systemd:user:restart:web.service", 1001)
	root := DeriveID("service", "web.service", "restarted", "systemd:user:restart:web.service", 0)
	if a == b || a == root || b == root {
		t.Fatalf("不同执行者派生出相同 id: 1000=%q 1001=%q root=%q", a, b, root)
	}
}

// id is joined directly into file paths, so the shape gate must block path separators and control characters before touching any path.
func TestValidateID(t *testing.T) {
	valid := []string{
		"p-517e2253edd4d4a9",
		"p-a",
		"p-a.b_c-d",
		"p-0",
	}
	for _, id := range valid {
		if err := ValidateID(id); err != nil {
			t.Errorf("ValidateID(%q) 应通过, 实得 %v", id, err)
		}
	}

	invalid := []string{
		"",
		"p-",
		"p-a/b",
		`p-a\b`,
		"p-../x",
		"p-a b",
		"pp-abc",
		"p-a\x01b",
		"p-a\x7fb",
		"p-\x00a",
	}
	for _, id := range invalid {
		if err := ValidateID(id); err == nil {
			t.Errorf("ValidateID(%q) 应被拒, 实得 nil", id)
		}
	}
}
