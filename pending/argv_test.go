package pending

import "testing"

// Fingerprints are a cross-repo contract: core and plugins have written historical
// approval records with the same algorithm; changing the join or separator invalidates
// all historical approvals. Golden values exist independently of the implementation,
// proving the SDK implementation matches the old one verbatim.
func TestArgvSHA256_Golden(t *testing.T) {
	cases := []struct {
		name string
		argv []string
		want string
	}{
		{
			"重启用户单元",
			[]string{"systemctl", "--user", "restart", "web.service"},
			"013995b36a7a6e5a76e5c9f28a81bd0d25ee4409664d349d3af44a339e4c7100",
		},
		{
			// This one is a hand-computed constant from the core side, not produced by any implementation.
			"停止用户单元",
			[]string{"systemctl", "--user", "stop", "nginx.service"},
			"802d8be0ec50f15ec1cff1b7187c5f7867d52f1e49891389b44051954c532251",
		},
		{
			"两个短参数",
			[]string{"a", "b"},
			"59b271ae1bbcb1d31d41929817f4b16fb439eb4f31520b5ad1d5ce98920a7138",
		},
		{
			"含空格的单参数",
			[]string{"a b"},
			"c8687a08aa5d6ed2044328fa6a697ab8e96dc34291e8c2034ae8c38e6fcc6d65",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ArgvSHA256(tc.argv); got != tc.want {
				t.Errorf("ArgvSHA256(%q) = %q, want %q", tc.argv, got, tc.want)
			}
		})
	}
}

// The separator must tell "one argument containing a space" apart from "two arguments":
// joining with spaces would collide these argvs, binding the approval to the wrong command.
func TestArgvSHA256_SeparatorIsUnambiguous(t *testing.T) {
	if ArgvSHA256([]string{"a b"}) == ArgvSHA256([]string{"a", "b"}) {
		t.Fatal("[\"a b\"] 与 [\"a\",\"b\"] 的指纹相同:分隔符选错了")
	}
}
