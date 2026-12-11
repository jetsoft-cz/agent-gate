package policy

import "testing"

func TestMatchGlob(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{"/config/automations/**", "/config/automations/a.yaml", true},
		{"/config/automations/**", "/config/automations/sub/b.yaml", true},
		{"/config/automations/**", "/config/automationsX/a.yaml", false},
		{"/config/automations/**", "/config/scripts.yaml", false},
		{"**/secrets.yaml", "/config/secrets.yaml", true},
		{"**/secrets.yaml", "/secrets.yaml", true},
		{"**/secrets.yaml", "/config/my-secrets.yaml", false},
		{"**/.storage/**", "/config/.storage/auth", true},
		{"**/.storage/**", "/config/.storage/x/y", true},
		{"**/.storage/**", "/config/storage/auth", false},
		{"**/*.pem", "/config/ssl/key.pem", true},
		{"**/id_*", "/root/.ssh/id_ed25519", true},
		{"ha/site/**", "ha/site/configuration.yaml", true},
		{"ha/site/**", "ha/site/packages/a.yaml", true},
		{"ha/site/**", "ha/farm/configuration.yaml", false},
		{"ha/site/**", "/ha/site/x", false}, // relative pattern, absolute path
		{"/ha/site/**", "ha/site/x", false}, // absolute pattern, relative path
		{"**/secrets.yaml", "ha/secrets.yaml", true},
		{"ha/*.yaml", "ha/a.yaml", true},
		{"ha/*.yaml", "ha/sub/a.yaml", false},
		{"/config/a.yaml", "/config/a.yaml", true},
		{"/config/**/x.yaml", "/config/x.yaml", true},
		{"/config/**/x.yaml", "/config/a/b/x.yaml", true},
		{"", "/x", false},
	} {
		if got := MatchGlob(c.pattern, c.path); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestValidPathGlob(t *testing.T) {
	for _, c := range []struct {
		pattern string
		abs, ok bool
	}{
		{"/config/**", true, true},
		{"**/secrets.yaml", true, true},
		{"config/**", true, false},
		{"/", true, false},
		{"/config//x", true, false},
		{"/config/../x", true, false},
		{"/config/a**b", true, false},
		{"/config/[", true, false},
		{"ha/site/**", false, true},
		{"/ha/site/**", false, false},
		{"**/x", false, true},
		{"", false, false},
	} {
		if err := ValidPathGlob(c.pattern, c.abs); (err == nil) != c.ok {
			t.Errorf("ValidPathGlob(%q, %v) = %v, want ok=%v", c.pattern, c.abs, err, c.ok)
		}
	}
}

func TestCleanPaths(t *testing.T) {
	for p, ok := range map[string]bool{
		"/config/a.yaml": true, "/config/a b/c's $x `y`.yaml": true, "/-x": true,
		"config/a": false, "/": false, "/config/": false, "/config//a": false,
		"/config/../etc/passwd": false, "/config/./a": false, "": false,
	} {
		if err := CleanAbs(p); (err == nil) != ok {
			t.Errorf("CleanAbs(%q) = %v", p, err)
		}
	}
	for p, ok := range map[string]bool{
		"ha/site/configuration.yaml": true, "a": true,
		"/ha/a": false, "ha/": false, "ha//a": false, "ha/../a": false, "./a": false, `ha\a`: false, "": false,
	} {
		if err := CleanRel(p); (err == nil) != ok {
			t.Errorf("CleanRel(%q) = %v", p, err)
		}
	}
	for _, c := range []struct {
		root, p string
		want    bool
	}{
		{"/config", "/config/a", true}, {"/config", "/configX/a", false}, {"/config", "/config", false},
		{"/", "/a", true}, {"/config/x", "/config/x/y/z", true},
	} {
		if Within(c.root, c.p) != c.want {
			t.Errorf("Within(%q, %q)", c.root, c.p)
		}
	}
}
