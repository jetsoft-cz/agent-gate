package gatetest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/gate"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
	"github.com/jetsoft-cz/agent-gate/internal/vault/local"
)

// StoredEnv is a gate that keeps its policy in its state directory (0006),
// built the way serve builds it: the bootstrap of the test configuration, a
// memory assignments store, the local store (not created yet) and an empty
// policy. The first administrator's enrolment creates the store and seals
// the empty policy; Policy is the policy to import then.
type StoredEnv struct {
	*Env
	Dir   string
	Local *local.Store
	// Policy is the test configuration as a policy to import: the targets,
	// allowlists, rw filters and unlock times of New, without Passbolt,
	// with New's assignments.
	Policy string
}

// NewStored builds a StoredEnv; http targets point at base.
func NewStored(t testing.TB, base, gateURL string) *StoredEnv {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "c.toml")
	src := strings.NewReplacer("BASE", base, "GATEURL", gateURL).Replace(cfgTemplate)
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	store := access.NewMemory(nil)
	s := &Source{Data: map[string][]byte{}}
	c := &Clock{t: time.Now()}
	v := vault.New(s, cfg.Unlock.MaxTTL.Duration)
	v.SetClock(c.Now)
	g := gate.New(cfg, v, access.NewDecider(store, nil))
	g.Timeout = 2 * time.Second
	g.SetPasskeyStateDir(dir)
	lv := local.Open(dir)
	g.SetLocalVault(lv)
	if err := g.LoadPolicy(dir); err != nil {
		t.Fatal(err)
	}
	pol := strings.Replace(src, "[passbolt]\nurl = \"https://passbolt.test\"\nfolder_id = \"f1\"\n", "", 1) + `
[assignments.agent-gate-scope-ops]
api = "rw"
short = "rw"
box = "ro"

[assignments.agent-gate-scope-viewer]
api = "ro"

[assignments.agent-gate-scope-nobody-has-this]
hidden = "rw"
`
	return &StoredEnv{Env: &Env{Gate: g, Config: cfg, Store: store, Source: s, Clock: c}, Dir: dir, Local: lv, Policy: pol}
}

// ImportRecords puts the test credentials into the local store (it must
// exist), bound to what the targets of base do.
func (e *StoredEnv) ImportRecords(t testing.TB, base string) {
	t.Helper()
	info, err := e.Local.Info()
	if err != nil {
		t.Fatal(err)
	}
	b, err := local.Seal(info.StoreKey, []local.Plain{
		{Name: "token:api", Secret: []byte(Secret), URI: base},
		{Name: "ssh:box", Secret: []byte("not-a-real-key"), URI: "ssh://127.0.0.1:1", Username: "root", Description: config.ReadOnlyMarker},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Local.Import(b, time.Now()); err != nil {
		t.Fatal(err)
	}
}
