package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/access"
	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/exec/sshtest"
	"github.com/jetsoft-cz/agent-gate/internal/mint/minttest"
)

const plainGHTarget = `[targets.gh]
kind = "http"
base_url = "GHBASE"
allow_plain_http = true
ro = { mode = "http-trusted", credential = "gh", auth = "bearer", why = "read-only token" }`

const mintedGHTarget = `[targets.gh]
kind = "http"
base_url = "GHBASE"
tls_fingerprint = "FP"
ro = { mode = "http-trusted", why = "read-only App token", auth = "github-app", credential = "gh-app", app_id = "123456", installation_id = "7890", permissions = { contents = "read", metadata = "read" }, api_base = "MINT" }`

// A source whose target authenticates as a GitHub App: the content is
// fetched with a token minted from the ro permission set, through the same
// lease path as every other call.
func TestPutMintedSource(t *testing.T) {
	gh := &fakeGitHub{commits: map[string]string{}, files: map[string]map[string]string{}, dirs: map[string]bool{}}
	gh.srv = httptest.NewTLSServer(http.HandlerFunc(gh.serve))
	t.Cleanup(gh.srv.Close)
	fp := sha256.Sum256(gh.srv.Certificate().Raw)
	mgh := minttest.NewGitHub(t)
	if !strings.Contains(putExtra, plainGHTarget) {
		t.Fatal("putExtra changed")
	}
	extra := strings.Replace(putExtra, plainGHTarget, mintedGHTarget, 1)
	extra = strings.NewReplacer("GHBASE", gh.srv.URL, "FP", hex.EncodeToString(fp[:]), "MINT", mgh.URL()).Replace(extra)
	e := newEnvWith(t, "http://127.0.0.1:1", extra)
	if err := e.g.SetMintHTTPClient(mgh.Client()); err != nil {
		t.Fatal(err)
	}
	key, pub := sshtest.ClientKey(t)
	fs := newFakeFS(t)
	srv := sshtest.StartWith(t, pub, fs.handle)
	host, port := srv.HostPort()
	tg := e.g.conf().Targets["ha"]
	tg.Host, tg.Port, tg.HostKey = host, port, srv.HostKeyLine()
	e.g.conf().Targets["ha"] = tg
	e.src.data["key:gh-app"] = minttest.KeyPEM()
	e.src.data["ssh:ha-rw"] = key
	e.src.data["ssh:ha"] = []byte(haROCred)
	grant(t, e.g, "agent-gate-scope-deploy", "ha", access.Grant{Right: access.RW})
	grant(t, e.g, "agent-gate-scope-deploy", "gh", access.Grant{Right: access.RO})
	gh.commit(commitA, map[string]string{"ha/site/new.yaml": "new: file\n"})
	activate(t, e.g, deployer)
	pe := &putEnv{env: e, gh: gh, fs: fs, ssh: srv}

	r, err := pe.submit(t, deployer, "ha", putStep("infra", commitA, "ha/site/new.yaml", "/config/automations/new.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if req := mgh.Requested(); len(req) != 1 || req[0]["contents"] != "read" || len(req[0]) != 2 {
		t.Fatalf("minted with %v", req)
	}
	gh.mu.Lock()
	auths := append([]string(nil), gh.auths...)
	gh.mu.Unlock()
	if len(auths) != 2 || !strings.HasPrefix(auths[0], "Bearer ghs") {
		t.Fatalf("source saw %q", auths)
	}
	if st := pe.approveAndWait(t, deployer, r); st.State != approval.Done || string(fs.get("/config/automations/new.yaml").content) != "new: file\n" {
		t.Fatalf("%+v", st.Results)
	}
	if len(mgh.Requested()) != 1 || gh.hitCount() != 2 {
		t.Error("the source was contacted again at execution")
	}
}
