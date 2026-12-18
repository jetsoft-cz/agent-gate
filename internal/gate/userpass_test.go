package gate

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/vault"
)

// A basic/digest credential may keep the user name in the Passbolt
// resource's username field and only the password in its secret: the gate
// sends "username:password". The joined form and its base64 are masked.
func TestBasicUsernameField(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Write([]byte("echo " + r.Header.Get("Authorization") + " " + strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")))
	}))
	defer srv.Close()
	e := newEnv(t, srv.URL)
	e.src.mu.Lock()
	e.src.data["token:cam"] = []byte("pa:ss-word")
	e.src.meta = map[string]vault.Resource{"token:cam": {Username: "claude-ro", URI: srv.URL, Description: config.ReadOnlyMarker}}
	e.src.mu.Unlock()
	activate(t, e.g, alice)

	res, err := e.g.ROHTTP(context.Background(), alice, "api-trusted", httpexec.Request{Method: "GET", Path: "/"})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("claude-ro:pa:ss-word"))
	if gotAuth != "Basic "+b64 {
		t.Fatalf("target got %q", gotAuth)
	}
	if strings.Contains(res.Body, b64) || strings.Contains(res.Body, "pa:ss-word") {
		t.Fatalf("credential leaked: %q", res.Body)
	}
}

func TestUserPassword(t *testing.T) {
	for _, tc := range []struct{ user, pass, want string }{
		{"", "viewer:pw", "viewer:pw"},                // old form: everything in the password
		{"claude-ro", "pw", "claude-ro:pw"},           // username field + password
		{" claude-ro ", "p:w", "claude-ro:p:w"},       // password with a colon
		{"claude-ro", "claude-ro:pw", "claude-ro:pw"}, // old form with the username filled in
	} {
		if got := string(vault.UserPassword(tc.user, []byte(tc.pass))); got != tc.want {
			t.Errorf("UserPassword(%q, %q) = %q, want %q", tc.user, tc.pass, got, tc.want)
		}
	}
}
