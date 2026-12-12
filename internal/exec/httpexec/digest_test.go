package httpexec

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// RFC 2617 §3.5 example.
func TestDigestRFC2617Vector(t *testing.T) {
	old := randomCnonce
	randomCnonce = func() (string, error) { return "0a4f113b", nil }
	t.Cleanup(func() { randomCnonce = old })

	c, ok := pickDigest(digestChallenges(http.Header{"Www-Authenticate": {
		`Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`,
	}}))
	if !ok {
		t.Fatal("challenge not parsed")
	}
	a, err := digestAuthorization(c, "GET", "/dir/index.html", []byte("Mufasa:Circle Of Life"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`username="Mufasa"`, `response="6629fae49393a05397450978507c4ef1"`, `qop=auth`, `nc=00000001`, `cnonce="0a4f113b"`, `opaque="5ccc069c403ebaf9f0171e9517f40e41"`, `algorithm=MD5`} {
		if !strings.Contains(a, want) {
			t.Errorf("%s missing in %s", want, a)
		}
	}
}

func TestDigestChallengeParsing(t *testing.T) {
	cs := digestChallenges(http.Header{"Www-Authenticate": {
		`Basic realm="x"`,
		`Digest realm="IPNC", qop="auth-int", nonce="a"`, // auth-int only: skipped
		`Digest realm="x", nonce="b", userhash=true`,     // userhash: skipped
		`Digest realm="x", nonce="c", algorithm=SHA-512-256`,
		`Digest realm="a \"q\" b", nonce="d", algorithm=MD5-sess, qop=auth`,
		`Digest realm="r", nonce="e", algorithm=SHA-256, qop="auth"`,
	}})
	if len(cs) != 2 {
		t.Fatalf("got %d challenges: %+v", len(cs), cs)
	}
	if cs[0].realm != `a "q" b` || cs[0].algorithm != "MD5-sess" || !cs[0].qop {
		t.Fatalf("quoted parsing: %+v", cs[0])
	}
	best, _ := pickDigest(cs)
	if best.algorithm != "SHA-256" {
		t.Fatalf("SHA-256 must be preferred, got %s", best.algorithm)
	}
	if _, ok := pickDigest(nil); ok {
		t.Fatal("no challenge must not be picked")
	}
}

// digestServer verifies Digest like a device would (qop auth, given algorithm).
type digestServer struct {
	mu        sync.Mutex
	requests  int
	bodies    []string
	authLines []string
}

func newDigestServer(t *testing.T, user, pass, alg string, qop bool) (*httptest.Server, *digestServer) {
	t.Helper()
	ds := &digestServer{}
	const realm, nonce = "IPNC", "n0nce"
	var newHash func() hash.Hash = md5.New
	if strings.HasPrefix(alg, "SHA-256") {
		newHash = sha256.New
	}
	h := func(parts ...string) string {
		x := newHash()
		x.Write([]byte(strings.Join(parts, ":")))
		return hex.EncodeToString(x.Sum(nil))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ds.mu.Lock()
		ds.requests++
		ds.bodies = append(ds.bodies, string(b))
		ds.authLines = append(ds.authLines, r.Header.Get("Authorization"))
		ds.mu.Unlock()
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Digest ") {
			ch := `Digest realm="` + realm + `", nonce="` + nonce + `", algorithm=` + alg
			if qop {
				ch += `, qop="auth"`
			}
			w.Header().Set("WWW-Authenticate", ch)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		p := parseAuthParams(strings.TrimPrefix(auth, "Digest "))
		ha1 := h(user, realm, pass)
		if strings.HasSuffix(alg, "-sess") {
			ha1 = h(ha1, nonce, p["cnonce"])
		}
		ha2 := h(r.Method, r.URL.RequestURI())
		want := h(ha1, nonce, ha2)
		if qop {
			want = h(ha1, nonce, p["nc"], p["cnonce"], "auth", ha2)
		}
		if p["username"] != user || p["uri"] != r.URL.RequestURI() || p["response"] != want {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "ok "+r.Method)
	}))
	t.Cleanup(srv.Close)
	return srv, ds
}

func TestDigestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		alg string
		qop bool
	}{{"MD5", true}, {"MD5", false}, {"MD5-sess", true}, {"SHA-256", true}, {"SHA-256-sess", true}} {
		srv, ds := newDigestServer(t, "viewer", "p:w", tc.alg, tc.qop)
		res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "digest", Secret: []byte("viewer:p:w")},
			Request{Method: "GET", Path: "/cgi-bin/x.cgi?action=get.info&format=inf"})
		if err != nil {
			t.Fatalf("%s: %v", tc.alg, err)
		}
		if res.Status != 200 || res.Body != "ok GET" {
			t.Fatalf("%s qop=%v: %+v", tc.alg, tc.qop, res)
		}
		if ds.requests != 2 || ds.authLines[0] != "" {
			t.Fatalf("%s: want an unauthenticated request, then one answer: %+v", tc.alg, ds.authLines)
		}
		if _, ok := res.Headers["Www-Authenticate"]; ok {
			t.Fatal("WWW-Authenticate must not reach the agent")
		}
	}
}

func TestDigestPostBodySentAgain(t *testing.T) {
	srv, ds := newDigestServer(t, "u", "pw", "MD5", true)
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "digest", Secret: []byte("u:pw")},
		Request{Method: "POST", Path: "/set", Body: "a=1"})
	if err != nil || res.Status != 200 {
		t.Fatalf("%v %+v", err, res)
	}
	if len(ds.bodies) != 2 || ds.bodies[1] != "a=1" {
		t.Fatalf("body of the answered request: %q", ds.bodies)
	}
}

func TestDigestWrongPasswordAndNoChallenge(t *testing.T) {
	srv, _ := newDigestServer(t, "u", "pw", "MD5", true)
	res, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "digest", Secret: []byte("u:bad")}, Request{Method: "GET", Path: "/"})
	if err != nil || res.Status != http.StatusForbidden {
		t.Fatalf("wrong password: %v %+v", err, res)
	}

	// No 401: the answer comes back as is, after one request.
	plain, s := server(t, false)
	if res, err := Do(context.Background(), Spec{BaseURL: plain.URL, Auth: "digest", Secret: []byte("u:pw")}, Request{Method: "GET", Path: "/"}); err != nil || res.Status != 200 || s.auth != "" {
		t.Fatalf("no challenge: %v %+v auth=%q", err, res, s.auth)
	}

	// 401 with only Basic: error, no credential sent.
	basicOnly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("a credential was sent to a server without a Digest challenge")
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(basicOnly.Close)
	if _, err := Do(context.Background(), Spec{BaseURL: basicOnly.URL, Auth: "digest", Secret: []byte("u:pw")}, Request{Method: "GET", Path: "/"}); err == nil || !strings.Contains(err.Error(), "Digest challenge") {
		t.Fatalf("basic-only challenge: %v", err)
	}

	if _, err := Do(context.Background(), Spec{BaseURL: srv.URL, Auth: "digest", Secret: []byte("nocolon")}, Request{Method: "GET", Path: "/"}); err == nil {
		t.Fatal("digest without colon must fail")
	}
}
