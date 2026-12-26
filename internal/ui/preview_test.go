package ui

import (
	"context"
	"flag"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
)

// A preview of the UI for a person with a real browser, without deploying.
// TEST CODE ONLY: everything here lives in _test.go files, so it is never
// part of the binary (the fixture sign-in in particular cannot be enabled
// there by any flag or configuration).
//
//	go test ./internal/ui -v -run TestPreview -preview=127.0.0.1:8099 -timeout 0
//
// starts the real UI handler on a local HTTPS server (the throwaway
// self-signed certificate of net/http/httptest – the browser warns once; the
// cookies are __Host-/Secure, so plain HTTP cannot work) against the fixture
// gate (fixture_test.go), and prints the URLs. GET /admin/preview-login
// ?as=admin|member signs in a fixture person; further parameters switch the
// fixture state (fwd=up|down|idle|off, problem=1, passkeys=broken|none,
// locked=1, empty=1). Ctrl+C stops it. Nothing is executed or changed: the
// fixture gate refuses every action with a "preview:" message.
//
//	go test ./internal/ui -v -run TestSnapshots -snapshots=DIR
//
// writes every page in the light and the dark theme as static HTML files to
// DIR (with the stylesheet inlined – only in these files – and the theme
// fixed), plus DIR/index.html linking them, to open from disk.

var (
	previewAddr  = flag.String("preview", "", "run the UI preview on this address (e.g. 127.0.0.1:8099) until interrupted")
	snapshotsDir = flag.String("snapshots", "", "write static snapshots of every page in both themes to this directory")
)

// previewHandler is the UI plus the test-only fixture sign-in and index.
func previewHandler(f *fixtureUI) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", f.ui.Handler())
	mux.HandleFunc("GET "+path("/preview-login"), func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		p := fixMember
		if q.Get("as") == "admin" {
			p = fixAdmin
		}
		st := fixtureState{Forward: "up"}
		if v := q.Get("fwd"); v != "" {
			st.Forward = v
		}
		st.Problem = q.Get("problem") == "1"
		st.PasskeysBroken = q.Get("passkeys") == "broken"
		st.NoPasskeys = q.Get("passkeys") == "none"
		st.Locked = q.Get("locked") == "1"
		st.NoKey = q.Get("nokey") == "1"
		st.Empty = q.Get("empty") == "1"
		st.NoPending = q.Get("nopending") == "1"
		st.Vault = q.Get("vault") // the gate's own secret store: "" (with Passbolt) | granted | waiting | none | first | problem | passbolt-missing
		f.gate.set(st)
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: f.signIn(p), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, path("/"), http.StatusSeeOther)
	})
	// Live updates in the preview: change the fixture state while a page is
	// open – GET /admin/preview-change?do=add | decide&id=…[&state=…] |
	// event[&as=admin] | lock | unlock | drop [&after=2s]. "drop" ends every
	// live stream without a reason and holds new ones for 8 s (the
	// "reconnecting…" indicator).
	mux.HandleFunc("GET "+path("/preview-change"), func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		after, _ := time.ParseDuration(q.Get("after"))
		if after > 0 {
			time.AfterFunc(after, func() { previewChange(f, q) })
		} else if err := previewChange(f, q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET "+path("/live"), func(w http.ResponseWriter, r *http.Request) {
		previewMu.Lock()
		hold := time.Until(previewLiveHeld)
		previewMu.Unlock()
		if hold > 0 {
			select {
			case <-time.After(hold):
			case <-r.Context().Done():
				return
			}
		}
		f.ui.Handler().ServeHTTP(w, r)
	})
	mux.HandleFunc("GET "+path("/preview"), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		previewIndex.Execute(w, previewLinks())
	})
	return securityHeaders(mux)
}

var (
	previewMu       sync.Mutex
	previewLiveHeld time.Time // new live streams wait until then ("drop")
	previewSeq      int       // requests added by preview-change
)

// previewChange applies one change of the preview (preview-change).
func previewChange(f *fixtureUI, q url.Values) error {
	who := fixMember
	if q.Get("as") == "admin" {
		who = fixAdmin
	}
	now := time.Now()
	switch q.Get("do") {
	case "add":
		previewMu.Lock()
		previewSeq++
		n := previewSeq
		previewMu.Unlock()
		id := fmt.Sprintf("0c%022x", n)
		f.gate.addPending(&approval.Request{ID: id, Requester: fixMember.OID, RequesterName: fixMember.Name, Target: "box", Kind: "ssh",
			Reason: fmt.Sprintf("Restart the app (live preview request %d).", n), Hash: fixtureHash, State: approval.Pending,
			Created: now, Expires: now.Add(30 * time.Minute), Steps: []approval.Step{{Exec: fmt.Sprintf("systemctl restart app-%d", n)}}})
		f.ui.events.Record(audit.Event{Type: audit.TypeRWRequest, Principal: fixMember.OID, PrincipalName: fixMember.Name, Target: "box", Request: id,
			Command: fmt.Sprintf("systemctl restart app-%d", n)})
	case "decide":
		id := q.Get("id")
		if !idPattern.MatchString(id) {
			return fmt.Errorf("id")
		}
		st := q.Get("state")
		if st == "" {
			st = approval.Rejected
		}
		f.gate.setState(id, st)
	case "event":
		f.ui.events.Record(audit.Event{Type: audit.TypeRO, Principal: who.OID, PrincipalName: who.Name, Target: "box",
			Command: "ha core logs --lines " + strconv.Itoa(now.Second())})
	case "lock", "unlock":
		st := f.gate.state()
		st.Locked = q.Get("do") == "lock"
		f.gate.set(st)
		typ := audit.TypeLock
		if !st.Locked {
			typ = audit.TypeActivate
		}
		f.ui.events.Record(audit.Event{Type: typ, Principal: who.OID, PrincipalName: who.Name})
	case "drop":
		previewMu.Lock()
		previewLiveHeld = now.Add(8 * time.Second)
		previewMu.Unlock()
		f.ui.live.mu.Lock()
		for _, st := range slices.Clone(f.ui.live.streams) {
			f.ui.live.endLocked(st, "") // no "end" event: EventSource reconnects
		}
		f.ui.live.mu.Unlock()
	default:
		return fmt.Errorf("unknown change")
	}
	return nil
}

type previewLink struct{ Label, URL string }

func previewLinks() []previewLink {
	l := []previewLink{
		{"Sign-in page (anonymous)", path("/")},
		{"Member: dashboard (pending, running, done, failed, rejected, expired; batch, ssh prefix, http body)", path("/preview-login?as=member")},
		{"Member: locked, no passkeys", path("/preview-login?as=member&locked=1&passkeys=none")},
		{"Member: nothing at all (empty states)", path("/preview-login?as=member&empty=1")},
		{"Admin: everything, audit forwarding connected", path("/preview-login?as=admin")},
		{"Admin: audit forwarding down", path("/preview-login?as=admin&fwd=down")},
		{"Admin: audit forwarding not connected yet", path("/preview-login?as=admin&fwd=idle")},
		{"Admin: broken assignments file and passkey store, forwarding off", path("/preview-login?as=admin&fwd=off&problem=1&passkeys=broken")},
		{"Live: member with nothing pending – then open " + path("/preview-change?do=add") + " in another tab", path("/preview-login?as=member&nopending=1")},
	}
	for _, id := range fixtureRequestIDs {
		l = append(l, previewLink{"Request " + id + " (after signing in)", path("/rw/" + id)})
	}
	l = append(l, previewLink{"Admin: Settings → Secrets (after signing in as admin)", path("/settings/secrets")},
		previewLink{"Admin: add a secret", path("/settings/secrets/new?op=put")},
		previewLink{"Admin: generate an SSH key", path("/settings/secrets/new?op=generate-ssh")},
		previewLink{"Admin: a prepared change of a secret", path("/settings/secrets/change/" + fixSecretChangeID)},
		previewLink{"Admin: Settings → Runners", path("/settings/runners")})
	return append(l, previewLink{"A 404 page", path("/rw/0123456789abcdef01234567")})
}

var previewIndex = template.Must(template.New("idx").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>agent-gate preview</title></head><body>
<h1>agent-gate UI preview (fixture data, nothing runs)</h1><ul>{{range .}}<li><a href="{{.URL}}">{{.Label}}</a></li>{{end}}</ul></body></html>`))

func TestPreview(t *testing.T) {
	if *previewAddr == "" {
		t.Skip("run with -v -preview=127.0.0.1:8099 -timeout 0 to look at the UI in a browser")
	}
	ln, err := net.Listen("tcp", *previewAddr)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureUI()
	srv := httptest.NewUnstartedServer(previewHandler(f))
	srv.Listener.Close()
	srv.Listener = ln
	srv.StartTLS()
	defer srv.Close()
	base := srv.URL
	fmt.Printf("\nagent-gate UI preview on %s (self-signed certificate: accept the browser's warning once)\n\n", base)
	fmt.Printf("  index of every variant: %s%s\n", base, path("/preview"))
	for _, l := range previewLinks()[:8] {
		fmt.Printf("  %-70s %s%s\n", l.Label, base, l.URL)
	}
	fmt.Printf("\nCtrl+C stops the preview.\n")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	<-ctx.Done()
}

// snapshot turns a rendered page into a file that works from disk: the
// stylesheet inlined (only here), the theme fixed, links to other pages
// pointed at their snapshot files where there is one.
func snapshot(page, theme string, files map[string]string) string {
	page = strings.Replace(page, `<link rel="stylesheet" href="`+stylesheetPath+`" integrity="`+sri(stylesheet)+`">`, "<style>\n"+stylesheet+"</style>", 1)
	page = strings.Replace(page, `<html lang="en">`, `<html lang="en" data-theme="`+theme+`" data-js="">`, 1)
	return regexp.MustCompile(`href="(`+regexp.QuoteMeta(Prefix)+`/[^"]*)"`).ReplaceAllStringFunc(page, func(m string) string {
		u := strings.TrimSuffix(strings.TrimPrefix(m, `href="`), `"`)
		if f, ok := files[u]; ok {
			return `href="` + f + "-" + theme + `.html"`
		}
		return m
	})
}

func TestSnapshots(t *testing.T) {
	if *snapshotsDir == "" {
		t.Skip("run with -snapshots=DIR to write static snapshots of every page")
	}
	if err := os.MkdirAll(*snapshotsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pages := renderAllPages(t)
	// variants with every disclosure open (Details, View diff, Extend, the
	// history rows) – a static file cannot be clicked open
	for _, p := range pages {
		switch p.Name {
		case "dashboard-member", "dashboard-locked-member", "dashboard-viewall-admin", "request-" + idPutDiff + "-member":
			open := p
			open.Name += "-open"
			open.Body = strings.ReplaceAll(p.Body, "<details class=", "<details open class=")
			pages = append(pages, open)
		}
	}
	// links of the admin pages lead to the admin snapshots
	files := map[string]string{
		path("/"): "dashboard-admin", path("/settings"): "settings-admin", path("/passkeys"): "passkeys-admin",
	}
	for _, id := range fixtureRequestIDs {
		files[path("/rw/"+id)] = "request-" + id + "-admin"
	}
	var index strings.Builder
	index.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>agent-gate snapshots</title></head><body><h1>agent-gate UI snapshots</h1>` +
		`<p>Static renderings of the real templates with fixture data (` + time.Now().Format(time.RFC3339) + `). The passkey and theme scripts do not run from disk.</p><table><tr><th>page</th><th>status</th><th>light</th><th>dark</th></tr>`)
	for _, p := range pages {
		m := files
		if p.Who == "member" {
			m = map[string]string{}
			for k, v := range files {
				m[k] = strings.Replace(v, "-admin", "-member", 1)
			}
			delete(m, path("/settings"))
		}
		for _, theme := range []string{"light", "dark"} {
			name := p.Name + "-" + theme + ".html"
			if err := os.WriteFile(filepath.Join(*snapshotsDir, name), []byte(snapshot(p.Body, theme, m)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(&index, `<tr><td>%s</td><td>%d</td><td><a href="%s-light.html">light</a></td><td><a href="%s-dark.html">dark</a></td></tr>`,
			template.HTMLEscapeString(p.Name), p.Status, p.Name, p.Name)
	}
	index.WriteString("</table></body></html>")
	if err := os.WriteFile(filepath.Join(*snapshotsDir, "index.html"), []byte(index.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	abs, _ := filepath.Abs(*snapshotsDir)
	fmt.Printf("\n%d pages × 2 themes written; open %s\n", len(pages), filepath.Join(abs, "index.html"))
}

// The preview's fixture sign-in exists only in test code: the real handler
// has no such route.
func TestPreviewLoginNotInBinary(t *testing.T) {
	f := newFixtureUI()
	for _, r := range f.ui.routes() {
		if strings.Contains(r.pattern, "preview") {
			t.Fatalf("route %s in the real handler", r.pattern)
		}
	}
	w := httptest.NewRecorder()
	f.ui.Handler().ServeHTTP(w, httptest.NewRequest("GET", path("/preview-login?as=admin"), nil))
	if w.Code != http.StatusNotFound || len(w.Result().Cookies()) != 0 {
		t.Fatalf("real handler on /preview-login: %d", w.Code)
	}
	for _, src := range []string{templateSources(t)} {
		if strings.Contains(src, "preview-login") || strings.Contains(src, "fixMember") {
			t.Fatal("non-test source mentions the preview sign-in")
		}
	}
	// and the preview handler does sign in (so the test above means something)
	w = httptest.NewRecorder()
	previewHandler(f).ServeHTTP(w, httptest.NewRequest("GET", path("/preview-login?as=admin"), nil))
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Fatalf("preview login: %d", w.Code)
	}
}
