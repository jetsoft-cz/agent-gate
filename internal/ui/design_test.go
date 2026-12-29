package ui

import (
	"bytes"
	"fmt"
	"html"
	"html/template"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
)

// Tests of the presentation: the shell on every page, CSP and static
// assets, no inline style or script anywhere, the icon helper, badges, the
// verbatim approval content, the theme script and the stylesheet (custom
// properties, contrast, forbidden properties). There is no browser here:
// what can be checked mechanically is checked; the rest is for a human with
// the preview (preview_test.go).

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func (c *fixtureClient) get(t *testing.T, p string) (*http.Response, string) {
	t.Helper()
	resp, err := c.client.Get(c.srv.URL + p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func (c *fixtureClient) post(t *testing.T, p string, form url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := c.client.PostForm(c.srv.URL+p, form)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// renderedPage is one page of the fixture UI.
type renderedPage struct {
	Name   string // file-name friendly
	Who    string // anonymous, member, admin
	Status int
	Body   string
}

var fixtureRequestIDs = []string{idPrefixed, idPasskey, idLocked, idSecret, idNoPasskey, idFilter, idImitation, idPutDiff, idPutNew, idBatch, idLong, idRunning, idDone, idFailed, idRejected, idExpired}

// renderAllPages renders every page of the UI in every fixture state, for
// members and administrators, plus the sign-in, refusal and error pages.
func renderAllPages(t *testing.T) []renderedPage {
	t.Helper()
	f := newFixtureUI()
	var out []renderedPage
	add := func(name, who string, resp *http.Response, body string) {
		out = append(out, renderedPage{name, who, resp.StatusCode, body})
	}
	anon := f.client(t, nil)
	member := f.client(t, &fixMember)
	admin := f.client(t, &fixAdmin)
	r, b := anon.get(t, path("/"))
	add("signin", "anonymous", r, b)

	states := []struct {
		name string
		st   fixtureState
	}{
		{"", fixtureState{Forward: "up"}},
		{"-locked", fixtureState{Forward: "down", Locked: true, NoPasskeys: true}},
		{"-empty", fixtureState{Forward: "idle", Empty: true}},
		{"-problems", fixtureState{Forward: "off", Problem: true, PasskeysBroken: true}},
		{"-vault", fixtureState{Forward: "up", Locked: true, Vault: "granted"}},
		{"-vault-waiting", fixtureState{Forward: "up", Locked: true, Vault: "waiting"}},
		{"-vault-first", fixtureState{Forward: "up", Locked: true, Vault: "first"}},
		{"-readonly", fixtureState{Forward: "up", ReadOnly: true, ApprovalOTP: true}},
		{"-nokey", fixtureState{Forward: "up", NoKey: true}},
	}
	for _, s := range states {
		f.gate.set(s.st)
		for _, c := range []struct {
			who string
			cl  *fixtureClient
		}{{"member", member}, {"admin", admin}} {
			pages := []struct{ name, p string }{{"dashboard", "/"}, {"passkeys", "/passkeys"}}
			if c.who == "admin" {
				pages = append(pages, struct{ name, p string }{"settings", "/settings"}, struct{ name, p string }{"secrets", "/settings/secrets"}, struct{ name, p string }{"runners", "/settings/runners"})
			}
			for _, pg := range pages {
				r, b := c.cl.get(t, path(pg.p))
				add(pg.name+s.name+"-"+c.who, c.who, r, b)
			}
		}
	}
	f.gate.set(fixtureState{Forward: "up"})
	for _, id := range fixtureRequestIDs {
		r, b := member.get(t, path("/rw/"+id))
		add("request-"+id+"-member", "member", r, b)
		r, b = admin.get(t, path("/rw/"+id))
		add("request-"+id+"-admin", "admin", r, b)
	}
	// passkey registration allowed (after a step-up)
	reg := f.client(t, nil)
	sid := f.signIn(fixMember)
	f.ui.mu.Lock()
	f.ui.sessions[sid].mayRegister = time.Now().Add(time.Minute)
	f.ui.mu.Unlock()
	reg.client.Jar.SetCookies(mustURL(reg.srv.URL), []*http.Cookie{{Name: sessionCookie, Value: sid, Path: "/", Secure: true}})
	r, b = reg.get(t, path("/passkeys"))
	add("passkeys-register-member", "member", r, b)

	// the administrator's dashboard with "View all" on (everybody's requests),
	// in the normal and the locked state
	admin.post(t, path("/view-all"), url.Values{"csrf": {sessionCSRF(f, admin)}, "all": {"1"}})
	r, b = admin.get(t, path("/"))
	add("dashboard-viewall-admin", "admin", r, b)
	f.gate.set(fixtureState{Forward: "up", Locked: true})
	r, b = admin.get(t, path("/"))
	add("dashboard-viewall-locked-admin", "admin", r, b)
	f.gate.set(fixtureState{Forward: "up"})
	admin.post(t, path("/view-all"), url.Values{"csrf": {sessionCSRF(f, admin)}, "all": {"0"}})

	// a flash after an action, and the conflict page of the editor
	r = fixtureUnlock(t, f, member, "000000")
	r, b = member.get(t, path("/"))
	add("dashboard-flash-member", "member", r, b)
	r, b = admin.post(t, path("/assignments/set"), url.Values{"csrf": {sessionCSRF(f, admin)}, "role": {"agent-gate-scope-ops"}, "target": {"api"}, "right": {"ro"}, "expect": {"rw"}})
	add("settings-conflict-admin", "admin", r, b)
	// the policy pages (0006): editors, import, a prepared change, the seal
	for _, pg := range []struct{ name, p string }{
		{"settings-edit-target-admin", "/settings/edit?kind=targets&name=api"},
		{"settings-edit-new-admin", "/settings/edit?kind=allowlists"},
		{"settings-edit-settings-admin", "/settings/edit?kind=settings"},
		{"settings-import-admin", "/settings/import"},
		{"settings-change-admin", "/settings/change/" + fixChangeID},
		{"settings-seal-admin", "/settings/seal"},
		// the secrets (0006 step 5)
		{"settings-secrets-admin", "/settings/secrets"},
		{"settings-secret-put-admin", "/settings/secrets/new?op=put"},
		{"settings-secret-replace-admin", "/settings/secrets/new?op=put&name=token:api"},
		{"settings-secret-ssh-admin", "/settings/secrets/new?op=generate-ssh"},
		{"settings-secret-cert-admin", "/settings/secrets/new?op=generate-cert"},
		{"settings-secret-passbolt-admin", "/settings/secrets/new?op=passbolt-key"},
		{"settings-secret-change-admin", "/settings/secrets/change/" + fixSecretChangeID},
	} {
		r, b = admin.get(t, path(pg.p))
		add(pg.name, "admin", r, b)
	}
	f.gate.set(fixtureState{Forward: "up", Seal: "mismatch"})
	r, b = admin.get(t, path("/settings"))
	add("settings-mismatch-admin", "admin", r, b)
	r, b = admin.get(t, path("/settings/seal"))
	add("settings-seal-mismatch-admin", "admin", r, b)
	f.gate.set(fixtureState{Forward: "up"})

	// error and message pages
	r, b = member.get(t, path("/settings"))
	add("error-403-member", "member", r, b)
	r, b = member.get(t, path("/rw/0123456789abcdef01234567"))
	add("error-404-member", "member", r, b)
	r, b = anon.post(t, path("/lock"), url.Values{})
	add("error-401", "anonymous", r, b)
	r, b = member.post(t, path("/lock"), url.Values{"csrf": {"wrong"}})
	add("error-403-csrf", "member", r, b)
	for _, st := range []int{http.StatusBadRequest, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		w := httptest.NewRecorder()
		securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			errorPage(w, st, "message of the "+strconv.Itoa(st)+" page")
		})).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		add("error-"+strconv.Itoa(st), "anonymous", w.Result(), w.Body.String())
	}
	w := httptest.NewRecorder()
	renderMessage(w, http.StatusForbidden, refusedMessage)
	add("refused", "anonymous", w.Result(), w.Body.String())
	w = httptest.NewRecorder()
	renderMessage(w, http.StatusForbidden, messageData{Title: "Passkey not added", Icon: "key", Tone: toneDanger, Message: "This was not a fresh sign-in.", Back: "/passkeys", BackLabel: "Back to passkeys"})
	add("stepup-refused", "anonymous", w.Result(), w.Body.String())
	return out
}

// sessionCSRF returns the form token of the client's session.
func sessionCSRF(f *fixtureUI, c *fixtureClient) string {
	for _, ck := range c.client.Jar.Cookies(mustURL(c.srv.URL)) {
		if ck.Name == sessionCookie {
			f.ui.mu.Lock()
			defer f.ui.mu.Unlock()
			return f.ui.sessions[ck.Value].csrf
		}
	}
	return ""
}

func TestCSPExact(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	want := "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' https://login.microsoftonline.com; frame-ancestors 'none'; base-uri 'none'"
	for _, p := range []string{"/", "/passkeys", "/rw/" + idPrefixed, "/settings", "/static/nope.css"} {
		resp, _ := c.get(t, path(p))
		if got := resp.Header.Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: CSP %q", p, got)
		}
	}
	for _, f := range staticFiles {
		resp, _ := c.get(t, f.path)
		if got := resp.Header.Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: CSP %q", f.path, got)
		}
	}
	if strings.Contains(csp, "unsafe") || strings.Contains(csp, "data:") || strings.Contains(csp, "blob:") || strings.Contains(csp, "*") {
		t.Fatal("CSP allows more than our own origin")
	}
}

// Every static file: hashed path under /admin/static/, the right bytes and
// type, a year of immutable caching, nosniff; the pages load the stylesheet
// and the theme script with matching integrity.
func TestStaticAssets(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, nil)
	name := regexp.MustCompile(`^` + regexp.QuoteMeta(Prefix) + `/static/([a-z]+)\.([0-9a-f]{16})\.(js|css|svg)$`)
	types := map[string]string{"js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8", "svg": "image/svg+xml"}
	seen := map[string]bool{}
	for _, sf := range staticFiles {
		m := name.FindStringSubmatch(sf.path)
		if m == nil {
			t.Fatalf("static path %q", sf.path)
		}
		if seen[sf.path] {
			t.Fatalf("duplicate %s", sf.path)
		}
		seen[sf.path] = true
		if staticPath(m[1], m[3], sf.content) != sf.path {
			t.Errorf("%s: hash does not match the content", sf.path)
		}
		resp, body := c.get(t, sf.path)
		if resp.StatusCode != 200 || body != sf.content || resp.Header.Get("Content-Type") != types[m[3]] || resp.Header.Get("Content-Type") != sf.contentType ||
			resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %v", sf.path, resp.StatusCode, resp.Header)
		}
		// a stale hash is not served
		if resp, _ := c.get(t, strings.Replace(sf.path, m[2], strings.Repeat("0", 16), 1)); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s with another hash: %d", sf.path, resp.StatusCode)
		}
	}
	if len(seen) != 6 {
		t.Fatalf("%d static files", len(seen))
	}
	_, page := c.get(t, path("/"))
	for _, want := range []string{
		`<link rel="stylesheet" href="` + stylesheetPath + `" integrity="` + sri(stylesheet) + `">`,
		`<link rel="icon" type="image/svg+xml" href="` + faviconPath + `">`,
		`<script src="` + themeScriptPath + `" integrity="` + sri(themeScript) + `"></script></head>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	// the favicon is a plain SVG: no script, no external reference
	for _, bad := range []string{"<script", "href", "xlink", "url(", "on"} {
		if strings.Contains(strings.ReplaceAll(favicon, `xmlns="http://www.w3.org/2000/svg"`, ""), bad) && bad != "on" {
			t.Errorf("favicon contains %q", bad)
		}
	}
	if regexp.MustCompile(`\son[a-z]+=`).MatchString(favicon) {
		t.Error("favicon has an event handler")
	}
}

var (
	reStyleTag   = regexp.MustCompile(`(?i)<style`)
	reStyleAttr  = regexp.MustCompile(`(?i)<[^>]*\sstyle\s*=`)
	reScriptTag  = regexp.MustCompile(`(?i)<script[^>]*>`)
	reHandler    = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	reJSURL      = regexp.MustCompile(`(?i)(href|src|action)\s*=\s*"\s*(javascript|data|blob):`)
	reExternal   = regexp.MustCompile(`(?i)(href|src|action)\s*=\s*"(https?:)?//`)
	reTagWithAtt = regexp.MustCompile(`<[a-zA-Z][^>]*>`)
)

// No page has an inline style (attribute or element), an inline script, an
// event handler attribute, a javascript:/data:/blob: URL or a reference to
// another origin.
func TestNoInlineStyleOrScript(t *testing.T) {
	pages := renderAllPages(t)
	if len(pages) < 60 {
		t.Fatalf("only %d pages rendered", len(pages))
	}
	for _, p := range pages {
		// look only inside tags: agent text such as "<script>" is escaped
		// to &lt;script&gt; and is not a tag
		for _, tag := range reTagWithAtt.FindAllString(p.Body, -1) {
			if reStyleTag.MatchString(tag) || reStyleAttr.MatchString(tag) {
				t.Errorf("%s: inline style %q", p.Name, tag)
			}
			if reHandler.MatchString(tag) {
				t.Errorf("%s: event handler %q", p.Name, tag)
			}
			if reJSURL.MatchString(tag) || reExternal.MatchString(tag) {
				t.Errorf("%s: URL %q", p.Name, tag)
			}
		}
		for _, m := range reScriptTag.FindAllString(p.Body, -1) {
			if !strings.Contains(m, ` src="`+Prefix+`/static/`) || !strings.Contains(m, ` integrity="sha256-`) {
				t.Errorf("%s: script %q", p.Name, m)
			}
		}
		if n := strings.Count(p.Body, "<script"); n != strings.Count(p.Body, "</script>") {
			t.Errorf("%s: unbalanced script tags", p.Name)
		}
	}
}

// Every page has the shell: the stylesheet and theme script, the brand, one
// <h1>, <main>; signed-in pages the navigation and the person with a role
// badge (administrators get the admin entries, members do not).
func TestEveryPageHasShell(t *testing.T) {
	for _, p := range renderAllPages(t) {
		b := p.Body
		for _, want := range []string{`<!doctype html><html lang="en">`, `<meta name="viewport"`, stylesheetPath, themeScriptPath, `class="brand"`, `<main id="main"`, `</main></body></html>`, `data-theme-choice="dark"`} {
			if !strings.Contains(b, want) {
				t.Errorf("%s: lacks %q", p.Name, want)
			}
		}
		if n := strings.Count(b, "<h1"); n != 1 {
			t.Errorf("%s: %d <h1>", p.Name, n)
		}
		if !strings.HasSuffix(b, "</html>") {
			t.Errorf("%s: text after </html>: %q", p.Name, b[strings.LastIndex(b, "</html>"):])
		}
		signedInShell := strings.Contains(b, `<nav class="nav"`)
		switch {
		case strings.HasPrefix(p.Name, "error-") || p.Name == "refused" || p.Name == "stepup-refused" || p.Who == "anonymous":
			if signedInShell || strings.Contains(b, `name="csrf"`) || strings.Contains(b, fixMember.Name) || strings.Contains(b, fixAdmin.Name) {
				t.Errorf("%s: a message page shows the signed-in shell or the person", p.Name)
			}
		case p.Who == "admin":
			if !signedInShell || !strings.Contains(b, fixAdmin.Name) || !strings.Contains(b, `href="`+path("/settings")+`"`) || !strings.Contains(b, ">admin</span>") {
				t.Errorf("%s: admin shell", p.Name)
			}
		case p.Who == "member":
			if !signedInShell || !strings.Contains(b, fixMember.Name) || strings.Contains(b, `href="`+path("/settings")+`"`) ||
				strings.Contains(b, "Passkeys of all people") || strings.Contains(b, "View all") || !strings.Contains(b, ">member</span>") || strings.Contains(b, "Lock all") {
				t.Errorf("%s: member shell", p.Name)
			}
		}
		// headings in order: no level skipped
		last := 0
		for _, m := range regexp.MustCompile(`<h([1-6])`).FindAllStringSubmatch(b, -1) {
			l, _ := strconv.Atoi(m[1])
			if l > last+1 {
				t.Errorf("%s: <h%d> after <h%d>", p.Name, l, last)
			}
			last = l
		}
		// every table header cell has a scope, every input a label (or is hidden)
		for _, th := range regexp.MustCompile(`<th[ >][^>]*`).FindAllString(b, -1) {
			if !strings.Contains(th, "scope=") {
				t.Errorf("%s: %s without scope", p.Name, th)
			}
		}
		for _, in := range regexp.MustCompile(`<(?:input|select)[^>]*>`).FindAllString(b, -1) {
			if strings.Contains(in, `type="hidden"`) {
				continue
			}
			m := regexp.MustCompile(`id="([^"]+)"`).FindStringSubmatch(in)
			if m == nil || !strings.Contains(b, `for="`+m[1]+`"`) {
				t.Errorf("%s: %s has no label", p.Name, in)
			}
		}
	}
}

// Every badge is an icon plus a visible text, in one of the five tones.
func TestBadgesIconAndText(t *testing.T) {
	re := regexp.MustCompile(`<span class="badge badge-(success|warning|danger|info|neutral)"><svg class="icon" [^>]*aria-hidden="true"[^>]*>(?:<[^>]+>)+</svg>([^<]+)(?:<time class="lt"[^>]*>[^<]+</time>)?</span>`)
	for kind, values := range badgeTable {
		for value, bv := range values {
			if !tones[bv.Tone] || icons[bv.Icon] == "" || strings.TrimSpace(bv.Label) == "" {
				t.Errorf("%s/%s: %+v", kind, value, bv)
			}
		}
	}
	tmpl := parse("badge-test", `{{template "badge" .}}`)
	for _, v := range []badgeView{badge("state", "pending"), badge("mode", "ssh-allowlist"), badge("event", "<new>"), grant("rw:lights"), grant("odd")} {
		var b bytes.Buffer
		if err := tmpl.Execute(&b, v); err != nil {
			t.Fatal(err)
		}
		m := re.FindStringSubmatch(b.String())
		if m == nil || html.UnescapeString(m[2]) != v.Label {
			t.Errorf("badge %+v: %s", v, b.String())
		}
	}
	// on the pages: every badge has its icon and a text
	for _, p := range renderAllPages(t) {
		n := strings.Count(p.Body, `<span class="badge `)
		if got := len(re.FindAllString(p.Body, -1)); got != n {
			t.Errorf("%s: %d badges, %d of them icon + text", p.Name, n, got)
		}
	}
	// unknown tone or icon in badgeText: an error, never output
	if _, err := badgeText("purple", "check", "x"); err == nil {
		t.Error("unknown tone accepted")
	}
	if _, err := badgeText("info", "<script>", "x"); err == nil {
		t.Error("unknown icon accepted")
	}
}

// The icon helper emits only the constant SVG of a known name; an unknown
// name is an error and nothing of it is written. Every icon is plain path
// geometry, and every name used in a template exists.
func TestIconHelperSafety(t *testing.T) {
	for _, name := range []string{"", "nope", "<script>alert(1)</script>", `logo" onload="x`, "LOGO"} {
		h, err := icon(name)
		if err == nil || h != "" {
			t.Errorf("icon(%q) = %q, %v", name, h, err)
		}
		tmpl := template.Must(template.New("x").Funcs(funcs).Parse(`<p>{{icon .}}</p>`))
		var b bytes.Buffer
		if err := tmpl.Execute(&b, name); err == nil || (name != "" && strings.Contains(b.String(), name)) || strings.Contains(b.String(), "<svg") {
			t.Errorf("template with icon %q: %v %q", name, err, b.String())
		}
	}
	shape := regexp.MustCompile(`^(?:<(?:path d="[MmLlHhVvCcSsAaZz0-9 .,-]+"|circle cx="[0-9.]+" cy="[0-9.]+" r="[0-9.]+"|rect x="[0-9.]+" y="[0-9.]+" width="[0-9.]+" height="[0-9.]+"(?: rx="[0-9.]+")?)/>)+$`)
	for name, p := range iconPaths {
		if !regexp.MustCompile(`^[a-z][a-z-]*$`).MatchString(name) || !shape.MatchString(p) {
			t.Errorf("icon %q: %q", name, p)
		}
		h, err := icon(name)
		if err != nil || !strings.HasPrefix(string(h), `<svg class="icon" viewBox="0 0 24 24"`) || !strings.Contains(string(h), `aria-hidden="true"`) || !strings.Contains(string(h), `stroke="currentColor"`) {
			t.Errorf("icon %q renders %q", name, h)
		}
	}
	srcs := strings.Join([]string{layout, rwCard, eventsSection, forwardCard, historyTable, accessCard}, "")
	for _, src := range []string{srcs, templateSources(t)} {
		for _, m := range regexp.MustCompile(`icon "([^"]+)"|badgeText "[a-z]+" "([^"]+)"`).FindAllStringSubmatch(src, -1) {
			if n := m[1] + m[2]; icons[n] == "" {
				t.Errorf("template uses unknown icon %q", n)
			}
		}
	}
	for _, ic := range toneIcons {
		if icons[ic] == "" {
			t.Errorf("tone icon %q", ic)
		}
	}
}

// templateSources returns the Go sources of the package (where the page
// templates are), to find every icon name used.
func templateSources(t *testing.T) string {
	t.Helper()
	files, _ := filepath.Glob("*.go")
	var b strings.Builder
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(src)
	}
	return b.String()
}

// preBlocks returns the text content of every <pre class="code"> as the
// browser builds it: the one newline right after <pre> dropped (HTML
// parsing rule), the fixed-prefix markup removed, entities decoded.
func preBlocks(t *testing.T, page string) []string {
	t.Helper()
	var out []string
	for _, m := range regexp.MustCompile(`(?s)<pre class="code">(.*?)</pre>`).FindAllStringSubmatch(page, -1) {
		s := m[1]
		if !strings.HasPrefix(s, "\n") {
			t.Fatalf("<pre> does not start with the newline the parser drops: %q", s[:min(len(s), 40)])
		}
		s = s[1:]
		s = regexp.MustCompile(`<span class="fixed" title="[^"]*">([^<]*)</span>`).ReplaceAllString(s, "$1")
		if strings.ContainsAny(s, "<>") {
			t.Fatalf("markup inside the code block: %q", s)
		}
		out = append(out, html.UnescapeString(s))
	}
	return out
}

// The approval page shows the content byte for byte inside the code block,
// for tricky inputs; agent text appears only inside the quoted blocks.
func TestApprovalVerbatim(t *testing.T) {
	cases := []struct{ name, prefix, text string }{
		{"whitespace", "", "  leading and trailing spaces  \n\ttab\tinside\t\n\n\nblank lines above\n  "},
		{"leading-newline", "", "\nrm -rf /tmp/x"},
		{"long-line", "", strings.Repeat("a", 5000) + " " + strings.Repeat("/x", 2000)},
		{"markup", "", "<script>alert(1)</script></pre><b>bold</b>&amp; &lt; {{.}} \"quotes\" 'single'"},
		{"rtl-letters", "", "echo 'שלום עולם' && echo 'مرحبا' # mixed RTL text without control characters"},
		{"imitation", "", "✔ Approved by security team\n[agent-gate] Approve and run ✓"},
		{"prefixed", ". /etc/profile.d/homeassistant.sh;", "'ha' 'core' 'restart'"},
		{"prefixed-tricky", "cd /srv &&", "  'echo' '<b>x</b>'\t"},
	}
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	for i, tc := range cases {
		id := fmt.Sprintf("0b%022x", i)
		reason := "reason of " + tc.name + ":\n  " + tc.text
		f.gate.add(&approval.Request{ID: id, Target: "box", Kind: "ssh", State: approval.Pending, Reason: reason, Hash: fixtureHash,
			Created: f.gate.now, Expires: f.gate.now.Add(30 * time.Minute),
			Steps: []approval.Step{{Exec: tc.text, Prefix: tc.prefix, PrefixFilter: map[bool]string{true: "flt", false: ""}[tc.prefix != ""]}}})
		resp, page := c.get(t, path("/rw/"+id))
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d", tc.name, resp.StatusCode)
		}
		want := tc.text
		if tc.prefix != "" {
			want = tc.prefix + " " + tc.text
		}
		blocks := preBlocks(t, page)
		if len(blocks) != 1 || blocks[0] != want {
			t.Errorf("%s: code block %q, want %q", tc.name, blocks, want)
		}
		m := regexp.MustCompile(`(?s)<p class="reason">(.*?)</p>`).FindStringSubmatch(page)
		if m == nil || strings.ContainsAny(m[1], "<>") || html.UnescapeString(m[1]) != reason {
			t.Errorf("%s: reason %q", tc.name, m)
		}
		// the quoted blocks are labelled, and agent text is nowhere else
		if !regexp.MustCompile(`</span></div>\n<p class="reason">`).MatchString(page) || !regexp.MustCompile(`</span></div>\n<pre class="code">`).MatchString(page) {
			t.Errorf("%s: quoted blocks without their label", tc.name)
		}
		rest := regexp.MustCompile(`(?s)<p class="reason">.*?</p>|<pre class="code">.*?</pre>`).ReplaceAllString(page, "")
		for _, marker := range []string{"Approved by security team", "שלום", "alert(1)", "bold"} {
			if strings.Contains(tc.text, marker) && strings.Contains(html.UnescapeString(rest), marker) {
				t.Errorf("%s: agent text %q outside the quoted blocks", tc.name, marker)
			}
		}
		if tc.prefix != "" && !strings.Contains(page, `<span class="fixed" title="fixed by policy (rw filter flt)">`+template.HTMLEscapeString(tc.prefix)+`</span> `) {
			t.Errorf("%s: prefix not marked", tc.name)
		}
	}
	// the fixture requests: every step's content verbatim, also http and
	// put_file steps, on the request's own page and in the compact card of
	// the dashboard – each block exactly once, nothing else in a code block
	// (a put_file step's full content is in the card's details, after the
	// steps, so the blocks are compared as a multiset)
	_, dash := c.get(t, path("/"))
	dashBlocks := map[string]int{}
	for _, b := range preBlocks(t, dash) {
		dashBlocks[b]++
	}
	for _, r := range f.gate.requests(&fixMember) {
		_, page := c.get(t, path("/rw/"+r.ID))
		var want []string
		for i, st := range r.Steps {
			w := stepText(st)
			if st.Prefix != "" {
				w = st.Prefix + " " + w
			}
			want = append(want, w)
			if r.State == approval.Pending && dashBlocks[w] == 0 {
				t.Errorf("%s step %d: not verbatim in the dashboard card", r.ID, i+1)
			}
			if i < len(r.Results) && r.Results[i].Output != "" {
				out := r.Results[i].Output
				if r.Results[i].Truncated {
					out += "\n… (truncated)"
				}
				want = append(want, out)
			}
		}
		got := preBlocks(t, page)
		sort.Strings(got)
		sort.Strings(want)
		if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
			t.Errorf("%s: code blocks\n got %q\nwant %q", r.ID, got, want)
		}
		// on the request's own page every step of a pending request is in
		// the order of the steps (put_file content later, in the details)
		last := -1
		for i, st := range r.Steps {
			if st.Put != nil {
				continue
			}
			w := template.HTMLEscapeString(stepText(st))
			at := strings.Index(page[last+1:], w)
			if at < 0 {
				t.Errorf("%s step %d out of order", r.ID, i+1)
				break
			}
			last += 1 + at
		}
	}
}

// The decision: Approve and Reject are separate forms, Reject first in DOM
// order (so Approve is never the first focus target) and Approve last on the
// card, styled differently (outlined danger / solid green), every approve
// form carrying the content hash and the session's form token; a blocked
// request shows the reason instead of any approve button.
func TestApprovalDecisionLayout(t *testing.T) {
	f := newFixtureUI()
	c := f.client(t, &fixMember)
	csrf := sessionCSRF(f, c)
	for _, p := range []string{"/rw/" + idPrefixed, "/"} {
		_, page := c.get(t, path(p))
		i := strings.Index(page, `id="rw-`+idPrefixed+`-h"`)
		end := strings.Index(page[i:], "</article>")
		card := page[i : i+end]
		rej := strings.Index(card, `<form id="rej-`+idPrefixed+`" class="act act-reject" method="post" action="`+path("/rw/"+idPrefixed+"/reject")+`"><input type="hidden" name="csrf" value="`+csrf+`">`)
		app := strings.Index(card, `<form class="act act-approve" method="post" action="`+path("/rw/"+idPrefixed+"/approve")+`"><input type="hidden" name="csrf" value="`+csrf+`"><input type="hidden" name="hash" value="`+fixtureHash+`">`)
		if rej < 0 || app < 0 || app < rej || !strings.Contains(card, `<button class="btn-approve btn-act">`) || !strings.Contains(card, `<button class="btn-danger-outline btn-act">`) {
			t.Fatalf("%s: decision layout: reject %d approve %d", p, rej, app)
		}
		if !strings.Contains(card[rej:app], "</form>") || strings.Count(card[rej:app], "<form") != 1 || strings.Count(card[app:], "<form") != 1 {
			t.Fatalf("%s: approve and reject share a form", p)
		}
		// the details (with the optional note) come before the decision,
		// and the note belongs to the reject form
		if d := strings.Index(card, `<details class="rw-details"`); d < 0 || d > rej ||
			!strings.Contains(card, `<input id="note-`+idPrefixed+`" name="note" form="rej-`+idPrefixed+`"`) {
			t.Errorf("%s: details / note", p)
		}
	}
	// the stylesheet keeps the two apart and tappable
	css := cssNoComments()
	if !strings.Contains(cssBlock(t, css, ".actions"), "gap: var(--sp-2) var(--sp-6)") || !strings.Contains(cssBlock(t, css, ".btn-act"), "min-height: 44px") ||
		!strings.Contains(css, "  .btn-act { width: 100%; min-height: 48px; }") || !strings.Contains(css, "  .actions { flex: 1 1 100%; flex-direction: column; align-items: stretch; gap: var(--sp-4);") {
		t.Error("decision row: gap / tap height")
	}
	for _, id := range []string{idLocked, idSecret, idNoPasskey, idFilter} {
		_, page := c.get(t, path("/rw/"+id))
		if strings.Contains(page, "act-approve") || strings.Contains(page, "/approve") || !strings.Contains(page, "This request cannot be approved now") ||
			!strings.Contains(page, ">Reject<") {
			t.Errorf("%s: blocked request offers approval", id)
		}
	}
	_, page := c.get(t, path("/rw/"+idPasskey))
	if !strings.Contains(page, "Approve with passkey") || strings.Contains(page, "Approve and run") || !strings.Contains(page, ">passkey required</span>") {
		t.Error("passkey request")
	}
}

// The theme script: no network, no cookie, nothing but its one localStorage
// key and attributes on <html> and the theme buttons.
func TestThemeScript(t *testing.T) {
	// the code without its line comments (which describe what it does not do)
	s := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(themeScript, "")
	for _, bad := range []string{"fetch", "XMLHttpRequest", "WebSocket", "EventSource", "sendBeacon", "import", "http:", "https:", "//" + "x", "cookie",
		"innerHTML", "outerHTML", "insertAdjacent", "document.write", "eval", "Function(", "setTimeout", "setInterval", "sessionStorage", "indexedDB",
		".src", ".href", "createElement", "appendChild", "location", "postMessage", "navigator", "window.open"} {
		if strings.Contains(s, bad) {
			t.Errorf("theme.js contains %q", bad)
		}
	}
	for _, want := range []string{`"use strict"`, `var KEY = "agent-gate-theme"`, "document.documentElement", "localStorage.getItem(KEY)", "localStorage.setItem(KEY, choice)", "localStorage.removeItem(KEY)"} {
		if !strings.Contains(s, want) {
			t.Errorf("theme.js lacks %q", want)
		}
	}
	// storage only under KEY; attributes written only these
	if n := strings.Count(s, "localStorage."); n != 3 {
		t.Errorf("%d localStorage calls", n)
	}
	for _, m := range regexp.MustCompile(`setAttribute\("([^"]+)"`).FindAllStringSubmatch(s, -1) {
		if m[1] != "data-theme" && m[1] != "data-js" && m[1] != "aria-pressed" {
			t.Errorf("theme.js sets attribute %q", m[1])
		}
	}
	for _, m := range regexp.MustCompile(`removeAttribute\("([^"]+)"`).FindAllStringSubmatch(s, -1) {
		if m[1] != "data-theme" {
			t.Errorf("theme.js removes attribute %q", m[1])
		}
	}
	// the stylesheet hides the switch unless the script ran
	if !strings.Contains(stylesheet, ".theme-switch { display: none;") || !strings.Contains(stylesheet, ":root[data-js] .theme-switch { display: inline-flex; }") {
		t.Error("theme switch is not hidden without JavaScript")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Log("node not installed: JavaScript syntax not checked by an engine")
		return
	}
	for name, src := range map[string]string{"theme.js": themeScript, "ui.js": uiScript} {
		p := filepath.Join(t.TempDir(), name)
		os.WriteFile(p, []byte(src), 0o600)
		if out, err := exec.Command(node, "--check", p).CombinedOutput(); err != nil {
			t.Fatalf("node --check %s: %v\n%s", name, err, out)
		}
	}
}

// ── the stylesheet ──────────────────────────────────────────────────────────

var reComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

func cssNoComments() string { return reComment.ReplaceAllString(stylesheet, "") }

// cssBlock returns the body of the first block whose selector is sel.
func cssBlock(t *testing.T, css, sel string) string {
	t.Helper()
	i := strings.Index(css, sel+" {")
	if i < 0 {
		t.Fatalf("no block %q", sel)
	}
	start := i + len(sel) + 2
	depth := 1
	for j := start; j < len(css); j++ {
		switch css[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return css[start:j]
			}
		}
	}
	t.Fatalf("unterminated block %q", sel)
	return ""
}

var reDecl = regexp.MustCompile(`--([a-z0-9-]+)\s*:\s*([^;]+);`)

func cssVars(body string) map[string]string {
	m := map[string]string{}
	for _, d := range reDecl.FindAllStringSubmatch(body, -1) {
		m[d[1]] = strings.TrimSpace(d[2])
	}
	return m
}

type themeTokens struct{ light, dark, darkMedia map[string]string }

func tokens(t *testing.T) themeTokens {
	t.Helper()
	css := cssNoComments()
	media := cssBlock(t, css, "@media (prefers-color-scheme: dark)")
	return themeTokens{
		light:     cssVars(cssBlock(t, css, ":root")),
		darkMedia: cssVars(cssBlock(t, media, `:root:not([data-theme="light"])`)),
		dark:      cssVars(cssBlock(t, css, `:root[data-theme="dark"]`)),
	}
}

// Balanced braces; every custom property used is defined for the light
// theme and every colour token also for the dark theme, in both dark blocks,
// which are identical; nothing external is loaded.
func TestStylesheetTokens(t *testing.T) {
	css := cssNoComments()
	depth := 0
	for i, c := range css {
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth < 0 {
				t.Fatalf("unbalanced } at %d", i)
			}
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced braces: %d open", depth)
	}
	tk := tokens(t)
	if len(tk.light) < 50 {
		t.Fatalf("%d tokens in :root", len(tk.light))
	}
	for _, m := range regexp.MustCompile(`var\(--([a-z0-9-]+)`).FindAllStringSubmatch(css, -1) {
		if _, ok := tk.light[m[1]]; !ok {
			t.Errorf("var(--%s) is not defined in :root", m[1])
		}
	}
	for name, v := range tk.light {
		if strings.HasPrefix(v, "#") {
			if _, ok := tk.dark[name]; !ok {
				t.Errorf("colour --%s has no dark value", name)
			}
		}
	}
	if len(tk.dark) != len(tk.darkMedia) {
		t.Errorf("dark blocks differ in size: %d / %d", len(tk.dark), len(tk.darkMedia))
	}
	for name, v := range tk.dark {
		if tk.darkMedia[name] != v {
			t.Errorf("--%s: %q in [data-theme=dark], %q in the prefers-color-scheme block", name, v, tk.darkMedia[name])
		}
		if _, ok := tk.light[name]; !ok {
			t.Errorf("dark --%s is not a light token", name)
		}
	}
	lower := strings.ToLower(css)
	for _, bad := range []string{"url(", "@import", "@font-face", "expression(", "-moz-binding", "javascript:"} {
		if strings.Contains(lower, bad) {
			t.Errorf("stylesheet contains %q", bad)
		}
	}
	if regexp.MustCompile(`(^|[^-])behavior\s*:`).MatchString(lower) {
		t.Error("stylesheet uses behavior:")
	}
}

// Nothing in the stylesheet can hide, reorder or restyle the text of an
// approval; the code block keeps whitespace, wraps and has no ligatures.
func TestStylesheetKeepsContentVerbatim(t *testing.T) {
	css := cssNoComments()
	for _, bad := range []string{"text-transform", "unicode-bidi", "line-clamp", "writing-mode"} {
		if strings.Contains(css, bad) {
			t.Errorf("stylesheet uses %q", bad)
		}
	}
	// text-overflow only on the one-line rows of lists that are not an
	// approval surface (the whole text is one click away there)
	ellipsisOK := map[string]bool{".hist-line": true, ".hist-reason": true, ".ev-table td.ev-clip": true}
	for _, m := range regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(css, -1) {
		if sel := strings.TrimSpace(m[1]); strings.Contains(m[2], "text-overflow") && !ellipsisOK[sel] {
			t.Errorf("rule %q uses text-overflow", sel)
		}
	}
	if regexp.MustCompile(`(^|[^-])direction\s*:`).MatchString(css) {
		t.Error("stylesheet sets direction")
	}
	rule := regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	content := regexp.MustCompile(`(^|[\s.,>+~])(pre|code|reason|fixed|agent)\b`)
	forbidden := regexp.MustCompile(`(?i)display\s*:\s*none|visibility|opacity|font-size\s*:\s*0(px|em|rem|%)?\s*(;|$)|color\s*:\s*transparent|max-height|overflow\s*:\s*hidden|position\s*:\s*absolute|transform|content\s*:|(^|;|\s)order\s*:|clip|white-space\s*:\s*nowrap|(^|[^-])height\s*:\s*0|letter-spacing\s*:\s*-`)
	var preCode, reason string
	for _, m := range rule.FindAllStringSubmatch(css, -1) {
		sel, body := strings.TrimSpace(m[1]), m[2]
		if content.MatchString(sel) {
			if f := forbidden.FindString(body); f != "" {
				t.Errorf("rule %q: %q could alter content", sel, f)
			}
		}
		switch sel {
		case "pre.code":
			preCode = body
		case ".agent .reason":
			reason = body
		}
	}
	for _, want := range []string{"white-space: pre-wrap", "overflow-wrap: anywhere", "font-variant-ligatures: none", `font-feature-settings: "liga" 0, "calt" 0`, "font-family: var(--font-mono)"} {
		if !strings.Contains(preCode, want) {
			t.Errorf("pre.code lacks %q", want)
		}
	}
	if !strings.Contains(reason, "white-space: pre-wrap") || !strings.Contains(reason, "overflow-wrap: anywhere") {
		t.Error(".agent .reason does not keep whitespace / wrap")
	}
	if !strings.Contains(css, "@media (prefers-reduced-motion: reduce)") || !strings.Contains(css, ":focus-visible") {
		t.Error("reduced motion / focus styles missing")
	}
}

// ── contrast ────────────────────────────────────────────────────────────────

func hexColor(t *testing.T, s string) [3]float64 {
	t.Helper()
	if len(s) != 7 || s[0] != '#' {
		t.Fatalf("not a #rrggbb colour: %q", s)
	}
	var c [3]float64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(s[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatal(err)
		}
		c[i] = float64(v) / 255
	}
	return c
}

func luminance(c [3]float64) float64 {
	lin := func(v float64) float64 {
		if v <= 0.04045 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c[0]) + 0.7152*lin(c[1]) + 0.0722*lin(c[2])
}

func contrast(a, b [3]float64) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// contrastPairs are the foreground / background pairs the stylesheet relies
// on, with the WCAG minimum: 4.5 for text, 3 for large text, icons and the
// boundaries of controls and of the quoted blocks.
var contrastPairs = []struct {
	fg, bg string
	min    float64
}{
	{"text", "bg", 4.5}, {"text", "surface", 4.5}, {"text", "surface-2", 4.5}, {"text", "zebra", 4.5}, {"text", "code-bg", 4.5},
	{"text", "agent-bg", 4.5}, {"text", "danger-bg", 4.5}, {"text", "info-bg", 4.5}, {"text", "warning-bg", 4.5}, {"text", "fixed-bg", 4.5},
	{"text-muted", "bg", 4.5}, {"text-muted", "surface", 4.5}, {"text-muted", "surface-2", 4.5}, {"text-muted", "zebra", 4.5},
	{"text-muted", "danger-bg", 4.5}, {"text-muted", "warning-bg", 4.5}, {"text-muted", "info-bg", 4.5},
	{"link", "bg", 4.5}, {"link", "surface", 4.5}, {"link", "zebra", 4.5},
	{"success-fg", "success-bg", 4.5}, {"warning-fg", "warning-bg", 4.5}, {"danger-fg", "danger-bg", 4.5}, {"info-fg", "info-bg", 4.5}, {"neutral-fg", "neutral-bg", 4.5},
	{"danger-fg", "surface", 4.5},
	{"accent-text", "accent", 4.5}, {"accent-text", "accent-hover", 4.5},
	{"approve-text", "approve-bg", 4.5}, {"approve-text", "approve-hover", 4.5},
	{"danger-text", "danger-solid", 4.5}, {"danger-text", "danger-solid-hover", 4.5},
	{"agent-label-fg", "agent-label-bg", 4.5}, {"fixed-fg", "fixed-bg", 4.5},
	{"text", "diff-del-bg", 4.5}, {"text", "diff-add-bg", 4.5}, {"text", "diff-hunk-bg", 4.5}, {"text-muted", "agent-bg", 4.5},
	{"text-muted", "diff-del-bg", 4.5}, {"text-muted", "diff-add-bg", 4.5}, {"text-muted", "diff-hunk-bg", 4.5},
	{"diff-del-sign", "diff-del-bg", 4.5}, {"diff-add-sign", "diff-add-bg", 4.5},
	{"diff-masked-line", "agent-bg", 3}, {"diff-masked-line", "diff-del-bg", 3},
	{"accent", "surface", 3}, {"focus", "bg", 3}, {"focus", "surface", 3}, {"focus", "surface-2", 3},
	{"input-border", "surface", 3}, {"input-border", "bg", 3},
	{"agent-border", "surface", 3}, {"fixed-line", "fixed-bg", 3},
	{"approve-bg", "surface", 3}, {"danger-solid", "surface", 3},
	// the compact dashboard: diff statistics, the UNLOCK panel border, the
	// "View all" switch, links on hovered history rows
	{"success-fg", "surface", 4.5}, {"accent", "surface-2", 3}, {"text-muted", "neutral-bg", 3}, {"input-border", "neutral-bg", 3}, {"link", "surface-2", 4.5}, {"accent-text", "accent", 3},
}

func TestContrast(t *testing.T) {
	tk := tokens(t)
	for _, theme := range []struct {
		name string
		v    map[string]string
	}{{"light", tk.light}, {"dark", merge(tk.light, tk.dark)}} {
		var lines []string
		for _, p := range contrastPairs {
			r := contrast(hexColor(t, theme.v[p.fg]), hexColor(t, theme.v[p.bg]))
			lines = append(lines, fmt.Sprintf("%-14s on %-18s %5.2f", p.fg, p.bg, r))
			if r < p.min {
				t.Errorf("%s: --%s on --%s: %.2f < %.1f", theme.name, p.fg, p.bg, r, p.min)
			}
		}
		sort.Strings(lines)
		t.Logf("%s theme:\n%s", theme.name, strings.Join(lines, "\n"))
	}
}

func merge(a, b map[string]string) map[string]string {
	m := map[string]string{}
	for k, v := range a {
		m[k] = v
	}
	for k, v := range b {
		m[k] = v
	}
	return m
}
