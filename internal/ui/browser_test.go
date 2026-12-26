package ui

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// A check of the live UI in a real browser, driven over the Chrome DevTools
// protocol (a minimal WebSocket client on the standard library – test code
// only, never part of the binary):
//
//	go test ./internal/ui -run TestBrowserLive -v -browser="C:\Program Files\Google\Chrome\Application\chrome.exe" -browser-out=DIR
//
// It starts the preview (fixture gate, preview_test.go) on a local port,
// opens pages in headless Chrome, changes the fixture state while they are
// open (preview-change) and checks the DOM: cards appended by themselves
// without moving the existing ones, the click guard, "no longer pending" in
// place with open details and typed text kept, the title count, events
// prepended, the chip, the access card, the connection indicator, and no
// console errors (CSP violations included). Screenshots go to DIR.

var (
	browserPath = flag.String("browser", "", "Chrome/Chromium executable: run the live UI check in it (headless)")
	browserOut  = flag.String("browser-out", "", "directory for the screenshots of the browser check")
)

// ── a minimal WebSocket client (RFC 6455, client side, text frames) ─────────

type wsConn struct {
	c  net.Conn
	br *bufio.Reader
	mu sync.Mutex
}

func wsDial(u string) (*wsConn, error) {
	pu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}
	c, err := net.Dial("tcp", pu.Host)
	if err != nil {
		return nil, err
	}
	k := make([]byte, 16)
	rand.Read(k)
	key := base64.StdEncoding.EncodeToString(k)
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", pu.RequestURI(), pu.Host, key)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("websocket handshake: %s", resp.Status)
	}
	return &wsConn{c: c, br: br}, nil
}

func (w *wsConn) send(msg []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	hdr := []byte{0x81}
	switch n := len(msg); {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	mask := make([]byte, 4)
	rand.Read(mask)
	hdr = append(hdr, mask...)
	body := make([]byte, len(msg))
	for i := range msg {
		body[i] = msg[i] ^ mask[i%4]
	}
	_, err := w.c.Write(append(hdr, body...))
	return err
}

func (w *wsConn) read() ([]byte, error) {
	var msg []byte
	for {
		h := make([]byte, 2)
		if _, err := io.ReadFull(w.br, h); err != nil {
			return nil, err
		}
		fin, op := h[0]&0x80 != 0, h[0]&0x0f
		n := uint64(h[1] & 0x7f)
		switch n {
		case 126:
			b := make([]byte, 2)
			io.ReadFull(w.br, b)
			n = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b := make([]byte, 8)
			io.ReadFull(w.br, b)
			n = binary.BigEndian.Uint64(b)
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(w.br, p); err != nil {
			return nil, err
		}
		switch op {
		case 8:
			return nil, io.EOF
		case 9, 10: // ping / pong: Chrome does not ping its clients
			continue
		}
		msg = append(msg, p...)
		if fin {
			return msg, nil
		}
	}
}

// ── DevTools ────────────────────────────────────────────────────────────────

type cdp struct {
	ws      *wsConn
	mu      sync.Mutex
	id      int
	waiting map[int]chan json.RawMessage
	logs    []string // console errors, exceptions, log entries of level error/warning
}

func newCDP(ws *wsConn) *cdp {
	c := &cdp{ws: ws, waiting: map[int]chan json.RawMessage{}}
	go func() {
		for {
			b, err := ws.read()
			if err != nil {
				return
			}
			var m struct {
				ID     int             `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			json.Unmarshal(b, &m)
			if m.ID != 0 {
				c.mu.Lock()
				ch := c.waiting[m.ID]
				delete(c.waiting, m.ID)
				c.mu.Unlock()
				if ch != nil {
					if m.Error != nil {
						ch <- json.RawMessage(`{"__error":` + string(m.Error) + `}`)
					} else {
						ch <- m.Result
					}
				}
				continue
			}
			switch m.Method {
			case "Runtime.exceptionThrown", "Log.entryAdded", "Runtime.consoleAPICalled":
				s := string(m.Params)
				if m.Method == "Runtime.consoleAPICalled" && !strings.Contains(s, `"type":"error"`) && !strings.Contains(s, `"type":"warning"`) {
					continue
				}
				if m.Method == "Log.entryAdded" && !strings.Contains(s, `"level":"error"`) && !strings.Contains(s, `"level":"warning"`) {
					continue
				}
				c.mu.Lock()
				c.logs = append(c.logs, m.Method+": "+s)
				c.mu.Unlock()
			}
		}
	}()
	return c
}

func (c *cdp) call(method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.id++
	id := c.id
	ch := make(chan json.RawMessage, 1)
	c.waiting[id] = ch
	c.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err := c.ws.send(b); err != nil {
		return nil, err
	}
	select {
	case r := <-ch:
		if strings.HasPrefix(string(r), `{"__error":`) {
			return nil, errors.New(string(r))
		}
		return r, nil
	case <-time.After(20 * time.Second):
		return nil, fmt.Errorf("%s: no answer", method)
	}
}

// eval evaluates a JavaScript expression in the page and decodes its value.
func (c *cdp) eval(t *testing.T, expr string, out any) {
	t.Helper()
	r, err := c.call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true})
	if err != nil {
		t.Fatalf("eval %s: %v", expr, err)
	}
	var v struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	json.Unmarshal(r, &v)
	if v.Exception != nil {
		t.Fatalf("eval %s: %s", expr, v.Exception)
	}
	if out != nil {
		if err := json.Unmarshal(v.Result.Value, out); err != nil {
			t.Fatalf("eval %s: %v (%s)", expr, err, v.Result.Value)
		}
	}
}

// waitTrue polls a boolean expression.
func (c *cdp) waitTrue(t *testing.T, expr string, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(50 * time.Millisecond) {
		var ok bool
		c.eval(t, "!!("+expr+")", &ok)
		if ok {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("not true within %s: %s", d, expr)
		}
	}
}

func (c *cdp) navigate(t *testing.T, u string) {
	t.Helper()
	if _, err := c.call("Page.navigate", map[string]any{"url": u}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	c.waitTrue(t, `document.readyState === "complete"`, 10*time.Second)
}

func (c *cdp) screenshot(t *testing.T, name string) {
	t.Helper()
	if *browserOut == "" {
		return
	}
	r, err := c.call("Page.captureScreenshot", map[string]any{"format": "png"})
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Data string }
	json.Unmarshal(r, &v)
	b, _ := base64.StdEncoding.DecodeString(v.Data)
	if err := os.WriteFile(filepath.Join(*browserOut, name+".png"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("screenshot %s", filepath.Join(*browserOut, name+".png"))
}

func (c *cdp) viewport(t *testing.T, w, h int, mobile bool) {
	t.Helper()
	if _, err := c.call("Emulation.setDeviceMetricsOverride", map[string]any{"width": w, "height": h, "deviceScaleFactor": 1, "mobile": mobile}); err != nil {
		t.Fatal(err)
	}
}

// click dispatches a real mouse click at the centre of the element sel.
func (c *cdp) click(t *testing.T, sel string) {
	t.Helper()
	var p struct{ X, Y float64 }
	c.eval(t, `(function(){var e=document.querySelector(`+jsString(sel)+`);e.scrollIntoView({block:"center"});var r=e.getBoundingClientRect();return {X:r.left+r.width/2,Y:r.top+r.height/2};})()`, &p)
	for _, typ := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		if _, err := c.call("Input.dispatchMouseEvent", map[string]any{"type": typ, "x": p.X, "y": p.Y, "button": "left", "clickCount": 1}); err != nil {
			t.Fatal(err)
		}
	}
}

func jsString(s string) string { b, _ := json.Marshal(s); return string(b) }

// ── the check ───────────────────────────────────────────────────────────────

type box struct{ Top, Left, Width, Height float64 }

func TestBrowserLive(t *testing.T) {
	if *browserPath == "" {
		t.Skip("run with -browser=<chrome executable> [-browser-out=DIR] to check the live UI in headless Chrome")
	}
	if *browserOut != "" {
		os.MkdirAll(*browserOut, 0o755)
	}
	f := newFixtureUI()
	f.ui.live.timing.retry = time.Second
	srv := httptest.NewUnstartedServer(previewHandler(f))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	defer f.ui.Close()
	base := srv.URL
	change := func(q string) {
		t.Helper()
		resp, err := srv.Client().Get(base + path("/preview-change?"+q))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("preview-change %s: %d %s", q, resp.StatusCode, b)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	profile := t.TempDir()
	cmd := exec.CommandContext(ctx, *browserPath, "--headless=new", "--ignore-certificate-errors", "--remote-debugging-port=0",
		"--user-data-dir="+profile, "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--window-size=1280,900", "about:blank")
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	var wsURL string
	sc := bufio.NewScanner(stderr)
	for sc.Scan() {
		if m := regexp.MustCompile(`DevTools listening on (ws://\S+)`).FindStringSubmatch(sc.Text()); m != nil {
			wsURL = m[1]
			break
		}
	}
	go io.Copy(io.Discard, stderr)
	if wsURL == "" {
		t.Fatal("Chrome did not start its DevTools endpoint")
	}
	pu, _ := url.Parse(wsURL)
	var targets []struct{ Type, WebSocketDebuggerURL string }
	resp, err := http.Get("http://" + pu.Host + "/json/list")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&targets)
	resp.Body.Close()
	var pageWS string
	for _, tg := range targets {
		if tg.Type == "page" {
			pageWS = tg.WebSocketDebuggerURL
		}
	}
	ws, err := wsDial(pageWS)
	if err != nil {
		t.Fatal(err)
	}
	c := newCDP(ws)
	for _, m := range []string{"Page.enable", "Runtime.enable", "Log.enable"} {
		if _, err := c.call(m, map[string]any{}); err != nil {
			t.Fatal(err)
		}
	}
	c.viewport(t, 1280, 900, false)

	pendingCards := `document.querySelectorAll('[data-region="pending"] > article[data-rid]')`
	indicator := `document.querySelector('[data-live-ind]').getAttribute('data-state') + '|' + document.querySelector('[data-live-text]').textContent`

	// 0. the top bar of an administrator: one row from 1000px (brand,
	// entries, live indicator, name, role, theme, sign out), wrapped on a
	// phone; never a horizontal scroll. With "View all" on, the events are
	// at the bottom of the dashboard.
	type barShape struct {
		OneRow     bool
		Height     float64
		ScrollW, W float64
		N          int
	}
	bar := `(function(){var els=[document.querySelector('.topbar .brand')].concat([].slice.call(document.querySelectorAll('.topbar .nav li, .topbar .who > *')));` +
		`var tops=[],bots=[];els.forEach(function(e){var r=e.getBoundingClientRect();if(r.width>0&&r.height>0){tops.push(r.top);bots.push(r.bottom);}});` +
		`return {OneRow:Math.max.apply(null,tops)<Math.min.apply(null,bots),Height:document.querySelector('.topbar').getBoundingClientRect().height,` +
		`ScrollW:document.documentElement.scrollWidth,W:document.documentElement.clientWidth,N:tops.length};})()`
	c.navigate(t, base+path("/preview-login?as=admin"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	c.click(t, `.viewall .switch`)
	time.Sleep(700 * time.Millisecond)
	c.waitTrue(t, `document.readyState === "complete" && document.querySelector('.viewall .switch').getAttribute('aria-checked') === 'true'`, 10*time.Second)
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	for _, vp := range []struct {
		w, h   int
		mobile bool
		oneRow bool
	}{{1280, 900, false, true}, {1000, 800, false, true}, {390, 844, true, false}} {
		c.viewport(t, vp.w, vp.h, vp.mobile)
		time.Sleep(150 * time.Millisecond)
		c.eval(t, `(window.scrollTo(0, 0), true)`, nil)
		var sh barShape
		c.eval(t, bar, &sh)
		t.Logf("top bar at %dpx: %+v", vp.w, sh)
		if sh.N < 8 || (vp.oneRow && !sh.OneRow) || sh.ScrollW > sh.W {
			t.Errorf("top bar at %dpx: %+v", vp.w, sh)
		}
		c.screenshot(t, fmt.Sprintf("00-dashboard-admin-viewall-%d", vp.w))
	}
	c.viewport(t, 1280, 900, false)
	var evRows int
	c.eval(t, `document.querySelectorAll('[data-region="events"] tbody tr').length`, &evRows)
	var evHead string
	c.eval(t, `document.querySelector('[data-region="events"] h2').textContent`, &evHead)
	if evRows == 0 || evHead != "Recent events – all people" {
		t.Errorf("events on the dashboard: %d rows, %q", evRows, evHead)
	}
	c.eval(t, `(document.getElementById('events').scrollIntoView({block:"end"}), true)`, nil)
	time.Sleep(100 * time.Millisecond)
	c.screenshot(t, "00-dashboard-admin-viewall-events-1280")
	// times are shown in the browser's local time (every <time class="lt">
	// converted, also in rows inserted later), finished requests and events
	// are one line each, and a click on an event row shows all of it
	var oneLine struct {
		Times, Unconverted, TallHist, TallEv int
		Open, Closed                         bool
	}
	c.eval(t, `(function(){var q=function(s){return [].slice.call(document.querySelectorAll(s));};`+
		`var r=document.querySelector('[data-region="events"] tr.ev-row');r.querySelector('td.ev-clip').click();var open=r.classList.contains('ev-open')&&r.getAttribute('aria-expanded')==='true';`+
		`r.querySelector('td.ev-clip').click();var closed=!r.classList.contains('ev-open');`+
		`return {Times:q('time.lt').length,Unconverted:q('time.lt:not([data-local])').length,`+
		`TallHist:q('.hist-sum').filter(function(e){return e.getBoundingClientRect().height>50;}).length,`+
		`TallEv:q('tr.ev-row').filter(function(e){return e.getBoundingClientRect().height>50;}).length,Open:open,Closed:closed};})()`, &oneLine)
	t.Logf("one-line rows: %+v", oneLine)
	if oneLine.Times == 0 || oneLine.Unconverted != 0 || oneLine.TallHist != 0 || oneLine.TallEv != 0 || !oneLine.Open || !oneLine.Closed {
		t.Errorf("one-line rows, local times: %+v", oneLine)
	}
	// the History page: every finished request and the events, "View all" kept
	c.navigate(t, base+path("/history"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	var histPage struct {
		Head, EvHead string
		Rows, Ev     int
	}
	c.eval(t, `({Head:document.querySelector('[data-region="history"] h2').textContent,EvHead:document.querySelector('[data-region="events"] h2').textContent,`+
		`Rows:document.querySelectorAll('li.hist-row').length,Ev:document.querySelectorAll('[data-region="events"] tr.ev-row').length})`, &histPage)
	t.Logf("History: %+v", histPage)
	if histPage.Head != "Request history – all people" || histPage.EvHead != "Events – all people" || histPage.Rows == 0 || histPage.Ev == 0 {
		t.Errorf("History page: %+v", histPage)
	}
	c.screenshot(t, "00-history-admin-viewall-1280")
	c.navigate(t, base+path("/"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	c.click(t, `.viewall .switch`) // off again for the rest
	time.Sleep(700 * time.Millisecond)
	c.waitTrue(t, `document.readyState === "complete" && document.querySelector('.viewall .switch').getAttribute('aria-checked') === 'false'`, 10*time.Second)

	// 1. an empty pending list; the first request appears by itself
	c.navigate(t, base+path("/preview-login?as=member&nopending=1"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	var s string
	c.eval(t, indicator, &s)
	t.Logf("indicator: %s", s)
	var n int
	c.eval(t, pendingCards+`.length`, &n)
	if n != 0 {
		t.Fatalf("%d pending cards at the start", n)
	}
	c.screenshot(t, "01-empty-pending-live")
	var wide string
	c.eval(t, `(function(){var w=document.documentElement.clientWidth,o=[];document.querySelectorAll("body *").forEach(function(e){if(e.closest("details:not([open]) > :not(summary)")){return;}var r=e.getBoundingClientRect();if(r.right>w+1&&o.length<3){var p=[],x=e;while(x&&x!==document.body){p.push(x.tagName+"."+x.className+(x.open===false?"(closed)":""));x=x.parentElement;}o.push(p.join(" < "));}});return document.documentElement.scrollWidth+"/"+w+" "+o.join("; ");})()`, &wide)
	t.Logf("page width: %s", wide)
	change("do=add")
	c.waitTrue(t, pendingCards+`.length === 1`, 5*time.Second)
	var title, head string
	c.eval(t, `document.title`, &title)
	c.eval(t, `document.querySelector('[data-region="pending"] .section-head h2').textContent`, &head)
	var tag bool
	c.eval(t, `!!document.querySelector('[data-region="pending"] > article.live-new > .live-new-tag')`, &tag)
	t.Logf("after the first request: title %q, heading %q, New cue %v", title, head, tag)
	if title != "(1) Dashboard · agent-gate" || !strings.Contains(head, "(1)") || !tag {
		t.Errorf("title %q heading %q cue %v", title, head, tag)
	}
	c.screenshot(t, "02-first-request-appeared")

	// 2. two cards, a third is appended below; the first two do not move
	change("do=add")
	c.waitTrue(t, pendingCards+`.length === 2`, 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	boxes := func() []box {
		var b []box
		c.eval(t, `Array.prototype.map.call(`+pendingCards+`, function(a){var r=a.querySelector('.btn-approve').getBoundingClientRect();var q=a.getBoundingClientRect();return {Top:q.top+window.scrollY,Left:q.left,Width:q.width,Height:q.height,ApproveTop:r.top};})`, &b)
		return b
	}
	var approveTops func() []float64 = func() []float64 {
		var v []float64
		c.eval(t, `Array.prototype.map.call(`+pendingCards+`, function(a){return a.querySelector('.btn-approve').getBoundingClientRect().top+window.scrollY;})`, &v)
		return v
	}
	before, beforeBtn := boxes(), approveTops()
	c.screenshot(t, "03-two-cards-before")
	change("do=add")
	c.waitTrue(t, pendingCards+`.length === 3`, 5*time.Second)
	after, afterBtn := boxes(), approveTops()
	t.Logf("cards before: %+v approve buttons %v", before, beforeBtn)
	t.Logf("cards after:  %+v approve buttons %v", after, afterBtn)
	for i := 0; i < 2; i++ {
		if before[i] != after[i] || beforeBtn[i] != afterBtn[i] {
			t.Errorf("card %d moved: %+v → %+v", i+1, before[i], after[i])
		}
	}
	if after[2].Top <= after[1].Top {
		t.Error("the new card is not below the others")
	}
	c.screenshot(t, "04-third-card-appended-below")

	// 3. the click guard: a real click on the new card's Reject right after it
	// was inserted does nothing; later the same click submits
	change("do=add")
	c.waitTrue(t, pendingCards+`.length === 4`, 5*time.Second)
	// a decision on the dashboard returns to the dashboard, so a submit shows
	// as a new page load: the marker set on this page is gone
	c.eval(t, `(window.agentGateMark = 1, true)`, nil)
	c.click(t, `[data-region="pending"] > article[data-rid]:last-of-type .act-reject button`)
	time.Sleep(400 * time.Millisecond)
	var guarded bool
	c.eval(t, `window.agentGateMark === 1 && location.pathname === "`+path("/")+`"`, &guarded)
	t.Logf("click within 600 ms of the insertion: page kept %v", guarded)
	if !guarded {
		t.Error("guarded click submitted the form")
	}
	// the same click after the guard: submits and comes back to the dashboard
	time.Sleep(300 * time.Millisecond)
	c.click(t, `[data-region="pending"] > article[data-rid]:last-of-type .act-reject button`)
	c.waitTrue(t, `window.agentGateMark === undefined && document.readyState === "complete"`, 5*time.Second)
	var where string
	c.eval(t, `location.pathname`, &where)
	t.Logf("the same click 700 ms later: submitted, back on %s", where)
	if where != path("/") {
		t.Errorf("a decision on the dashboard went to %s", where)
	}
	c.navigate(t, base+path("/"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)

	// 4. a card the person is working in is not touched until it loses
	// focus; then it turns "no longer pending" in place, details open and the
	// typed note kept; a card not in focus turns at once
	var ids []string
	c.eval(t, `Array.prototype.map.call(`+pendingCards+`, function(a){return a.getAttribute('data-rid');})`, &ids)
	first, second := ids[0], ids[1]
	c.eval(t, `(function(){var a=document.querySelector('article[data-rid="`+first+`"]');a.querySelector('details.rw-details').open=true;var i=a.querySelector('input[name="note"]');i.focus();i.value='typed note';return true;})()`, nil)
	h0 := boxes()[0].Height
	change("do=decide&id=" + first + "&state=rejected")
	change("do=decide&id=" + second + "&state=done")
	c.waitTrue(t, `document.querySelector('article[data-rid="`+second+`"]').hasAttribute('data-live-gone')`, 5*time.Second)
	time.Sleep(500 * time.Millisecond)
	var gone bool
	c.eval(t, `document.querySelector('article[data-rid="`+first+`"]').hasAttribute('data-live-gone')`, &gone)
	if gone {
		t.Error("the focused card was patched")
	}
	c.screenshot(t, "05-second-no-longer-pending-first-in-focus")
	c.eval(t, `(document.activeElement.blur(), true)`, nil)
	c.waitTrue(t, `document.querySelector('article[data-rid="`+first+`"]').hasAttribute('data-live-gone')`, 5*time.Second)
	var st struct {
		Open, Disabled, Badge bool
		Note, Text            string
		Height                float64
		Order                 []string
	}
	c.eval(t, `(function(){var a=document.querySelector('article[data-rid="`+first+`"]');return {Open:a.querySelector('details.rw-details').open,
		Disabled:Array.prototype.every.call(a.querySelectorAll('.actions button'),function(b){return b.disabled;}),
		Badge:/rejected/.test(a.querySelector('.rw-head .badges').textContent), Note:a.querySelector('input[name="note"]').value,
		Text:a.querySelector('.live-gone').textContent, Height:a.getBoundingClientRect().height,
		Order:Array.prototype.map.call(`+pendingCards+`, function(x){return x.getAttribute('data-rid');})};})()`, &st)
	t.Logf("no longer pending: %+v (height before %.0f)", st, h0)
	if !st.Open || !st.Disabled || !st.Badge || st.Note != "typed note" || strings.Join(st.Order, ",") != strings.Join(ids, ",") {
		t.Errorf("retired card: %+v", st)
	}
	c.screenshot(t, "06-no-longer-pending-in-place")
	// history: the decided requests at the top
	var hist []string
	c.eval(t, `Array.prototype.map.call(document.querySelectorAll('[data-region="history"] li.hist-row'), function(x){return x.getAttribute('data-rid');}).slice(0,3)`, &hist)
	t.Logf("history top: %v", hist)

	// 4b. the person reads further down (the history): a card appended above
	// the viewport does not move what is on the screen
	c.viewport(t, 1280, 360, false)
	c.eval(t, `(window.scrollTo(0, document.body.scrollHeight), document.querySelector('[data-region="events"] .table-wrap.scroll').scrollTop = 120, true)`, nil)
	time.Sleep(200 * time.Millisecond)
	var n0 int
	var y0, h1 float64
	c.eval(t, pendingCards+`.length`, &n0)
	c.eval(t, `document.querySelector('[data-region="history"]').getBoundingClientRect().top`, &y0)
	var pb float64
	c.eval(t, `document.querySelector('[data-region="pending"]').getBoundingClientRect().bottom`, &pb)
	t.Logf("the end of the pending list is at %.1f px (above the viewport: %v)", pb, pb < 0)
	change("do=add")
	c.waitTrue(t, fmt.Sprintf(pendingCards+`.length === %d`, n0+1), 5*time.Second)
	time.Sleep(200 * time.Millisecond)
	c.eval(t, `document.querySelector('[data-region="history"]').getBoundingClientRect().top`, &h1)
	t.Logf("history on screen at %.1f px before and %.1f px after a card was appended above the viewport", y0, h1)
	if d := h1 - y0; d > 1 || d < -1 {
		t.Error("the page jumped")
	}
	c.screenshot(t, "06b-appended-above-viewport-no-jump")
	c.viewport(t, 1280, 900, false)

	// 5. the access card switches to the locked panel and back
	change("do=lock")
	c.waitTrue(t, `document.querySelector('[data-region="access"]').classList.contains('access-off')`, 10*time.Second)
	// the time and both UNLOCK buttons are on one row; a passkey prompt that
	// was closed leaves no message, any other failure is shown, and both
	// leave the buttons usable; an accepted passkey gives way to the OTP
	c.waitTrue(t, `(function(){var r=[document.querySelector('#ttl')].concat(Array.from(document.querySelectorAll('.btn-unlock'))).map(function(e){return Math.round(e.getBoundingClientRect().bottom);});return r.length===3&&r[0]===r[1]&&r[1]===r[2];})()`, 5*time.Second)
	time.Sleep(700 * time.Millisecond) // the click guard of a replaced region
	for _, u := range []struct{ run, status string }{
		{`throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError")`, ""},
		{`throw new Error("other")`, "not done: other"},
	} {
		c.eval(t, `(function(){window.unlockCalls=0;window.agentGatePasskey={unlock:async function(){window.unlockCalls++;`+u.run+`;}};return true;})()`, new(bool))
		c.click(t, `.btn-unlock`)
		c.waitTrue(t, `window.unlockCalls===1&&!document.querySelector('.btn-unlock').disabled&&document.querySelector('#pk-unlock [data-status]').textContent===`+jsString(u.status), 5*time.Second)
	}
	c.eval(t, `(function(){window.agentGatePasskey={unlock:async function(){return {response:"r",prf:"p"};}};return true;})()`, new(bool))
	c.click(t, `.btn-unlock`)
	c.waitTrue(t, `!document.querySelector('#otp').disabled&&getComputedStyle(document.querySelector('.unlock-closed')).display==='none'&&getComputedStyle(document.querySelector('.unlock-buttons')).display==='none'`, 5*time.Second)
	// without Passbolt there is no OTP step: the form goes right after the
	// passkey, with the choice made before it
	c.navigate(t, base+path("/"))
	c.eval(t, `(function(){window.sent="";window.agentGatePasskey={unlock:async function(){return {response:"r",prf:"p"};}};document.querySelector("#pk-unlock").addEventListener("submit",function(e){e.preventDefault();e.stopPropagation();window.sent=new URLSearchParams(new FormData(e.target)).toString();});return true;})()`, new(bool))
	c.click(t, `#unlock-store-only`)
	c.screenshot(t, "07a-unlock-without-passbolt")
	c.click(t, `.btn-unlock`)
	c.waitTrue(t, `window.sent.indexOf("store_only=1")>=0&&window.sent.indexOf("otp=")<0&&document.querySelector("#otp").disabled`, 5*time.Second)
	c.navigate(t, base+path("/")) // a live update does not replace a form in use
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	c.screenshot(t, "07-access-locked-live")
	change("do=unlock")
	c.waitTrue(t, `document.querySelector('[data-region="access"]').classList.contains('access-on')`, 10*time.Second)

	// 6. the indicator: reconnecting… while the stream is held, live again
	change("do=drop")
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'wait'`, 10*time.Second)
	c.eval(t, indicator, &s)
	t.Logf("indicator while dropped: %s", s)
	c.screenshot(t, "08-indicator-reconnecting")
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 15*time.Second)

	// a target without a usable key: the list is open and says why
	for _, v := range []struct {
		w, h  int
		phone bool
		name  string
	}{{1200, 800, false, "08a-not-opened"}, {390, 844, true, "08b-not-opened-phone"}} {
		c.viewport(t, v.w, v.h, v.phone)
		c.navigate(t, base+path("/preview-login?as=member&nokey=1"))
		c.waitTrue(t, `document.querySelector(".t-problem").getBoundingClientRect().height>0&&document.documentElement.scrollWidth<=innerWidth`, 5*time.Second)
		c.screenshot(t, v.name)
	}

	// 7. phone width: a new card appended with its cue
	c.viewport(t, 390, 844, true)
	c.navigate(t, base+path("/preview-login?as=member&nopending=1"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	change("do=add")
	c.waitTrue(t, `document.querySelector('[data-region="pending"] > article.live-new')`, 5*time.Second)
	c.eval(t, `(document.querySelector('[data-region="pending"] > article.live-new').scrollIntoView({block:"center"}), true)`, nil)
	c.screenshot(t, "09-phone-new-card")
	c.viewport(t, 1280, 900, false)

	// 8. the events at the bottom of the dashboard: new rows prepended;
	// scrolled down in the list → the chip
	c.navigate(t, base+path("/"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	var rows int
	c.eval(t, `document.querySelectorAll('[data-region="events"] tbody tr').length`, &rows)
	change("do=event")
	c.waitTrue(t, fmt.Sprintf(`document.querySelectorAll('[data-region="events"] tbody tr').length === %d`, rows+1), 5*time.Second)
	var top string
	c.eval(t, `document.querySelector('[data-region="events"] tbody tr').textContent`, &top)
	t.Logf("events: %d → %d rows, top row %q", rows, rows+1, top)
	if !strings.Contains(top, "ha core logs") {
		t.Error("new event not at the top")
	}
	c.screenshot(t, "10-events-prepended")
	c.eval(t, `(window.scrollTo(0, document.body.scrollHeight), document.querySelector('[data-region="events"] .table-wrap.scroll').scrollTop = 120, true)`, nil)
	time.Sleep(200 * time.Millisecond)
	var y1 float64
	c.eval(t, `window.scrollY`, &y1)
	change("do=event")
	c.waitTrue(t, `document.querySelector('.live-chip')`, 5*time.Second)
	var y2 float64
	var chip string
	c.eval(t, `window.scrollY`, &y2)
	c.eval(t, `document.querySelector('.live-chip').textContent`, &chip)
	t.Logf("scrolled down: chip %q, scroll %v → %v", chip, y1, y2)
	if y1 != y2 {
		t.Error("the page jumped")
	}
	c.screenshot(t, "11-events-chip")
	c.click(t, `.live-chip`)
	time.Sleep(300 * time.Millisecond)
	var dbg string
	c.eval(t, `document.querySelectorAll('[data-region="events"] tbody tr').length + " rows, scroll " + window.scrollY`, &dbg)
	t.Logf("after a click on the chip: %s", dbg)
	c.waitTrue(t, `!document.querySelector('.live-chip')`, 5*time.Second)

	// 9. a request's own page: no longer pending in place
	c.navigate(t, base+path("/preview-login?as=member"))
	c.navigate(t, base+path("/rw/"+idPrefixed))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	change("do=decide&id=" + idPrefixed + "&state=rejected")
	c.waitTrue(t, `document.querySelector('article[data-rid="`+idPrefixed+`"]').hasAttribute('data-live-gone')`, 5*time.Second)
	c.screenshot(t, "12-request-page-no-longer-pending")

	// 10. signed out elsewhere: the indicator says so
	c.navigate(t, base+path("/"))
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'on'`, 5*time.Second)
	f.ui.mu.Lock()
	for k, ss := range f.ui.sessions {
		if ss.p.OID == fixMember.OID {
			delete(f.ui.sessions, k)
			f.ui.mu.Unlock()
			f.ui.live.endSession(ss, endSignedOut)
			f.ui.mu.Lock()
		}
	}
	f.ui.mu.Unlock()
	c.waitTrue(t, `document.querySelector('[data-live-ind]').getAttribute('data-state') === 'out'`, 5*time.Second)
	c.eval(t, indicator, &s)
	t.Logf("indicator after sign-out: %s", s)
	c.screenshot(t, "13-indicator-signed-out")

	c.mu.Lock()
	logs := c.logs
	c.mu.Unlock()
	for _, l := range logs {
		t.Errorf("console: %s", l)
	}
	if len(logs) == 0 {
		t.Log("no console errors or warnings")
	}
}
