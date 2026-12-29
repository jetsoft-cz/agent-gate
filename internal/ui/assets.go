package ui

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jetsoft-cz/agent-gate/internal/approval"
	"github.com/jetsoft-cz/agent-gate/internal/audit"
	"github.com/jetsoft-cz/agent-gate/internal/entra"
	"github.com/jetsoft-cz/agent-gate/internal/passkey"
)

// Presentation: the static assets (one stylesheet, the theme script, the
// favicon, the passkey scripts), the icon set, badges and the page shell
// shared by every page.
//
// Everything a page loads comes from /admin/static/<name>.<content hash>.<ext>
// on the gate itself (cached for a year; a new version gets a new URL). There
// is no inline style or script anywhere, so the CSP allows styles and scripts
// only from 'self'. Icons are inline <svg> elements drawn from constants in
// this file, so they need no CSP source at all.

// ── static assets ───────────────────────────────────────────────────────────

var (
	//go:embed ui.js
	uiScript string
	//go:embed theme.js
	themeScript string
	//go:embed ui.css
	stylesheet string
	//go:embed favicon.svg
	favicon string
	//go:embed live.js
	liveScript string
)

// staticPath names a static file by its content hash, so it can be cached
// for a long time and a new version gets a new URL.
func staticPath(name, ext, content string) string {
	sum := sha256.Sum256([]byte(content))
	return path("/static/" + name + "." + hex.EncodeToString(sum[:8]) + "." + ext)
}

var (
	passkeyScriptPath = staticPath("passkey", "js", passkey.Script)
	uiScriptPath      = staticPath("ui", "js", uiScript)
	themeScriptPath   = staticPath("theme", "js", themeScript)
	stylesheetPath    = staticPath("ui", "css", stylesheet)
	faviconPath       = staticPath("favicon", "svg", favicon)
	liveScriptPath    = staticPath("live", "js", liveScript)
)

// liveScriptTag loads the live-update script (live.go) on the pages that
// have live updates; deferred, same-origin, with integrity.
var liveScriptTag = template.HTML(`<script src="` + liveScriptPath + `" integrity="` + sri(liveScript) + `" defer></script>`)

const (
	typeJS  = "text/javascript; charset=utf-8"
	typeCSS = "text/css; charset=utf-8"
	typeSVG = "image/svg+xml"
)

// sri is the Subresource Integrity value of content.
func sri(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// assetTags is what every page loads in <head>: the stylesheet, the favicon
// and the theme script (render-blocking on purpose: it sets the theme before
// the first paint). Built only from constants.
var assetTags = template.HTML(`<link rel="stylesheet" href="` + stylesheetPath + `" integrity="` + sri(stylesheet) + `">` +
	`<link rel="icon" type="image/svg+xml" href="` + faviconPath + `">` +
	`<script src="` + themeScriptPath + `" integrity="` + sri(themeScript) + `"></script>`)

// scripts is the template function emitting the two passkey script tags
// (external, same-origin, with integrity; nothing inline).
func scripts() template.HTML {
	return template.HTML(`<script src="` + passkeyScriptPath + `" integrity="` + passkey.ScriptIntegrity + `" defer></script>` +
		`<script src="` + uiScriptPath + `" integrity="` + sri(uiScript) + `" defer></script>`)
}

// csp is the Content-Security-Policy of every UI response: scripts and
// styles only from our own origin (the static files; no inline script or
// style, no eval), images only from our own origin (the favicon; icons are
// inline SVG elements), fetch only to ourselves, forms only to ourselves, no
// framing, no <base>. form-action also names the Entra authority: "Add a
// passkey" is a form POST answered by a redirect to the Entra sign-in, and
// Chromium applies form-action to the redirects of a form submission; with
// 'self' alone it drops that navigation silently and the button does nothing.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' " + entra.DefaultAuthorityBase + "; frame-ancestors 'none'; base-uri 'none'"

// cspSingleUser is csp of a single-user gate (0008): nothing is signed in
// elsewhere, so forms go to the gate itself only.
const cspSingleUser = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// staticFile is a file served under /admin/static/.
type staticFile struct {
	path, contentType, content string
}

var staticFiles = []staticFile{
	{passkeyScriptPath, typeJS, passkey.Script},
	{uiScriptPath, typeJS, uiScript},
	{themeScriptPath, typeJS, themeScript},
	{stylesheetPath, typeCSS, stylesheet},
	{faviconPath, typeSVG, favicon},
	{liveScriptPath, typeJS, liveScript},
}

func serveStatic(contentType, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", contentType)
		// the URL carries the content hash
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Write([]byte(content))
	}
}

// ── icons ───────────────────────────────────────────────────────────────────

// iconPaths is the icon set: 24 × 24, stroke-based, drawn in currentColor.
// Only these constants are ever emitted (by name, through icon); nothing
// from a request, the configuration or the gate goes into an icon.
var iconPaths = map[string]string{
	// the agent-gate mark: a gate (lintel on two posts) with a key between
	// the posts – a round bow, a shaft and two chunky teeth pointing sideways
	// (kept coarse so they still read at 20 px)
	"logo":           `<path d="M3 4.5h18"/><path d="M5.5 4.5V21"/><path d="M18.5 4.5V21"/><circle cx="12" cy="10" r="2.75"/><path d="M12 12.75V20.5"/><path d="M12 20.5h3.25M12 16.75h2.5"/>`,
	"check":          `<path d="M5 12.5l4.5 4.5L19 7.5"/>`,
	"check-circle":   `<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.75 2.75L16 10"/>`,
	"x":              `<path d="M6 6l12 12M18 6L6 18"/>`,
	"x-circle":       `<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>`,
	"clock":          `<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>`,
	"play":           `<circle cx="12" cy="12" r="9"/><path d="M10 8.5v7l5.5-3.5z"/>`,
	"ban":            `<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>`,
	"hourglass":      `<path d="M7 3h10M7 21h10"/><path d="M8 3v3.5a4 4 0 0 0 1.5 3.1L12 12l-2.5 2.4A4 4 0 0 0 8 17.5V21"/><path d="M16 3v3.5a4 4 0 0 1-1.5 3.1L12 12l2.5 2.4a4 4 0 0 1 1.5 3.1V21"/>`,
	"lock":           `<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/>`,
	"unlock":         `<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 7.75-1.4"/>`,
	"key":            `<circle cx="8" cy="15" r="4"/><path d="M10.85 12.15L20 3M16 7l3 3M14 9l2 2"/>`,
	"shield":         `<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.4-7.5 9.5-4.3-1.1-7.5-4.9-7.5-9.5V6z"/>`,
	"shield-check":   `<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.4-7.5 9.5-4.3-1.1-7.5-4.9-7.5-9.5V6z"/><path d="M9 12l2 2 4-4"/>`,
	"user":           `<circle cx="12" cy="8" r="4"/><path d="M4.5 21a7.5 7.5 0 0 1 15 0"/>`,
	"users":          `<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M15.5 4.6a3.5 3.5 0 0 1 0 6.8M18 14.3a6.5 6.5 0 0 1 3.5 5.7"/>`,
	"eye":            `<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>`,
	"pencil":         `<path d="M4 20h4L19 9a2.83 2.83 0 0 0-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>`,
	"filter":         `<path d="M3.5 5h17l-6.5 7.5V19l-4 2v-8.5z"/>`,
	"terminal":       `<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>`,
	"globe":          `<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.75 5.6 3.75 9S14.5 18.4 12 21c-2.5-2.6-3.75-5.6-3.75-9S9.5 5.6 12 3z"/>`,
	"alert-triangle": `<path d="M12 3.5L2.5 20h19z"/><path d="M12 10v4.5M12 17.5v.01"/>`,
	"alert-octagon":  `<path d="M8.3 3h7.4L21 8.3v7.4L15.7 21H8.3L3 15.7V8.3z"/><path d="M12 8v5M12 16.5v.01"/>`,
	"info":           `<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>`,
	"sun":            `<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>`,
	"moon":           `<path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/>`,
	"monitor":        `<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>`,
	"log-in":         `<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4"/><path d="M9 8l4 4-4 4M13 12H3"/>`,
	"log-out":        `<path d="M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4"/><path d="M15 8l4 4-4 4M19 12H9"/>`,
	"home":           `<path d="M3.5 10.5L12 4l8.5 6.5"/><path d="M5.5 9v11h13V9"/>`,
	"list":           `<path d="M9 6h11M9 12h11M9 18h11"/><path d="M4.5 6v.01M4.5 12v.01M4.5 18v.01"/>`,
	"server":         `<rect x="3.5" y="4" width="17" height="7" rx="1.5"/><rect x="3.5" y="13" width="17" height="7" rx="1.5"/><path d="M7.5 7.5v.01M7.5 16.5v.01"/>`,
	"message":        `<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9.5h8M8 12.5h5"/>`,
	"plug":           `<path d="M9 3v5M15 3v5"/><path d="M6 8h12v3a6 6 0 0 1-12 0z"/><path d="M12 17v4"/>`,
	"plug-off":       `<path d="M9 3v5M15 3v5"/><path d="M6 8h12v3a6 6 0 0 1-12 0z"/><path d="M12 17v4"/><path d="M3 3l18 18"/>`,
	"unlink":         `<path d="M10.5 6.5l1.8-1.8a4 4 0 0 1 5.7 5.7l-1.8 1.8M13.5 17.5l-1.8 1.8a4 4 0 0 1-5.7-5.7l1.8-1.8"/><path d="M3 3l18 18"/>`,
	"arrow-down":     `<path d="M12 4v15M6 13l6 6 6-6"/>`,
	"arrow-right":    `<path d="M4 12h15M13 6l6 6-6 6"/>`,
	"minus":          `<path d="M5 12h14"/>`,
	"dot":            `<circle cx="12" cy="12" r="3"/>`,
	"send":           `<path d="M21 3L10 14"/><path d="M21 3l-7 18-4-7-7-4z"/>`,
	"device":         `<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18h2"/>`,
	"cloud":          `<path d="M7 18.5a4.5 4.5 0 0 1-.6-8.96A6 6 0 0 1 18 9a4.75 4.75 0 0 1-.5 9.5z"/>`,
	"settings":       `<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>`,
	"plus":           `<path d="M12 5v14M5 12h14"/>`,
	"trash":          `<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>`,
	"power":          `<path d="M12 3v8"/><path d="M6.3 6.8a8 8 0 1 0 11.4 0"/>`,
	"file-text":      `<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>`,
	"search":         `<circle cx="11" cy="11" r="7"/><path d="M16.5 16.5L21 21"/>`,
	"radio":          `<circle cx="12" cy="12" r="2"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>`,
}

// icons holds the rendered SVG of every icon (built once from iconPaths).
var icons = func() map[string]template.HTML {
	m := make(map[string]template.HTML, len(iconPaths))
	for name, p := range iconPaths {
		m[name] = template.HTML(`<svg class="icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">` + p + `</svg>`)
	}
	return m
}()

var errUnknownIcon = errors.New("unknown icon")

// icon is the template function inserting a decorative icon by its fixed
// name. An unknown name is an error, which stops the template (nothing of
// the name is ever written). Icons are aria-hidden: the text next to them
// carries the meaning.
func icon(name string) (template.HTML, error) {
	h, ok := icons[name]
	if !ok {
		return "", errUnknownIcon
	}
	return h, nil
}

// ── badges and alerts ───────────────────────────────────────────────────────

// Tones of badges and alerts, by meaning: danger only for failures, denials
// and destructive things; warning for what needs attention (or carries write
// power); success for completed / active; info and neutral for the rest.
const (
	toneSuccess = "success"
	toneWarning = "warning"
	toneDanger  = "danger"
	toneInfo    = "info"
	toneNeutral = "neutral"
)

var tones = map[string]bool{toneSuccess: true, toneWarning: true, toneDanger: true, toneInfo: true, toneNeutral: true}

// badgeView is one badge: a tone and an icon from fixed sets, and a label
// (escaped by the template like any text).
type badgeView struct {
	Tone, Icon, Label string
}

// badgeTable maps (kind, value) to a badge.
var badgeTable = map[string]map[string]badgeView{
	"state": {
		approval.Pending:  {toneWarning, "clock", "pending"},
		approval.Running:  {toneInfo, "play", "running"},
		approval.Done:     {toneSuccess, "check-circle", "done"},
		approval.Failed:   {toneDanger, "x-circle", "failed"},
		approval.Unknown:  {toneWarning, "alert-triangle", "result unknown"},
		approval.Rejected: {toneNeutral, "ban", "rejected"},
		approval.Expired:  {toneNeutral, "hourglass", "expired"},
		stateUndecided:    {toneNeutral, "info", "not decided"},
	},
	"right": {
		"none":        {toneNeutral, "minus", "none"},
		"ro":          {toneNeutral, "eye", "ro"},
		"rw":          {toneWarning, "pencil", "rw"},
		"rw-filtered": {toneInfo, "filter", "rw filtered"},
	},
	"kind": {
		"ssh":  {toneNeutral, "terminal", "ssh"},
		"http": {toneNeutral, "globe", "http"},
		"put":  {toneNeutral, "file-text", "put_file"},
	},
	"change": {
		"new":       {toneInfo, "plus", "new file"},
		"overwrite": {toneWarning, "pencil", "overwrite"},
		"create":    {toneInfo, "plus", "create"},
		"update":    {toneWarning, "pencil", "update"},
		"delete":    {toneDanger, "trash", "remove"},
		"assign":    {toneInfo, "users", "assignment"},
		"import":    {toneWarning, "file-text", "import"},
		"reseal":    {toneDanger, "shield", "re-seal"},
		"restore":   {toneWarning, "shield-check", "restore"},
	},
	"access": {
		"inactive": {toneNeutral, "lock", "not active"},
		"locked":   {toneNeutral, "lock", "locked"},
		"closed":   {toneWarning, "lock", "closed"},
		"no-key":   {toneDanger, "key", "not opened"},
	},
	"role": {
		"member": {toneNeutral, "user", "member"},
		"admin":  {toneInfo, "shield", "admin"},
	},
	"forward": {
		"connected": {toneSuccess, "plug", "connected"},
		"idle":      {toneNeutral, "plug", "not connected (connects with the next record)"},
	},
	"passkey": {
		"required":     {toneWarning, "key", "passkey required"},
		"not-required": {toneNeutral, "key", "no passkey needed"},
		"synced":       {toneInfo, "cloud", "synced (backed up)"},
		"syncable":     {toneNeutral, "cloud", "can be synced, not backed up"},
		"device":       {toneNeutral, "device", "bound to one device"},
	},
	// a passkey in the gate's own secret store (gate.VaultPasskey…; "" = not enrolled)
	"vault": {
		"granted": {toneSuccess, "unlock", "unlocks"},
		"waiting": {toneWarning, "clock", "waiting for a grant"},
		"":        {toneNeutral, "lock", "not enrolled"},
	},
	"flag": {
		"dangling": {toneWarning, "unlink", "dangling"},
		"capped":   {toneWarning, "arrow-down", "capped"},
		"unusable": {toneWarning, "filter", "unusable filter"},
	},
	"result": {
		"ok":      {toneSuccess, "check-circle", "succeeded"},
		"failed":  {toneDanger, "x-circle", "failed"},
		"unknown": {toneWarning, "alert-triangle", "result unknown – may have run"},
	},
	"event": {
		audit.TypeDenied:            {toneDanger, "ban", audit.TypeDenied},
		audit.TypeError:             {toneDanger, "alert-octagon", audit.TypeError},
		audit.TypeWarning:           {toneWarning, "alert-triangle", audit.TypeWarning},
		audit.TypeActivate:          {toneSuccess, "unlock", audit.TypeActivate},
		audit.TypeLock:              {toneNeutral, "lock", audit.TypeLock},
		audit.TypeRO:                {toneNeutral, "eye", audit.TypeRO},
		audit.TypeRWRequest:         {toneInfo, "send", audit.TypeRWRequest},
		audit.TypeRWDecision:        {toneInfo, "check", audit.TypeRWDecision},
		audit.TypeRWExpired:         {toneNeutral, "hourglass", audit.TypeRWExpired},
		audit.TypeRWResult:          {toneNeutral, "play", audit.TypeRWResult},
		audit.TypeLogin:             {toneNeutral, "log-in", audit.TypeLogin},
		audit.TypeAssignment:        {toneInfo, "users", audit.TypeAssignment},
		audit.TypePolicy:            {toneWarning, "settings", audit.TypePolicy},
		audit.TypePasskeyRegistered: {toneInfo, "key", audit.TypePasskeyRegistered},
		audit.TypePasskeyRemoved:    {toneNeutral, "key", audit.TypePasskeyRemoved},
		audit.TypeVault:             {toneInfo, "lock", audit.TypeVault},
		audit.TypeMint:              {toneNeutral, "key", audit.TypeMint},
	},
}

// badge is the template function returning the badge of a value of a kind.
// A value the table does not know (a read mode, a new audit type) is shown
// as a neutral badge with the value as its label.
func badge(kind, value string) badgeView {
	if b, ok := badgeTable[kind][value]; ok {
		return b
	}
	if kind == "mode" {
		return badgeView{toneNeutral, "eye", value}
	}
	return badgeView{toneNeutral, "dot", value}
}

// badgeText is a badge with a tone and an icon written in the template and a
// label from data (escaped by the template).
func badgeText(tone, iconName, label string) (badgeView, error) {
	if !tones[tone] {
		return badgeView{}, errors.New("unknown tone")
	}
	if _, ok := icons[iconName]; !ok {
		return badgeView{}, errUnknownIcon
	}
	return badgeView{tone, iconName, label}, nil
}

// grant is the badge of an assignment value as stored ("none", "ro", "rw",
// "rw:<filter>"); the label is the stored value itself.
func grant(value string) badgeView {
	switch {
	case value == "none" || value == "ro" || value == "rw":
		return badgeTable["right"][value]
	case strings.HasPrefix(value, "rw:"):
		return badgeView{toneInfo, "filter", value}
	}
	return badgeView{toneNeutral, "dot", value}
}

// alertView is an alert box: a tone (with its fixed icon) and a message.
type alertView struct {
	Tone, Icon, Text string
}

var toneIcons = map[string]string{
	toneSuccess: "check-circle", toneWarning: "alert-triangle", toneDanger: "alert-octagon", toneInfo: "info", toneNeutral: "info",
}

func alert(tone, text string) alertView {
	if !tones[tone] {
		tone = toneNeutral
	}
	return alertView{tone, toneIcons[tone], text}
}

// ── time ────────────────────────────────────────────────────────────────────

// timeLayout shows a time unambiguously: ISO date, time and the zone offset
// of the gate's local time.
const timeLayout = "2006-01-02 15:04:05 -07:00"

// ts formats a time.Time or *time.Time with timeLayout ("" for nil / zero).
func ts(v any) string {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case *time.Time:
		if x != nil {
			t = *x
		}
	}
	if t.IsZero() {
		return ""
	}
	return t.Local().Format(timeLayout)
}

// localTime renders a time as <time datetime="…"> showing the gate's local
// time without the zone offset; ui.js rewrites it to the browser's local
// time (the gate's value with its offset stays in the title). It takes what
// ts takes and a string formatted by ts; any other string is shown as
// escaped text ("never").
func localTime(v any, short bool) template.HTML {
	var t time.Time
	switch x := v.(type) {
	case time.Time:
		t = x
	case *time.Time:
		if x != nil {
			t = *x
		}
	case string:
		p, err := time.Parse(timeLayout, x)
		if err != nil {
			return template.HTML(template.HTMLEscapeString(x))
		}
		t = p
	}
	if t.IsZero() {
		return ""
	}
	full := ts(t)
	shown, f := full[:19], "dt"
	if short {
		shown, f = full[11:16], "hm"
	}
	return template.HTML(`<time class="lt" data-fmt="` + f + `" datetime="` + t.UTC().Format(time.RFC3339) + `" title="` + full + `">` + shown + `</time>`)
}

// hm formats a time as "15:04" (for per-target expiry within a day).
func hm(v any) string {
	if s := ts(v); s != "" {
		return s[11:16]
	}
	return ""
}

// clip shortens s to n runes, marking a cut with "…".
func clip(n int, s string) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

// ── the page shell ──────────────────────────────────────────────────────────

// funcs are the template functions of every page.
var funcs = template.FuncMap{
	"path": path, "scripts": scripts, "assets": func() template.HTML { return assetTags }, "livescript": func() template.HTML { return liveScriptTag },
	"evkey": eventKey,
	"reqid": idPattern.MatchString, // a request id (links to its page)
	"icon":  icon, "badge": badge, "badgeText": badgeText, "grant": grant, "alert": alert,
	"ts": ts, "hm": hm, "clip": clip, "firstLine": firstLine,
	"lt": func(v any) template.HTML { return localTime(v, false) }, "lthm": func(v any) template.HTML { return localTime(v, true) },
}

// parse parses a page template together with the shared shell.
func parse(name, src string) *template.Template {
	return template.Must(template.New(name).Funcs(funcs).Parse(src + layout))
}

// header is what the shell of a signed-in page needs.
type header struct {
	Title, Nav       string // page title; which navigation entry is current
	Name, CSRF       string
	Flash, FlashTone string
	Admin            bool
	// SingleUser: the gate has no identity provider (0008) – texts about
	// Entra sign-in and roles read differently.
	SingleUser bool
	// Live names a page with live updates (live.go: dashboard, request):
	// the live script and the connection indicator are
	// included, and LiveSince is the cursor the page was rendered at.
	Live, LiveSince string
	// NoJSRefresh: without JavaScript the page reloads itself every 2 s (a
	// running request); with JavaScript it updates live instead.
	NoJSRefresh bool
}

// layout holds the shared templates: "head", "start" (top bar and the start
// of <main> for signed-in pages), "bare" (the shell of the sign-in and
// message pages), "end", and the components "badge", "alert", "theme".
const layout = `
{{- define "headstart"}}<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .}}{{.}} · {{end}}agent-gate</title>{{end}}

{{- define "head"}}{{template "headstart" .}}
{{assets}}</head>{{end}}

{{- define "brand"}}<a class="brand" href="{{path "/"}}">{{icon "logo"}}<span>agent-gate</span></a>{{end}}

{{- define "theme"}}<div class="theme-switch" role="group" aria-label="Colour theme">
<button type="button" data-theme-choice="auto" aria-pressed="false" title="Follow the browser">{{icon "monitor"}}<span class="vh">Follow the browser</span></button>
<button type="button" data-theme-choice="light" aria-pressed="false" title="Light">{{icon "sun"}}<span class="vh">Light</span></button>
<button type="button" data-theme-choice="dark" aria-pressed="false" title="Dark">{{icon "moon"}}<span class="vh">Dark</span></button>
</div>{{end}}

{{- define "start"}}{{template "headstart" .Title}}{{if .NoJSRefresh}}<noscript><meta http-equiv="refresh" content="2"></noscript>{{end}}
{{assets}}</head><body{{if .Live}} data-live="{{.Live}}" data-live-since="{{.LiveSince}}"{{end}}>
{{if .Live}}{{livescript}}{{end}}<a class="skip" href="#main">Skip to content</a>
<header class="topbar"><div class="topbar-in">
{{template "brand"}}
<nav class="nav" aria-label="Main"><ul>
<li><a href="{{path "/"}}"{{if eq .Nav "dashboard"}} aria-current="page"{{end}}>{{icon "home"}}Dashboard</a></li>
<li><a href="{{path "/history"}}"{{if eq .Nav "history"}} aria-current="page"{{end}}>{{icon "list"}}History</a></li>
<li><a href="{{path "/passkeys"}}"{{if eq .Nav "passkeys"}} aria-current="page"{{end}}>{{icon "key"}}My passkeys</a></li>
{{if .Admin}}<li><a href="{{path "/settings"}}"{{if eq .Nav "settings"}} aria-current="page"{{end}}>{{icon "settings"}}Settings</a></li>{{end}}
</ul></nav>
<div class="who">{{if .Live}}<span class="live-ind" data-live-ind data-state="wait" role="status">{{icon "dot"}}<span data-live-text>connecting…</span></span>
{{end}}<span class="who-name">{{.Name}}</span>{{if .Admin}}{{template "badge" (badge "role" "admin")}}{{else}}{{template "badge" (badge "role" "member")}}{{end}}
{{template "theme"}}
<form method="post" action="{{path "/logout"}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn-small signout" title="Sign out">{{icon "log-out"}}<span class="signout-label">Sign out</span></button></form></div>
</div></header>
<main id="main">
{{if .Flash}}{{template "alert" (alert .FlashTone .Flash)}}{{end}}{{end}}

{{- define "bare"}}{{template "head" .}}<body>
<header class="topbar"><div class="topbar-in">{{template "brand"}}<div class="who">{{template "theme"}}</div></div></header>
<main id="main" class="narrow">{{end}}

{{- define "end"}}</main></body></html>{{end}}

{{- define "badge"}}<span class="badge badge-{{.Tone}}">{{icon .Icon}}{{.Label}}</span>{{end}}

{{- define "alert"}}<div class="alert alert-{{.Tone}}" role="{{if eq .Tone "danger"}}alert{{else}}status{{end}}">{{icon .Icon}}<div class="alert-body">{{.Text}}</div></div>{{end -}}
`

// ── message pages ───────────────────────────────────────────────────────────

// messagePage renders a calm message in the bare shell: errors of the UI,
// the refusal page and the step-up refusal. It shows only the message given
// – exactly what the plain-text answer showed before – and a link back.
var messageTmpl = parse("message", `{{template "bare" .Title}}
<section class="card center-card" aria-labelledby="msg-h">
<h1 id="msg-h">{{icon .Icon}}{{.Title}}</h1>
{{template "alert" (alert .Tone .Message)}}
{{if .Hint}}<p class="muted">{{.Hint}}</p>{{end}}
<p><a class="btn" href="{{path .Back}}">{{.BackLabel}}</a></p>
</section>{{template "end"}}`)

type messageData struct {
	Title, Icon, Tone, Message, Hint, Back, BackLabel string
}

// statusTitles are the headings of the error pages.
var statusTitles = map[int]struct{ title, icon string }{
	http.StatusBadRequest:         {"Sign-in not completed", "alert-triangle"},
	http.StatusUnauthorized:       {"Not signed in", "lock"},
	http.StatusForbidden:          {"Not allowed", "ban"},
	http.StatusNotFound:           {"Not found", "info"},
	http.StatusConflict:           {"Conflict", "alert-triangle"},
	http.StatusTooManyRequests:    {"Too many attempts", "clock"},
	http.StatusServiceUnavailable: {"Unavailable", "alert-octagon"},
}

// errorPage answers with status and msg as an HTML page in the bare shell
// (no navigation, no form token, nothing about the person).
func errorPage(w http.ResponseWriter, status int, msg string) {
	t, ok := statusTitles[status]
	if !ok {
		t.title, t.icon = "Error "+strconv.Itoa(status), "alert-octagon"
	}
	tone := toneWarning
	if status >= 500 {
		tone = toneDanger
	}
	renderMessage(w, status, messageData{Title: t.title, Icon: t.icon, Tone: tone, Message: msg, Back: "/", BackLabel: "Back to agent-gate"})
}

func renderMessage(w http.ResponseWriter, status int, d messageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	messageTmpl.Execute(w, d)
}
