package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ReadRule is one entry of ro.reads (mode http-rules): a request that is a
// read. Without Body every request on Route is one; with Body only a request
// whose JSON body names, in every listed top-level field, one of the listed
// values.
type ReadRule struct {
	Route string              `toml:"route"` // "METHOD /path/glob", as RouteMatch
	Body  map[string][]string `toml:"body,omitempty"`
}

// Limits of http-rules.
const (
	MaxReadRules      = 128
	MaxReadFields     = 8
	MaxReadValues     = 256
	MaxReadBody       = 64 << 10 // body of a request decided by its body
	maxReadDepth      = 64
	maxReadValue      = 128
	readRuleMediaType = "application/json"
)

var reReadField = regexp.MustCompile(`^[A-Za-z_$@][A-Za-z0-9_$@.:-]{0,63}$`)

// dispatchers are well-known calls that run other calls named in their
// parameters: never a read by their own name.
var dispatchers = []string{"system.multicall", "tools/call"}

// String is the rule on one line: "POST /rpc with method = a | b".
func (r ReadRule) String() string {
	if len(r.Body) == 0 {
		return r.Route
	}
	var c []string
	for _, f := range r.Fields() {
		c = append(c, f+" = "+strings.Join(r.Body[f], " | "))
	}
	return r.Route + " with " + strings.Join(c, " and ")
}

// Fields are the names of the body fields the rule decides by, sorted.
func (r ReadRule) Fields() []string {
	out := make([]string, 0, len(r.Body))
	for f := range r.Body {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

// ValidateReadRules checks ro.reads and returns every problem.
func ValidateReadRules(rules []ReadRule) []error {
	var errs []error
	if len(rules) == 0 {
		return []error{errors.New("at least one rule is required")}
	}
	if len(rules) > MaxReadRules {
		errs = append(errs, fmt.Errorf("more than %d rules", MaxReadRules))
	}
	plain, withBody := map[string]bool{}, map[string]bool{}
	for i, r := range rules {
		add := func(format string, a ...any) {
			errs = append(errs, fmt.Errorf("rule %d: "+format, append([]any{i + 1}, a...)...))
		}
		if err := ValidateRoute(r.Route); err != nil {
			add("route %v", err)
			continue
		}
		if r.Body == nil {
			if plain[r.Route] {
				add("route %q is listed twice", r.Route)
			}
			plain[r.Route] = true
			continue
		}
		withBody[r.Route] = true
		if !strings.HasPrefix(r.Route, "POST ") {
			add("body conditions are only for POST routes, got %q", r.Route)
		}
		if len(r.Body) == 0 || len(r.Body) > MaxReadFields {
			add("body must name 1 to %d fields (leave body out if every request on the route is a read)", MaxReadFields)
		}
		fields := r.Fields()
		for j, f := range fields {
			if !reReadField.MatchString(f) {
				add("body field %q is invalid (a top-level field name of letters, digits and _ $ @ . : -)", f)
			}
			for _, o := range fields[:j] {
				if strings.EqualFold(o, f) {
					add("body fields %q and %q differ only in case", o, f)
				}
			}
			vals := r.Body[f]
			if len(vals) == 0 || len(vals) > MaxReadValues {
				add("body field %q needs 1 to %d values", f, MaxReadValues)
			}
			for k, v := range vals {
				switch {
				case v == "" || len(v) > maxReadValue || !utf8.ValidString(v) || strings.ContainsFunc(v, func(c rune) bool { return !unicode.IsPrint(c) || c == utf8.RuneError }):
					add("body field %q: value %q must be 1 to %d bytes of printable text", f, v, maxReadValue)
				case strings.Contains(v, "*"):
					add("body field %q: value %q: patterns are not supported, list every value exactly", f, v)
				case slices.Contains(dispatchers, v):
					add("body field %q: %q runs other calls named in its parameters, so it cannot be listed as a read", f, v)
				case slices.Contains(vals[:k], v):
					add("body field %q: value %q is listed twice", f, v)
				}
			}
		}
	}
	for r := range withBody {
		if plain[r] {
			errs = append(errs, fmt.Errorf("route %q is listed with and without body: keep one", r))
		}
	}
	return errs
}

// ReadRequest is what CheckRead decides on. Path is the decoded path the
// target receives (httpexec.ResolvePath); Query reports that the request has
// a query string, even an empty one.
type ReadRequest struct {
	Method, Path string
	Query        bool
	Headers      map[string]string
	Body         string
}

// ReadMatch is the decision on a read.
type ReadMatch struct {
	// Route is the route that decided; empty if none covers the request.
	Route string
	// Match is what the body named in the deciding fields ("method=getX");
	// also set when that is the reason of a refusal. Printable and bounded.
	Match string
	// ByBody: the request was decided by its body. Body is then the body to
	// send instead of the original, and the content type is application/json.
	ByBody bool
	Body   string
}

// ReadError is a refusal of CheckRead. Malformed: the request is not in the
// form a decision needs (else: it is not a read).
type ReadError struct {
	Malformed bool
	Reason    string
}

func (e *ReadError) Error() string { return e.Reason }

func notRead(format string, a ...any) error { return &ReadError{Reason: fmt.Sprintf(format, a...)} }
func malformed(format string, a ...any) error {
	return &ReadError{Malformed: true, Reason: fmt.Sprintf(format, a...)}
}

// claimPath is a path as a lenient server may see it: letter case ignored,
// path parameters (";x=1") dropped, repeated and trailing '/' collapsed.
func claimPath(p string) string {
	var kept []string
	for _, s := range strings.Split(strings.ToLower(p), "/") {
		if s, _, _ = strings.Cut(s, ";"); s != "" {
			kept = append(kept, s)
		}
	}
	return "/" + strings.Join(kept, "/")
}

// CheckRead decides whether req is a read under rules.
//
// A rule with a body condition claims its path: whatever reaches that path –
// with any method, and also in a spelling only a lenient server would take
// for it (claimPath) – is decided by the rules with a body condition alone.
// A wider rule without one ("GET /api/*") therefore never opens it.
func CheckRead(rules []ReadRule, req ReadRequest) (ReadMatch, error) {
	claimed := false
	var byBody []ReadRule
	norm := claimPath(req.Path)
	for _, r := range rules {
		if len(r.Body) == 0 {
			continue
		}
		_, p, _ := strings.Cut(r.Route, " ")
		if RouteMatch("* "+claimPath(p), req.Method, norm) {
			claimed = true
		}
		if RouteMatch(r.Route, req.Method, req.Path) {
			claimed = true
			byBody = append(byBody, r)
		}
	}
	if !claimed {
		for _, r := range rules {
			if len(r.Body) == 0 && RouteMatch(r.Route, req.Method, req.Path) {
				return ReadMatch{Route: r.Route}, nil
			}
		}
		return ReadMatch{}, notRead("it matches none of the target's read rules")
	}
	if len(byBody) == 0 {
		return ReadMatch{}, notRead("reads on this path are decided by the JSON body: send POST with the path exactly as the rule writes it")
	}
	m := ReadMatch{Route: byBody[0].Route, ByBody: true}
	if req.Query {
		return m, notRead("a request decided by its body must have no query string")
	}
	if err := checkReadHeaders(req.Headers); err != nil {
		return m, err
	}
	members, err := parseReadBody(req.Body)
	if err != nil {
		return m, err
	}
	var first error
	for _, r := range byBody {
		match, err := matchBody(r, members)
		if err == nil {
			m.Route, m.Match, m.Body = r.Route, match, encodeBody(r, members)
			return m, nil
		}
		if first == nil {
			first, m.Route, m.Match = err, r.Route, match
		}
	}
	return m, first
}

// checkReadHeaders admits only Accept and a JSON Content-Type: on some APIs
// another header names the operation, or changes how the body is read.
func checkReadHeaders(h map[string]string) error {
	for k, v := range h {
		switch strings.ToLower(k) {
		case "accept":
		case "content-type":
			mt, param, has := strings.Cut(strings.ToLower(v), ";")
			if param = strings.ReplaceAll(strings.TrimSpace(param), `"`, ""); strings.TrimSpace(mt) != readRuleMediaType || (has && param != "charset=utf-8") {
				return malformed("Content-Type must be %s", readRuleMediaType)
			}
		default:
			return malformed("header %q is not accepted in a request decided by its body (only Accept and Content-Type: %s)", k, readRuleMediaType)
		}
	}
	return nil
}

// member is one top-level member of a body; raw is its value as sent.
type member struct {
	key string
	raw json.RawMessage
}

// parseReadBody reads a body that leaves no room for two readings: one JSON
// object in valid UTF-8 and nothing after it, no key twice in any object.
// encoding/json alone would accept duplicates (the last wins; elsewhere the
// first does) and replace invalid UTF-8 silently.
func parseReadBody(body string) ([]member, error) {
	b := []byte(body)
	switch {
	case len(b) > MaxReadBody:
		return nil, malformed("the body is longer than %d bytes", MaxReadBody)
	case !utf8.Valid(b):
		return nil, malformed("the body is not valid UTF-8")
	case !json.Valid(b):
		return nil, malformed("the body is not one valid JSON value")
	}
	switch bytes.TrimLeft(b, " \t\r\n")[0] {
	case '{':
	case '[':
		return nil, malformed("the body is a JSON array: a batch is not accepted, send one call per request")
	default:
		return nil, malformed("the body is not a JSON object")
	}
	if err := checkUnique(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if _, err := dec.Token(); err != nil {
		return nil, malformed("the body is not valid JSON")
	}
	var out []member
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			return nil, malformed("the body is not valid JSON")
		}
		// a key some parser could cut or trim into another one
		if strings.TrimSpace(key) != key || strings.ContainsFunc(key, func(r rune) bool { return !unicode.IsPrint(r) || r == utf8.RuneError }) {
			return nil, malformed("the body has a key with surrounding spaces or non-printable characters: %q", printable(key))
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, malformed("the body is not valid JSON")
		}
		out = append(out, member{key, raw})
	}
	return out, nil
}

// checkUnique refuses an object with the same key twice, at any depth
// (compared decoded), and nesting beyond maxReadDepth. b is valid JSON.
func checkUnique(b []byte) error {
	type level struct {
		keys  map[string]bool // nil for an array
		value bool            // the next token of an object is a value
	}
	var stack []*level
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return malformed("the body is not valid JSON")
		}
		if d, ok := t.(json.Delim); ok && (d == '}' || d == ']') {
			stack = stack[:len(stack)-1]
			continue
		}
		if len(stack) > 0 {
			if top := stack[len(stack)-1]; top.keys != nil {
				if !top.value {
					k, _ := t.(string)
					if top.keys[k] {
						return malformed("the body has the key %q twice in one object", printable(k))
					}
					top.keys[k], top.value = true, true
					continue
				}
				top.value = false
			}
		}
		if d, ok := t.(json.Delim); ok {
			if len(stack) >= maxReadDepth {
				return malformed("the body is nested deeper than %d levels", maxReadDepth)
			}
			l := &level{}
			if d == '{' {
				l.keys = map[string]bool{}
			}
			stack = append(stack, l)
		}
	}
}

// matchBody reports whether the members satisfy every condition of r, and
// what they named in its fields.
func matchBody(r ReadRule, members []member) (string, error) {
	var match []string
	var bad error
	for _, f := range r.Fields() {
		found := false
		for _, m := range members {
			if m.key != f {
				if strings.EqualFold(m.key, f) {
					return "", malformed("the body has the key %q besides the deciding field %q: a server could take one for the other", m.key, f)
				}
				continue
			}
			found = true
			var v string
			if m.raw[0] != '"' || json.Unmarshal(m.raw, &v) != nil {
				return "", malformed("the body field %q must be a string", f)
			}
			match = append(match, f+"="+printable(v))
			if bad == nil && !slices.Contains(r.Body[f], v) {
				bad = notRead("%s %q is not a listed read on this route", f, printable(v))
			}
		}
		if !found {
			return "", malformed("the body has no field %q, which decides whether the request is a read", f)
		}
	}
	return strings.Join(match, " "), bad
}

// encodeBody writes the body that is sent: the members in their order, the
// deciding fields and values written by the gate (so that no spelling of
// them reaches the target), every other value as sent, without insignificant
// whitespace (numbers and escapes keep their form).
func encodeBody(r ReadRule, members []member) string {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(quoteJSON(m.key))
		b.WriteByte(':')
		if vals, ok := r.Body[m.key]; ok {
			var v string
			_ = json.Unmarshal(m.raw, &v) // matchBody did it
			b.Write(quoteJSON(vals[slices.Index(vals, v)]))
			continue
		}
		_ = json.Compact(&b, m.raw) // valid JSON (parseReadBody)
	}
	b.WriteByte('}')
	return b.String()
}

func quoteJSON(s string) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s) // a string always encodes
	return bytes.TrimRight(b.Bytes(), "\n")
}

// printable bounds text of a request for a message or an audit record.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			r = '?'
		}
		if b.Len() >= maxReadValue {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// JSONRPCError reports whether an answer is a JSON-RPC 2.0 error response –
// such errors usually come with HTTP 200 – and its code (nil if it has no
// integer code).
func JSONRPCError(body string) (code *int64, isError bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &m) != nil || string(m["jsonrpc"]) != `"2.0"` {
		return nil, false
	}
	e, ok := m["error"]
	if !ok || string(e) == "null" {
		return nil, false
	}
	var obj map[string]json.RawMessage
	var c int64
	if json.Unmarshal(e, &obj) == nil && obj["code"] != nil && string(obj["code"]) != "null" && json.Unmarshal(obj["code"], &c) == nil {
		return &c, true
	}
	return nil, true
}
