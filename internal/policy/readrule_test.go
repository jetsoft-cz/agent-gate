package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

var testRules = []ReadRule{
	{Route: "GET /api/*"},
	{Route: "POST /api/search"},
	{Route: "POST /api/rpc", Body: map[string][]string{"method": {"getA", "getB"}}},
	{Route: "POST /api/rpc2", Body: map[string][]string{"method": {"getC"}}},
	{Route: "POST /ws/*/cmd", Body: map[string][]string{"type": {"query"}, "action": {"list", "status"}}},
	{Route: "POST /ws/*/cmd", Body: map[string][]string{"type": {"ping"}}},
}

func TestCheckReadAllowed(t *testing.T) {
	tests := []struct {
		method, path, body, route, match, sent string
		byBody                                 bool
	}{
		{"GET", "/api/states", "", "GET /api/*", "", "", false},
		{"get", "/api/states", "", "GET /api/*", "", "", false},
		{"POST", "/api/search", "anything, {not json", "POST /api/search", "", "", false},
		{"POST", "/api/rpc", `{"method":"getA"}`, "POST /api/rpc", "method=getA", `{"method":"getA"}`, true},
		{"POST", "/api/rpc", ` { "jsonrpc" : "2.0", "id": 1, "method": "getB", "params": {"n": 12345678901234567890, "d": 1.10, "s": "\u00e9<&>\/", "b":1, "a":[ ] } } ` + "\n",
			"POST /api/rpc", "method=getB", `{"jsonrpc":"2.0","id":1,"method":"getB","params":{"n":12345678901234567890,"d":1.10,"s":"\u00e9<&>\/","b":1,"a":[]}}`, true},
		// escapes of the deciding field and value never reach the target
		{"POST", "/api/rpc", `{"m\u0065thod":"g\u0065tA"}`, "POST /api/rpc", "method=getA", `{"method":"getA"}`, true},
		// the same name deeper is data
		{"POST", "/api/rpc", `{"method":"getA","params":{"method":"deleteA","Method":1}}`, "POST /api/rpc", "method=getA", `{"method":"getA","params":{"method":"deleteA","Method":1}}`, true},
		{"POST", "/ws/7/cmd", `{"action":"list","type":"query"}`, "POST /ws/*/cmd", "action=list type=query", `{"action":"list","type":"query"}`, true},
		{"POST", "/ws/7/cmd", `{"type":"ping"}`, "POST /ws/*/cmd", "type=ping", `{"type":"ping"}`, true},
	}
	for _, tt := range tests {
		m, err := CheckRead(testRules, ReadRequest{Method: tt.method, Path: tt.path, Body: tt.body,
			Headers: map[string]string{"accept": "*/*"}})
		if err != nil || m.Route != tt.route || m.Match != tt.match || m.Body != tt.sent || m.ByBody != tt.byBody {
			t.Errorf("%s %s %s:\n got %+v, %v", tt.method, tt.path, tt.body, m, err)
		}
	}
	// a rule without body keeps the query string and other headers
	if _, err := CheckRead(testRules, ReadRequest{Method: "GET", Path: "/api/x", Query: true, Headers: map[string]string{"X-Version": "1"}}); err != nil {
		t.Error(err)
	}
	for _, ct := range []string{"application/json", "Application/JSON; charset=UTF-8", `application/json;charset="utf-8"`} {
		if _, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Body: `{"method":"getA"}`, Headers: map[string]string{"content-TYPE": ct}}); err != nil {
			t.Errorf("%s: %v", ct, err)
		}
	}
}

func TestCheckReadRefusedPaths(t *testing.T) {
	ok := `{"method":"getA"}`
	for _, r := range []struct{ method, path string }{
		{"GET", "/other"}, {"DELETE", "/api/states"}, {"POST", "/api/states"}, {"GET", "/api/a/b"},
		// a path decided by the body is not opened by "GET /api/*", in no spelling
		{"GET", "/api/rpc"}, {"HEAD", "/api/rpc"}, {"PUT", "/api/rpc"}, {"GET", "/api/RPC"}, {"GET", "/api/rpc;x=1"},
		{"POST", "/api/RPC"}, {"POST", "/API/rpc"}, {"POST", "/api/rpc/"}, {"POST", "/api//rpc"}, {"POST", "/api/rpc;method=deleteA"},
	} {
		m, err := CheckRead(testRules, ReadRequest{Method: r.method, Path: r.path, Body: ok})
		var re *ReadError
		if !errors.As(err, &re) || re.Malformed {
			t.Errorf("%s %s: %+v, %v", r.method, r.path, m, err)
		}
	}
	// a wide rule for the same method does not open it either
	rules := append([]ReadRule{{Route: "POST /api/*"}}, testRules...)
	for _, p := range []string{"/api/rpc", "/api/RPC", "/api/rpc;x"} {
		if _, err := CheckRead(rules, ReadRequest{Method: "POST", Path: p, Body: `{"method":"deleteA"}`}); err == nil {
			t.Errorf("%s opened by a wider rule", p)
		}
	}
	if _, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Query: true, Body: ok}); err == nil {
		t.Error("query string accepted")
	}
}

func TestCheckReadRefusedBodies(t *testing.T) {
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	tests := []struct {
		body      string
		malformed bool
	}{
		{`{"method":"deleteA"}`, false},
		{`{"method":"getC"}`, false}, // listed for another route only
		{`{"method":"GETA"}`, false},
		{`{"method":"getA "}`, false},
		{`{"method":"getA\u0000"}`, false},
		{`{"method":"get*"}`, false},
		{`{"method":""}`, false},
		// two readings
		{`{"method":"getA","method":"deleteA"}`, true},
		{`{"method":"deleteA","method":"getA"}`, true},
		{`{"method":"getA","\u006dethod":"deleteA"}`, true},
		{`{"method":"getA","Method":"deleteA"}`, true},
		{`{"METHOD":"deleteA","method":"getA"}`, true},
		{`{"method":"getA","metHod ":"deleteA"}`, true},
		{`{"method":"getA","method\u0000x":"deleteA"}`, true},
		{`{"method":"getA","x\ud800":1}`, true},
		{`{"method":"getA","params":{"id":1,"id":2}}`, true},
		{`{"method":"getA","params":[{"a":{"id":1,"\u0069d":2}}]}`, true},
		// not one object
		{`[{"method":"getA"}]`, true},
		{`[{"method":"getA"},{"method":"deleteA"}]`, true},
		{`{"method":"getA"}{"method":"deleteA"}`, true},
		{"{\"method\":\"getA\"}\n{\"method\":\"deleteA\"}", true},
		{`{"method":"getA"}x`, true},
		{"{\"method\":\"getA\"}\x00", true},
		{``, true}, {`  `, true}, {`"getA"`, true}, {`null`, true}, {`method=getA`, true},
		// not the field
		{`{}`, true}, {`{"Method":"getA"}`, true}, {`{"params":{"method":"getA"}}`, true},
		{`{"method":["getA"]}`, true}, {`{"method":{"getA":1}}`, true}, {`{"method":null}`, true}, {`{"method":1}`, true},
		// not JSON
		{"\xef\xbb\xbf{\"method\":\"getA\"}", true},
		{"{\"method\":\"getA\",\"x\":\"\xff\"}", true},
		{`{'method':'getA'}`, true}, {`{"method":"getA",}`, true}, {`{"method":"getA"/*x*/}`, true}, {`{"method":"getA","x":NaN}`, true},
		{"{\x00\"\x00m\x00", true},
		// limits
		{`{"method":"getA","params":` + deep[:200] + `}`, true},
		{`{"method":"getA","params":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + `}`, true},
		{`{"method":"getA","params":"` + strings.Repeat("x", MaxReadBody) + `"}`, true},
		{deep, true},
	}
	for _, tt := range tests {
		m, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Body: tt.body})
		var re *ReadError
		if !errors.As(err, &re) || re.Malformed != tt.malformed || m.Body != "" || len(err.Error()) > 1000 {
			t.Errorf("%.80q: %+v, %v", tt.body, m, err)
		}
	}
	// the long s folds to s
	if _, err := CheckRead([]ReadRule{{Route: "POST /x", Body: map[string][]string{"session": {"a"}}}},
		ReadRequest{Method: "POST", Path: "/x", Body: `{"session":"a","ſeſſion":"b"}`}); err == nil {
		t.Error("Unicode case folding")
	}
	// the refused value is known for the audit, printable and bounded
	m, _ := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Body: `{"method":"delete\u0007` + strings.Repeat("A", 5000) + `"}`})
	if !strings.HasPrefix(m.Match, "method=delete?A") || len(m.Match) > 200 || m.Route != "POST /api/rpc" {
		t.Errorf("match %q", m.Match)
	}
	// every condition must hold
	for _, b := range []string{`{"type":"query","action":"delete"}`, `{"type":"query"}`, `{"action":"list"}`, `{"type":"run","action":"list"}`} {
		if _, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/ws/1/cmd", Body: b}); err == nil {
			t.Errorf("%s accepted", b)
		}
	}
}

func TestCheckReadRefusedHeaders(t *testing.T) {
	for k, v := range map[string]string{
		"Content-Encoding": "gzip", "X-Action": "delete", "X-HTTP-Method-Override": "DELETE", "Content_Type": "application/json",
		"Content-Type": "text/plain", "content-type": "application/json; charset=utf-7", "CONTENT-TYPE": "application/x-www-form-urlencoded",
	} {
		if _, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Body: `{"method":"getA"}`, Headers: map[string]string{k: v}}); err == nil {
			t.Errorf("%s: %s accepted", k, v)
		}
	}
}

func TestValidateReadRules(t *testing.T) {
	if errs := ValidateReadRules(testRules); len(errs) > 0 {
		t.Errorf("valid rules: %v", errs)
	}
	body := func(f string, v ...string) []ReadRule { return []ReadRule{{"POST /x", map[string][]string{f: v}}} }
	for want, rules := range map[string][]ReadRule{
		"at least one":       nil,
		"must be":            {{Route: "post x"}},
		"empty path":         {{Route: "POST /x/"}},
		"only for POST":      {{"GET /x", map[string][]string{"a": {"b"}}}},
		"1 to 8 fields":      {{"POST /x", map[string][]string{}}},
		"differ only":        {{"POST /x", map[string][]string{"a": {"b"}, "A": {"b"}}}},
		"is invalid":         body("a b", "c"),
		"1 to 256 values":    body("method"),
		"patterns":           body("method", "get*"),
		"runs other calls":   body("method", "system.multicall"),
		"printable":          body("method", "a\x00"),
		"value \"a\" is lis": body("method", "a", "a"),
		"listed twice":       {{Route: "GET /x"}, {Route: "GET /x"}},
		"with and without":   append(body("method", "a"), ReadRule{Route: "POST /x"}),
		"more than 128":      make([]ReadRule, 129),
	} {
		if err := errors.Join(ValidateReadRules(rules)...); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

func TestJSONRPCError(t *testing.T) {
	for body, want := range map[string]string{
		`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"x"}}`: "-32601",
		`{"jsonrpc":"2.0","error":{"message":"x"}}`:                      "none",
		`{"jsonrpc":"2.0","error":"x"}`:                                  "none",
		`{"jsonrpc":"2.0","error":{"code":"1"}}`:                         "none",
		`{"jsonrpc":"2.0","result":1}`:                                   "",
		`{"jsonrpc":"2.0","error":null,"result":1}`:                      "",
		`{"error":{"code":1}}`:                                           "",
		`[1]`:                                                            "", `<html>`: "", ``: "",
	} {
		code, is := JSONRPCError(body)
		got := ""
		if is {
			got = "none"
			if code != nil {
				b, _ := json.Marshal(*code)
				got = string(b)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// topLevel collects every value a parser could take for field: whichever of
// duplicate keys it prefers, and whether or not it minds the case.
func topLevel(t *testing.T, body, field string) []string {
	dec := json.NewDecoder(strings.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %q", body)
	}
	var out []string
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatal(err)
		}
		if strings.EqualFold(strings.TrimSpace(k.(string)), field) {
			s, _ := v.(string)
			out = append(out, s)
		}
	}
	dec.Token()
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("something after the object: %q", body)
	}
	return out
}

// Whatever is accepted names exactly one listed value, in every reading.
func FuzzCheckRead(f *testing.F) {
	for _, s := range []string{`{"method":"getA"}`, `{"method":"getA","Method":"x"}`, `{"method":"getA","method":"x"}`, `{"a":{"b":[1,{"c":2}]},"method":"getB"}`,
		`{"m\u0065thod":"getA","\ud800":1}`, `[{"method":"getA"}]`, `{"method":"getA"} {}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		m, err := CheckRead(testRules, ReadRequest{Method: "POST", Path: "/api/rpc", Body: body})
		if err != nil {
			return
		}
		if !json.Valid([]byte(m.Body)) {
			t.Fatalf("%q sends invalid JSON %q", body, m.Body)
		}
		v := topLevel(t, m.Body, "method")
		if len(v) != 1 || (v[0] != "getA" && v[0] != "getB") || !bytes.Contains([]byte(m.Body), []byte(`"method":"`+v[0]+`"`)) {
			t.Fatalf("%q sends %q", body, m.Body)
		}
	})
}
