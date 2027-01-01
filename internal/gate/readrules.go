package gate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jetsoft-cz/agent-gate/internal/config"
	"github.com/jetsoft-cz/agent-gate/internal/exec/httpexec"
	"github.com/jetsoft-cz/agent-gate/internal/policy"
)

// Reads by rules (ro mode http-rules, docs/enhancements/0009).

// byRules reports whether t's reads are decided by ro.reads.
func byRules(t config.Target) bool { return t.RO != nil && t.RO.Mode == config.ModeHTTPRules }

// checkReadRules decides req on t (named name) by its read rules and returns
// the request to send: with the body written by the gate if the body decided.
func checkReadRules(name string, t config.Target, req httpexec.Request) (httpexec.Request, policy.ReadMatch, error) {
	rel, err := httpexec.ResolvePath(filterBase, req.Path)
	if err != nil {
		return req, policy.ReadMatch{}, errf(CodeBadRequest, "%v (the path is relative to the target and starts with one '/')", err).see("reading")
	}
	m, err := policy.CheckRead(t.RO.Reads, policy.ReadRequest{
		Method: req.Method, Path: rel.Path, Query: strings.Contains(req.Path, "?"), Headers: req.Headers, Body: req.Body,
	})
	if err != nil {
		if re, ok := err.(*policy.ReadError); ok && re.Malformed {
			return req, m, errf(CodeBadRequest, "%s %s cannot be checked as a read: %s. Correct the request, or submit it with rw_request", strings.ToUpper(req.Method), req.Path, re.Reason).seeTarget(name)
		}
		return req, m, errf(CodeDenied, "%s %s is not a read on this target: %v; use a listed read, or submit the change with rw_request", strings.ToUpper(req.Method), req.Path, err).seeTarget(name)
	}
	if m.ByBody {
		h := map[string]string{"Content-Type": "application/json"}
		for k, v := range req.Headers {
			if strings.EqualFold(k, "Accept") {
				h["Accept"] = v
			}
		}
		req.Headers, req.Body = h, m.Body
	}
	return req, m, nil
}

// rpcErrorNote is the gate's remark on an answer that is a JSON-RPC error
// although the HTTP status says success ("" if it is not one). It copies only
// the code: the text of the error is the target's and stays in the body.
func rpcErrorNote(res *httpexec.Response) string {
	if res.Truncated || res.Status >= 400 {
		return ""
	}
	code, isErr := policy.JSONRPCError(res.Body)
	if !isErr {
		return ""
	}
	c := ""
	if code != nil {
		c = fmt.Sprintf(" (code %d)", *code)
	}
	return fmt.Sprintf("the target answered with a JSON-RPC error%s although the HTTP status is %d; see \"error\" in the body", c, res.Status)
}

// readExample is a request the read rules of t accept, nil if none was found.
func (g *Gate) readRuleExample(name string, t config.Target) *httpexec.Request {
	for _, r := range t.RO.Reads {
		m, p, _ := strings.Cut(r.Route, " ")
		req := httpexec.Request{Method: m, Path: strings.ReplaceAll(p, "*", "example")}
		if len(r.Body) > 0 {
			body := map[string]string{}
			for f, v := range r.Body {
				body[f] = v[0]
			}
			req.Body = mustJSON(body)
		}
		if _, _, err := g.roHTTPPolicy(name, t, req); err == nil {
			return &req
		}
	}
	return nil
}

// readRuleNotes says, for the review of a policy change, which requests
// become (or stop being) reads without approval on the http-rules targets of
// next: a value added to a long list is easy to miss in the diff.
func readRuleNotes(cur, next *config.Config) []string {
	var notes []string
	for _, name := range sortedKeys(next.Targets) {
		t := next.Targets[name]
		if !byRules(t) {
			continue
		}
		old, existed := cur.Targets[name]
		was := existed && byRules(old)
		var before []string
		if was {
			before = readGrants(old.RO.Reads)
		}
		after := readGrants(t.RO.Reads)
		added := slices.DeleteFunc(slices.Clone(after), func(s string) bool { return slices.Contains(before, s) })
		removed := slices.DeleteFunc(slices.Clone(before), func(s string) bool { return slices.Contains(after, s) })
		if len(added) > 0 {
			notes = append(notes, fmt.Sprintf("target %s – run without approval from now on: %s", name, strings.Join(added, "; ")))
		}
		if len(removed) > 0 {
			notes = append(notes, fmt.Sprintf("target %s – no longer reads: %s", name, strings.Join(removed, "; ")))
		}
		if !was {
			notes = append(notes, fmt.Sprintf("target %s – the gate cannot check that the listed requests only read: a wrong entry is a write without approval", name))
		}
		if sharesCredential(t) && !(was && sharesCredential(old)) {
			notes = append(notes, fmt.Sprintf("target %s – ro and rw use the same credential, so a key that can write is loaded also at a read-only unlock; a key of its own for reads is better", name))
		}
	}
	return notes
}

func sharesCredential(t config.Target) bool {
	return t.RO != nil && t.RW != nil && t.RO.Credential == t.RW.Credential && t.RO.Minted() == t.RW.Minted()
}

// readGrants lists what rules allow, one entry per route and value where a
// single field decides.
func readGrants(rules []policy.ReadRule) []string {
	var out []string
	for _, r := range rules {
		switch fields := r.Fields(); len(fields) {
		case 0:
			out = append(out, r.Route+" (any request)")
		case 1:
			for _, v := range r.Body[fields[0]] {
				out = append(out, r.Route+" with "+fields[0]+" = "+v)
			}
		default:
			out = append(out, r.String())
		}
	}
	return out
}
