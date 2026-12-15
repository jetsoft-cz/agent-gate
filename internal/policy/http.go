package policy

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// HTTPReadAllowed reports whether a request may pass the http-get ro mode:
// GET and HEAD always, other methods only when "METHOD /path" matches one of
// extraRoutes (e.g. "POST /api/template", which only renders) – see
// RouteMatch. The query string is ignored for matching. Deny routes are not
// looked at here: the caller checks them first with RouteDenied, against the
// decoded path the target receives.
func HTTPReadAllowed(method, path string, extraRoutes []string) bool {
	method = strings.ToUpper(method)
	if method == "GET" || method == "HEAD" {
		return true
	}
	return RouteAllowed(extraRoutes, method, path)
}

// RouteAllowed reports whether method and path match at least one of routes
// (RouteMatch).
func RouteAllowed(routes []string, method, path string) bool {
	return slices.ContainsFunc(routes, func(r string) bool { return RouteMatch(r, method, path) })
}

// RouteDenied reports whether method and path match one of denyRoutes (ro
// deny_routes of an http-get target) and returns that route. path is the
// decoded path the target receives; the query string is ignored, and
// repeated '/' and a trailing '/' are collapsed first, because servers
// commonly treat "/goform//x" and "/goform/x/" as "/goform/x" – a deny must
// not be sidestepped by them.
func RouteDenied(denyRoutes []string, method, path string) (string, bool) {
	if len(denyRoutes) == 0 {
		return "", false
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	var kept []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			kept = append(kept, s)
		}
	}
	norm := "/" + strings.Join(kept, "/")
	for _, r := range denyRoutes {
		if RouteMatch(r, method, norm) {
			return r, true
		}
	}
	return "", false
}

// RouteMatch reports whether a request matches route, written as
// "METHOD /path/glob" (the form of ro extra_routes and of rw_filters http
// rules). It is the one route matcher of the gate:
//
//   - the method is compared case-insensitively; a route method "*" matches
//     any method (only deny_routes may be written so – ValidateDenyRoute);
//   - the query string of path (everything from the first '?') is ignored,
//     like a fragment;
//   - the path is compared segment by segment ('/'-separated), case-sensitively
//     and literally; in the route, '*' matches any run of characters within one
//     segment ("/api/services/light/*", "/v1/workspaces/*/query",
//     "/api/turn_*") and never a '/', so it can never span segments;
//   - a '*' never matches an empty segment ("//", a trailing '/') nor a '.' or
//     '..' segment; an empty segment matches only an empty segment at the same
//     place in the route.
//
// The caller passes the path as the executor will send it (rw filters pass
// the decoded path produced by httpexec.ResolvePath, so percent-encoding
// cannot make a path look different from what the target receives); dot
// segments, encoded slashes and the like are refused by ResolvePath anyway.
func RouteMatch(route, method, path string) bool {
	rm, rp, ok := strings.Cut(route, " ")
	if !ok || (rm != "*" && !strings.EqualFold(rm, method)) {
		return false
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") || !strings.HasPrefix(rp, "/") {
		return false
	}
	ps, ss := strings.Split(rp, "/"), strings.Split(path, "/")
	if len(ps) != len(ss) {
		return false
	}
	for i := range ps {
		if !segmentMatch(ps[i], ss[i]) {
			return false
		}
	}
	return true
}

// segmentMatch matches one path segment against one route segment ('*' only).
func segmentMatch(pat, seg string) bool {
	if !strings.Contains(pat, "*") {
		return pat == seg
	}
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	// classic wildcard matching with backtracking to the last '*'
	p, s, star, mark := 0, 0, -1, 0
	for s < len(seg) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, mark = p, s
			p++
		case p < len(pat) && pat[p] == seg[s]:
			p++
			s++
		case star >= 0:
			p = star + 1
			mark++
			s = mark
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// routeMethods are the methods a route may name.
var routeMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// ValidateRoute checks a route of an rw filter strictly: "METHOD /path" with
// an upper-case method the gate can send, a path starting with '/', no
// whitespace, no query or fragment ('?', '#'), no percent-encoding ('%'), no
// backslash, no empty segment ("//", a trailing '/'), no '.' or '..'
// segment, and no "**" (a '*' never spans segments).
func ValidateRoute(route string) error {
	m, p, ok := strings.Cut(route, " ")
	switch {
	case !ok || !slices.Contains(routeMethods, m):
		return fmt.Errorf("%q must be \"METHOD /path\" with METHOD one of %s", route, strings.Join(routeMethods, ", "))
	case !strings.HasPrefix(p, "/"):
		return fmt.Errorf("%q: the path must start with '/'", route)
	case strings.ContainsAny(p, " \t\r\n?#%\\"):
		return fmt.Errorf("%q: the path must not contain whitespace, '?', '#', '%%' or '\\' (the query string is not matched; write the path decoded)", route)
	case strings.Contains(p, "**"):
		return fmt.Errorf("%q: '**' is not supported ('*' matches within one segment)", route)
	}
	if p == "/" {
		return nil
	}
	for _, seg := range strings.Split(p[1:], "/") {
		switch seg {
		case "":
			return fmt.Errorf("%q: empty path segment (\"//\" or a trailing '/')", route)
		case ".", "..":
			return fmt.Errorf("%q: '.' and '..' segments are not allowed", route)
		}
	}
	for _, r := range p {
		if r < 0x21 || r == 0x7f {
			return errors.New("route contains a control character")
		}
	}
	return nil
}

// ValidateDenyRoute checks a route of ro deny_routes like ValidateRoute,
// except that the method may also be "*" (any method).
func ValidateDenyRoute(route string) error {
	m, p, ok := strings.Cut(route, " ")
	if !ok || m != "*" {
		return ValidateRoute(route)
	}
	if err := ValidateRoute("GET " + p); err != nil {
		return errors.New(strings.Replace(err.Error(), strconv.Quote("GET "+p), strconv.Quote(route), 1))
	}
	return nil
}

// overrideHeaders make many servers and proxies treat a request as another
// method or route than the one sent (lower case).
var overrideHeaders = []string{
	"x-http-method", "x-http-method-override", "x-method-override",
	"x-original-url", "x-rewrite-url", "x-original-method",
}

// OverrideHeaders returns the (lower-case) names of the headers OverrideHeader
// refuses; '_' in a sent name counts as '-'.
func OverrideHeaders() []string { return slices.Clone(overrideHeaders) }

// OverrideHeader returns the first header (as given) that can change the
// method or route on the target, if any. A read must not carry one: a GET
// with "X-HTTP-Method-Override: DELETE" is a write on many servers.
func OverrideHeader(headers map[string]string) (string, bool) {
	for k := range headers {
		// CGI/PHP-style stacks map "_" and "-" to the same variable
		if slices.Contains(overrideHeaders, strings.ReplaceAll(strings.ToLower(k), "_", "-")) {
			return k, true
		}
	}
	return "", false
}
