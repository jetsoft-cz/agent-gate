package policy

import "testing"

func TestHTTPReadAllowed(t *testing.T) {
	extra := []string{"POST /api/template"}
	tests := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/api/states", true},
		{"get", "/api/states", true},
		{"HEAD", "/api/", true},
		{"POST", "/api/template", true},
		{"post", "/api/template?x=1", true},
		{"POST", "/api/template/", false},
		{"POST", "/api/services/light/turn_on", false},
		{"PUT", "/api/template", false},
		{"DELETE", "/api/states/x", false},
		{"PATCH", "/api/x", false},
	}
	for _, tt := range tests {
		if got := HTTPReadAllowed(tt.method, tt.path, extra); got != tt.want {
			t.Errorf("HTTPReadAllowed(%s %s) = %v, want %v", tt.method, tt.path, got, tt.want)
		}
	}
}

func TestRouteDenied(t *testing.T) {
	deny := []string{"* /goform/*", "POST /api/x"}
	tests := []struct {
		method, path string
		want         bool
	}{
		{"GET", "/goform/SetIP", true},
		{"head", "/goform/SetIP", true},
		{"DELETE", "/goform/a?b=c", true},
		{"GET", "/goform//SetIP", true},
		{"GET", "//goform/SetIP/", true},
		{"GET", "/goform", false},
		{"GET", "/goform/", false},
		{"GET", "/goform/a/b", false}, // '*' stays within one segment
		{"GET", "/GoForm/a", false},   // paths are case-sensitive
		{"POST", "/api/x", true},
		{"GET", "/api/x", false},
		{"GET", "/", false},
	}
	for _, tt := range tests {
		if _, got := RouteDenied(deny, tt.method, tt.path); got != tt.want {
			t.Errorf("RouteDenied(%s %s) = %v, want %v", tt.method, tt.path, got, tt.want)
		}
	}
	if _, got := RouteDenied(nil, "GET", "/goform/x"); got {
		t.Error("no deny routes denied a request")
	}
}

func TestValidateDenyRoute(t *testing.T) {
	for _, r := range []string{"* /goform/*", "POST /api/x", "GET /"} {
		if err := ValidateDenyRoute(r); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range []string{"* goform", "*  /x", "any /x", "* /a//b", "* /a/**", "* /a?b", "* /%67oform", "get /x"} {
		if err := ValidateDenyRoute(r); err == nil {
			t.Errorf("%q: accepted", r)
		}
	}
	// extra_routes and rw filter routes keep refusing a '*' method
	if ValidateRoute("* /x") == nil {
		t.Error(`ValidateRoute accepted "* /x"`)
	}
}

func TestOverrideHeader(t *testing.T) {
	for _, h := range []string{"X-HTTP-Method", "X-Http-Method-Override", "x-method-override", "X-Original-URL", "X-REWRITE-URL", "X-Original-Method"} {
		if got, ok := OverrideHeader(map[string]string{"Accept": "x", h: "DELETE"}); !ok || got != h {
			t.Errorf("%s not detected", h)
		}
	}
	if _, ok := OverrideHeader(map[string]string{"Accept": "x", "X-Method": "y"}); ok {
		t.Error("ordinary headers detected")
	}
}

// CGI/PHP-style stacks treat "_" and "-" in header names the same.
func TestOverrideHeaderUnderscore(t *testing.T) {
	for _, h := range []string{"X_HTTP_METHOD_OVERRIDE", "x_http-method", "X-Original_URL", "x_method_override"} {
		if got, ok := OverrideHeader(map[string]string{h: "DELETE"}); !ok || got != h {
			t.Errorf("%s not detected", h)
		}
	}
	if _, ok := OverrideHeader(map[string]string{"X_Method": "y"}); ok {
		t.Error("ordinary header detected")
	}
}

func TestHTTPReadAllowedGlob(t *testing.T) {
	extra := []string{"POST /v1/workspaces/*/query"}
	for _, tt := range []struct {
		path string
		want bool
	}{
		{"/v1/workspaces/abc-123/query", true},
		{"/v1/workspaces/abc/query?timespan=P1D", true},
		{"/v1/workspaces//query", false},
		{"/v1/workspaces/a/b/query", false},
		{"/v1/workspaces/../query", false},
		{"/v1/workspaces/./query", false},
		{"/v1/workspaces/abc/query/", false},
	} {
		if got := HTTPReadAllowed("POST", tt.path, extra); got != tt.want {
			t.Errorf("POST %s = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestRouteMatch(t *testing.T) {
	tests := []struct {
		route, method, path string
		want                bool
	}{
		{"POST /api/services/light/*", "POST", "/api/services/light/turn_on", true},
		{"POST /api/services/light/*", "post", "/api/services/light/turn_on", true},
		{"POST /api/services/light/*", "PoSt", "/api/services/light/toggle?x=1", true},
		{"POST /api/services/light/*", "PUT", "/api/services/light/turn_on", false},
		{"POST /api/services/light/*", "POST", "/api/services/light", false},
		{"POST /api/services/light/*", "POST", "/api/services/light/", false},
		{"POST /api/services/light/*", "POST", "/api/services/light/a/b", false},
		{"POST /api/services/light/*", "POST", "/api/services/light/.", false},
		{"POST /api/services/light/*", "POST", "/api/services/light/..", false},
		{"POST /api/services/light/*", "POST", "/api/services//light/turn_on", false},
		{"POST /api/services/light/*", "POST", "/api/services/light./turn_on", false},
		{"POST /api/services/light/*", "POST", "/API/services/light/turn_on", false},
		{"POST /api/services/light/*", "POST", "/api/services/switch/turn_on", false},
		{"POST /api/services/light/*", "POST", "api/services/light/turn_on", false},
		{"POST /api/turn_*", "POST", "/api/turn_on", true},
		{"POST /api/turn_*", "POST", "/api/turn_", true},
		{"POST /api/turn_*", "POST", "/api/turnon", false},
		{"POST /api/*_on", "POST", "/api/turn_on", true},
		{"POST /api/*_on", "POST", "/api/turn_off", false},
		{"POST /a*b*c", "POST", "/aXbYc", true},
		{"POST /a*b*c", "POST", "/aXbY", false},
		{"POST /api/template", "POST", "/api/template", true},
		{"POST /api/template", "POST", "/api/template/", false},
		{"POST /api/x/", "POST", "/api/x/", true},
		{"bogus", "POST", "/x", false},
	}
	for _, tt := range tests {
		if got := RouteMatch(tt.route, tt.method, tt.path); got != tt.want {
			t.Errorf("RouteMatch(%q, %s %s) = %v, want %v", tt.route, tt.method, tt.path, got, tt.want)
		}
	}
}

func TestValidateRoute(t *testing.T) {
	for _, r := range []string{"POST /api/services/light/*", "DELETE /x", "GET /", "PUT /v1/*/query", "PATCH /a_*_b"} {
		if err := ValidateRoute(r); err != nil {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, r := range []string{"", "POST", "post /x", "TRACE /x", "POST x", "POST /a b", "POST /a?b=1", "POST /a#f", "POST /%2e%2e/x",
		"POST /a\b", "POST /a//b", "POST /a/", "POST /a/../b", "POST /./a", "POST /a/**", "POST  /a"} {
		if err := ValidateRoute(r); err == nil {
			t.Errorf("%q accepted", r)
		}
	}
}
