package policy

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Every field of Rule changes its description: a field added to Rule without
// a rendering fails here (the test sets each field alone, by its kind; a kind
// it does not know fails too).
func TestDescribeCoversEveryRuleField(t *testing.T) {
	zero := strings.Join(Rule{}.Describe(), "; ")
	if zero != "any arguments" {
		t.Fatalf("zero rule: %q", zero)
	}
	rt := reflect.TypeOf(Rule{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		var r Rule
		v := reflect.ValueOf(&r).Elem().Field(i)
		var marker string
		switch {
		case f.Type.Kind() == reflect.Bool:
			v.SetBool(true)
		case f.Type.Kind() == reflect.String:
			v.SetString("qZ")
			marker = "-q"
		case f.Type == reflect.TypeOf([]string(nil)):
			v.Set(reflect.ValueOf([]string{"marker-word"}))
			marker = "marker-word"
		case f.Type == reflect.TypeOf((*regexp.Regexp)(nil)):
			v.Set(reflect.ValueOf(regexp.MustCompile(`^(?:marker (a|b))$`)))
			marker = "`marker (a|b)`"
		default:
			t.Fatalf("Rule.%s has a type (%s) this test cannot set – extend Describe and this test", f.Name, f.Type)
		}
		got := strings.Join(r.Describe(), "; ")
		if got == zero || got == "" {
			t.Errorf("Rule.%s is not rendered by Describe", f.Name)
		}
		if marker != "" && !strings.Contains(got, marker) {
			t.Errorf("Rule.%s: the value is not shown: %q", f.Name, got)
		}
	}
}

func TestDescribeText(t *testing.T) {
	r := Rule{DenyOptions: []string{"rotate"}, SingleDashLong: true, DenyShortFlags: "cC", LastArgIn: []string{"show"}}
	got := strings.Join(r.Describe(), "; ")
	for _, want := range []string{"`--rotate`", "abbreviation", "`-name`", "`-c`, `-C`", "last argument must be one of `show`"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestExample(t *testing.T) {
	cases := []struct {
		progs map[string]Rule
		want  string
	}{
		{map[string]Rule{"cat": {}, "ha": {ArgsPattern: regexp.MustCompile(`^(?:(core|supervisor) (info|logs)( --[a-z-]+)*)$`)}}, "ha core info"},
		{map[string]Rule{"cat": {}, "uci": {FirstArgIn: []string{"show", "get"}}}, "uci show"},
		{map[string]Rule{"ip": {LastArgIn: []string{"show"}, DenyWords: []string{"add"}}}, "ip show"},
		{map[string]Rule{"hostname": {NoArgs: true}}, "hostname"},
		{map[string]Rule{"x": {ArgsPattern: regexp.MustCompile(`^(?:[0-9]+ [a-z]{2,3})$`)}}, "x 0 aa"},
		// a pattern that cannot be satisfied by the generator falls back to another program
		{map[string]Rule{"a": {ArgsPattern: regexp.MustCompile(`^(?:\s)$`)}, "b": {}}, "b"},
	}
	for _, c := range cases {
		a := &Allowlist{Name: "t", Programs: c.progs}
		got, ok := a.Example()
		if !ok || got != c.want {
			t.Errorf("%v: %q %v, want %q", c.progs, got, ok, c.want)
			continue
		}
		argv, err := Split(got)
		if err != nil || a.Check(argv) != nil {
			t.Errorf("%q is not accepted: %v %v", got, err, a.Check(argv))
		}
	}
	// nothing acceptable
	a := &Allowlist{Name: "t", Programs: map[string]Rule{"a": {ArgsPattern: regexp.MustCompile(`^(?:\s)$`)}}}
	if got, ok := a.Example(); ok {
		t.Errorf("unexpected example %q", got)
	}
}

func TestPatternSource(t *testing.T) {
	if got := PatternSource("^(?:a|b)$"); got != "a|b" {
		t.Fatal(got)
	}
	if got := PatternSource("a"); got != "a" {
		t.Fatal(got)
	}
}
