package config

// Bootstrap and policy (0006 §6).
//
// The bootstrap is what the gate needs before anything else: its public
// URL, Entra, the listen address, TLS, trusted proxy hops, the state and
// audit directories. It comes from the environment (AGENT_GATE_*), and
// optionally from a file that holds only these settings (LoadBootstrap); a
// gate with the environment complete starts with no file at all.
//
// Everything else is policy: allowlists, rw filters, sources, targets,
// unlock times, audit forwarding, source restrictions, the Passbolt
// connection and the role → target assignments. The gate keeps it in its
// state directory as items – each the TOML body of one table of this
// schema, validated together (WithItems) – and changes it only with an
// administrator's passkey gesture (gate package, I4′). An existing
// agent-gate.toml is moved there with an import (ParseImport); the current
// policy can be exported as TOML (ExportTOML), which imports again.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// Kinds of policy items: the TOML sections they are tables of. Settings and
// Passbolt are one item each (name ""); the others are named.
const (
	KindSettings  = "settings"
	KindPassbolt  = "passbolt"
	KindAllowlist = "allowlists"
	KindRWFilter  = "rw_filters"
	KindSource    = "sources"
	KindTarget    = "targets"
	KindRunner    = "runners"
)

// Kinds lists the item kinds in the order they depend on each other (an
// item refers only to items of kinds before it, or of its own kind).
var Kinds = []string{KindSettings, KindPassbolt, KindAllowlist, KindRWFilter, KindRunner, KindTarget, KindSource}

// Named reports whether items of kind have names (the singletons have "").
func Named(kind string) bool {
	return kind == KindAllowlist || kind == KindRWFilter || kind == KindSource || kind == KindTarget || kind == KindRunner
}

// ValidKind reports whether kind is a kind of policy item.
func ValidKind(kind string) bool { return slices.Contains(Kinds, kind) }

// ValidItemName reports whether name is a valid name of an item of kind.
func ValidItemName(kind, name string) bool {
	if !Named(kind) {
		return name == ""
	}
	return reName.MatchString(name)
}

// Items are the policy items: kind → name → TOML body. A singleton that is
// not set (no settings, no Passbolt) has no entry.
type Items map[string]map[string]string

// Clone returns a deep copy.
func (it Items) Clone() Items {
	out := Items{}
	for k, m := range it {
		out[k] = map[string]string{}
		for n, v := range m {
			out[k][n] = v
		}
	}
	return out
}

// Get returns the body of one item.
func (it Items) Get(kind, name string) (string, bool) {
	v, ok := it[kind][name]
	return v, ok
}

// Set stores the body of one item.
func (it Items) Set(kind, name, body string) {
	if it[kind] == nil {
		it[kind] = map[string]string{}
	}
	it[kind][name] = body
}

// Delete removes one item.
func (it Items) Delete(kind, name string) {
	delete(it[kind], name)
	if len(it[kind]) == 0 {
		delete(it, kind)
	}
}

// Len is the number of items.
func (it Items) Len() int {
	n := 0
	for _, m := range it {
		n += len(m)
	}
	return n
}

// Names returns the names of kind's items, sorted.
func (it Items) Names(kind string) []string { return sortedKeys(it[kind]) }

// Settings is the item KindSettings: the general settings of the policy.
type Settings struct {
	Server SettingsServer `toml:"server,omitempty"`
	Unlock Unlock         `toml:"unlock,omitempty"`
	Audit  Audit          `toml:"audit,omitempty"`
}

// SettingsServer are the policy keys of [server]: the source restrictions.
// They are used while the gate is locked, before the policy's seal can be
// verified (see the gate package).
type SettingsServer struct {
	MCPAllowedSources []string `toml:"mcp_allowed_sources,omitempty"`
	UIAllowedSources  []string `toml:"ui_allowed_sources,omitempty"`
}

// NormalizeBody keeps a body as typed, with line ends unified and one final
// newline ("" stays "").
func NormalizeBody(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimRight(s, " \t\n")
	if s == "" {
		return ""
	}
	return s + "\n"
}

// ParseItem decodes the body of one item strictly (unknown keys are errors).
// It returns *Settings, *Passbolt, *AllowlistConfig, *RWFilterConfig,
// *Source or *Target. Only the settings may be empty (all defaults).
func ParseItem(kind, body string) (any, error) {
	var v any
	switch kind {
	case KindSettings:
		v = &Settings{}
	case KindPassbolt:
		v = &Passbolt{}
	case KindAllowlist:
		v = &AllowlistConfig{}
	case KindRWFilter:
		v = &RWFilterConfig{}
	case KindSource:
		v = &Source{}
	case KindTarget:
		v = &Target{}
	case KindRunner:
		v = &Runner{}
	default:
		return nil, fmt.Errorf("unknown kind %q", kind)
	}
	if err := decodeItem(body, v, kind == KindSettings); err != nil {
		return nil, err
	}
	return v, nil
}

// WithItems returns a copy of c (a bootstrap, validated) with the policy
// items in place of c's policy, validated as a whole. c is not changed. The
// errors name the items ("targets.x: …").
func (c *Config) WithItems(items Items) (*Config, error) {
	n := c.bootstrapCopy()
	var errs []error
	for _, kind := range Kinds {
		for _, name := range items.Names(kind) {
			v, err := ParseItem(kind, items[kind][name])
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %v", itemLabel(kind, name), err))
				continue
			}
			if !ValidItemName(kind, name) {
				errs = append(errs, fmt.Errorf("%s: invalid name (lower-case letters, digits and '-', at most 63 characters)", itemLabel(kind, name)))
				continue
			}
			switch x := v.(type) {
			case *Settings:
				n.Server.MCPAllowedSources, n.Server.UIAllowedSources = x.Server.MCPAllowedSources, x.Server.UIAllowedSources
				n.Unlock, n.Audit = x.Unlock, x.Audit
			case *Passbolt:
				n.Passbolt = *x
				if !n.PassboltEnabled() {
					errs = append(errs, errors.New("passbolt: url and folder_id are required (remove the Passbolt connection instead)"))
				}
			case *AllowlistConfig:
				n.Allowlists[name] = *x
			case *RWFilterConfig:
				n.RWFilters[name] = *x
			case *Source:
				n.Sources[name] = *x
			case *Target:
				n.Targets[name] = *x
			case *Runner:
				n.Runners[name] = *x
			}
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n, nil
}

// itemLabel names an item in messages: "targets.x", "settings", "passbolt".
func itemLabel(kind, name string) string {
	if name == "" {
		return kind
	}
	return kind + "." + name
}

// ItemLabel is itemLabel for other packages.
func ItemLabel(kind, name string) string { return itemLabel(kind, name) }

// bootstrapCopy is a copy of c with its policy cleared (empty maps).
func (c *Config) bootstrapCopy() *Config {
	n := &Config{Version: c.Version, Server: c.Server, Entra: c.Entra, Vault: c.Vault}
	n.Server.MCPAllowedSources, n.Server.UIAllowedSources = nil, nil
	n.Entra.MCPClientIDs = slices.Clone(c.Entra.MCPClientIDs)
	n.Allowlists, n.RWFilters, n.Sources, n.Targets = map[string]AllowlistConfig{}, map[string]RWFilterConfig{}, map[string]Source{}, map[string]Target{}
	n.Runners = map[string]Runner{}
	return n
}

// Bootstrap returns a copy of c without its policy, validated (an empty
// policy: defaults only).
func (c *Config) Bootstrap() (*Config, error) {
	n := c.bootstrapCopy()
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n, nil
}

// ItemsOf returns the policy of c as items (each table encoded as TOML; the
// assignments are not items). c must be validated.
func ItemsOf(c *Config) (Items, error) {
	it := Items{}
	enc := func(kind, name string, v any) error {
		s, err := EncodeItem(v)
		if err != nil {
			return fmt.Errorf("%s: %v", itemLabel(kind, name), err)
		}
		it.Set(kind, name, s)
		return nil
	}
	st := Settings{Server: SettingsServer{MCPAllowedSources: c.Server.MCPAllowedSources, UIAllowedSources: c.Server.UIAllowedSources},
		Unlock: c.Unlock, Audit: c.Audit}
	if err := enc(KindSettings, "", st); err != nil {
		return nil, err
	}
	if c.PassboltEnabled() {
		pb := c.Passbolt
		pb.Credential = ""
		if err := enc(KindPassbolt, "", pb); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(c.Allowlists) {
		if err := enc(KindAllowlist, name, c.Allowlists[name]); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(c.RWFilters) {
		if err := enc(KindRWFilter, name, c.RWFilters[name]); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(c.Runners) {
		if err := enc(KindRunner, name, c.Runners[name]); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(c.Targets) {
		t := c.Targets[name]
		t.ApprovalPasskey = ""
		if err := enc(KindTarget, name, t); err != nil {
			return nil, err
		}
	}
	for _, name := range sortedKeys(c.Sources) {
		if err := enc(KindSource, name, c.Sources[name]); err != nil {
			return nil, err
		}
	}
	return it, nil
}

// EncodeItem encodes one table as the TOML body of an item.
func EncodeItem(v any) (string, error) {
	var b bytes.Buffer
	enc := toml.NewEncoder(&b)
	enc.Indent = ""
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return NormalizeBody(b.String()), nil
}

// ExportTOML writes the policy of c (validated) and the assignments
// (role → target → grant) as one TOML document in the form of agent-gate.toml
// without the bootstrap: what ParseImport reads back. It never contains a
// secret: the policy has none (credentials are names of records).
func ExportTOML(c *Config, assignments map[string]map[string]string) (string, error) {
	type doc struct {
		Version     int                          `toml:"version"`
		Server      *SettingsServer              `toml:"server,omitempty"`
		Passbolt    *Passbolt                    `toml:"passbolt,omitempty"`
		Unlock      Unlock                       `toml:"unlock"`
		Audit       *Audit                       `toml:"audit,omitempty"`
		Allowlists  map[string]AllowlistConfig   `toml:"allowlists,omitempty"`
		RWFilters   map[string]RWFilterConfig    `toml:"rw_filters,omitempty"`
		Runners     map[string]Runner            `toml:"runners,omitempty"`
		Targets     map[string]Target            `toml:"targets,omitempty"`
		Sources     map[string]Source            `toml:"sources,omitempty"`
		Assignments map[string]map[string]string `toml:"assignments,omitempty"`
	}
	d := doc{Version: Version, Unlock: c.Unlock, Allowlists: c.Allowlists, RWFilters: c.RWFilters, Runners: c.Runners, Sources: c.Sources, Assignments: assignments}
	if len(c.Server.MCPAllowedSources)+len(c.Server.UIAllowedSources) > 0 {
		d.Server = &SettingsServer{MCPAllowedSources: c.Server.MCPAllowedSources, UIAllowedSources: c.Server.UIAllowedSources}
	}
	if c.PassboltEnabled() {
		pb := c.Passbolt
		pb.Credential = ""
		d.Passbolt = &pb
	}
	if c.Audit != (Audit{}) {
		a := c.Audit
		d.Audit = &a
	}
	d.Targets = map[string]Target{}
	for name, t := range c.Targets {
		t.ApprovalPasskey = ""
		d.Targets[name] = t
	}
	var b bytes.Buffer
	b.WriteString("# agent-gate policy, exported from the gate. No secrets: credentials are names of records.\n" +
		"# Import it on Settings → Import. Bootstrap settings (URL, Entra, listen, directories) are not part of it.\n\n")
	enc := toml.NewEncoder(&b)
	enc.Indent = ""
	if err := enc.Encode(d); err != nil {
		return "", err
	}
	return b.String(), nil
}

// The bootstrap keys of a file: what LoadBootstrap reads and ParseImport
// ignores.
var bootstrapKeys = map[string]bool{
	"version": true, "server.listen": true, "server.url": true, "server.tls": true, "server.tls_cert": true, "server.acme_directory": true, "server.acme_email": true,
	"server.tls_key": true, "server.trusted_proxy_hops": true, "server.state_dir": true, "server.audit_dir": true,
	"entra.tenant_id": true, "entra.client_id": true, "entra.mcp_scope": true, "entra.mcp_client_ids": true,
}

// policyKey reports whether the dotted key k (of a decoded file) is policy.
func policyKey(k toml.Key) bool {
	switch k[0] {
	case "passbolt", "unlock", "audit", "targets", "allowlists", "rw_filters", "sources", "runners", "assignments", "approval":
		return true
	case "server":
		return len(k) > 1 && (k[1] == "mcp_allowed_sources" || k[1] == "ui_allowed_sources")
	}
	return false
}

// LoadBootstrap reads the bootstrap: the file at path, if any, then the
// environment (ApplyEnv), validated. path "" means no file; a path that does
// not exist is an error only when required (it was given explicitly). The
// returned configuration has an empty policy (defaults); the gate adds the
// stored one.
//
// A file that holds policy (targets, allowlists, [unlock], …) is refused,
// with the sections named: since 0006 policy is never taken from a file at
// runtime – the gate would serve something nobody sealed, and an operator
// would believe a section to be in effect that is not. Import it on the
// settings page and remove it from the file.
func LoadBootstrap(path string, required bool, getenv func(string) string) (*Config, error) {
	c := Config{Version: Version}
	if path != "" {
		md, err := toml.DecodeFile(path, &c)
		switch {
		case errors.Is(err, os.ErrNotExist) && !required:
			c = Config{Version: Version}
		case err != nil:
			return nil, fmt.Errorf("%s: %w", path, err)
		default:
			if err := checkKeyCase(md); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			var sections []string
			for _, k := range md.Keys() {
				if !policyKey(k) {
					continue
				}
				s := k[0]
				if s == "server" {
					s = "server." + k[1]
				}
				if !slices.Contains(sections, s) {
					sections = append(sections, s)
				}
			}
			if len(sections) > 0 {
				sort.Strings(sections)
				return nil, fmt.Errorf("%s holds policy (%s): since 0006 the policy is stored in the state directory and changed only on the settings page. "+
					"Keep a copy of this file, remove these sections from it, start the gate and import the copy on Settings → Import (agent-gate check-config validates it first)",
					path, strings.Join(sections, ", "))
			}
			if und := md.Undecoded(); len(und) > 0 {
				keys := make([]string, len(und))
				for i, k := range und {
					keys[i] = k.String()
				}
				return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(keys, ", "))
			}
		}
	}
	if err := ApplyEnv(&c, getenv); err != nil {
		return nil, err
	}
	n, err := c.Bootstrap()
	if err != nil {
		if path != "" {
			return nil, fmt.Errorf("%s and the environment: %w", path, err)
		}
		return nil, fmt.Errorf("the environment: %w", err)
	}
	return n, nil
}

// MaxImport bounds an imported TOML document (bytes).
const MaxImport = 1 << 20

// ParseImport reads a complete agent-gate.toml (or an export) as a policy to
// import: decoded strictly, validated as policy. Bootstrap settings in it
// are ignored with a note (they come from the gate's environment), and so
// are the settings 0006 removed ([approval], approval_passkey, ui_targets,
// passbolt.credential, [vault]) – each named in notes. The result holds only
// the policy (no bootstrap): combine it with WithItems(ItemsOf(…)).
func ParseImport(data []byte) (c *Config, notes []string, err error) {
	if len(data) > MaxImport {
		return nil, nil, fmt.Errorf("the document is longer than %d bytes", MaxImport)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, errors.New("the document is empty")
	}
	var f Config
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return nil, nil, fmt.Errorf("not valid TOML: %v", err)
	}
	if err := checkKeyCase(md); err != nil {
		return nil, nil, err
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, nil, fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
	}
	if f.Version != Version {
		return nil, nil, fmt.Errorf("version = %d is required (got %d)", Version, f.Version)
	}
	var boot []string
	for _, k := range md.Keys() {
		if bootstrapKeys[k.String()] && k.String() != "version" {
			boot = append(boot, k.String())
		}
	}
	if len(boot) > 0 {
		notes = append(notes, "ignored – bootstrap, taken from the gate's environment: "+strings.Join(boot, ", "))
	}
	if f.Server.UITargets {
		notes = append(notes, "ignored – server.ui_targets: every target is defined on the settings page")
	}
	if f.Vault != (Vault{}) {
		notes = append(notes, "ignored – [vault]: the gate always keeps its secrets in its own store")
	}
	if f.Passbolt.Credential != "" {
		notes = append(notes, "ignored – passbolt.credential: the Passbolt account key is a record of the secret store")
	}
	if f.Approval.Passkey != "" {
		notes = append(notes, fmt.Sprintf("ignored – approval.passkey = %q: approving a write always needs the approver's passkey", f.Approval.Passkey))
	}
	var perTarget []string
	for _, name := range sortedKeys(f.Targets) {
		if t := f.Targets[name]; t.ApprovalPasskey != "" {
			perTarget = append(perTarget, name)
			t.ApprovalPasskey = ""
			f.Targets[name] = t
		}
	}
	if len(perTarget) > 0 {
		notes = append(notes, "ignored – approval_passkey of targets "+strings.Join(perTarget, ", ")+": approving a write always needs the approver's passkey")
	}
	p := &Config{Version: Version, Server: Server{MCPAllowedSources: f.Server.MCPAllowedSources, UIAllowedSources: f.Server.UIAllowedSources},
		Unlock: f.Unlock, Audit: f.Audit, Allowlists: f.Allowlists, RWFilters: f.RWFilters, Sources: f.Sources, Targets: f.Targets, Runners: f.Runners,
		Assignments: f.Assignments}
	if f.PassboltEnabled() {
		p.Passbolt = Passbolt{URL: f.Passbolt.URL, FolderID: f.Passbolt.FolderID}
	}
	if p.Allowlists == nil {
		p.Allowlists = map[string]AllowlistConfig{}
	}
	if p.RWFilters == nil {
		p.RWFilters = map[string]RWFilterConfig{}
	}
	if p.Sources == nil {
		p.Sources = map[string]Source{}
	}
	if p.Targets == nil {
		p.Targets = map[string]Target{}
	}
	if p.Runners == nil {
		p.Runners = map[string]Runner{}
	}
	if err := p.ValidatePolicy(); err != nil {
		return nil, notes, err
	}
	return p, notes, nil
}

// HasAssignments reports whether an imported document had an [assignments]
// section (an import without one keeps the gate's assignments).
func (c *Config) HasAssignments() bool { return c.Assignments != nil }
