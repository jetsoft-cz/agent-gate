// Package access is the single authorization decision point of the gate.
//
// Separation between people rests on this package alone (design 0001 §3.3,
// §3.4): every entry point – MCP tools, UI pages, approval, execution – asks a
// Decider whether a principal may use a target. Everything is denied by
// default.
//
// The model:
//
//   - A Principal is the caller's identity as plain data (Entra oid, name and
//     the app roles from the token). This package does not validate tokens.
//   - Two fixed roles, RoleMember and RoleAdmin, decide whether a person may
//     sign in at all. They never grant a target right.
//   - A permission role is a role named ScopeRolePrefix + <name>
//     (agent-gate-scope-site); every other role is ignored by decisions.
//     Assignments map a permission role to targets with RO or RW; they live
//     in assignments.json in the state directory (Store) and are edited by
//     administrators. A file with any other role as a key does not load.
//     Changes made to the file outside the Store (the CLI) are picked up by
//     Store.Refresh and, at most every RefreshInterval, by decisions; a file
//     that does not load never replaces the last good assignments.
//   - Targets is the catalogue of targets defined in the config. Assignments
//     naming a target outside the catalogue are kept but ignored.
//   - A person's effective right on a target is the highest right over all of
//     their permission roles, capped by what the target defines.
//   - An RW assignment may name an rw filter (defined in the config: Filters)
//     that narrows what may be submitted for writing. WriteScope applies the
//     rule: any role with unfiltered RW → unrestricted; otherwise a write must
//     satisfy at least one filter of the person's filtered RW roles (union). A
//     filter that does not exist or has no rule for the target's kind makes
//     its assignment RO (fail closed).
//
// The package deliberately imports no other internal package, so it can be
// tested on its own.
package access

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Fixed roles (Entra app role values). They decide whether a person may sign
// in; they are never permission roles and cannot be keys in assignments.
const (
	RoleAdmin  = "agent-gate-admin"
	RoleMember = "agent-gate-member"
)

// ScopeRolePrefix starts every permission role: agent-gate-scope-<name>,
// e.g. agent-gate-scope-site. A role without it is never a permission role –
// neither the fixed roles nor any other agent-gate-… value nor any other app
// role of the registration – so it can never be granted target rights.
const ScopeRolePrefix = "agent-gate-scope-"

// Principal is the identity of a caller: the Entra object ID (unique within
// the tenant), a display label and the app roles from the token.
type Principal struct {
	OID   string
	Name  string
	Roles []string
}

// MaySignIn reports whether p may use the gate at all: a non-empty OID and one
// of the fixed roles. Role matching is exact and case-sensitive.
func MaySignIn(p Principal) bool {
	return p.OID != "" && (slices.Contains(p.Roles, RoleMember) || slices.Contains(p.Roles, RoleAdmin))
}

// IsAdmin reports whether p may sign in and holds RoleAdmin. Administrators
// edit assignments; RoleAdmin by itself grants no target right.
func IsAdmin(p Principal) bool {
	return p.OID != "" && slices.Contains(p.Roles, RoleAdmin)
}

// Right is the access a principal has on a target. RW includes RO.
type Right uint8

const (
	None Right = iota
	RO
	RW
)

// String returns "none", "ro" or "rw" (or "invalid(n)").
func (r Right) String() string {
	switch r {
	case None:
		return "none"
	case RO:
		return "ro"
	case RW:
		return "rw"
	}
	return fmt.Sprintf("invalid(%d)", uint8(r))
}

// valid reports whether r is a right that can be stored (RO or RW).
func (r Right) valid() bool { return r == RO || r == RW }

// ParseRight parses a stored right: exactly "ro" or "rw". "none" is not a
// stored value – an absent assignment is None.
func ParseRight(s string) (Right, error) {
	switch s {
	case "ro":
		return RO, nil
	case "rw":
		return RW, nil
	}
	return None, fmt.Errorf("%w: right %q (want \"ro\" or \"rw\")", ErrInvalid, s)
}

// TargetInfo is what the decision needs to know about a configured target.
type TargetInfo struct {
	// HasRW is true when the target defines an rw access. Without it the
	// highest effective right is RO.
	HasRW bool
	// Kind is the target's kind ("ssh" | "http"): an rw filter applies only
	// to a target of a kind it has a rule for.
	Kind string
}

// FilterInfo is what the decision needs to know about an rw filter defined
// in the configuration: which target kinds it has a rule for, and its
// description (shown to administrators and to the agent). How a request is
// matched against a filter is not this package's business (internal/gate
// with internal/policy); this package decides which filters apply.
type FilterInfo struct {
	Description string
	HTTP        bool // has http routes
	SSH         bool // has an ssh allowlist
	Put         bool // has put rules (put_file destinations; ssh targets)
}

// Applies reports whether the filter has a rule for targets of kind.
func (f FilterInfo) Applies(kind string) bool {
	return (kind == "http" && f.HTTP) || (kind == "ssh" && (f.SSH || f.Put))
}

// Filters is the catalogue of rw filters defined in the configuration, by
// name.
type Filters map[string]FilterInfo

func (f Filters) clone() Filters {
	out := make(Filters, len(f))
	for k, v := range f {
		out[k] = v
	}
	return out
}

// problem returns why filter cannot narrow an rw on a target of kind ("" if
// it can).
func (f Filters) problem(filter, kind string) string {
	info, ok := f[filter]
	switch {
	case !ok:
		return fmt.Sprintf("rw filter %q is not defined in the configuration – grants only ro", filter)
	case !info.Applies(kind):
		return fmt.Sprintf("rw filter %q has no rule for %s targets – grants only ro", filter, kind)
	}
	return ""
}

// Targets is the catalogue of configured targets, by name.
type Targets map[string]TargetInfo

func (t Targets) clone() Targets {
	out := make(Targets, len(t))
	for k, v := range t {
		out[k] = v
	}
	return out
}

var (
	// ErrInvalid marks validation errors (names, rights, catalogue).
	ErrInvalid = errors.New("invalid assignment")

	// ErrSignInDenied: the principal holds neither fixed role (or has no OID).
	ErrSignInDenied = errors.New("not allowed to sign in")

	// ErrNotFound is returned both for a target the principal has no right on
	// and for a target that does not exist. Callers must not distinguish the
	// two in anything they show, so that targets cannot be probed.
	ErrNotFound = errors.New("target not found")

	// ErrReadOnly: the target is visible to the principal, but only with RO,
	// and RW was required.
	ErrReadOnly = errors.New("only read access to this target")

	// ErrFiltered: the principal's RW on the target is narrowed by rw
	// filters, and the write matches none of them.
	ErrFiltered = errors.New("the write is outside the rw filters of your roles on this target")
)

var (
	reTarget = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// ScopeRolePrefix (17 characters) + a name of at most 46: at most 63 in all.
	reRole = regexp.MustCompile(`^agent-gate-scope-[a-z0-9][a-z0-9._-]{0,45}$`)
)

// ValidateTarget checks a target name: ^[a-z0-9][a-z0-9-]{0,62}$, the same
// charset as target names in the config.
func ValidateTarget(name string) error {
	if !reTarget.MatchString(name) {
		return fmt.Errorf("%w: target name %q (want ^[a-z0-9][a-z0-9-]{0,62}$)", ErrInvalid, name)
	}
	return nil
}

// ValidateFilterName checks an rw filter name: ^[a-z0-9][a-z0-9-]{0,62}$,
// the charset of names in the config.
func ValidateFilterName(name string) error {
	if !reTarget.MatchString(name) {
		return fmt.Errorf("%w: rw filter name %q (want ^[a-z0-9][a-z0-9-]{0,62}$)", ErrInvalid, name)
	}
	return nil
}

// ValidateRole checks a permission role name: ScopeRolePrefix followed by a
// non-empty name of [a-z0-9][a-z0-9._-]*, at most 63 characters in all, lower
// case only (a strict subset of what Entra allows as an app role value). The
// fixed roles, any other agent-gate-… value and any value without the prefix
// are refused.
func ValidateRole(name string) error {
	if reRole.MatchString(name) {
		return nil
	}
	switch {
	case name == RoleAdmin || name == RoleMember:
		return fmt.Errorf("%w: role %q is a fixed sign-in role and grants no target; permission roles are %s<name>", ErrInvalid, name, ScopeRolePrefix)
	case !strings.HasPrefix(name, ScopeRolePrefix):
		return fmt.Errorf("%w: role %q is not a permission role: permission roles are %s<name>, e.g. %ssite", ErrInvalid, name, ScopeRolePrefix, ScopeRolePrefix)
	}
	return fmt.Errorf("%w: role name %q (want %s followed by [a-z0-9][a-z0-9._-]*, at most 63 characters, lower case)", ErrInvalid, name, ScopeRolePrefix)
}
