package access

// The owner of a single-user gate (0008): with [server] auth = "single-user"
// there is no identity provider, and every caller – the UI after a passkey
// sign-in, every MCP request – is this one fixed person. It is an
// administrator (RoleAdmin, so it may sign in and edit the policy) and holds
// one fixed permission role, OwnerRole: its target rights are the
// assignments on that role, decided by the same rules as anybody's.
// Assignments on any other role can never apply in that mode.
const (
	// OwnerOID is the owner's person id: the all-zero UUID, which no Entra
	// object id ever is. Passkeys, the secret store's grants and the audit
	// log name the owner by it (agent-gate recover <secrets.json> OwnerOID).
	OwnerOID = "00000000-0000-0000-0000-000000000000"
	// OwnerName is the owner's display name.
	OwnerName = "owner"
	// OwnerRole is the owner's one permission role.
	OwnerRole = ScopeRolePrefix + "owner"
)

// Owner returns the principal of a single-user gate's owner (a fresh copy:
// callers may not share the roles slice).
func Owner() Principal {
	return Principal{OID: OwnerOID, Name: OwnerName, Roles: []string{RoleAdmin, OwnerRole}}
}
