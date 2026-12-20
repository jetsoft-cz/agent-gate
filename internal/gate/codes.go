package gate

// Error codes returned to the agent and the UI. This file is the single
// table of them: the constants, what each means, whether retrying helps and
// what to do. The MCP help (gate_help "errors") is generated from Codes, and
// tests check that every Code* constant of this package is in the table, that
// every entry is produced somewhere, and that the help lists every entry.
const (
	CodeForbidden          = "forbidden"           // may not use the gate at all, or only ro on a visible target
	CodeNotFound           = "not_found"           // unknown target, a target without any right, unknown request
	CodeLocked             = "locked"              // the person's activation is not live for the target (or is read-only for a write)
	CodeDenied             = "denied"              // policy refused the request
	CodeBadRequest         = "bad_request"         // malformed input
	CodeTarget             = "target_error"        // connection / protocol failure, credential missing on the gate
	CodeOutcomeUnknown     = "outcome_unknown"     // the connection was lost after the call was sent: it may have run
	CodeUnavailable        = "unavailable"         // a service the gate depends on is unavailable; try again later
	CodeCredentialRejected = "credential_rejected" // the provider refused the target's long-lived credential
	CodeRWFilter           = "rw_filter"           // a write does not fit the rw filters of the person's roles
	CodeQueueFull          = "queue_full"          // too many pending requests of the person
	CodeUnchanged          = "unchanged"           // put_file: the target already has exactly this content
	CodeTargetChanged      = "target_changed"      // put_file: the destination changed between approval and execution
	CodeNotPending         = "not_pending"         // the request was already decided or expired (UI)
	CodeRateLimited        = "rate_limited"        // too many failed activations; try again later (UI)
	CodeOTPRejected        = "otp_rejected"        // Passbolt rejected the OTP (UI)
	CodeConflict           = "conflict"            // an assignment changed since the caller saw it (UI, administrators)
	CodePasskeyRequired    = "passkey_required"    // no ceremony material, or no passkey registered (UI)
	CodePasskeyFailed      = "passkey_failed"      // verification failed, expired, binding mismatch, reused (UI)
	CodePasskeyUnavailable = "passkey_unavailable" // the passkey store cannot be used (UI, operator problem)
)

// CodeInfo documents one error code.
type CodeInfo struct {
	Code string
	// Agent: an agent can receive this code from an MCP tool (or inside a
	// step result of rw_status). The others are seen by people in the UI.
	Agent bool
	// Refusal: the call was refused (authorization, activation, policy)
	// rather than failed; audited as "denied".
	Refusal bool
	Meaning string // what happened
	Retry   string // whether retrying helps
	Action  string // what to do next / what to tell the human
	Topic   string // gate_help topic with more detail ("" = none)
}

// Codes is every error code of the gate, agent-facing ones first.
var Codes = []CodeInfo{
	{Code: CodeForbidden, Agent: true, Refusal: true,
		Meaning: "Not allowed: the person you act for may not use agent-gate at all, or has only read access to this target and you tried to write.",
		Retry:   "No.",
		Action:  "Tell the human that the change needs write access to this target, which an administrator would have to grant. Do not look for another way to make the change.",
		Topic:   "writing"},
	{Code: CodeNotFound, Agent: true, Refusal: true,
		Meaning: "The target or request does not exist for you: it does not exist, or the person you act for has no right on it – the two answers are identical by design.",
		Retry:   "No.",
		Action:  "Use a name from list_targets or an id returned by rw_request. Do not guess other names."},
	{Code: CodeLocked, Agent: true, Refusal: true,
		Meaning: "The human's activation for this target is not live (never activated, expired or locked), it does not reach this far (unlocked read-only and you need a write, or their rights changed since they unlocked: the message says \"not loaded\"), or they closed the target.",
		Retry:   "Yes, after the human has activated (for writing, if the message says so).",
		Action:  "Ask the human to activate their access in the agent-gate UI (they unlock it there themselves – with their passkey, and a one-time code from their Passbolt where the gate also uses Passbolt) and to tell you when it is done. Never ask them for the OTP or any other secret.",
		Topic:   "overview"},
	{Code: CodeDenied, Agent: true, Refusal: true,
		Meaning: "The gate's policy refused the request: it is not a read this target allows, or an approved step was refused by policy just before it ran.",
		Retry:   "Not unchanged.",
		Action:  "Use a read the target allows (see its sheet: gate_help(target=…)), run one program and filter the output yourself, or submit the change as an rw_request. Never try to work around a refusal.",
		Topic:   "reading"},
	{Code: CodeBadRequest, Agent: true,
		Meaning: "The input is malformed or exceeds a limit: the wrong tool for the target's kind, too long, an invalid character, a header you may not set, a missing reason, an unknown help topic.",
		Retry:   "Yes, after fixing what the message names.",
		Action:  "Fix the input as the message says.",
		Topic:   "limits"},
	{Code: CodeTarget, Agent: true,
		Meaning: "The call could not be completed on the target (connection, TLS, host key, protocol), or the target's credential is missing or misconfigured on the gate.",
		Retry:   "Once, if it looks transient; not if the message says to tell the operator.",
		Action:  "If it persists or the message says so, tell the human (the operator has to look at the gate or the target). Do not retry in a loop."},
	{Code: CodeOutcomeUnknown, Agent: true,
		Meaning: "The command or request was sent to the target, but the connection was lost (or the time limit ran out) before its result arrived. It may have run – completely, in part or not at all. This is not a failure of the call; its result is unknown. (A connection that breaks before anything is sent is opened again by the gate itself; a read whose connection broke is also sent again before you see this.)",
		Retry:   "A read: yes, once. A write: never as it is – read the state first.",
		Action:  "For a read, read again. For a write (a step in rw_status, request state \"unknown\"), do not submit it again blindly: read the state on the target to find out whether the change was made, tell your human what you found, and submit only what is still missing.",
		Topic:   "writing"},
	{Code: CodeUnavailable, Agent: true,
		Meaning: "A service the gate depends on (the token provider of a cloud target) is unavailable or did not answer in time.",
		Retry:   "Yes, later – the message may say after how many seconds.",
		Action:  "Wait and try again; tell the human if it lasts.",
		Topic:   "cloud"},
	{Code: CodeCredentialRejected, Agent: true,
		Meaning: "The token provider (Entra, GitHub) rejected the target's long-lived credential, e.g. an expired certificate.",
		Retry:   "No.",
		Action:  "Tell the human that the operator must renew or fix the credential of this target.",
		Topic:   "cloud"},
	{Code: CodeRWFilter, Agent: true, Refusal: true,
		Meaning: "Your write access to this target is limited by rw filters and a step does not match any of them (at submission), or no longer matches (at approval or before it runs).",
		Retry:   "Only with steps that fit a filter.",
		Action:  "Submit only what the filters allow (the target's sheet lists them). If the change is outside them, tell the human it is outside their write permission.",
		Topic:   "rw-filters"},
	{Code: CodeQueueFull, Agent: true,
		Meaning: "The person already has the maximum number of pending write requests.",
		Retry:   "After earlier requests are decided or have expired.",
		Action:  "Ask the human to approve or reject the pending requests. Do not resubmit duplicates.",
		Topic:   "writing"},
	{Code: CodeUnchanged, Agent: true,
		Meaning: "A put_file step would write exactly the content the file on the target already has.",
		Retry:   "No.",
		Action:  "Leave the step out (the file is already deployed); submit only what changes.",
		Topic:   "writing"},
	{Code: CodeTargetChanged, Agent: true,
		Meaning: "In rw_status: a put_file step found the file on the target different from what your human approved (its content, mode or owner changed, it appeared, disappeared or became a symlink or directory); nothing was written and later steps did not run.",
		Retry:   "Only as a new request, after looking at the file.",
		Action:  "Read the file on the target, tell your human what changed, and submit the request again if the deploy is still wanted – they will review the new difference.",
		Topic:   "writing"},
	{Code: CodeNotPending,
		Meaning: "The request was already decided or has expired.",
		Retry:   "No.",
		Action:  "Check its state with rw_status; submit a new request if the change is still needed.",
		Topic:   "writing"},
	{Code: CodeRateLimited, Refusal: true,
		Meaning: "Activation is blocked for a while after too many wrong OTPs.",
		Retry:   "Later.",
		Action:  "The human waits (up to 15 minutes) and activates again."},
	{Code: CodeOTPRejected,
		Meaning: "Passbolt rejected the OTP the human entered.",
		Retry:   "With a new code.",
		Action:  "The human enters the current code from their own Passbolt."},
	{Code: CodeConflict,
		Meaning: "An assignment changed since the administrator's page was loaded; nothing was changed.",
		Retry:   "After reviewing the current state.",
		Action:  "The administrator reviews the page and saves again."},
	{Code: CodePasskeyRequired,
		Meaning: "Approving this request needs a passkey gesture of the human (a target of it requires one).",
		Retry:   "With the passkey.",
		Action:  "Nothing for the agent: the human approves with their passkey (and registers one first if they have none)."},
	{Code: CodePasskeyFailed,
		Meaning: "The passkey check at approval failed.",
		Retry:   "Yes, by the human.",
		Action:  "Nothing for the agent: the human tries again."},
	{Code: CodePasskeyUnavailable,
		Meaning: "Passkeys cannot be used at the moment (a problem of the gate's configuration or state).",
		Retry:   "No.",
		Action:  "The operator has to fix the gate."},
}

// CodeOf returns the table entry of code.
func CodeOf(code string) (CodeInfo, bool) {
	for _, c := range Codes {
		if c.Code == code {
			return c, true
		}
	}
	return CodeInfo{}, false
}

// refusal reports whether a gate error code means the request was refused
// (authorization, activation or policy) rather than failed.
func refusal(code string) bool {
	c, ok := CodeOf(code)
	return ok && c.Refusal
}
