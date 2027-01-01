# 0009 – JSON-RPC reads: a POST is a read when the method in its body is on a list

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** draft, not implemented
**Builds on:** [design.md](../design.md) §5 (ro channel), §6 (rw channel), §10 (audit), §12 (threat model); [0006](0006-hosted-gate-and-runners.md) §12 (policy, seal); [0007](0007-scoped-unlock.md) (what an unlock loads)

## 1. Problem

Some APIs send everything as `POST` to a few paths and say what to do in the body. JSON-RPC 2.0 is the common form:

```
POST /api/jsonrpc/inventory
{"jsonrpc":"2.0","id":"1","method":"getDeviceList","params":{"page":1}}     a read
{"jsonrpc":"2.0","id":"1","method":"deleteDevice","params":{"id":"42"}}     a write
```

The gate decides a read by HTTP method and path only (`policy.HTTPReadAllowed`, `policy.RouteMatch`). For such an API
neither read mode fits:

- `http-get` with `extra_routes = ["POST /api/jsonrpc/inventory"]` lets **every** method of that path through as a read,
  `deleteDevice` included;
- `http-trusted` is true only if the credential cannot write, and many of these APIs have no read-only keys.

What remains is `rw_request` for every query, each approved by a human. That is slow, and it teaches people to approve
without reading.

**Goal:** an administrator lists, per path, the JSON-RPC methods that are reads. `ro_http` runs those at once; everything
else still goes through `rw_request`.

**Not a goal:** GraphQL (telling a query from a mutation needs a GraphQL parser; it stays refused for GitHub Apps),
SOAP / XML-RPC, deciding by other fields of a body, rules on `params`, narrowing *writes* by JSON-RPC method (§11).

## 2. Variants

### A – an extended `extra_routes` string

```toml
extra_routes = ["POST /api/jsonrpc/inventory jsonrpc:getDeviceList|getDeviceDetails"]
```

Small in the configuration, but a second language inside a string: its own parser and its own escaping, a long line that
a diff shows as changed as a whole, and no place for a reason. `extra_routes` shares its matcher with the rw filters,
which would then have to refuse the new form.

### B – body routes inside `http-get`

```toml
ro = { mode = "http-get", credential = "inventory", auth = "bearer", rpc_reads = { "/api/jsonrpc/inventory" = ["getDeviceList"] } }
```

Serves an API that mixes REST and JSON-RPC in one target. But `http-get` keeps its other ways in, and each would have to
be closed for the RPC paths:

- **`GET` and `HEAD` pass on any path, with a body and a query string.** A server that does not check the HTTP method,
  or that accepts JSON-RPC over `GET` (`?method=deleteDevice&params=…`), would execute a write. This holds for `http-get` today;
  next to a checked `POST` it would look closed and not be.
- An `extra_routes` entry covering the same path would let an unchecked body through; validation would have to find
  overlapping globs.
- Path variants (a trailing `/`, another letter case) reach the same handler on many servers and would fall under the
  general `GET` rule instead of the RPC rule.

### C – a read mode of its own, `http-jsonrpc` (recommended)

```toml
[targets.inventory]
kind     = "http"
base_url = "https://inventory.example.net"
rw       = { credential = "inventory", auth = "bearer" }

[targets.inventory.ro]
mode       = "http-jsonrpc"
credential = "inventory-ro"
auth       = "bearer"
why        = "vendor API reference 2026-12: these methods only return data; keys cannot be limited to reading"

[targets.inventory.ro.rpc_reads]
"/api/jsonrpc/general"   = ["getKeyDetails"]
"/api/jsonrpc/inventory" = ["getDeviceList", "getDeviceDetails"]
"/api/jsonrpc/reports"   = ["getReportList"]
```

Nothing is a read except a `POST` to one of these paths with one of its methods in a body of the strict form (§4).
There is no `GET`, no `extra_routes`, no `deny_routes`, so the three gaps of variant B do not exist and need no rule.

| | A string | B inside `http-get` | C own mode |
|---|---|---|---|
| Default for a request nobody thought of | `GET` passes | `GET` passes | refused |
| Existing modes and their documented guarantee | `http-get` changes | `http-get` changes | unchanged |
| Diff of a policy change | one long line | one line per path (sub-table) | one line per path |
| A mixed REST + JSON-RPC API | one target | one target | two targets with the same `base_url` |

**Recommendation: C.** Its one disadvantage is the last row. Two targets on one address work today: they may even use the
same credential record, because the binding checks the address (design §4.5).

### An exact list, no patterns

`rpc_reads` takes exact method names and exact paths; a `*` is refused by validation. `get*` would also allow what the
vendor adds later, and names do not promise anything (`getOrCreateToken`, `getAndClearAlerts`). With a list, a new
method is refused until an administrator has looked at it: the worst case is one extra approval.

## 3. Configuration rules

For `mode = "http-jsonrpc"` (http targets, `ro` only), all problems reported at once as elsewhere:

- `rpc_reads` is required, with 1 to 64 paths and 1 to 256 methods per path; no duplicate method within a path.
- A path follows the rules of `policy.ValidateRoute` (starts with `/`, written decoded, no query, `%`, `\`, empty or dot
  segment), and has no `*`. Two paths differing only in case are already refused (`checkKeyCase`).
- A method matches `^[A-Za-z_][A-Za-z0-9_./:-]{0,127}$`.
- **Methods that run other methods** are refused by name: `system.multicall`, `tools/call`. The list cannot be complete;
  policy.md must say that a dispatcher, or a method whose `params` decide whether it writes, is never a read.
- `why` is required (§6). `extra_routes` and `deny_routes` are refused in this mode; `rpc_reads` is refused in every other
  mode and in `rw`.
- A source (`[sources.*]`, `put_file`) cannot name a target in this mode: the gate fetches from it with `GET`, which the
  mode does not offer.
- `auth` is any of the existing ones except `github-app`, which has no JSON-RPC API. `base_url`, TLS and runner rules are
  unchanged.

## 4. What passes as a read

Checked in this order, before the credential is touched and before anything is sent. The first failure refuses the call.

**Request**

1. The existing size limits; then a body of at most 64 KiB (writes keep 256 KiB).
2. The method is `POST`.
3. `path` is byte for byte one of the configured paths. No normalising: a `?` (even with nothing after it), a `%`, a trailing
   `/` or another letter case does not match. So no query string can carry a second `method`.
4. Headers are an **allow list**: `Accept` and `Content-Type`, each at most once (names compared case-insensitively).
   `Content-Type`, if sent, is `application/json`, optionally with `charset=utf-8`. Everything else is refused, and with
   it `Content-Encoding`, `X-HTTP-Method-Override`, `X-Original-URL` and whatever a vendor invents. The gate itself always
   sends `Content-Type: application/json`.

**Body**

5. Valid UTF-8 without a byte order mark, and exactly one JSON value with only whitespace after it.
6. That value is an object. An array (a JSON-RPC batch) is refused even with one element.
7. Nesting is at most 64 levels.
8. No object at any depth has the same key twice, compared **after** decoding escapes (`"method"` and `"\u006dethod"` are
   the same key).
9. The top-level keys are only `jsonrpc`, `id`, `method`, `params`, spelled exactly so. This also refuses `Method`, `METHOD`
   and every other variant, without needing a rule on letter case. Inside `params`, keys differing only in case are
   allowed: they can be data, and the gate decides nothing by them.
10. `jsonrpc` is the string `"2.0"`. `id` is required and is a string of at most 64 characters or an integer: without an `id`
    the call is a notification, which has no answer and so cannot be a read. `params` is absent, an object or an array.
11. `method` is a string and, decoded, is exactly (case-sensitively) in the list of this path.

Go's `encoding/json` must not be used on its own for this. Decoding into a struct takes the **last** of duplicate keys and
matches names case-insensitively: `{"method":"getDeviceList","Method":"deleteDevice"}` yields `deleteDevice`, while another
server takes the first. It also replaces invalid UTF-8 silently. The checker therefore runs `json.Valid`, then walks the
tokens itself.

## 5. What is sent: a body the gate writes

| | For | Against |
|---|---|---|
| Original bytes | the agent's request unchanged | the decision rests on the target's parser agreeing with ours about the same bytes |
| Everything decoded and encoded again | one canonical form | changes data: large integers and decimals lose precision through `float64` |
| **Envelope written by the gate, `params` copied** | the target gets one plain `method`, taken from the policy | slightly more code |

Recommended is the third. The gate writes

```
{"jsonrpc":"2.0","id":<id>,"method":"<the name from the policy>","params":<params>}
```

`method` is the string of the sealed policy, not of the agent, so escapes or odd spelling cannot reach the target.
`params` are the agent's tokens with insignificant whitespace removed (`json.Compact`): numbers and string escapes stay as
written. The strict checks stay although the envelope is rebuilt: an ambiguous body is refused, not repaired, because the
agent must not believe it ran something else than what ran.

The request is sent once. Unlike `GET`, it is not repeated after a broken connection (`Idempotent` stays false, as for
`extra_routes` today); the agent gets `outcome_unknown` and may read again. Redirects are not followed, as today.

## 6. What "read-only" means here

The guarantee is weaker than in the other modes, and the documentation must say so:

| Mode | The credential | Why a read cannot write |
|---|---|---|
| `ssh-trusted`, `http-trusted` | cannot write | the target refuses |
| `ssh-allowlist`, `http-get` | may be able to write | the gate passes only known programs, or `GET`, which by HTTP's own rules does not change anything |
| `http-jsonrpc` | **can write** | the gate passes only methods that **the administrator says** are reads |

- The gate proves *which* method runs. It cannot know what that method does. A wrong entry in the list is an unapproved
  write, for everybody with `ro` on the target.
- `params` are not checked. A listed method that exports to a URL given in `params`, marks items as seen or starts a scan
  is not a read.
- The vendor may change what a method does. The list is worth reviewing when the API version changes.
- **A write-capable key is in memory at a read-only unlock.** The `ro` credential is loaded for everybody who reads (0007
  §3.2). If `ro` and `rw` name the same record, `approval_passkey = "required"` no longer keeps the write key out of memory
  until an approval. Recommendation for policy.md: a separate key for `ro`, limited to the API areas its methods need
  where the service offers that. The review page notes it when both sides name the same record (§8).

**Explicit confirmation: `why` is required**, as for `http-trusted`, with a different question: *how do you know these
methods only read?* It is stored in the sealed policy, shown in the diff and audited with the change. Together with the
passkey every policy change needs, that is enough; a second switch (`accept_write_capable_key = true`) would always be
set and say nothing. Warnings based on method names (`delete…`, `set…`) are not proposed either: their silence would read
as approval of the rest.

## 7. Agents and audit

### 7.1 Refusals

Nothing reaches the target. `denied` means "not a read here", `bad_request` means "fix the request". Texts:

| Case | Code | Message (shortened) |
|---|---|---|
| method not listed | `denied` | JSON-RPC method "deleteDevice" is not a listed read of /api/jsonrpc/inventory on this target; use a listed method, or submit it with rw_request |
| path not listed, or a query string | `denied` | POST /… is not a read on this target: it allows only its listed JSON-RPC paths, without a query string |
| `GET` or another HTTP method | `denied` | this target reads only with POST and a JSON-RPC body |
| batch | `bad_request` | a JSON-RPC batch is not accepted as a read; send one call per request |
| duplicate key, unknown top-level key, wrong or missing `id`, … | `bad_request` | the body is not a plain JSON-RPC 2.0 call: key "method" appears twice |
| header | `bad_request` | header "X-…" is not accepted here; only Accept and Content-Type: application/json |

Names taken from the request are quoted and clipped. Every message links to the target sheet, which lists the methods.

### 7.2 JSON-RPC errors inside HTTP 200

JSON-RPC reports failures in the body, usually with HTTP 200, so today the call looks like a success in the result and in
the audit. For targets in this mode, when the (not truncated) answer is a JSON object with a non-null `error`:

- **`ro_http`**: `status` and `body` stay as the target sent them; `note` says `the target answered with a JSON-RPC error
  (code -32601) although the HTTP status is 200; see error in the body`. Only the integer code is copied. The error's text
  stays in `body`: `note` speaks for the gate and must not carry text chosen by the target. An existing note (a
  rejected token) is kept and joined.
- **Approved writes**: a step answered this way is marked **failed** and the following steps do not run. Today
  `rwHTTP` counts every status below 400 as success, so step 2 runs although step 1 was refused. Only targets
  in this mode change.

If the answer is truncated or is not JSON, the gate says nothing about it.

### 7.3 Audit

`audit.Event` gets two optional fields; `method` stays the HTTP method:

- `rpc_method`: for allowed and refused reads, as soon as the body could be read that far; for an ambiguous body it
  is empty and `message` says why. Clipped to 128 bytes, non-printable characters replaced.
- `rpc_error`: the integer code of §7.2. The record stays of type `ro`, since the read ran and was answered.

`params` are not recorded, as no `ro_http` body is today: they can hold personal data. The history shows
`POST /api/jsonrpc/inventory · getDeviceList`, and its search finds both fields. Forwarding needs no change (it sends the
same JSON line); receivers with a fixed schema see two new keys.

### 7.4 What the gate tells agents

- `gate.Modes` gets the mode: allowed *"POST with one JSON-RPC 2.0 call whose method is listed for the path"*, guaranteed by
  *"the gate, from the operator's list of reading methods (the credential itself could write)"*.
- The target sheet lists the paths with their methods, the form of the body, and a worked example built from the first
  entry. It says that the example passes the gate's checks, but that the target may require `params`.
- `list_targets`: `ro_http: 4 listed JSON-RPC methods on 3 paths, POST only (enforced by the gate)`.
- `gate_help("reading")` and the description of `ro_http` name the mode, the strict body and the JSON-RPC error note.
- `why` is not shown to agents, as today.

## 8. UI, export, import, compatibility

- **Editor:** it is a TOML text field, so no new form. The target help mentions the mode, and the examples get a third one
  (ssh, http, JSON-RPC).
- **Review page:** the line diff shows one line per path. Since a long line hides one added name, the page also gets a
  note per path: `reads without approval on /api/jsonrpc/inventory: + getDeviceDetails, − getOldList`. Two
  more notes: the key can write (when the mode is new on the target), and `ro` and `rw` name the same record. Notes
  exist already (`PolicyChange.Notes`); an import produces them for every target it changes.
- **Export and import:** one field on `config.Access`, a map the TOML encoder writes with sorted keys, so an export is
  stable and reads back the same. `check-config` validates it without more work.
- **Existing policies:** nothing changes. Stored items are kept as text, so the seal and item hashes stay valid. No file
  version changes.
- **Downgrade:** an older gate does not know the mode, and **one target in this mode makes the whole stored policy invalid
  for it**: it runs with an empty policy and Settings names the problem (deploy.md §11). It fails closed, but for all targets.
  Before going back, change these targets to `http-get`. This goes into deploy.md and the release notes.
- **Moving an existing target:** replace `mode = "http-get"` by the new mode, `why` and `rpc_reads`. `GET` reads on that target
  end. Pending writes on it are rejected, as with every change of a target.

## 9. Threats and tests

### 9.1 Ways around the check

| Attempt | Stopped by |
|---|---|
| `{"method":"getX","method":"deleteX"}`, in either order, also with `"\u006dethod"` | §4 (8) |
| `{"method":"getX","Method":"deleteX"}`, `"methoD"`, `"meſhod"` (Unicode case folding), `"method "` | §4 (9) |
| a batch `[{…}]`, also with one element or nested | §4 (6) |
| a second object after the first, `{…}{…}`, `{…}\n{…}`, `{…}x`, a NUL byte after it | §4 (5) |
| `method` as an array, object, number or `null`; `"getX\u0000"`, `"getX "`, `"GETX"` | §4 (11) |
| a byte order mark, UTF-16, invalid UTF-8, comments, single quotes, `NaN` | §4 (5) |
| `?method=deleteX`, a bare `?`, `#`, `%6a…`, a trailing `/`, `//`, another case of the path | §4 (3) |
| a method listed for another path | §4 (11), lists are per path |
| `GET` / `HEAD` / `PUT` with the same body | §4 (2) |
| `Content-Encoding: gzip`, `Content-Type: text/plain`, a form, `charset=utf-7`, two spellings of `Content-Type` | §4 (4) |
| `X-HTTP-Method-Override`, `X_HTTP_Method_Override`, `X-Original-URL` | §4 (4) |
| nesting 100 000 levels deep, a 256 KiB body, a huge number literal | §4 (1, 7); `params` numbers are never converted |
| a redirect (307) to another path | not followed |
| a call nested in `params` of a listed method | only if that method is a dispatcher: §3, §6 (administrator) |

### 9.2 Tests

- **`internal/policy` (checker):** every row above as a table test; accepted bodies with the exact bytes sent, including a
  20-digit integer, `1.10`, escapes and key order in `params`. A **fuzz test** with the property: if the checker accepts,
  the output is valid JSON, and a first-key-wins parser, a last-key-wins parser and a case-insensitive one all find the same
  listed method in it.
- **`internal/config`:** each rule of §3; the mode's keys in other modes and in `rw`; export → import → export is identical;
  a source naming such a target is refused.
- **`internal/gate`:** with a fake JSON-RPC server that records what arrives: a listed call arrives rebuilt, once, with the
  credential; each refusal leaves the server with zero requests and **no credential taken or token minted**; a broken connection
  is not retried; digest auth sends the same body twice; the audit record of an allowed call, a refused one and an
  ambiguous one; the note for an error with HTTP 200, none for `"error": null`, a truncated or a non-JSON answer; a
  rw step with a JSON-RPC error fails and step 2 does not run, while on an `http-get` target nothing changes.
- **Help:** the example on the sheet passes `roHTTPPolicy` (the existing test covers every mode), every mode is documented.
- **UI:** the notes of a change that adds and removes a method, and of an import; search by `rpc_method`; names are escaped.
- **Regression:** the existing tests of `http-get`, `http-trusted`, `extra_routes` and `deny_routes` pass unchanged.

## 10. Size of the change

Estimated lines, tests separately:

| Files | Change | Code | Tests |
|---|---|---|---|
| `internal/policy/jsonrpc.go` (new) | checker, envelope, error detection in answers | 200 | 350 |
| `internal/config/config.go` | mode, `rpc_reads`, validation, source rule | 70 | 120 |
| `internal/gate/gate.go` | `roHTTPPolicy` returns the request to send and the method; note, audit | 70 | 250 |
| `internal/gate/rw.go` | a JSON-RPC error fails the step | 15 | 60 |
| `internal/gate/help.go`, `internal/mcpserver/help.go` | mode, sheet, summary, topic | 70 | 60 |
| `internal/gate/policy.go` | notes of the review page | 50 | 70 |
| `internal/audit/audit.go`, `internal/ui/pages.go`, `internal/ui/settings.go` | two fields, history, search, example | 35 | 40 |
| `docs/` (design, policy, credentials, deploy), `README.md`, `examples/agent-gate.toml` | | 120 | – |

About 510 lines of code, 950 of tests and 120 of documentation, no new dependency. One pull request with three commits:
checker with configuration; gate, audit and help; UI and documentation. The security review should concentrate on
`jsonrpc.go` and on `roHTTPPolicy`. It is a new feature, so a minor version.

## 11. Decisions and later work

To be confirmed before implementing:

- **D1** – a mode of its own (variant C), not an extension of `http-get`.
- **D2** – exact names only, no patterns.
- **D3** – the gate writes the envelope; `params` are copied.
- **D4** – `why` is required; no second switch.
- **D5** – in this mode a JSON-RPC error fails an approved write step (§7.2). It can be left out without touching the rest.

Later, each on its own:

- rw filters by JSON-RPC method: today `http = ["POST /api/jsonrpc/*"]` in a filter admits every method of those paths.
- `http-get` passes a `GET` with a body on any path (§2 B). Whether to refuse that in general is a separate question: some
  search APIs take a `GET` with a body, so it could break existing targets.
- GraphQL queries as reads.
