# 0009 – Read rules: any request an administrator lists is a read, also by what its body says

**Kind:** enhancement – a planned development of the tool, with the choices made along the way
**Status:** built (1.4) – §3 to §7 describe it as built; tested against fakes only
**Builds on:** [design.md](../design.md) §5 (ro channel), §6 (rw channel), §10 (audit), §12 (threat model); [0006](0006-hosted-gate-and-runners.md) §12 (policy, seal); [0007](0007-scoped-unlock.md) (what an unlock loads)

## 1. Problem

Many APIs read with `POST`, and some send reads and writes to the same path and say in the body which one it is.
JSON-RPC 2.0 is the common form; others use a field such as `action` or `type`:

```
POST /api/jsonrpc/inventory   {"jsonrpc":"2.0","id":1,"method":"getDeviceList"}     a read
POST /api/jsonrpc/inventory   {"jsonrpc":"2.0","id":1,"method":"deleteDevice"}      a write
```

Until 1.3 the gate decided a read by HTTP method and path only. A path that only reads could be listed in `extra_routes` of an
`http-get` target. For a path that does both neither mode fitted: `extra_routes` would let every write on it through, and
`http-trusted` is true only if the credential cannot write, which many of these APIs do not offer. Every query then
went through `rw_request`, which is slow and teaches people to approve without reading.

**Goal:** an administrator lists the requests that are reads: a whole route, or a route together with the values a field of
its JSON body may have. `ro_http` runs those at once; everything else still goes through `rw_request`.

**Not a goal:** deciding by the content of GraphQL, XML or form bodies, by nested fields, numbers or `params`; narrowing
*writes* by the body (§9).

## 2. Variants

- **A – a longer `extra_routes` string** (`"POST /rpc method=getA|getB"`): a second language inside a string, one long line in
  every diff; the matcher is shared with the rw filters.
- **B – body conditions inside `http-get`:** that mode passes `GET` and `HEAD` on any path, with a body and a query string. A server
  that does not check the HTTP method, or accepts `?method=deleteDevice`, would execute a write next to the checked `POST`.
- **C – a mode of its own, where only listed requests are reads** (built). Nothing passes that nobody thought of, and the
  existing modes keep their meaning.

The first draft of this document had variant C for JSON-RPC only. The general form costs little more and covers it: the JSON-RPC
method is the body field `method`. What was lost: the gate does not know which other fields belong in a body, so it passes them
on instead of refusing them (§5).

## 3. Configuration

```toml
[targets.inventory]
kind     = "http"
base_url = "https://inventory.example.net"
rw       = { credential = "inventory-rw", auth = "bearer" }

[targets.inventory.ro]
mode       = "http-rules"
credential = "inventory-ro"
auth       = "bearer"
why        = "vendor API reference 2026-12: these requests only return data"

[[targets.inventory.ro.reads]]          # every request on the route, whatever its body
route = "POST /api/search"

[[targets.inventory.ro.reads]]          # the body decides
route = "POST /api/jsonrpc/inventory"
body  = { method = ["getDeviceList", "getDeviceDetails"] }

[[targets.inventory.ro.reads]]          # GET is a read only where it is listed
route = "GET /api/v1/*"
```

- `reads` has 1 to 128 rules. `route` is `METHOD /path`, `*` within one segment (the strict form of the rw filters).
- `body` is optional, only for `POST`: 1 to 8 top-level field names, each with 1 to 256 exact values. Every field must match.
  Several rules on one route are alternatives.
- Values are exact; one with `*` is refused. `get*` would also allow what the vendor adds later, and names promise
  nothing (`getOrCreateToken`). With a list the worst case is one extra approval.
- `system.multicall` and `tools/call` are refused as values: they run other calls named in their parameters.
- `why` is required (§5). `deny_routes` works as in `http-get` and is checked first. `extra_routes` is refused in this mode,
  `reads` in every other one and in `rw`.
- A source of `put_file` cannot use such a target: the gate fetches from it with requests the rules do not cover.

## 4. The decision (`policy.CheckRead`)

**A route with a body condition claims its path.** Whatever arrives there, with any HTTP method, is decided by the rules
with a body condition alone; `GET /api/*` or `POST /api/*` never opens it. That holds also for spellings only a lenient server takes for the
same path: another letter case, a repeated or trailing `/`, path parameters (`/rpc;x=1`). The request itself must
have the path as the rule writes it, decoded, and no query string, not even an empty one.

**Headers** of such a request are an allow list: `Accept` and `Content-Type: application/json` (optionally
`charset=utf-8`). On some APIs another header names the operation (`X-…-Target`, `X-HTTP-Method-Override`) or changes how the
body is read (`Content-Encoding`).

**The body** must leave no room for two readings:

1. at most 64 KiB, valid UTF-8 without a byte order mark, one JSON value and nothing after it, nested at most 64 levels;
2. an object; an array (a batch) is refused even with one element;
3. no key twice in any object, compared after decoding escapes;
4. no top-level key with surrounding spaces or non-printable characters;
5. every deciding field is there, is a string and has a listed value, compared exactly; no other top-level key equals it when
   case is ignored (Unicode folding included).

`encoding/json` alone would not do: it takes the last of duplicate keys and matches names case-insensitively, so
`{"method":"getA","Method":"deleteA"}` reads as `deleteA`, while another server takes the first.

**What is sent is written by the gate:** the members in their order, the deciding fields and their values from the policy, every
other value as the agent sent it without insignificant whitespace, so numbers and string escapes keep their form. An
ambiguous body is refused, not repaired. The request is sent once; only `GET` and `HEAD` are repeated after a broken connection.

A rule without `body` is what an `extra_routes` entry is: the query string, the body and other headers pass (not the ones
that change the method).

## 5. What "read-only" means here

| Mode | The credential | Why a read cannot write |
|---|---|---|
| `http-trusted` | cannot write | the target refuses |
| `http-get` | may be able to write | the gate passes only `GET` / `HEAD` and listed routes |
| `http-rules` | may be able to write | the gate passes only what **the administrator says** is a read |

- The gate proves *which* request runs, not what it does. **A wrong entry is a write without approval**, for everybody with
  `ro` on the target. Hence `why`: how do you know that these requests only read?
- Only the listed fields are checked. A call whose *other* fields decide whether it writes, that exports to a URL given in
  its parameters or that runs other calls is not a read.
- A wide glob next to a body rule is a risk the gate can only partly take away: a server may have further aliases of the path
  (`/rpc.json`). List the other routes narrowly.
- **A key that can write is in memory at a read-only unlock** (0007 §3.2). If `ro` and `rw` use one record,
  `approval_passkey = "required"` no longer keeps it out until an approval. Use a separate key for `ro`, limited as far
  as the service allows.

The review page of a policy change therefore names, for every target in this mode, each request that becomes or stops
being a read (one value in a long list is easy to miss in a diff), and says when the mode is new and when both sides share a
credential. The same for an import and a re-seal.

## 6. Agents and audit

- **Refusals:** `denied` if the request is not a read here, `bad_request` if its form does not allow a decision. Both name the reason and point
  to the target sheet and to `rw_request`. Nothing is sent and no credential is used.
- **The target sheet** lists the rules with their fields and values, the form of the body and a generated example that passes the
  checks.
- **JSON-RPC errors inside HTTP 200:** if the answer is a JSON-RPC 2.0 error, `note` of `ro_http` says so with the error's code.
  Its text stays in `body`: the gate does not repeat a target's words as its own. A step of an approved write answered this way is
  **failed** and the following steps do not run. Only on targets in this mode; a truncated answer is not judged.
- **Audit:** `rule` (the route that decided) and `match` (`method=getDeviceList`) for allowed reads, and for refused ones as far
  as the body could be read unambiguously; `message` carries the JSON-RPC note. The rest of the body is not recorded, as for every `ro_http`.
  The history shows and searches both.

## 7. Compatibility

- Existing policies, seals and modes do not change. An `http-get` target moves by replacing the mode and listing its reads; then
  only the listed `GET`s are reads. Like every change of a target it rejects its pending writes.
- **Going back to a version before 1.4:** it does not know the mode, and **one target in it makes the whole stored policy
  invalid there**: the gate runs with an empty policy and Settings names the problem. Change these targets to `http-get`
  before going back.
- Two keys of one rule list that differ only in case (`method` in one rule, `Method` in another) are refused by the general check of
  the policy's keys.

## 8. Tests

`internal/policy/readrule_test.go`: duplicate and case-variant keys, escapes, batches, trailing data, wrong types, encodings,
limits, path spellings, methods, headers; a fuzz test that whatever is accepted names exactly one listed value for a parser
that takes the first key, the last one or ignores case. `internal/gate/readrules_test.go`: what arrives at a fake server, no request
after a refusal, no repetition, audit records, JSON-RPC errors in reads and writes, the sheet, the notes of a change, export and
import. Not tested: a real JSON-RPC service.

## 9. Later work

- rw filters by body: `http = ["POST /api/jsonrpc/*"]` in a filter admits every method of those paths.
- `http-get` passes a `GET` with a body on any path (§2 B). Refusing that in general could break targets whose search takes one.
- Further allowed headers, or a list of the other top-level fields, per rule.
