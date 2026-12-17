# Running agent-gate as a container

Step 2 of [enhancements/0006](enhancements/0006-hosted-gate-and-runners.md): the gate as a container behind a platform or
reverse proxy that ends TLS, with the gate's own secret store (passkeys, nothing sealed; Passbolt optional behind the passkey).
Targets and everything else still come from the TOML file; moving them into the UI is a later step. The VM variant
([deploy.md](deploy.md)) is unchanged and still works.

**Verification status.** The code (plain HTTP, trusted proxy, environment variables, `/healthz`) is covered by tests.
The `Dockerfile` and everything about Azure App Service below was written from documentation and **has not been built
or run on Docker, and not tried on a real App Service**. Treat the App Service section as a checklist to verify.

## 1. What the container needs

| Setting | How | Notes |
|---|---|---|
| public URL | `AGENT_GATE_URL=https://gate.example.com` | https, host, optional port. Passkeys bind to this host name (see §4) |
| Entra | `AGENT_GATE_ENTRA_TENANT_ID`, `AGENT_GATE_ENTRA_CLIENT_ID`, `AGENT_GATE_MCP_CLIENT_IDS` (comma-separated) | as [deploy.md](deploy.md) §2 |
| configuration file | `AGENT_GATE_CONFIG` (default `/etc/agent-gate/agent-gate.toml`) | still required in this step: `version = 2`, targets, `[unlock]`, `[passbolt]` if used, ... |
| proxies in front | `AGENT_GATE_TRUSTED_PROXY_HOPS=1` | see §3; default 0 |
| listen / dirs / TLS | `AGENT_GATE_LISTEN`, `AGENT_GATE_STATE_DIR`, `AGENT_GATE_AUDIT_DIR`, `AGENT_GATE_TLS` | the image sets `0.0.0.0:8080`, `/data/state`, `/data/audit`, `off` |

Precedence, highest first: the `AGENT_GATE_*` variables, the configuration file. For the listen address only, a last
fallback: `0.0.0.0:$PORT` when `PORT` is set and neither the file nor `AGENT_GATE_LISTEN` gives one (the image sets
`AGENT_GATE_LISTEN`, so there `PORT` is ignored). An empty variable counts as not set. The overrides are applied before
validation, so the same rules apply to them (`agent-gate check-config` sees them too). With `AGENT_GATE_TLS=off` the file
must not contain `tls_cert` / `tls_key` (refused otherwise).

The file is not secret (no secrets in it, ever) but must exist: mount it (`-v ./agent-gate.toml:/etc/agent-gate/agent-gate.toml:ro`)
or point `AGENT_GATE_CONFIG` to a copy on the volume.

## 2. Plain Docker behind a reverse proxy

```bash
docker build -t agent-gate .
docker run -d --name agent-gate --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v agent-gate-data:/data \
  -v "$PWD/agent-gate.toml:/etc/agent-gate/agent-gate.toml:ro" \
  -e AGENT_GATE_URL=https://gate.example.com \
  -e AGENT_GATE_ENTRA_TENANT_ID=... -e AGENT_GATE_ENTRA_CLIENT_ID=... \
  -e AGENT_GATE_MCP_CLIENT_IDS=... \
  -e AGENT_GATE_TRUSTED_PROXY_HOPS=1 \
  agent-gate
```

The reverse proxy (Caddy, nginx, Traefik) terminates TLS for `gate.example.com`, forwards to `127.0.0.1:8080` and **must
set or append** `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`; Caddy and Traefik
do it by default). Nothing but the proxy may reach port 8080: anybody who can connect to it directly and supplies an
`X-Forwarded-For` of their own is believed (with `trusted_proxy_hops = 1` the last entry is taken as the proxy's
observation). Bind to loopback or a private network, as above.

To keep TLS in the gate instead (plain Docker, no proxy): do not set `AGENT_GATE_TLS`, mount certificate files, set
`AGENT_GATE_TLS=on`, `tls_cert` / `tls_key` in the file, and `-p 443:...`; leave `trusted_proxy_hops` at 0.

The container runs as uid 65532. `/data` is the volume for state (`/data/state`: assignments, passkeys, the secret store)
and the audit log (`/data/audit`). Back both up: a copy of the store plus one passkey opens every secret (0006 H2).

Health probe: `GET /healthz` returns 200 `ok` without authentication, source restrictions or `X-Forwarded-For`, and says
nothing else. It is not audited.

## 3. The trusted proxy

`trusted_proxy_hops = N` (`AGENT_GATE_TRUSTED_PROXY_HOPS`, 0..8, default 0):

- 0: forwarded headers are ignored; the client is the connection's remote address (as before).
- N >= 1: the client is the N-th entry from the **right** of `X-Forwarded-For` - the one the N-th proxy appended for the
  connection it received. Entries further left were written by the client or earlier hops and are never read, so a client
  cannot choose its own address by sending a header of its own. Entries may carry a port (`1.2.3.4:5678`, `[2001:db8::1]:80`;
  App Service appends `ip:port`).
- **Fail closed.** With fewer than N entries, or an entry that is not an IP address at that position, the gate answers
  `400` and does nothing else (`/healthz` is exempt). It does not fall back to the connection's address: that is the proxy's
  internal address, which a `ui_allowed_sources` written with internal ranges would admit, and a single shared bucket for
  the rate limiter. A request without the header the proxy always adds did not come through the proxy as configured.
- One place decides the address (`ratelimit.ClientAddr`, applied by the router), and everything uses it: the per-source
  rate limits of MCP and UI sign-in, `mcp_allowed_sources`, `ui_allowed_sources`, the `source` field of audit records and
  the server log. `X-Forwarded-Host` and `-Proto` are never used: the URL is configured, cookies are always `Secure`.
- The per-source cap on concurrent connections applies to the connection's address, which behind a proxy is the proxy
  itself, so with N >= 1 it is raised to the global cap (1024); the global cap and the per-client request limits remain.

Count the hops of your topology: App Service with nothing else in front: 1. App Service behind Front Door or Application
Gateway: 2; verify with a test
request and the audit log's `source`. Wrong in either direction is visible at once: too high gives 400s, too low
attributes everybody to the front proxy's address.

## 4. Azure App Service (Web App for Containers) - checklist, not verified

- **One instance.** Activations, the opened store and pending requests live in memory: no scale-out, no deployment slots
  swapping under load, no zero-scale plans. **Always On** on, **WebSockets** on (the UI's live stream and MCP streaming
  responses), HTTPS only on.
- **Custom domain and certificate from the first day.** Passkeys bind to the host name; moving from `*.azurewebsites.net`
  to a custom domain later invalidates every passkey and with it every grant of the store. `AGENT_GATE_URL` is that name.
- **Storage.** Set `WEBSITES_ENABLE_APP_SERVICE_STORAGE=true` so that `/home` persists, and use
  `AGENT_GATE_STATE_DIR=/home/agent-gate/state`, `AGENT_GATE_AUDIT_DIR=/home/agent-gate/audit`,
  `AGENT_GATE_CONFIG=/home/agent-gate/agent-gate.toml` (the gate creates the directories; put the file there once), or mount
  an Azure Files share at `/data` and keep the image defaults. `/home` is network storage: the gate writes by atomic rename,
  which works on it, but its latency and the file locking behaviour are unverified here.
- **Port.** The image listens on 8080; set `WEBSITES_PORT=8080`. (`AGENT_GATE_LISTEN` from the image wins over `PORT`.)
- **Proxy.** `AGENT_GATE_TRUSTED_PROXY_HOPS=1` for App Service's front end alone. Unverified: whether
  `X-Forwarded-For` arrives as `ip:port` (the code accepts both) and that nothing in front of it is counted twice.
- **Health check.** Path `/healthz`.
- **Settings and secrets.** The Entra IDs are not secrets; there is no secret to put in app settings at all (no client
  secret, no key). Do not add one.
- **Reduce who controls the deployment** (0006 H1: whoever can replace the image or read the process memory receives the
  next unlock): own resource group with the fewest owners; **disable basic-auth publishing for SCM and FTP**, disable or
  restrict the **SCM (Kudu) site and SSH console**; pin the image by digest; an activity-log alert on every change of the
  app's configuration; the registry equally restricted.
- **Audit.** The log in the directory is beside the data (0006 H11): set `[audit] forward` to a syslog+tls receiver the
  gate cannot rewrite. The log also goes to the platform's log stream only if the gate writes to stdout - it does not yet;
  the server log (stderr) does.
- **Access restrictions** of the platform can narrow `/admin` to known networks in addition to Entra and the passkey.
- **Restarts.** The platform restarts the container for maintenance. Every restart ends every activation; people unlock
  again with a passkey. Pending, not yet approved writes are lost (0006 §11).
- **Memory locking.** `mlockall` fails in a container without `CAP_IPC_LOCK`, as on App Service: the gate logs one warning
  line and runs on. Secrets in memory may then be swapped or dumped by the host (0006 H10, covered by H1).

## 5. What this step does not cover

Targets, allowlists, rw filters and sources are still read from the TOML file; the first administrator's passkey creates the
store through the UI as before (0006 step 1); runners for private networks are step 4. Passbolt works in the container
as well since 0006 §5.5: its account key is a record of the gate's secret store (`agent-gate secrets passbolt-key`,
run in the container against the state volume), nothing is sealed, and UNLOCK takes the passkey and then the OTP.
