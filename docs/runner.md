# Runners

A runner lets the gate reach targets in a private network it cannot reach itself (design:
[enhancements/0006](enhancements/0006-hosted-gate-and-runners.md) §7, as built §14). It is the same binary:

```
agent-gate runner        [--config /etc/agent-gate/runner.toml]
agent-gate runner status [--config /etc/agent-gate/runner.toml]
```

The runner connects **out** to the gate over HTTPS/WebSocket (port 443 of the gate's public URL) and listens on
nothing. When a call on a target with `via = "<runner>"` needs a connection, the gate asks the runner to open a TCP
connection to the target's `host:port`; the runner checks its own list, dials, and copies bytes. SSH host keys and
TLS certificates (CA, `tls_server_name`, pins) are verified by the gate through that connection exactly as on a
direct one, so the runner sees only ciphertext. It holds no credential, runs no command and parses no protocol.

## 1. The file

```toml
gate_url    = "https://gate.example.com"     # the gate's public URL (https only)
gate_key    = "ed25519:…"                    # Settings → Runners → "The gate's identity"
connections = 2                              # standing connections, 1-16 (default 2)

# The only host:port this runner ever connects to. Literal: no wildcards, no ranges, no name resolution in the
# comparison (the host compares case-insensitively). The gate asks for the target's host exactly as written in
# the target's definition.
destinations = [
  "192.168.1.12:22",
  "nas.lan:443",
]

# Optional
# key_file     = "/etc/agent-gate/runner.key"          # default: runner.key beside this file
# status_file  = "/etc/agent-gate/runner.status.json"  # default: beside this file
# log_file     = "/var/log/agent-gate-runner.log"      # in addition to stdout
# max_streams  = 16                                    # connections open at once
# idle_timeout = "10m"                                 # a stream without traffic in either direction is closed
```

Unknown keys are refused (there is no "insecure" switch: the gate's certificate is always verified against the
system roots, and an outbound proxy from `HTTPS_PROXY` is used if set). The Runners page shows a copy of this file
with the gate's URL and key filled in.

At the first start the runner creates an Ed25519 key pair in `key_file` (PKCS#8 PEM, mode 0600, never overwritten)
and prints its **id** (the first 16 hex characters of the SHA-256 of the public key). Keep the key file: a new key
is a new runner that has to be approved again.

## 2. Approving

1. Start the runner. It appears on the gate's *Settings → Runners* under **Waiting for approval** with its id, the
   machine name, version and destination list it reports, and the address it connected from. Pending entries are
   kept in memory for an hour after the last attempt (at most 32; at most 10 new ones per 10 minutes).
2. Compare the id with the runner's output (`agent-gate runner status` shows it). Give it a name, approve, and confirm
   the policy change with your passkey. The runner's public key becomes a `[runners.<name>]` item of the sealed
   policy; the runner connects at its next attempt (within a minute).
3. Point targets at it: `via = "<name>"` in the target's definition (default `"internal"`, the gate's own network).
   A plain `http://` target cannot use a runner (the runner would see the token). A runner a target still names
   cannot be removed.

*Dismiss* drops a pending entry and refuses that key for a day. *Disable* and *Remove* (policy changes, with a
passkey) close the runner's connections and streams at once.

## 3. States

`agent-gate runner status` reads the status file (refreshed every 30 s and on every change; exit 0 when
connected, 1 otherwise, 3 when the runner is not running or the file is older than two minutes).

| State | Meaning |
|---|---|
| `off` | no status file: the runner has not run with this configuration |
| `starting`, `connecting` | trying to reach the gate |
| `pendingApproval` | the gate does not know the key yet: approve it on the Runners page |
| `waitingForGate` | connected, but the gate has not proven its identity – nobody is activated on the gate; nothing is opened |
| `connected` | connected and the gate proved its identity key |
| `disabled` | disabled on the gate |
| `rejected` | refused: dismissed, removed, another process with the same key took over, or **the gate failed to prove its identity** (see the log) |
| `rateLimited` | the gate asked to wait (HTTP 429 or too many new runners) |
| `stopped` | the process ended |

The runner's state is the best state of its connections.

**Reconnecting** (as JetHub's tunnel, 0006 §7.5): until the gate has accepted a first connection – and again after a
refusal or a 429 – only the first connection tries; the others follow 250 ms apart once it is in. A connection that
was up and dropped retries after 1 s, doubling to 60 s (up to 20 % less, random); the delay resets only after a
connection that lasted 30 s. A gate never reached since the start: every 60 s. Pending, invalid, rejected: 60 s;
disabled: 5 min; 429: at least 60 s or the gate's `Retry-After`, at most 1 h; fixed delays get up to 10 % more.
Failures are logged for the first three in a row and on every state change.

## 4. The local log

Every opened and refused connection is written to stdout (and `log_file`), on the runner's machine, where the gate
cannot erase it:

```
2026-12-17T10:00:00Z open 192.168.1.12:22
2026-12-17T10:00:02Z close 192.168.1.12:22: closed, 2311 bytes to the destination, 4410 bytes from it, 1.92s
2026-12-17T10:00:05Z refused db.lan:5432: not on the destination list
2026-12-17T10:00:09Z SECURITY: the gate failed to prove its identity on connection 0 (...)
```

A `SECURITY:` line means that whoever answered at the gate's address does not hold the gate's identity key (an
imposter, or a wrong `gate_key`), or sent an open that is not signed by it, or reused one. The runner opens nothing
for it.

## 5. What the gate proves, and when

The gate's identity key is a record of its secret store (`gate:identity`), generated with the store. Its private
half exists only while somebody is activated on the gate. Every connection proves it (a signature over both sides'
fresh nonces, the runner's key and the gate's URL), and every open carries its own signature (bound to that
connection's nonces, the open's single-use id, host and port). So a taken-over host name, certificate or idle
container cannot make a runner open anything. When the last activation on the gate ends, its open streams are
closed and the runners show `waitingForGate` until the next unlock.

**If the Runners page says the identity key is not usable** (the record was replaced in `secrets.json` outside the
gate, so its binding to the store does not verify): unless somebody did that on purpose, treat the gate's server as
compromised. To start over, remove the `gate:identity` entry from the `records` of `secrets.json` (stop the gate
first), start it and unlock: a new key is generated and audited. Put the new public key into `gate_key` of every
runner. A change of the identity key that nobody made is a warning sign in the same way.

## 6. Running it

Any Linux machine in the site's network with outbound HTTPS to the gate. A systemd unit:

```ini
[Unit]
Description=agent-gate runner
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/agent-gate runner --config /etc/agent-gate/runner.toml
User=agent-gate-runner
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/agent-gate
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Restrict what the runner's machine may reach to the listed destinations if the network allows it: the list in the
file is the runner's own check, a firewall is a second one. Updates are installed by the site's people; the gate
cannot update a runner.

The gate side needs WebSockets passed through by whatever terminates TLS in front of it ([hosting.md](hosting.md) §6).
