# Credential records

How the credentials the gate uses are entered and what a record holds (the deployment side: [deploy.md](deploy.md) §7). The gate keeps them in its own secret
store, unlocked with a passkey; with a Passbolt connection configured (Settings → Passbolt connection) it also loads the resources of one Passbolt folder in the same
unlock (0006 §5.5). Both sources use the same names and fields.

## Entering a record

**Settings → Secrets** (administrators only). Every change is reviewed and confirmed with a passkey that holds the
store, and audited – name, binding and public fingerprints, never the secret.

- **Add a secret** – name, username, URI, description, the read-only label, optionally a noted TLS certificate, and
  the secret. The secret is sent once, sealed to the store at once and never shown again (not on the page, not
  after a mistake in the form, not in the audit log). **Replace** takes the binding and the secret together:
  changing the URI or username means entering the secret again.
- **Generate an SSH key** – the gate creates an Ed25519 pair; the private key goes straight into the store. The page
  shows `ssh-ed25519 AAAA… agent-gate:<name>` for the server's `authorized_keys`; it stays visible in the list
  (and downloadable as `.pub`).
- **Generate a certificate** – for an Entra service principal: the gate creates an RSA key and a self-signed
  certificate valid for the time you choose – 1, 2, 3, 5 or 10 years, 1 by default; you download the certificate
  (PEM or CER) and upload it to the app registration. The gate warns before it expires. A longer validity means
  fewer rotations but keeps a leaked key usable longer; an Entra app-management policy may limit how long a
  credential may be valid.
- **A GitHub App's key** is always pasted (GitHub generates it): **Add a secret**, `key:<name>`, the `.pem`.
- **Remove** is refused while a target (or the Passbolt connection) uses the record; the list says which.
- **Passbolt account key** – the armored OpenPGP private key of the gate's Passbolt account and its passphrase; the
  gate checks that the passphrase opens the key and seals both as the record `passbolt:account`. Without it a gate
  with a Passbolt connection cannot be unlocked. Records from the Passbolt folder are listed read-only.

A record is used from the next unlock; open activations keep what they loaded. An unlock opens only the records its person
needs at the chosen level (the ro records of their targets; at read + write the rw records too, except the write key of a target
with `approval_passkey = "required"` and no `put_file`, which each approval loads for its request) – a record no target uses is
never opened by an unlock (0007).

The name, kind, username, URI and description of a record are sealed together with its secret (associated data).
A record whose binding was changed in `secrets.json` does not open: it is left out, named in the audit log
(`vault_record_broken`) and shown on the Secrets page until it is entered again or removed; the other records work.

## Name

`<kind>:<name>`. The target's `credential = "<name>"` names it; the kind comes from how it is used. Two names are reserved for
the gate itself and cannot be used for credentials: `passbolt:account` (above) and `gate:identity` (the key it proves itself to
runners with, [runner.md](runner.md) §5).

| Kind | Used by | Secret |
|---|---|---|
| `ssh:<name>` | ssh targets | the **private key**, OpenSSH or PEM, **without passphrase** – or generated in the gate |
| `token:<name>` | http targets | depends on `auth`, see below |
| `key:<name>` | minted credentials (Entra, GitHub App) | Entra – private key **and** its certificate in one PEM bundle, or generated in the gate; GitHub App – the App's private key (RSA, PKCS#1) |

A PEM secret (`ssh:` key, `key:` key and certificate) may be pasted into Passbolt's password field even though its web
UI drops the line breaks (or turns them into spaces): the gate rebuilds the PEM blocks before reading them, and a key
pasted that way into the gate is stored as a normal PEM.

In the Passbolt folder, records of any other kind (`wg:…`, `admin:…`) are ignored, so the folder may hold notes for
humans. A common naming scheme is `<network>-<device>[-ro|-rw]`, one record per account.

## `token:` – what goes into the secret, by `auth`

| `auth` | Secret | Username |
|---|---|---|
| `bearer` | the token alone (sent as `Authorization: Bearer <token>`) | – |
| `header:<Name>` | the **whole header value** (e.g. Proxmox `PVEAPIToken=user@realm!id=<uuid>`) | – |
| `basic`, `digest` | the **password** | the **account name** – the gate builds `user:password` itself |

The gate masks the secret – and for `basic` / `digest` also `user:password` – wherever it appears in output.

## Binding

| Field | Checked by the gate |
|---|---|
| Username | `basic` / `digest`: the account. ssh: must equal the access's `user` |
| URI | where the credential may be sent: `ssh://host[:port]`, or scheme, host and port of the http `base_url` (a target with `tls_server_name` uses that name); a GitHub App's `api_base` host |
| `agent-gate:address <host>:<port>` | optional, http: a line of the description; must be the host and port of `base_url` (see below) |

**The address line.** With `tls_server_name` the URI names only that name and the port, so targets that share both (say
`https://192.168.1.20:8123` and `https://192.168.1.21:8123`, both `ha.example.net`) have the same binding and the token
of one is accepted for the other. A line `agent-gate:address 192.168.1.20:8123` in the description ties the record to
the address the gate connects to. It is compared with the host and port of `base_url` (write the port even when it is
the default; IPv6 as `[::1]:8443`; the host literally, a name and its IP address differ), beside the URI check, which
stays as it is. It applies to any http target, with or without `tls_server_name`. A line that differs or cannot be read
refuses the use (`credential_binding`); with more lines, each must match. Without the line nothing changes. The form of
the gate's own store does not accept `agent-gate:` lines and has no field for this one, so it can be set on records in
Passbolt only.

Nothing else of the record is checked. Since 1.2.2 a trusted read (`ssh-trusted`, `http-trusted`), `http-get` with
`extra_routes`, any `ro.prefix` and a target's `tls_fingerprint` need no mark in the record: they are part of the sealed
policy, which only an administrator changes, with a passkey per change ([0006 §12.7](enhancements/0006-hosted-gate-and-runners.md#127-the-former-rules-of-ui-targets)).
The certificate pin of `tls_fingerprint` still verifies the server; the record need not repeat it.

The *Read-only account* box and the *TLS certificate* field of the form are labels for people (the Secrets page and the
audit show them). In Passbolt they are lines of the description, `agent-gate:read-only` and
`agent-gate:tls-fingerprint <sha256 hex>`; existing lines do no harm and may stay or go.

## Two sources

A name may be in only one source. If the same `<kind>:<name>` is in the store and in the Passbolt folder, the unlock
is refused for everybody and names the record. Unlocking with Passbolt takes the passkey and then a one-time
password of the Passbolt account.

## Not supported

- Passphrase-protected ssh keys (the gate has no one to ask for the passphrase).
- Client TLS certificates (mTLS) for http targets.
- Client secrets for Entra (only certificate credentials).
