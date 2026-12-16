# Credential records

How a credential the gate uses is stored in the vault: the record's name, which field holds what, and the metadata
the gate reads. Written for Passbolt, but the layout is the gate's contract: the gate's own secret store
(`[vault] backend = "local"`, [deploy.md](deploy.md) §3a) has the same names and fields – `agent-gate secrets add
--name <kind>:<name> [--username …] [--uri …] [--description …]`, where "the gate's folder" below is the store and
the secret field is the secret asked for.

The config refers to a record by `credential = "<name>"` only; the record's kind prefix comes from how it is used.

## Name

`<kind>:<name>` in the gate's folder. Records of any other kind (`wg:…`, `admin:…`) are ignored, so the same folder
may hold notes for humans.

| Kind | Used by | Secret field (Passbolt: password) |
|---|---|---|
| `ssh:<name>` | ssh targets (`ro.credential`, `rw.credential` of `kind = "ssh"`) | the **private key**, OpenSSH or PEM, **without passphrase**. Pasting into a single-line field is fine: the gate rebuilds a key whose line breaks were lost |
| `token:<name>` | http targets | depends on `auth`, see below |
| `key:<name>` | minted credentials (Entra, GitHub App) | PEM private key material: Entra – private key **and** its certificate in one PEM bundle; GitHub App – the App's private key (RSA, PKCS#1) |

The name part is free; a common scheme is `<network>-<device>[-ro|-rw]`, one record per account (separate records
for the read and the write account).

## `token:` – what goes into the secret, by `auth`

| `auth` | Secret | Username field |
|---|---|---|
| `bearer` | the token alone (sent as `Authorization: Bearer <token>`) | – |
| `header:<Name>` | the **whole header value** (e.g. Proxmox `PVEAPIToken=user@realm!id=<uuid>`) | – |
| `basic`, `digest` | the **password** | the **account name** – the gate builds `user:password` itself. A secret that already is `user:password` also works |

The gate masks the secret – and for `basic` / `digest` also the combined `user:password` – wherever it appears in output.

## Metadata

| Field | Read by the gate | Required |
|---|---|---|
| Username | `basic` / `digest`: the account. For ssh: compared with the access's `user` for targets defined in the UI | basic/digest yes; ssh for UI targets |
| URI | where the credential may be sent: `ssh://host[:port]`, or scheme, host and port of the http `base_url` (path ignored; a target with `tls_server_name` uses that name). Checked for targets defined in the UI | UI targets |
| Description | a line `agent-gate:read-only` (on its own) declares the account cannot write – required for trusted reads (`ssh-trusted`, `http-trusted`) and `http-get` with `extra_routes` of UI targets | UI targets with trusted reads |

Targets defined in the config file are reviewed in git, so the URI / username / read-only binding is not enforced for
them; filling the metadata anyway costs nothing and keeps a record usable from a UI target.

## Not supported

- Passphrase-protected ssh keys (the gate has no one to ask for the passphrase).
- Client TLS certificates (mTLS) for http targets.
- Client secrets for Entra (only certificate credentials, see [deploy.md](deploy.md)).

## Changing a record

The gate reads the vault at activation: after changing or renaming a record, activate again. Renaming a record
means changing `credential` in the config (or the UI target) to match.
