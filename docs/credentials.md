# Credential records

How a credential the gate uses is stored: the record's name, which field holds what, and the metadata the gate
reads. The gate always has its own secret store, unlocked with a passkey; with `[passbolt]` in the configuration it
also loads the resources of one Passbolt folder in the same unlock (0006 §5.5). Both sources use the same names and
fields: in the store a record is added with `agent-gate secrets add --name <kind>:<name> [--username …] [--uri …]
[--description …]` (the secret field is the secret asked for); in Passbolt it is a resource of the gate's folder
(the secret field is the password). "The gate's folder" below means either.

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

> **Changed 2026-12-17** ([0006](enhancements/0006-hosted-gate-and-runners.md) §12): there are no targets from a
> config file any more – every target is part of the stored policy, so the binding above applies to **every** target
> and every record needs its URI (and, for ssh, its username). A target with `tls_fingerprint` additionally needs a line
> `agent-gate:tls-fingerprint <sha256 hex>` with the same fingerprint in the record's description; a GitHub App's
> `api_base` host must match the record's URI.

## Not supported

- Passphrase-protected ssh keys (the gate has no one to ask for the passphrase).
- Client TLS certificates (mTLS) for http targets.
- Client secrets for Entra (only certificate credentials, see [deploy.md](deploy.md)).

## Changing a record

The gate reads both sources at unlock: after changing or renaming a record, unlock again. Renaming a record
means changing `credential` in the config (or the UI target) to match.

## Two sources

- A credential name may be in only one source. If the same `<kind>:<name>` is in the store and in the Passbolt
  folder, the unlock is refused for everybody and names the record – no guess which one is meant, as their
  username, URI or read-only line may differ. Remove one of the two.
- The Passbolt account key and its passphrase are one record of the store, `passbolt:account`, added (or replaced)
  with `agent-gate secrets passbolt-key --key <private-key.asc>` – the passphrase is asked for on the terminal (or
  `--passphrase-file`), the key is checked offline and sealed to the store; it is never a credential of a target.
  Without it, a gate with `[passbolt]` cannot be unlocked: the UI says so to those who may unlock and gives
  administrators the command.
- Unlocking then takes the passkey and a one-time password of the Passbolt account; a wrong OTP opens nothing
  (neither source) and counts towards the OTP limits.
