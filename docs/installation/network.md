# Network: who reaches what

The gate is only a control if it is the **only way** from an agent to a target's credentials, and if the credentials
work **only from the gate**. Four places need rules: the gate VM itself, the targets, the machines where agents run, and
the network between them.

## The gate VM

**Inbound** (nftables on the VM, plus the hypervisor / cloud firewall in front of it):

| Port | From | Notes |
|---|---|---|
| 443 | people's networks; agent machines; if claude.ai connectors are used, Anthropic's published outbound ranges | One port for `/mcp` and `/admin`. The gate splits them itself: set `ui_allowed_sources` to the people's ranges whenever 443 is reachable from outside, optionally `mcp_allowed_sources` ([deploy.md §8](../deploy.md#8-network)) |
| 22 | gate admins' addresses only (a jump host, a VPN range, Azure Bastion) | Start with the admin subnet and narrow it once you know the admin machines |
| everything else | dropped | forwarding dropped too: the gate is not a router |

- **TLS terminates on the gate.** Do not put a TLS-terminating reverse proxy or a NAT that hides client addresses in
  front: `*_allowed_sources` and the per-source limits match the connection's address. A plain port forward, or a
  layer-4 load balancer that keeps the client address, is fine.
- SSH to the gate allows no port forwarding (see [vm.md](vm.md#the-install-script)). Otherwise an admin session, or a
  stolen admin key, would be a tunnel into every network the gate can reach.

**Outbound.** The gate process needs only:

- `login.microsoftonline.com` (sign-in, token keys; also token minting for Azure targets),
- Passbolt,
- the targets (SSH / HTTPS; `management.azure.com`, `graph.microsoft.com`, `api.github.com` for cloud targets),
- the syslog receiver, if `[audit] forward` is set.

The VM around it additionally needs: the DNS provider's API and Let's Encrypt (`acme-v02.api.letsencrypt.org`) for the
certificate, the OS package mirrors for security updates, `github.com:443` for `agent-gate-upgrade` (`github.com:22` only for repositories given by SSH URL), and DNS / NTP. If your network can filter outbound traffic, allow exactly these.

## The targets

Every account the gate uses on a target is restricted to the address the target sees for the gate:

| Target | Restriction |
|---|---|
| Linux / OpenSSH | `restrict,from="<gate-ip>" ssh-ed25519 …` in `authorized_keys` (`restrict` = no forwarding, no agent, no X11, no PTY) |
| Proxmox root key | `from="<gate-ip>",no-agent-forwarding,no-port-forwarding,no-X11-forwarding ssh-ed25519 …` in `/etc/pve/priv/authorized_keys` |
| MikroTik RouterOS | `/user set <user> address=<gate-ip>/32` |
| HTTP tokens | usually no per-address restriction on the target. Where the service has one (an allowed-IP list, a firewall in front of the API), use it |

- **Which address?** The one the target sees: the gate's own address on the same LAN or across a routed VPN, the NAT
  address when the gate's traffic is translated on the way. Check it in the target's log after the first call.
- **Avoid hairpin NAT.** If a LAN service has a public name that resolves to the router's public address, the router
  forwards the gate's traffic back in and rewrites the source to its own LAN address. Then `from=` cannot tell the
  gate apart, and an `ip_ban` on the service (Home Assistant) can ban the router, so the whole LAN *and* the gate are
  locked out. Point the target at the LAN address and keep certificate checks with `tls_server_name`
  ([deploy.md §5](../deploy.md#target-tls-tls_server_name-and-tls_fingerprint)).
- **Isolated networks** (CI runners, a DMZ): add the narrowest exception, e.g. "gate → runner, TCP 22", and a route on
  the gate if the network sits behind a different router than the default gateway. Allow the replies explicitly if the
  isolation drops traffic *to* private ranges before conntrack accepts it. That cost us an hour.

## The machines where agents run

- **No credentials to targets**, not even in a "locked" form. The agent signs in to the gate as its person (Entra) and
  holds nothing else.
- **Reach the gate on 443 only.** Not the gate's SSH, not the hypervisor, not the cloud control plane with admin
  rights.
- **Ideally no direct path to the targets.** If the agent machine can reach the LAN directly, devices *without* any
  login (ESPHome, Tasmota, Shelly, an MQTT broker without a password, UPnP) can be changed without approval. Devices with
  a login stay protected because the credentials are only in the gate. If you allow direct access for diagnostics
  (ping, open ports), it is a conscious decision. Write it down, and block at least the hypervisor, the gate's
  non-443 ports and your own public addresses (hairpin).
- Filter by the VM's **interface** (bridge filter on its tap device, cloud NSG on its NIC), not by its IP: an agent with
  root in its VM can change the IP.

## Names and DNS

- The gate's host name must be on a domain verified in your Entra tenant (it becomes the identifier URI `<url>/mcp`).
- Exposed: a public A record. Private: a record in your internal resolver only. The certificate still comes from Let's
  Encrypt via DNS-01. The name appears in Certificate Transparency logs, the address does not.
- Internal resolvers sometimes rewrite names under a foreign domain. A router running Knot Resolver (kresd) appended its local domain
  (`….lan`) to a static host name and overwrote `hints` at runtime. What worked there was a `policy.ANSWER` rule.
  Verify from a Linux machine inside the network (`getent hosts <name>`), not from a laptop on a corporate VPN, which
  asks a different resolver.

## Human keys

| Key | Opens | Rule |
|---|---|---|
| hypervisor / cloud admin | everything, including the gate | never in an ssh-agent, never on an agent machine or in an IDE |
| gate admin | the gate VM (= root there) | separate key, never in an ssh-agent |
| ordinary VMs | agent VM, runners, new VMs from cloud-init | may live on less trusted machines; must not open the gate or the hypervisor |

The gate's own machine keys to targets (`ssh:<target>-ro|rw` in Passbolt) are separate from all of these: one per
target and role, generated for the gate, living only in its memory.
