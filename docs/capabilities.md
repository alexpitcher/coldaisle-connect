# Capability matrix

**Status:** current with the pinned versions below. "Live" means a read or reversible write was run
against real equipment through the gateway; "CI" means against a disposable real service in CI;
"contract" means checked against the pinned provider's advertised tools only.

## Network and estate providers

| Provider | Licence and pin | Reads | Writes | Evidence |
|---|---|---|---|---|
| Juniper Mist (`tmunzer/mistmcp`) | MIT, commit `343a9b4` | Inventory, events, SLE, insights, constants, wired and WAN objects the token can see | AP settings, WLANs, configuration objects. Upgrades and utilities left out | Live: AP and WLAN lifecycle. Wired/WAN writes: contract |
| UniFi (`sirkirby/unifi-mcp`) | MIT, `0.62.0` | Devices, clients, ports, routes, DNS, NAT, firewall, VPN, events | Narrow device, port and client rules | Live: port and AP changes with undo |
| UniFi API key (`pete-builds/mcp-unifi`) | MIT, commit `946be72` | Devices, clients, WLANs, networks, port profiles | WLAN and client lifecycle | Live: WLAN lifecycle on a test site |
| NetBox (`netboxlabs/netbox-mcp-server`) | Apache-2.0, pinned commit | Inventory and IPAM objects | As the pinned server offers | Live reads |
| LibreNMS (`mhajder/librenms-mcp`) | MIT, pinned commit | Monitoring data | As the pinned server offers | Live reads |
| Proxmox (included) | this repository | Guests, nodes, storage, tasks, statistics | Power and backup; restore only into a rehearsal range; no delete | Live reads; backup rehearsal: contract |

## Service providers (included, fixed operation lists)

| Provider | What it does | Evidence |
|---|---|---|
| `monitoring` | Prometheus queries and targets, incidents, bounded silences | CI |
| `ci` | Listed Jenkins jobs and GitHub workflows, runs and scrubbed logs | CI (Jenkins); GitHub: contract |
| `inventory` | NetBox and Technitium DNS reconciliation; previewed record changes | CI (DNS real, NetBox stood in) |
| `services` | Listed containers: health, logs, actions and named chores | CI |
| `home` | Listed Home Assistant entities, or full control with `"everything": true` | CI |
| `storage` | TrueNAS and Nextcloud health; no file access | Nextcloud: CI; TrueNAS: contract |
| `vpn` | Tailscale devices and enrolment keys | contract |

Each provider runs as its own process with its own credential, listens on loopback, and is admitted
by reviewed schema fingerprints. A credential for one is never visible to another.

## Not supported

Aruba Central, EdgeConnect and SRX have no adapter. Nothing here assumes they behave like Mist or
UniFi. Adding one follows "Add a provider" in the README, read-only first.

## Wired port evidence

`connect__wired_port` reads one switch port: link, byte rates and totals (with the change between two
samples where the switch reports counters), native and tagged VLANs by name, LLDP, the last
connection, clients the controller places there, the forwarding table, ARP entries and LLDP links where a
monitoring system holds them, adopted devices whose uplink is this port (flagging a
disagreeing link speed) and pending devices. Spanning-tree state is not
reported by the pinned providers, so the view says unsupported. Some switch models report no totals.

## Targets and generic actions

`connect__targets` lists what the operator's rules pin: an instance, a device or a port, each with a
stable ID and the instance's `label`. With a `target_id` it returns the actions, their argument schemas
and why any are unavailable. `connect__act` runs one of them under the same rules as the named tool.
Anything with no rule is not exposed in that deployment. Ungranted targets and actions are not described.

## Operator approvals

List tool name patterns in `approval_required` to make those writes wait for a person. A hosted caller
plans and applies as usual and gets back `approval: pending` with the operation ID. The operator releases
or rejects it in the console (`/approvals`) or with `local approve|reject ID`, and the running service then
executes it without another chat turn. No MCP tool can approve, and nobody approves their own request.
The gateway host's own operator is the approver, so their applies are not queued.

An approval is bound to the requester, the exact arguments, the tool policy and, where the tool has a
readback, the starting state; a change to any of these fails it. It expires after `approval_ttl_seconds`,
can be revoked before it runs, is consumed before dispatch and is never resent after a restart. Requests
and decisions are kept in an audit table beside the ledger; arguments are erased once a request is over.
Forbidden writes are refused before they can be queued.

### Approving from Discord

`python -m coldaisle_connect.discord_approvals --config CONFIG --token-file FILE --operator-id ID` sends
each pending request to that Discord user as a direct message with **Approve** and **Deny** buttons, and
edits the message with the outcome. It connects outwards only; no port is opened. Only the given user ID
can decide. The message carries the redacted arguments and starting state (attached as a file when long),
so those leave your network for Discord. The token holder can read and edit the bot's messages: keep it
private and use `deploy/coldaisle-connect-approvals.service` as the unit. The bot shares a token safely
with another bot process as long as that one ignores button IDs starting `connect:`.

## Wireless network history

`connect__wlan_history` answers who used a WLAN, from the UniFi system log, whose client events name the
WLAN. UniFi session records do not, so they are not used and a client's current SSID is never applied to
its past. Sessions count when they end, the log read is capped by the provider (`window_complete` says
whether it was), live AP counters are cumulative since the radio started, and each controller is reported
on its own.

## VM builds

`coldaisle_connect.providers.vms` offers `sites`, `build` and `build_status`. One request allocates an address,
records the guest in NetBox, clones a cloud-init template, sets it up over SSH with a key only the provider
holds, publishes DNS and reports which backup job covers it. Sites are entries in the JSON file named by
`VMS_SITES`:

```json
{"example": {"api": "https://pve.example:8006", "token_env": "PVE_EXAMPLE_TOKEN", "cert": "/etc/x/pve.pem",
             "node": "pve1", "template": 8001, "storage": "local-lvm", "bridge": "vmbr0", "vlan": 20,
             "prefix": "192.0.2.0/24", "range_start": "192.0.2.30", "gateway": "192.0.2.1",
             "nameserver": "192.0.2.53", "zone": "example.test", "netbox_cluster": "cluster-a",
             "vmids": [500, 599], "max_vms": 5, "keep_free_mb": 4096, "pool": "agent-built",
             "login_keys": ["ssh-ed25519 AAAA operator"]}}
```

Set `"dns": false` for a site whose zone the DNS server does not hold. Require approval for `vms__build` in the gateway policy. A build that fails keeps what it made; the same
request resumes it. `run` and `run_status` execute a script as root inside a guest this provider built, and nowhere else. Require
approval for `vms__run` too: the approval message shows the whole script. `retire` deletes a guest this provider
built (and no other) with its records; require approval for `vms__retire`. Backups already taken are kept.
