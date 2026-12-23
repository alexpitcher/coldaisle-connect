# Deployment plan and upstream integrations

## Reuse rather than rebuild

| Upstream | Decision |
| --- | --- |
| [tmunzer/mistmcp](https://github.com/tmunzer/mistmcp) (MIT), commit `343a9b4` | **Selected for Mist.** Device, client, event, SLE, RF and troubleshooting reads, plus configuration-object updates including per-device name, radio and LED. Install from its `uv.lock`; an unpinned resolve does not start. |
| [vahagn-madatyan/juniper-mist-mcp](https://github.com/vahagn-madatyan/juniper-mist-mcp) `0.1.0` | Rejected after live testing: builds its API session before setting the token, so authentication falls through to an interactive prompt, and it has no device-level writes. |
| [HPE Mist official MCP](https://networkingdocs.hpe.com/documentation/us/en/software/mist/automation-integration/shared-content/topics/concept/about-mist-mcp.html) | Read-only by design. |
| [UniFi MCP](https://github.com/sirkirby/unifi-mcp) `unifi-network-mcp==0.62.0` (MIT) | **Selected for UniFi.** Needs a local console account: with an API key only, several reads and every write are refused. |

Upstreams are separately installed dependencies, not copied source.

## First deployment

1. Install candidate MCPs separately in isolated environments, listening on loopback with credentials scoped to one permitted test organization/site. See their upstream instructions. For community Mist, enable HTTP on loopback and use its documented write flag only on the test org. For UniFi Network, retain native redaction and confirmation workflows; explicitly allow only desired operations.
2. Inspect with [MCP Inspector](https://github.com/modelcontextprotocol/inspector). Confirm exact names, schemas, annotations, JSON output, auth requirements and which tools actually perform writes. Dynamic/dispatcher tools must not be proxied because they bypass exact-name policy. Select full tool discovery if available.
3. Copy the example gateway config to an ignored local file; use the real local backend URLs and optional named bearer-token environment variables. Populate explicit tool rules. The sample policy is illustrative, not a verified upstream schema: specifically confirm the organization and WLAN arguments before enabling. If a pinned argument does not exist or a schema rejects the value, calls fail closed. A read tool without a read-only annotation is not exposed; work with upstream rather than override its claim blindly.
4. Configure a dedicated external OAuth provider, with an exact registered client redirect URI from ChatGPT, authorized subject IDs, RS256 access tokens, appropriate resource/audience, and separate scopes. The gateway publishes MCP protected-resource metadata. The issuer must implement client registration or allow a preconfigured client and support the MCP resource parameter and PKCE. Test refresh and token expiry. This repository does not configure the identity provider.
5. Run the gateway on loopback, initially with writes disabled.
6. For personal, private connectivity use [OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels). Create a tunnel in [Platform settings](https://platform.openai.com/settings/organization/tunnels) and associate the correct workspace/organization. Follow [tunnel-client onboarding](https://github.com/openai/tunnel-client/blob/master/docs/onboarding.md) with a restricted runtime key. Point it at the local gateway. Configure the resource URL to match the actual client-visible MCP resource; validate forwarded Host/origin and OAuth discovery with the tunnel rather than relaxing security checks.
7. In [ChatGPT Plugins](https://chatgpt.com/plugins) use Add custom MCP server → Tunnel, configure OAuth, create and install. Validate tool discovery and a read in a new cloud chat and mobile. Fallback is an authenticated HTTPS reverse proxy following the same OAuth contract; public exposure is an explicit deployment decision.
8. Enable global writes and grant the write scope only after an isolated permitted change, denial of unauthorized target/scope, and live state readback have been tested. Turning on writes does not enable destructive operations. Respect upstream preview/confirmation, and do not automatically invoke a generic confirmation tool without binding it to the permitted operation.
9. Persist configuration and service supervision privately. Revoke scopes or disable writes to stop changes. Keep independent administration and recovery paths.

OpenAI tunnel requests have a finite deadline (documented 120 seconds); the gateway uses a shorter configurable operation timeout (default 30 seconds). For long operations prefer an upstream job API and status checks; Connect also supports in-process background execution with durable operation records, but not a durable execution queue.

## Acceptance

- Auth: unknown subject, expired token, wrong audience/issuer and missing scope rejected.
- Discovery: only policy-approved tools; unsupported annotations/schema fail closed.
- Real read: correct test device, timestamp, and secret-safe response.
- Real write: designated non-critical resource, preview as applicable, readback, audit, no duplicate retry; separate rollback plan.
- Negative: forbidden target, unlisted tool, missing write scope, disabled global write switch.
- Hosted cloud and mobile: verify tool calls from each; do not infer availability from installation alone.
- Restart and tunnel outage: independent local management remains usable.

## Pinned provider recipes

Each provider gets its own Python 3.13 environment under `/opt/coldaisle-connect`, a dedicated user and a loopback listener. Units are in [`deploy/`](../deploy).

```sh
# Mist: from the pinned commit, using the upstream lockfile
git clone https://github.com/tmunzer/mistmcp && git -C mistmcp checkout 343a9b4
(cd mistmcp && UV_PROJECT_ENVIRONMENT=/opt/coldaisle-connect/mistmcp uv sync --frozen --no-dev --no-editable -p 3.13)

# UniFi
python3.13 -m venv /opt/coldaisle-connect/unifi
/opt/coldaisle-connect/unifi/bin/pip install 'unifi-network-mcp==0.62.0'
```

The Mist server holds no credential. Connect sends the token per request, so configure the backend with `bearer_token_env` and the non-secret region header `"headers": {"X-Mist-Cloud": "api.mist.com"}`. With a Network API key only, the library allows reads. To change device settings with the key, start the provider with `scripts/unifi_key_writes.py` using the provider environment's Python; it also permits `PUT` to a single device and nothing else. Run one UniFi instance per console from a root-owned env file ([example](../deploy/providers.env.example)).

Generate candidate policies from the running servers, review them, then merge them into the private config:

```sh
coldaisle-operator inspect --config config.json --backend mist
coldaisle-operator profile --config config.json --backend mist --provider mist --org ORG_ID --site SITE_ID --target DEVICE_ID
coldaisle-operator profile --config config.json --backend unifi --provider unifi --target AP_MAC
coldaisle-operator profile --config config.json --backend switches --provider unifi --target SWITCH_MAC --port 10 --port 11
coldaisle-operator doctor --config config.json
```

A policy is a named operation over one upstream tool (`upstream_tool`), with the organization, device and action fixed and the payload constrained by a schema. Writes without that pinning are never generated, and generic dispatchers stay excluded. `scripts/provider_contract.py` checks the profiles against the pinned servers without credentials.

## Operating writes

Default writes require an actor-bound plan followed by apply with the same operation ID, tool and arguments. The gateway also supports explicitly configured direct writes for routine, individually approved operations. Plan/apply is a replay/change-binding mechanism, **not proof of separate human approval**: an authorized model can call both unless the host/client or external policy requires approval. Destructive tools cannot use direct mode.

The ledger stores operation state and keyed digests, not arguments or vendor responses. Only the originating subject can query or consume an operation. Background requests return a job ID; the initiating request's authorization permits the immediate dispatch. They are not indefinitely scheduled or durable execution queues. On restart, interrupted operations are marked unknown rather than replayed.

Example using a privately acquired OAuth access token via environment (never paste into chat or pass as an argument):

```sh
coldaisle-operator list
coldaisle-operator plan mist__mist_update_wlan --arguments private-args.local.json
coldaisle-operator apply mist__mist_update_wlan OPERATION_ID --arguments private-args.local.json --yes
coldaisle-operator status OPERATION_ID
coldaisle-operator operations
```

Use `--background` on apply for longer in-flight work. An operation timeout still applies. Use a separately authorized read to confirm current state after an ambiguous timeout. For structured readbacks, configure `readback_tool`, `readback_arguments`, `readback_arguments_from` and optional `readback_expect` mappings of JSON pointers in actual response to expected input. A readback without expectations is an observation, not proof of convergence.

## Change safety

For a write rule with `readback_tool` and `readback_expect`, the gateway reads the device first. `connect__plan` returns `changes` (before and after), and `connect__apply` refuses if those previous values no longer match. Every completed write reports `changes`, plus `undo` when all previous values are known and none is secret. Nothing is retried or undone automatically.

## Limiting what a user can reach

Add `grants` under `auth`, keyed by subject, with tool name patterns:

```json
"grants": {"example-viewer": ["mist__get_*", "unifi__list_*"]}
```

A listed subject sees and can call only matching tools. Grants narrow scopes and feature switches; they never add permission. Subjects without an entry are unchanged.

## More operations

`coldaisle-operator profile` writes change rules only for identifiers you approve: `--target` (device), `--port` with optional `--port-profile`, `--wlan` and `--client`. Disruptive operations such as reboot and WLAN deletion are `destructive` and always need a plan. Creating WLANs is not offered, because it would put a passphrase in a chat.

For another MCP server, admit named read-only tools with `--provider generic --read <tool>`. `examples/reference_provider.py` shows what a provider needs for diffs and undo.

## UniFi writes with an API key

`--provider unifi-key` targets [pete-builds/mcp-unifi](https://github.com/pete-builds/mcp-unifi) 0.36.0, which writes with a Network API key and needs no patched launcher or local account. It covers device rename, locate, restart, radio power and channel, switch port state, client block and reconnect, and WLAN changes. It has no status-LED or port-description operation; keep the `unifi` provider for those.

Install it only from the reviewed commit; the `mcp-unifi` package on PyPI is a different project.

```sh
pip install 'mcp-unifi @ git+https://github.com/pete-builds/mcp-unifi@946be725ab4335934bdea3de8dab36c1114fefb3'
```

Run it with `STUB_MODE=false` (by default it answers from a built-in simulator and changes nothing real), `UNIFI_VERIFY_SSL=true` with `UNIFI_PINNED_CERT` from `mcp-unifi-pin-cert`, and `MCP_TRANSPORT=streamable-http MCP_HOST=127.0.0.1`. Set `MCP_HOST`: it listens on **all interfaces** by default, and without its own authentication anyone who can reach the port has full control of the controller.

## Checks after install or upgrade

`coldaisle-operator doctor --config config.json` compares every rule with what the provider advertises now; a changed contract disables the tool until you review it. `coldaisle-operator smoke` checks a running gateway without changing anything: anonymous requests are refused and, with `CONNECT_ACCESS_TOKEN` set, tools are discovered and usable.

## Releases and rollback

Install a pinned commit. Before upgrading, record the running commit and keep the configuration. After upgrading run `doctor` and `smoke`; if either fails, reinstall the previous commit. A new provider version can change contract fingerprints, so regenerate and review rules together with it. The launcher for UniFi API-key writes refuses untested library versions. It allows single-device settings only: WLAN, client, locate, reboot and power-cycle writes are refused with an API key and need either the `unifi-key` provider below or a dedicated local controller account.

Staged release, stopping at the first failure:

1. CI passes on the commit, including the live-service jobs.
2. Note the running commit and `connectctl`/config backup, then install the new commit.
3. `doctor`, then `smoke` locally. A changed tool schema shows here as a disabled tool; review it and regenerate.
4. `writes off`, check reads, `writes on`.
5. From the hosted client, on a disposable target and with the owner's agreement: list tools; one read;
   one write and its undo; a denied write; refresh the connector after a schema change; disconnect and
   reconnect; let the sign-in expire and sign in again; ask for the status of an earlier operation.
6. Record local and hosted results separately. A local pass is not a hosted pass.

To roll back, install the previous commit and its saved configuration, then repeat steps 3 and 4. The
operation ledger is kept, so an interrupted write stays `unknown` and is not sent again.

## Operating without the cloud path

On the gateway host, `local` mode needs no access token, identity provider or tunnel. It applies the same policies and needs `--yes` for anything that changes equipment:

```sh
coldaisle-operator local --config config.json list
coldaisle-operator local --config config.json call mist__search_device --arguments args.json
coldaisle-operator local --config config.json history
```

## Operator console

`coldaisle-operator console --config config.json --port 8770` serves a browser console on loopback
only and prints a one-time address. It lists what may be done, shows typed forms, previews a change
before sending it, offers the undo after it, lists past operations and can turn writes off. It runs
the same policies and checks as every other caller. Reach it from another machine with an SSH port
forward (`ssh -L 8770:127.0.0.1:8770 gateway-host`); it needs no tunnel or identity provider, so it
keeps working when the cloud path is down. If the gateway host itself is unreachable, use the vendor
consoles.

## Private service installation

The Linux systemd example in [deploy/coldaisle-connect.service](../deploy/coldaisle-connect.service) assumes a dedicated unprivileged user, a virtualenv under `/opt`, private configuration under `/etc` and owner-only state under `/var/lib`. Review paths, ownership and service policy before enabling. The service and tunnel are independently manageable. Run only one gateway process per ledger. Stop the service or revoke access for emergency containment; the feature flags apply on process reload/restart and do not undo changes already dispatched.

## OAuth and tunnel verification checklist

- Configure the authorization server to issue RS256 access tokens limited to the exact audience and dedicated scopes; confirm the configured issuer, resource, client, callback and PKCE behavior.
- Validate the resource metadata endpoint from the actual client-visible origin. The server exposes SDK-provided protected resource metadata; IdP authorization and discovery must be provided by the operator.
- Use a dedicated OAuth test identity and test a read, a permitted write to an isolated test resource, a denied write, expired-token denial, refresh and revocation behavior.
- Install the private connector in ChatGPT and verify actual tool invocations in new web/mobile and Codex Cloud chats. Do not include real callback URLs, token material or environment identifiers in the public repo.
- Capture only a sanitized pass/fail matrix. Any live deployment still requires private host access, IdP setup and vendor credentials.
