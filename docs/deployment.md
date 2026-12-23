# Deployment plan and upstream integrations

## Reuse rather than rebuild

| Upstream | Decision |
| --- | --- |
| [HPE Mist official MCP](https://networkingdocs.hpe.com/documentation/us/en/software/mist/automation-integration/shared-content/topics/concept/about-mist-mcp.html) | Optional ad-hoc read-only diagnostics; upstream explicitly excludes automation and writes. Review sensitive configuration outputs. |
| [Juniper Mist MCP community](https://github.com/vahagn-madatyan/juniper-mist-mcp) (Apache-2.0) | Candidate for read/write; uses Mist API SDK, supports multi-org and explicit write opt-in. Documented WLAN updates and NAC/security policy management. Do not open NAC/security initially. |
| [UniFi MCP](https://github.com/sirkirby/unifi-mcp) (MIT) | Preferred candidate for network tooling; permissions, change previews, confirmation and redaction already implemented. Keep those controls. |
| [enuno/unifi-mcp-server](https://github.com/enuno/unifi-mcp-server) (Apache-2.0) | Alternate candidate using official API and network transport; evaluate if controller support requires it. |

These are separately deployed dependencies, not copied source. Pin a reviewed version or digest during integration, and test its tool schema and transport. Their exact supported capabilities depend on release and controller version. No upstream packages are bundled or automatically downloaded by this gateway.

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

Candidate versions reviewed against public upstream source/docs: Mist community `juniper-mist-mcp==0.1.0` and UniFi `unifi-network-mcp==0.62.0`. Versions are not automatically downloaded or executed by Connect. Check upstream release notes, security advisories, dependencies and capabilities before installing. Both released packages install successfully in separate Python 3.13 environments; installation does not validate runtime schemas or controller behavior. Real controllers have not yet been validated.

Install into **separate** isolated virtual environments. Use Python 3.13 for both recipes (UniFi 0.62.0 requires Python 3.13 or later; Mist 0.1.0 requires Python 3.11 or later). For Mist, its documented CLI is:

```sh
# In dedicated Mist venv:
pip install 'juniper-mist-mcp==0.1.0'
juniper-mist-mcp --transport http --host 127.0.0.1 --port 8000 --env-file /private/mist.env
# Add --enable-write-tools only for an independently scoped test organization.
```

The pinned Mist source uses `org`, `wlan_id` and `body` for WLAN updates. The generated profile limits the body to SSID name/enabled fields only, rejecting unrelated nested fields. Its API response uses an `error` boolean, which the profile checks. The upstream logs WLAN bodies, so never submit credentials in those fields or expose unrestricted body arguments. The profile does not expose NAC/WXLAN/security mutation tools.

For UniFi, install `unifi-network-mcp==0.62.0` into its own venv. Start the upstream using its documented credential configuration and the variables in [providers.env.example](../deploy/providers.env.example). Enable eager discovery, force standalone loopback HTTP, set a dedicated HTTP bearer token and reference that token by environment variable in the gateway config. Leave upstream redaction and confirmation on. Start with `UNIFI_NETWORK_READ_ONLY=true`; grant only the necessary device update policy after approval. The reboot recipe pins a single MAC and explicitly sends a preview (confirm=false) and verifies the returned preview flags before committing. If a version requires an additional preview token, inspect its schema and configure token binding or leave the write disabled. A successful reboot request means initiated, not proof that the AP recovered.

```sh
coldaisle-operator inspect --config config.json --backend mist
coldaisle-operator inspect --config config.json --backend unifi
# Generate candidate policies locally, with identifiers supplied by the operator.
# Review output and manually merge only selected tools into the private config.
coldaisle-operator profile --config config.json --backend mist --provider mist --org "$MIST_ORG_ALIAS"
coldaisle-operator profile --config config.json --backend unifi --provider unifi
# Include --target for one explicitly approved test WLAN UUID / device MAC.
coldaisle-operator doctor --config config.json
```

The profile generator uses live tools/list to fingerprint actual contracts and skips absent/mismatched tools. It does not modify local config or activate write access; it is not proof the provider implementation is safe. Confirm package version out-of-band. Generic dispatchers remain excluded.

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

## Private service installation

The Linux systemd example in [deploy/coldaisle-connect.service](../deploy/coldaisle-connect.service) assumes a dedicated unprivileged user, a virtualenv under `/opt`, private configuration under `/etc` and owner-only state under `/var/lib`. Review paths, ownership and service policy before enabling. The service and tunnel are independently manageable. Run only one gateway process per ledger. Stop the service or revoke access for emergency containment; the feature flags apply on process reload/restart and do not undo changes already dispatched.

## OAuth and tunnel verification checklist

- Configure the authorization server to issue RS256 access tokens limited to the exact audience and dedicated scopes; confirm the configured issuer, resource, client, callback and PKCE behavior.
- Validate the resource metadata endpoint from the actual client-visible origin. The server exposes SDK-provided protected resource metadata; IdP authorization and discovery must be provided by the operator.
- Use a dedicated OAuth test identity and test a read, a permitted write to an isolated test resource, a denied write, expired-token denial, refresh and revocation behavior.
- Install the private connector in ChatGPT and verify actual tool invocations in new web/mobile and Codex Cloud chats. Do not include real callback URLs, token material or environment identifiers in the public repo.
- Capture only a sanitized pass/fail matrix. Any live deployment still requires private host access, IdP setup and vendor credentials.
