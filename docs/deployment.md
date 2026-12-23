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

OpenAI tunnel requests have a finite deadline (documented 120 seconds); the gateway uses a shorter configurable operation timeout (default 30 seconds). For long operations use an upstream job API and status checks; the initial gateway does not implement a job queue.

## Acceptance

- Auth: unknown subject, expired token, wrong audience/issuer and missing scope rejected.
- Discovery: only policy-approved tools; unsupported annotations/schema fail closed.
- Real read: correct test device, timestamp, and secret-safe response.
- Real write: designated non-critical resource, preview as applicable, readback, audit, no duplicate retry; separate rollback plan.
- Negative: forbidden target, unlisted tool, missing write scope, disabled global write switch.
- Hosted cloud and mobile: verify tool calls from each; do not infer availability from installation alone.
- Restart and tunnel outage: independent local management remains usable.
