# ColdAisle Connect

A self-hosted, OpenAI-compatible MCP policy gateway for existing infrastructure MCP servers. Connect an authenticated cloud agent to your network tools without reproducing vendor APIs or publishing management interfaces.

**Status: integration-ready development.** Synthetic end-to-end MCP tests exercise authenticated writes, actual loopback upstream transport, signed JWTs and policy denial. The operator CLI, provider profile generation, operation ledger and deployment recipes are implemented. Mist reads and device writes have been validated live through the gateway. UniFi writes and the hosted ChatGPT/Codex flow still need validation. Verify policies on isolated targets first.

## Architecture

```text
ChatGPT / Codex / other MCP clients
            |
  private MCP tunnel or HTTPS proxy
            |
  ColdAisle Connect (loopback HTTP MCP)
  OAuth token validation / explicit tool policy
            |
  existing MCP servers (Mist, UniFi, others)
            |
  vendor APIs
```

- Standard streamable HTTP MCP using the official Python MCP SDK.
- Routes explicitly selected upstream tools under namespaced names.
- Separate read, write and destructive permissions. Writes are supported but require both a server feature switch and a user scope.
- Reviewed schema fingerprints, fixed arguments, enumerated values, JSON Pointer constraints and full operator-owned argument schemas constrain targets.
- One-shot actor-bound write plans, optional direct writes, upstream previews, explicit success checks, readback and background operation status.
- Durable, single-instance SQLite operation ledger with no raw arguments or vendor payloads. Interrupted writes become unknown, never retried.
- No arbitrary API requests, shell execution, dynamic backend selection or implicit forwarding.
- Credentials stay in backend services or process environment. Incoming client tokens are never forwarded to upstreams.
- Audit events omit request arguments and response payloads.
- Structured outputs receive best-effort key-based secret redaction; arbitrary plaintext is rejected unless explicitly opted in.

## Start locally

Python 3.12+:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e .
coldaisle-connect --demo
```

The unauthenticated demo listens only on loopback at `http://127.0.0.1:8765/mcp` and exposes **only** a harmless ping, with no backends. Use MCP Inspector or a local client to test. Never expose the demo as a live control plane.

For actual use:

```sh
cp examples/config.example.json config.json
# Edit the private config; do not commit it.
coldaisle-connect --config config.json
```

Configure a dedicated OAuth issuer/client and exact subjects, JWT audience, resource URL and read/write/destructive scopes. The service validates RS256 JWTs with the configured JWKS, exact issuer/audience, expiration and subject. Auth and upstream access are independent. Configure backend services separately and inspect actual tool schemas before populating the initially empty allowlists.

See [deployment and provider selection](docs/deployment.md) and [security boundaries](SECURITY.md).

## Tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Operator CLI

Use `coldaisle-operator inspect`, `profile`, and `doctor` for upstream contract discovery and review. The CLI also supports authenticated `list`, `call`, `plan`, `apply`, `status`, and `operations` using the same MCP interface as cloud clients. See the deployment guide for pinned candidate packages and example commands.

## Remaining live validation

- Validate real Mist and UniFi upstream packages and their tool annotations, configuration coverage and output handling.
- Validate OAuth authorization and private tunnel from hosted ChatGPT and mobile.
- Validate write/readback behavior on isolated real targets; build additional cross-vendor diagnostic workflows.
- Add an optional dashboard and additional provider integrations as needed.

No personal infrastructure configuration belongs in this repository. Examples use fictional hosts and identifiers.
