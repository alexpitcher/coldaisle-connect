# ColdAisle Connect

A self-hosted, OpenAI-compatible MCP policy gateway for existing infrastructure MCP servers. Connect an authenticated cloud agent to your network tools without reproducing vendor APIs or publishing management interfaces.

**Status: initial development.** The gateway has synthetic end-to-end MCP tests, including an authorized write and denied attempts. No live vendor controller or hosted OAuth flow has been validated yet. Do not deploy against production without reviewing upstream tool schemas, scopes and outputs.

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
- Per-tool pinned arguments and enumerated argument values constrain targets.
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

## Roadmap

- Validate real Mist and UniFi upstream packages and their tool annotations, configuration coverage and output handling.
- Validate OAuth authorization and private tunnel from hosted ChatGPT and mobile.
- Add safe cross-vendor diagnostic workflows, stable operation IDs, write readback and asynchronous maintenance jobs.
- Add a human CLI/dashboard for approved operations, and additional provider integrations as needed.

No personal infrastructure configuration belongs in this repository. Examples use fictional hosts and identifiers.
