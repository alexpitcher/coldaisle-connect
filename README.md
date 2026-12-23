# ColdAisle Connect

A self-hosted, OpenAI-compatible MCP policy gateway for existing infrastructure MCP servers. Connect an authenticated cloud agent to your network tools without reproducing vendor APIs or publishing management interfaces.

**Status: working, partly validated live.** Live through the gateway: Mist device reads and AP name, radio and LED writes; UniFi reads, AP name, LED and 2.4 GHz power writes and a switch port description; UniFi rename with read-back and undo, and locate, through the API-key provider (`--provider unifi-key`); read discovery from hosted ChatGPT through a private tunnel with OAuth. **Not yet validated live:** writes from hosted ChatGPT, Codex, and the newer WLAN, client, locate, reboot, port power-cycle and Mist WLAN operations, which are checked against the pinned provider contracts only. Verify on isolated targets first.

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
- Writes with a read-back report previous and new values and, when every previous value is known, the call that undoes them. A plan is void if the device changed after it was made.
- Optional per-subject grants narrow which tools a user sees; `connect__capabilities` says why a tool is unavailable.
- `connect__find` looks up a device or client by MAC, name or IP across providers, naming sources, outages and disagreements.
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

## Add a provider

`examples/reference_provider.py` is a complete synthetic one; `tests/test_reference_provider.py`
runs its whole lifecycle through the gateway.

1. Run the upstream MCP server on loopback, at a pinned release, with its own scoped credential.
2. List what it offers: `coldaisle-connect-operator inspect --config config.json --backend NAME`.
3. Generate policy: `coldaisle-connect-operator profile --provider generic --read TOOL ...` for chosen
   reads, or add `--everything` to admit every operation (deletes then need a plan and apply).
4. For diffs, verification and undo on a write, set `readback_tool`, `readback_arguments_from` and
   `readback_expect` on its rule.
5. Check it: `coldaisle-connect-operator doctor --config config.json`. Run it again before and after
   every upgrade; a changed contract is reported and the tool is refused until reviewed.

## Ordering and test changes

- `connect__apply` with `after` runs only if that earlier operation succeeded.
- `connect__schedule` runs one write later, such as the undo of a test change or the removal of a
  test resource. Writes that need a plan need the reviewed plan. `connect__scheduled` and
  `connect__cancel_scheduled` list and cancel them.

## Operator CLI

Use `coldaisle-operator inspect`, `profile`, and `doctor` for upstream contract discovery and review. The CLI also supports authenticated `list`, `call`, `plan`, `apply`, `status`, and `operations` using the same MCP interface as cloud clients. See the deployment guide for pinned candidate packages and example commands.

## Remaining live validation

- Writes from hosted ChatGPT and Codex, and the newer operations listed under Status.
- Mobile clients, sign-in expiry and re-authorization.
- Provider integrations beyond Mist and UniFi. Any reviewed MCP server can be admitted read-only today (`--provider generic`); writes need a curated rule.

No personal infrastructure configuration belongs in this repository. Examples use fictional hosts and identifiers.
