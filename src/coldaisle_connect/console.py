"""A browser console for a person on the gateway host, using the same gateway, policies and ledger as the CLI.

It listens on loopback only and needs the one-time token printed at start. Reach it from another
machine with an SSH port forward, which also works when the identity provider or tunnel is down.
"""
import asyncio
import html
import json
import secrets
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, quote

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Route

from .local import ACTOR, LEDGER_WAIT_SECONDS, open_gateway, scopes

COOKIE = "connect_console"
STYLE = ("body{font:15px system-ui;max-width:60rem;margin:2rem auto;padding:0 1rem}pre{background:#8881;padding:1rem;"
         "overflow:auto}label{display:block;margin:.6rem 0}input,select,textarea{font:inherit;width:100%}"
         "button{font:inherit;padding:.4rem 1rem}table{border-collapse:collapse}td{padding:.2rem .8rem .2rem 0}")


def e(value):
    return html.escape(str(value), quote=True)


def pretty(value):
    return f"<pre>{e(json.dumps(value, indent=2, default=str))}</pre>"


def field(name, schema, required):
    label = e(name) + (" *" if required else "")
    if "enum" in schema or schema.get("type") == "boolean":
        values = schema.get("enum", [True, False])
        options = "".join(f'<option value="{e(json.dumps(v))}">{e(v)}</option>' for v in values)
        control = f'<select name="f:{e(name)}">{"" if required else "<option value=\'\'></option>"}{options}</select>'
    elif schema.get("type") in {"integer", "number"}:
        control = f'<input type="number" step="any" name="f:{e(name)}">'
    elif schema.get("type") == "string":
        control = f'<input name="f:{e(name)}">'
    else:
        control = f'<textarea name="f:{e(name)}" rows="4" placeholder="JSON"></textarea>'
    return f"<label>{label}<br><small>{e(schema.get('description', ''))}</small>{control}</label>"


def arguments(form, schema):
    out = {}
    for name, part in schema.get("properties", {}).items():
        raw = form.get(f"f:{name}", "")
        if raw == "":
            continue
        out[name] = raw if part.get("type") == "string" and "enum" not in part else json.loads(raw)
    return out


def make_console(gateway, token):
    everyone = scopes(gateway.config)
    # The console waits on a person most of the time, so it holds the ledger only while serving a request.
    turn = asyncio.Lock()
    gateway.ledger.lend()

    def page(title, body):
        return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>{e(title)}</title><style>{STYLE}</style>"
                            f'<p><a href="/">ColdAisle Connect</a></p><h1>{e(title)}</h1>{body}',
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
                                     "Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                     "X-Content-Type-Options": "nosniff"})

    def guard(handler):
        async def wrapped(request: Request):
            # A name other than loopback means another site has pointed a browser here.
            if request.url.hostname not in {"127.0.0.1", "localhost", "::1", "testserver"}:
                return PlainTextResponse("wrong host", 400)
            if request.query_params.get("token") == token:
                response = RedirectResponse("/", 303)
                response.set_cookie(COOKIE, token, httponly=True, samesite="strict")
                return response
            if not secrets.compare_digest(request.cookies.get(COOKIE, ""), token):
                return PlainTextResponse("open the address printed when the console started", 401)
            form = {}
            if request.method == "POST":
                form = {k: v[0] for k, v in parse_qs((await request.body()).decode()).items()}
                if not secrets.compare_digest(form.get("csrf", ""), token):
                    return PlainTextResponse("form rejected", 403)
            async with turn:
                try:
                    gateway.ledger.reclaim(LEDGER_WAIT_SECONDS)
                except BlockingIOError:
                    return PlainTextResponse("another command is still running; try again", 503)
                try:
                    return await handler(request, form)
                finally:
                    gateway.ledger.lend()
        return wrapped

    def form(action, inner, button):
        return (f'<form method="post" action="{e(action)}"><input type="hidden" name="csrf" value="{e(token)}">{inner}'
                f"<button>{e(button)}</button></form>")

    async def catalogue():
        direct = await gateway.list_tools(everyone, ACTOR)
        planned = (await gateway.write_catalog(everyone, ACTOR))["tools"]
        tools = {t.name: (t.description, t.inputSchema, t.annotations.readOnlyHint) for t in direct
                 if not t.name.startswith("connect__")}
        tools.update({t["name"]: (t["description"], t["inputSchema"], False) for t in planned})
        return tools

    async def home(request, _):
        health = await gateway.capabilities(everyone, ACTOR)
        down = [r for r in health["tools"] if not r["available"]]
        rows = "".join(f'<tr><td><a href="/tool/{quote(n)}">{e(n)}</a></td><td>{"read" if r else "write"}</td>'
                       f"<td>{e((d or '')[:90])}</td></tr>" for n, (d, _, r) in sorted((await catalogue()).items()))
        off = gateway.writes_off()
        switch = form("/writes", f'<input type="hidden" name="off" value="{"" if off else "1"}">',
                      "Allow writes again" if off else "Disable all writes")
        return page("Operator console", f"<p>Writes are <b>{'disabled' if off else 'enabled'}</b>.</p>{switch}"
                    f'<p><a href="/approvals">Approvals</a> · <a href="/operations">Operations</a></p>'
                    f"<p>{len(down)} configured tools are unavailable.</p>{pretty(down[:20]) if down else ''}<table>{rows}</table>")

    async def tool(request, posted):
        name = request.path_params["name"]
        found = (await catalogue()).get(name)
        if not found:
            return page("Not available", "<p>That tool is not available to you now.</p>")
        description, schema, read = found
        if request.method == "GET":
            fields = "".join(field(k, v, k in schema.get("required", [])) for k, v in schema.get("properties", {}).items())
            return page(name, f"<p>{e(description)}</p>" + form(request.url.path, fields, "Run" if read else "Review"))
        try:
            args = arguments(posted, schema)
        except ValueError:
            return page(name, "<p>A field is not valid JSON.</p>")
        if read:
            result = await gateway.call(name, args, everyone, ACTOR)
            return page(name, pretty(result.model_dump(mode="json", exclude_none=True)))
        # A person reviews every write before it is sent.
        plan_id = ""
        if gateway.planned(name):
            plan = await gateway.call("connect__plan", {"tool": name, "arguments": args}, everyone, ACTOR)
            if not isinstance(plan, dict):
                return page(name, pretty(plan.model_dump(mode="json", exclude_none=True)))
            plan_id = plan["operation_id"]
            review = plan
        else:
            review = {"tool": name, "arguments": args}
        hidden = "".join(f'<input type="hidden" name="{k}" value="{e(v)}">'
                         for k, v in (("tool", name), ("arguments", json.dumps(args)), ("plan", plan_id)))
        return page("Review", pretty(review) + form("/apply", hidden, "Send this change"))

    async def apply(request, posted):
        name, args = posted["tool"], json.loads(posted["arguments"])
        if posted.get("plan"):
            result = await gateway.apply(posted["plan"], name, args, everyone, ACTOR)
        else:
            result = await gateway.call(name, args, everyone, ACTOR)
        body = result if isinstance(result, dict) else result.model_dump(mode="json", exclude_none=True)
        undo = (body.get("structuredContent") or {}).get("operation", {}).get("undo")
        recovery = ""
        if undo:
            recovery = f'<p>Undo: <a href="/tool/{quote(undo["tool"])}">{e(undo["tool"])}</a></p>{pretty(undo["arguments"])}'
        return page("Result", pretty(body) + recovery + '<p><a href="/operations">Operations</a></p>')

    async def operations(request, _):
        return page("Operations", pretty(gateway.ledger.list(ACTOR)) +
                    "<p>An <b>unknown</b> result means: read the device before sending anything again.</p>")

    async def approvals(request, _):
        blocks = ""
        for item in gateway.approvals.listing():
            hidden = f'<input type="hidden" name="id" value="{e(item["id"])}">'
            buttons = ""
            if item["state"] == "pending":
                buttons = (form("/decide", hidden + '<input type="hidden" name="approve" value="1">', "Approve and run") +
                           form("/decide", hidden, "Reject"))
            elif item["state"] == "approved":
                buttons = form("/revoke", hidden, "Revoke")
            blocks += (f"<h3>{e(item['tool'])} — {e(item['state'])}</h3>{pretty(item['plan'])}"
                       f"<p><small>{e(item['id'])} · plan {e(item['digest'][:16])} {e(item['note'])}</small></p>{buttons}")
        return page("Approvals", (blocks or "<p>Nothing has been requested.</p>") +
                    "<h2>Audit</h2>" + pretty(gateway.approvals.audit(50)))

    async def decide(request, posted):
        result = gateway.decide(posted["id"], bool(posted.get("approve")), everyone, ACTOR)
        return page("Decision", pretty(result) + '<p><a href="/approvals">Approvals</a></p>')

    async def revoke(request, posted):
        gateway.approvals.move(posted["id"], "revoked", ("pending", "approved"), ACTOR)
        return RedirectResponse("/approvals", 303)

    async def writes(request, posted):
        gateway.set_writes_off(bool(posted.get("off")))
        return RedirectResponse("/", 303)

    @asynccontextmanager
    async def lifespan(app):
        yield
        await gateway.shutdown()

    return Starlette(lifespan=lifespan, routes=[
        Route("/", guard(home)), Route("/tool/{name}", guard(tool), methods=["GET", "POST"]),
        Route("/apply", guard(apply), methods=["POST"]), Route("/operations", guard(operations)),
        Route("/writes", guard(writes), methods=["POST"]), Route("/approvals", guard(approvals)),
        Route("/decide", guard(decide), methods=["POST"]), Route("/revoke", guard(revoke), methods=["POST"])])


def run(config_path, port):
    import uvicorn
    token = secrets.token_urlsafe(24)
    print(f"Console: http://127.0.0.1:{port}/?token={token}", flush=True)
    uvicorn.run(make_console(open_gateway(config_path), token), host="127.0.0.1", port=port, access_log=False)

