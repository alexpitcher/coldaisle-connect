"""Start unifi-network-mcp so that a Network API key can also change device settings.

The pinned library only allows API-key sessions to GET. This launcher additionally
allows PUT to one device's settings (name, LED, radio, switch port overrides) and GET
of site statistics and configuration. Everything else is still decided by the library.
Run it with the provider's own Python. It refuses any untested library version.
"""
import re
from importlib.metadata import version

TESTED_CORE = "0.4.135"
# UniFi object IDs; software-presented devices use UUIDs.
DEVICE_ID = r"[0-9a-f]{24}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def extra_request_allowed(method, path, site):
    found = re.fullmatch(rf"(?:/proxy/network)?/api/s/{re.escape(site)}/(.+)", path)
    if not found:
        return False
    rest = found.group(1)
    if method == "GET":
        return bool(re.fullmatch(r"(?:stat|rest|list)(?:/[A-Za-z0-9_:-]+)+", rest))
    if method == "PUT":
        return bool(re.fullmatch(rf"rest/device/(?:{DEVICE_ID})", rest))
    return False


def install(manager_class):
    from yarl import URL

    original = manager_class._key_read_transport

    async def transport(self, request, handler):
        base = URL(self.url_base)
        same_origin = (request.url.scheme, request.url.host, request.url.port) == (base.scheme, base.host, base.port)
        if same_origin and extra_request_allowed(request.method, request.url.path, self.site):
            return await handler(request)
        return await original(self, request, handler)

    manager_class._key_read_transport = transport


def main():
    found = version("unifi-core")
    if found != TESTED_CORE:
        raise SystemExit(f"unifi-core {found} is untested with this launcher; expected {TESTED_CORE}")
    from unifi_core.network.managers.connection_manager import ConnectionManager
    from unifi_network_mcp.main import main as serve

    install(ConnectionManager)
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
