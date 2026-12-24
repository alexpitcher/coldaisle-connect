"""A write the upstream declines is not an unknown outcome."""
import unittest

import httpx

from coldaisle_connect.providers.base import Api
from coldaisle_connect.refused import Refused


class DeclinedTests(unittest.IsolatedAsyncioTestCase):
    async def test_a_forbidden_write_is_a_refusal_and_a_forbidden_read_is_not(self):
        transport = httpx.MockTransport(lambda request: httpx.Response(403))
        async with httpx.AsyncClient(base_url="http://upstream", transport=transport) as client:
            api = Api(client, "Upstream", ("GET", "POST"))
            with self.assertRaises(Refused):
                await api.request("POST", "/x")
            with self.assertRaises(RuntimeError):
                await api.get("/x")
