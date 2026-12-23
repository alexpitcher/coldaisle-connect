import time
import unittest
from types import SimpleNamespace

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from coldaisle_connect.auth import Verifier
from coldaisle_connect.config import Auth


class AuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_signed_access_tokens(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        config = Auth(issuer="https://identity.example.invalid",
            jwks_url="https://identity.example.invalid/keys", audience="connect",
            resource_url="https://mcp.example.invalid/mcp", subjects=["operator"])
        verifier = Verifier(config)
        verifier.keys = SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=key.public_key()))
        claims = dict(iss=config.issuer, aud=config.audience, sub="operator",
                      exp=int(time.time())+60, scope="connect.read connect.write")
        def sign(data):
            return jwt.encode(data, key, algorithm="RS256")
        access = await verifier.verify_token(sign(claims))
        self.assertEqual(access.subject,"operator")
        self.assertEqual(access.scopes,["connect.read","connect.write"])
        for bad in [dict(aud="wrong"), dict(iss="https://wrong.invalid"),
                    dict(sub="stranger"), dict(exp=int(time.time())-60)]:
            with self.subTest(bad=bad):
                self.assertIsNone(await verifier.verify_token(sign({**claims,**bad})))
        self.assertIsNone(await verifier.verify_token(jwt.encode(claims,"x"*32,algorithm="HS256")))
