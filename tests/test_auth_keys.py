import types
import unittest

from coldaisle_connect.auth import Verifier


class SigningKeyClientTests(unittest.TestCase):
    def test_key_download_names_itself(self):
        config = types.SimpleNamespace(jwks_url="https://issuer.example/jwks/")
        self.assertEqual(Verifier(config).keys.headers["User-Agent"], "coldaisle-connect")
